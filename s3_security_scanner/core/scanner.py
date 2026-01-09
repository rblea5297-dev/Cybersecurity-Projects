"""
Core S3 Security Scanner implementation.

Orchestrates security auditing across all S3 buckets in an AWS account
with concurrent processing and comprehensive error handling.
"""

import logging
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from botocore.exceptions import ClientError

from ..utils.aws_helpers import AWSClientManager, retry_with_backoff
from ..utils.exceptions import (
    CredentialsException,
    PermissionException,
    BucketAccessException
)
from ..checkers.security_checkers import (
    PublicAccessChecker,
    EncryptionChecker,
    VersioningChecker,
    LoggingChecker,
    MFADeleteChecker,
    ReplicationChecker,
    LifecycleChecker,
    SecurityFinding,
    RiskSeverity
)

logger = logging.getLogger(__name__)


class BucketScanResult:
    """
    Represents security scan results for a single S3 bucket.

    Attributes:
        bucket_name: Name of the scanned bucket
        bucket_region: AWS region where bucket is located
        scan_timestamp: When the scan was performed
        findings: List of security findings
        scan_status: SUCCESS, PARTIAL, or FAILED
        error_message: Error message if scan failed
    """

    def __init__(
        self,
        bucket_name: str,
        bucket_region: str,
        findings: List[SecurityFinding],
        scan_status: str = "SUCCESS",
        error_message: Optional[str] = None
    ):
        self.bucket_name = bucket_name
        self.bucket_region = bucket_region
        self.scan_timestamp = datetime.utcnow().isoformat()
        self.findings = findings
        self.scan_status = scan_status
        self.error_message = error_message

    def get_risk_summary(self) -> Dict[str, int]:
        """
        Get summary of findings by risk severity.

        Returns:
            Dictionary with counts by severity level

        Time Complexity: O(f) where f = number of findings
        Space Complexity: O(1)
        """
        summary = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        }

        for finding in self.findings:
            if finding.status == 'FAIL' or finding.status == 'WARN':
                summary[finding.severity.value] += 1

        return summary

    def to_dict(self) -> Dict[str, Any]:
        """Convert scan result to dictionary for JSON serialization."""
        return {
            'bucket_name': self.bucket_name,
            'bucket_region': self.bucket_region,
            'scan_timestamp': self.scan_timestamp,
            'scan_status': self.scan_status,
            'error_message': self.error_message,
            'risk_summary': self.get_risk_summary(),
            'findings': [f.to_dict() for f in self.findings]
        }


class S3SecurityScanner:
    """
    Main S3 security scanner class.

    Performs comprehensive security auditing of S3 buckets with:
    - Concurrent bucket scanning for performance
    - Automatic retry logic and rate limiting
    - Detailed security findings with remediation guidance
    - Configurable security checks

    Time Complexity: O(b * c) where b = buckets, c = checks per bucket
    Space Complexity: O(b * f) where b = buckets, f = findings per bucket

    Example:
        scanner = S3SecurityScanner(profile='production', max_workers=10)
        results = scanner.scan_all_buckets()
        scanner.print_summary(results)
    """

    def __init__(
        self,
        profile: Optional[str] = None,
        access_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        session_token: Optional[str] = None,
        region: str = 'us-east-1',
        max_workers: int = 10,
        enabled_checks: Optional[List[str]] = None
    ):
        """
        Initialize S3 security scanner.

        Args:
            profile: AWS CLI profile name (optional)
            access_key: AWS access key ID (optional)
            secret_key: AWS secret access key (optional)
            session_token: AWS session token for temporary credentials (optional)
            region: Default AWS region (default: 'us-east-1')
            max_workers: Maximum concurrent bucket scans (default: 10)
            enabled_checks: List of check names to run (None = all checks)

        Raises:
            CredentialsException: If AWS credentials are invalid or missing
        """
        self.max_workers = max_workers
        self.enabled_checks = enabled_checks

        # Initialize AWS client manager
        self.client_manager = AWSClientManager(
            profile=profile,
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
            region=region
        )

        self.s3_client = self.client_manager.get_s3_client()
        self.account_id = self.client_manager.get_account_id()

        logger.info(f"Initialized S3 scanner for account: {self.account_id}")
        logger.info(f"Max concurrent workers: {max_workers}")

    @retry_with_backoff(max_retries=5)
    def list_all_buckets(self) -> List[Dict[str, str]]:
        """
        List all S3 buckets in the AWS account.

        Returns:
            List of bucket dictionaries with name and creation date

        Raises:
            PermissionException: If lacking s3:ListAllMyBuckets permission

        Time Complexity: O(1) - single API call
        Space Complexity: O(b) where b = number of buckets
        """
        try:
            response = self.s3_client.list_buckets()
            buckets = response.get('Buckets', [])
            logger.info(f"Found {len(buckets)} S3 buckets")
            return buckets

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code == 'AccessDenied':
                raise PermissionException(
                    "Insufficient permissions to list S3 buckets. "
                    "Required permission: s3:ListAllMyBuckets"
                )
            raise

    @retry_with_backoff(max_retries=3)
    def get_bucket_location(self, bucket_name: str) -> str:
        """
        Get the AWS region where a bucket is located.

        Args:
            bucket_name: Name of the S3 bucket

        Returns:
            AWS region name (e.g., 'us-east-1', 'eu-west-1')

        Time Complexity: O(1) - single API call
        Space Complexity: O(1)
        """
        try:
            response = self.s3_client.get_bucket_location(Bucket=bucket_name)
            # Note: us-east-1 returns None in LocationConstraint
            location = response.get('LocationConstraint') or 'us-east-1'
            return location

        except ClientError as e:
            logger.warning(f"Failed to get location for {bucket_name}: {str(e)}")
            return 'unknown'

    def _get_enabled_checkers(self, s3_client) -> List:
        """
        Get list of enabled security checkers.

        Args:
            s3_client: Boto3 S3 client for the bucket's region

        Returns:
            List of instantiated checker objects

        Time Complexity: O(1)
        Space Complexity: O(c) where c = number of checkers
        """
        all_checkers = {
            'PublicAccess': PublicAccessChecker(s3_client),
            'Encryption': EncryptionChecker(s3_client),
            'Versioning': VersioningChecker(s3_client),
            'Logging': LoggingChecker(s3_client),
            'MFADelete': MFADeleteChecker(s3_client),
            'Replication': ReplicationChecker(s3_client),
            'Lifecycle': LifecycleChecker(s3_client)
        }

        if self.enabled_checks:
            return [all_checkers[check] for check in self.enabled_checks
                    if check in all_checkers]
        else:
            return list(all_checkers.values())

    def scan_bucket(self, bucket_name: str) -> BucketScanResult:
        """
        Perform security scan on a single S3 bucket.

        Runs all enabled security checks and aggregates findings.

        Args:
            bucket_name: Name of the S3 bucket to scan

        Returns:
            BucketScanResult with all findings

        Time Complexity: O(c) where c = number of enabled checks
        Space Complexity: O(f) where f = number of findings
        """
        logger.info(f"Scanning bucket: {bucket_name}")
        findings = []
        scan_status = "SUCCESS"
        error_message = None

        try:
            # Get bucket location
            bucket_region = self.get_bucket_location(bucket_name)

            # Create region-specific S3 client
            regional_client = self.client_manager.get_s3_client(region=bucket_region)

            # Get enabled checkers
            checkers = self._get_enabled_checkers(regional_client)

            # Run all security checks
            for checker in checkers:
                try:
                    checker_findings = checker.check(bucket_name, bucket_region)
                    findings.extend(checker_findings)
                except BucketAccessException as e:
                    logger.warning(f"Access error in {checker.__class__.__name__}: {str(e)}")
                    scan_status = "PARTIAL"
                    findings.append(SecurityFinding(
                        check_name=checker.__class__.__name__,
                        severity=RiskSeverity.INFO,
                        status='ERROR',
                        message=f'Check failed: {str(e)}',
                        remediation='Review IAM permissions',
                        details={'error': str(e)}
                    ))
                except Exception as e:
                    logger.error(f"Unexpected error in {checker.__class__.__name__}: {str(e)}")
                    scan_status = "PARTIAL"

            logger.info(f"Completed scan for {bucket_name}: {len(findings)} findings")

        except PermissionException as e:
            logger.error(f"Permission error scanning {bucket_name}: {str(e)}")
            scan_status = "FAILED"
            error_message = str(e)
            findings.append(SecurityFinding(
                check_name='BucketAccess',
                severity=RiskSeverity.HIGH,
                status='ERROR',
                message='Unable to scan bucket due to permissions',
                remediation='Grant necessary S3 permissions to scanner role',
                details={'error': str(e)}
            ))

        except Exception as e:
            logger.error(f"Failed to scan {bucket_name}: {str(e)}")
            scan_status = "FAILED"
            error_message = str(e)

        return BucketScanResult(
            bucket_name=bucket_name,
            bucket_region=bucket_region if 'bucket_region' in locals() else 'unknown',
            findings=findings,
            scan_status=scan_status,
            error_message=error_message
        )

    def scan_all_buckets(
        self,
        bucket_names: Optional[List[str]] = None
    ) -> List[BucketScanResult]:
        """
        Scan all S3 buckets (or specified subset) in the AWS account.

        Uses concurrent processing to scan multiple buckets in parallel
        for improved performance.

        Args:
            bucket_names: Optional list of specific bucket names to scan
                         (if None, scans all buckets in account)

        Returns:
            List of BucketScanResult objects for all scanned buckets

        Time Complexity: O(b * c) where b = buckets, c = checks
                        With concurrency: O((b * c) / w) where w = workers
        Space Complexity: O(b * f) where b = buckets, f = findings per bucket
        """
        # Get list of buckets to scan
        if bucket_names:
            buckets_to_scan = [{'Name': name} for name in bucket_names]
            logger.info(f"Scanning {len(buckets_to_scan)} specified buckets")
        else:
            buckets_to_scan = self.list_all_buckets()
            logger.info(f"Scanning all {len(buckets_to_scan)} buckets in account")

        results = []

        # Use ThreadPoolExecutor for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all bucket scan tasks
            future_to_bucket = {
                executor.submit(self.scan_bucket, bucket['Name']): bucket['Name']
                for bucket in buckets_to_scan
            }

            # Collect results as they complete
            for future in as_completed(future_to_bucket):
                bucket_name = future_to_bucket[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    logger.error(f"Unhandled error scanning {bucket_name}: {str(e)}")
                    results.append(BucketScanResult(
                        bucket_name=bucket_name,
                        bucket_region='unknown',
                        findings=[],
                        scan_status='FAILED',
                        error_message=str(e)
                    ))

        logger.info(f"Completed scanning {len(results)} buckets")
        return results

    def get_scan_summary(self, results: List[BucketScanResult]) -> Dict[str, Any]:
        """
        Generate summary statistics from scan results.

        Args:
            results: List of BucketScanResult objects

        Returns:
            Dictionary with summary statistics

        Time Complexity: O(b * f) where b = buckets, f = findings per bucket
        Space Complexity: O(1)
        """
        total_buckets = len(results)
        successful_scans = sum(1 for r in results if r.scan_status == 'SUCCESS')
        partial_scans = sum(1 for r in results if r.scan_status == 'PARTIAL')
        failed_scans = sum(1 for r in results if r.scan_status == 'FAILED')

        # Aggregate risk counts
        risk_totals = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        }

        buckets_with_issues = 0

        for result in results:
            risk_summary = result.get_risk_summary()
            has_issues = False

            for severity, count in risk_summary.items():
                risk_totals[severity] += count
                if count > 0 and severity != 'INFO':
                    has_issues = True

            if has_issues:
                buckets_with_issues += 1

        return {
            'scan_timestamp': datetime.utcnow().isoformat(),
            'account_id': self.account_id,
            'total_buckets_scanned': total_buckets,
            'successful_scans': successful_scans,
            'partial_scans': partial_scans,
            'failed_scans': failed_scans,
            'buckets_with_issues': buckets_with_issues,
            'total_findings_by_severity': risk_totals
        }

    def print_summary(self, results: List[BucketScanResult]):
        """
        Print human-readable summary of scan results to console.

        Args:
            results: List of BucketScanResult objects
        """
        summary = self.get_scan_summary(results)

        print("\n" + "=" * 80)
        print("S3 SECURITY SCAN SUMMARY")
        print("=" * 80)
        print(f"Account ID: {summary['account_id']}")
        print(f"Scan Timestamp: {summary['scan_timestamp']}")
        print(f"Total Buckets Scanned: {summary['total_buckets_scanned']}")
        print(f"Successful Scans: {summary['successful_scans']}")
        print(f"Partial Scans: {summary['partial_scans']}")
        print(f"Failed Scans: {summary['failed_scans']}")
        print(f"\nBuckets with Issues: {summary['buckets_with_issues']}")
        print("\nFindings by Severity:")
        print(f"  CRITICAL: {summary['total_findings_by_severity']['CRITICAL']}")
        print(f"  HIGH:     {summary['total_findings_by_severity']['HIGH']}")
        print(f"  MEDIUM:   {summary['total_findings_by_severity']['MEDIUM']}")
        print(f"  LOW:      {summary['total_findings_by_severity']['LOW']}")
        print(f"  INFO:     {summary['total_findings_by_severity']['INFO']}")
        print("=" * 80 + "\n")

        # Print per-bucket summary
        print("BUCKET-LEVEL FINDINGS:")
        print("-" * 80)

        for result in results:
            risk_summary = result.get_risk_summary()
            total_issues = sum(risk_summary.values()) - risk_summary['INFO']

            status_icon = "✓" if result.scan_status == "SUCCESS" else "⚠"
            print(f"\n{status_icon} {result.bucket_name} ({result.bucket_region})")

            if total_issues > 0:
                print(f"  Issues: C:{risk_summary['CRITICAL']} "
                      f"H:{risk_summary['HIGH']} "
                      f"M:{risk_summary['MEDIUM']} "
                      f"L:{risk_summary['LOW']}")
            else:
                print("  No security issues found")

        print("\n" + "=" * 80)
