"""
Security configuration checkers for S3 buckets.

Each checker evaluates a specific security aspect of S3 buckets and
returns findings with risk severity and remediation guidance.
"""

import logging
from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod
from enum import Enum
from botocore.exceptions import ClientError

from ..utils.aws_helpers import retry_with_backoff
from ..utils.exceptions import BucketAccessException, PermissionException

logger = logging.getLogger(__name__)


class RiskSeverity(Enum):
    """Risk severity levels for security findings."""
    CRITICAL = "CRITICAL"  # Immediate action required
    HIGH = "HIGH"          # High priority remediation
    MEDIUM = "MEDIUM"      # Should be addressed
    LOW = "LOW"            # Best practice recommendation
    INFO = "INFO"          # Informational only


class SecurityFinding:
    """
    Represents a security finding for an S3 bucket.

    Attributes:
        check_name: Name of the security check
        severity: Risk severity level
        status: Pass/Fail status
        message: Description of the finding
        remediation: Remediation guidance
        details: Additional technical details
    """

    def __init__(
        self,
        check_name: str,
        severity: RiskSeverity,
        status: str,
        message: str,
        remediation: str,
        details: Optional[Dict[str, Any]] = None
    ):
        self.check_name = check_name
        self.severity = severity
        self.status = status
        self.message = message
        self.remediation = remediation
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary for JSON serialization."""
        return {
            'check_name': self.check_name,
            'severity': self.severity.value,
            'status': self.status,
            'message': self.message,
            'remediation': self.remediation,
            'details': self.details
        }


class SecurityChecker(ABC):
    """
    Abstract base class for security checkers.

    Each checker implements specific security validation logic.

    Time Complexity: O(1) per check (typically single API call)
    Space Complexity: O(1) per finding
    """

    def __init__(self, s3_client):
        """
        Initialize security checker.

        Args:
            s3_client: Boto3 S3 client instance
        """
        self.s3_client = s3_client

    @abstractmethod
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """
        Perform security check on a bucket.

        Args:
            bucket_name: Name of S3 bucket to check
            bucket_location: AWS region where bucket is located

        Returns:
            List of security findings

        Raises:
            BucketAccessException: If bucket cannot be accessed
            PermissionException: If lacking required permissions
        """
        pass


class PublicAccessChecker(SecurityChecker):
    """
    Checks for public access configurations on S3 buckets.

    Evaluates:
    - Block Public Access settings
    - Bucket ACLs
    - Bucket policies
    - Public access status

    Time Complexity: O(1) - 3-4 API calls per bucket
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check for public access misconfigurations."""
        findings = []

        try:
            # Check Block Public Access settings
            findings.extend(self._check_block_public_access(bucket_name))

            # Check bucket ACL
            findings.extend(self._check_bucket_acl(bucket_name))

            # Check bucket policy status
            findings.extend(self._check_bucket_policy_status(bucket_name))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='PublicAccessCheck',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check public access settings',
                    remediation='Grant s3:GetBucketPublicAccessBlock, '
                               's3:GetBucketAcl, and s3:GetBucketPolicyStatus permissions',
                    details={'error': str(e)}
                ))
            else:
                raise BucketAccessException(
                    f"Failed to check public access for {bucket_name}: {str(e)}"
                )

        return findings

    def _check_block_public_access(self, bucket_name: str) -> List[SecurityFinding]:
        """Check Block Public Access configuration."""
        findings = []

        try:
            response = self.s3_client.get_public_access_block(Bucket=bucket_name)
            config = response['PublicAccessBlockConfiguration']

            # All four settings should be True for maximum security
            all_blocked = all([
                config.get('BlockPublicAcls', False),
                config.get('IgnorePublicAcls', False),
                config.get('BlockPublicPolicy', False),
                config.get('RestrictPublicBuckets', False)
            ])

            if all_blocked:
                findings.append(SecurityFinding(
                    check_name='BlockPublicAccess',
                    severity=RiskSeverity.INFO,
                    status='PASS',
                    message='Block Public Access is fully enabled',
                    remediation='No action required',
                    details={'configuration': config}
                ))
            else:
                findings.append(SecurityFinding(
                    check_name='BlockPublicAccess',
                    severity=RiskSeverity.CRITICAL,
                    status='FAIL',
                    message='Block Public Access is not fully enabled',
                    remediation='Enable all Block Public Access settings: '
                               'BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, '
                               'and RestrictPublicBuckets',
                    details={'configuration': config}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code == 'NoSuchPublicAccessBlockConfiguration':
                findings.append(SecurityFinding(
                    check_name='BlockPublicAccess',
                    severity=RiskSeverity.CRITICAL,
                    status='FAIL',
                    message='Block Public Access is not configured',
                    remediation='Enable Block Public Access on the bucket to prevent '
                               'accidental public exposure',
                    details={}
                ))

        return findings

    def _check_bucket_acl(self, bucket_name: str) -> List[SecurityFinding]:
        """Check bucket ACL for public access grants."""
        findings = []

        try:
            response = self.s3_client.get_bucket_acl(Bucket=bucket_name)
            grants = response.get('Grants', [])

            public_grants = []
            for grant in grants:
                grantee = grant.get('Grantee', {})
                grantee_type = grantee.get('Type', '')
                grantee_uri = grantee.get('URI', '')

                # Check for public access URIs
                if grantee_type == 'Group' and grantee_uri in [
                    'http://acs.amazonaws.com/groups/global/AllUsers',
                    'http://acs.amazonaws.com/groups/global/AuthenticatedUsers'
                ]:
                    public_grants.append({
                        'grantee': grantee_uri.split('/')[-1],
                        'permission': grant.get('Permission', 'UNKNOWN')
                    })

            if public_grants:
                findings.append(SecurityFinding(
                    check_name='BucketACL',
                    severity=RiskSeverity.CRITICAL,
                    status='FAIL',
                    message=f'Bucket ACL grants public access to {len(public_grants)} group(s)',
                    remediation='Remove public access grants from bucket ACL. '
                               'Use bucket policies for access control instead of ACLs.',
                    details={'public_grants': public_grants}
                ))
            else:
                findings.append(SecurityFinding(
                    check_name='BucketACL',
                    severity=RiskSeverity.INFO,
                    status='PASS',
                    message='No public access grants in bucket ACL',
                    remediation='No action required',
                    details={'grants_count': len(grants)}
                ))

        except ClientError as e:
            logger.warning(f"Failed to check ACL for {bucket_name}: {str(e)}")

        return findings

    def _check_bucket_policy_status(self, bucket_name: str) -> List[SecurityFinding]:
        """Check if bucket policy allows public access."""
        findings = []

        try:
            response = self.s3_client.get_bucket_policy_status(Bucket=bucket_name)
            is_public = response.get('PolicyStatus', {}).get('IsPublic', False)

            if is_public:
                # Try to get the actual policy for details
                policy_details = {}
                try:
                    policy_response = self.s3_client.get_bucket_policy(Bucket=bucket_name)
                    policy_details = {'policy': policy_response.get('Policy', '')}
                except ClientError:
                    pass

                findings.append(SecurityFinding(
                    check_name='BucketPolicy',
                    severity=RiskSeverity.CRITICAL,
                    status='FAIL',
                    message='Bucket policy allows public access',
                    remediation='Review and update bucket policy to remove public access. '
                               'Use IAM policies and bucket policies with specific principals instead.',
                    details=policy_details
                ))
            else:
                findings.append(SecurityFinding(
                    check_name='BucketPolicy',
                    severity=RiskSeverity.INFO,
                    status='PASS',
                    message='Bucket policy does not allow public access',
                    remediation='No action required',
                    details={}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code == 'NoSuchBucketPolicy':
                findings.append(SecurityFinding(
                    check_name='BucketPolicy',
                    severity=RiskSeverity.INFO,
                    status='PASS',
                    message='No bucket policy configured',
                    remediation='No action required',
                    details={}
                ))

        return findings


class EncryptionChecker(SecurityChecker):
    """
    Checks S3 bucket encryption configuration.

    Evaluates:
    - Default encryption settings
    - Encryption algorithm (AES256 vs KMS)
    - KMS key configuration

    Time Complexity: O(1) - single API call
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check encryption configuration."""
        findings = []

        try:
            response = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            rules = response.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])

            if rules:
                # Get encryption details
                encryption_details = []
                has_kms = False

                for rule in rules:
                    sse_config = rule.get('ApplyServerSideEncryptionByDefault', {})
                    algorithm = sse_config.get('SSEAlgorithm', 'UNKNOWN')
                    kms_key = sse_config.get('KMSMasterKeyID', None)

                    encryption_details.append({
                        'algorithm': algorithm,
                        'kms_key_id': kms_key
                    })

                    if algorithm == 'aws:kms':
                        has_kms = True

                if has_kms:
                    findings.append(SecurityFinding(
                        check_name='Encryption',
                        severity=RiskSeverity.INFO,
                        status='PASS',
                        message='Bucket has default encryption enabled with KMS',
                        remediation='No action required. KMS provides the strongest encryption.',
                        details={'encryption_rules': encryption_details}
                    ))
                else:
                    findings.append(SecurityFinding(
                        check_name='Encryption',
                        severity=RiskSeverity.MEDIUM,
                        status='WARN',
                        message='Bucket has default encryption enabled with AES256',
                        remediation='Consider upgrading to KMS encryption for better key management '
                                   'and audit capabilities',
                        details={'encryption_rules': encryption_details}
                    ))
            else:
                findings.append(SecurityFinding(
                    check_name='Encryption',
                    severity=RiskSeverity.HIGH,
                    status='FAIL',
                    message='Bucket does not have default encryption enabled',
                    remediation='Enable default encryption with aws:kms for best security. '
                               'AWS CLI: aws s3api put-bucket-encryption --bucket BUCKET_NAME '
                               '--server-side-encryption-configuration \'{"Rules": '
                               '[{"ApplyServerSideEncryptionByDefault": '
                               '{"SSEAlgorithm": "aws:kms"}}]}\'',
                    details={}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'ServerSideEncryptionConfigurationNotFoundError':
                findings.append(SecurityFinding(
                    check_name='Encryption',
                    severity=RiskSeverity.HIGH,
                    status='FAIL',
                    message='No default encryption configuration found',
                    remediation='Enable default encryption to protect data at rest',
                    details={}
                ))
            elif error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='Encryption',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check encryption',
                    remediation='Grant s3:GetEncryptionConfiguration permission',
                    details={'error': str(e)}
                ))
            else:
                raise BucketAccessException(
                    f"Failed to check encryption for {bucket_name}: {str(e)}"
                )

        return findings


class VersioningChecker(SecurityChecker):
    """
    Checks S3 bucket versioning configuration.

    Versioning protects against accidental deletion and provides
    rollback capabilities.

    Time Complexity: O(1) - single API call
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check versioning configuration."""
        findings = []

        try:
            response = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            status = response.get('Status', 'Disabled')
            mfa_delete = response.get('MFADelete', 'Disabled')

            if status == 'Enabled':
                if mfa_delete == 'Enabled':
                    findings.append(SecurityFinding(
                        check_name='Versioning',
                        severity=RiskSeverity.INFO,
                        status='PASS',
                        message='Versioning enabled with MFA Delete protection',
                        remediation='No action required',
                        details={'status': status, 'mfa_delete': mfa_delete}
                    ))
                else:
                    findings.append(SecurityFinding(
                        check_name='Versioning',
                        severity=RiskSeverity.LOW,
                        status='WARN',
                        message='Versioning enabled but MFA Delete is not enabled',
                        remediation='Consider enabling MFA Delete for additional protection '
                                   'against permanent deletion of objects',
                        details={'status': status, 'mfa_delete': mfa_delete}
                    ))
            else:
                findings.append(SecurityFinding(
                    check_name='Versioning',
                    severity=RiskSeverity.HIGH,
                    status='FAIL',
                    message='Versioning is not enabled',
                    remediation='Enable versioning to protect against accidental deletion '
                               'and provide rollback capabilities. AWS CLI: '
                               'aws s3api put-bucket-versioning --bucket BUCKET_NAME '
                               '--versioning-configuration Status=Enabled',
                    details={'status': status}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='Versioning',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check versioning',
                    remediation='Grant s3:GetBucketVersioning permission',
                    details={'error': str(e)}
                ))
            else:
                raise BucketAccessException(
                    f"Failed to check versioning for {bucket_name}: {str(e)}"
                )

        return findings


class LoggingChecker(SecurityChecker):
    """
    Checks S3 bucket logging configuration.

    Server access logging provides detailed records for audit and compliance.

    Time Complexity: O(1) - single API call
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check logging configuration."""
        findings = []

        try:
            response = self.s3_client.get_bucket_logging(Bucket=bucket_name)
            logging_enabled = 'LoggingEnabled' in response

            if logging_enabled:
                target_bucket = response['LoggingEnabled'].get('TargetBucket', 'Unknown')
                target_prefix = response['LoggingEnabled'].get('TargetPrefix', '')

                findings.append(SecurityFinding(
                    check_name='Logging',
                    severity=RiskSeverity.INFO,
                    status='PASS',
                    message='Server access logging is enabled',
                    remediation='No action required',
                    details={
                        'target_bucket': target_bucket,
                        'target_prefix': target_prefix
                    }
                ))
            else:
                findings.append(SecurityFinding(
                    check_name='Logging',
                    severity=RiskSeverity.MEDIUM,
                    status='FAIL',
                    message='Server access logging is not enabled',
                    remediation='Enable server access logging for audit trails and security analysis. '
                               'AWS CLI: aws s3api put-bucket-logging --bucket BUCKET_NAME '
                               '--bucket-logging-status \'{"LoggingEnabled": '
                               '{"TargetBucket": "logging-bucket", "TargetPrefix": "logs/"}}\'',
                    details={}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='Logging',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check logging',
                    remediation='Grant s3:GetBucketLogging permission',
                    details={'error': str(e)}
                ))
            else:
                raise BucketAccessException(
                    f"Failed to check logging for {bucket_name}: {str(e)}"
                )

        return findings


class MFADeleteChecker(SecurityChecker):
    """
    Checks MFA Delete configuration for versioned buckets.

    MFA Delete adds extra protection by requiring multi-factor authentication
    to permanently delete object versions.

    Time Complexity: O(1) - uses versioning API call
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check MFA Delete configuration."""
        findings = []

        try:
            response = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            versioning_status = response.get('Status', 'Disabled')
            mfa_delete = response.get('MFADelete', 'Disabled')

            if versioning_status == 'Enabled':
                if mfa_delete == 'Enabled':
                    findings.append(SecurityFinding(
                        check_name='MFADelete',
                        severity=RiskSeverity.INFO,
                        status='PASS',
                        message='MFA Delete is enabled',
                        remediation='No action required',
                        details={'mfa_delete': mfa_delete}
                    ))
                else:
                    findings.append(SecurityFinding(
                        check_name='MFADelete',
                        severity=RiskSeverity.MEDIUM,
                        status='FAIL',
                        message='MFA Delete is not enabled for versioned bucket',
                        remediation='Enable MFA Delete to require multi-factor authentication '
                                   'for permanent deletion of object versions. Note: This can only '
                                   'be enabled by the root account using AWS CLI with MFA.',
                        details={'mfa_delete': mfa_delete}
                    ))
            else:
                findings.append(SecurityFinding(
                    check_name='MFADelete',
                    severity=RiskSeverity.INFO,
                    status='INFO',
                    message='MFA Delete not applicable (versioning not enabled)',
                    remediation='Enable versioning first before configuring MFA Delete',
                    details={'versioning_status': versioning_status}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='MFADelete',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check MFA Delete',
                    remediation='Grant s3:GetBucketVersioning permission',
                    details={'error': str(e)}
                ))
            else:
                raise BucketAccessException(
                    f"Failed to check MFA Delete for {bucket_name}: {str(e)}"
                )

        return findings


class ReplicationChecker(SecurityChecker):
    """
    Checks S3 bucket replication configuration.

    Replication provides disaster recovery and compliance capabilities.

    Time Complexity: O(1) - single API call
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check replication configuration."""
        findings = []

        try:
            response = self.s3_client.get_bucket_replication(Bucket=bucket_name)
            replication_config = response.get('ReplicationConfiguration', {})
            rules = replication_config.get('Rules', [])

            if rules:
                active_rules = [r for r in rules if r.get('Status') == 'Enabled']

                if active_rules:
                    findings.append(SecurityFinding(
                        check_name='Replication',
                        severity=RiskSeverity.INFO,
                        status='PASS',
                        message=f'Replication enabled with {len(active_rules)} active rule(s)',
                        remediation='No action required',
                        details={'active_rules_count': len(active_rules)}
                    ))
                else:
                    findings.append(SecurityFinding(
                        check_name='Replication',
                        severity=RiskSeverity.LOW,
                        status='INFO',
                        message='Replication configured but no active rules',
                        remediation='Review replication configuration',
                        details={'rules_count': len(rules)}
                    ))
            else:
                findings.append(SecurityFinding(
                    check_name='Replication',
                    severity=RiskSeverity.LOW,
                    status='INFO',
                    message='No replication configured',
                    remediation='Consider enabling replication for disaster recovery and compliance',
                    details={}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'ReplicationConfigurationNotFoundError':
                findings.append(SecurityFinding(
                    check_name='Replication',
                    severity=RiskSeverity.LOW,
                    status='INFO',
                    message='No replication configuration found',
                    remediation='Consider enabling replication for disaster recovery',
                    details={}
                ))
            elif error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='Replication',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check replication',
                    remediation='Grant s3:GetReplicationConfiguration permission',
                    details={'error': str(e)}
                ))

        return findings


class LifecycleChecker(SecurityChecker):
    """
    Checks S3 bucket lifecycle configuration.

    Lifecycle policies help manage costs and compliance by automatically
    transitioning or expiring objects.

    Time Complexity: O(1) - single API call
    Space Complexity: O(1)
    """

    @retry_with_backoff(max_retries=3)
    def check(self, bucket_name: str, bucket_location: str) -> List[SecurityFinding]:
        """Check lifecycle configuration."""
        findings = []

        try:
            response = self.s3_client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            rules = response.get('Rules', [])

            if rules:
                active_rules = [r for r in rules if r.get('Status') == 'Enabled']

                findings.append(SecurityFinding(
                    check_name='Lifecycle',
                    severity=RiskSeverity.INFO,
                    status='PASS',
                    message=f'Lifecycle policy configured with {len(active_rules)} active rule(s)',
                    remediation='No action required',
                    details={'active_rules_count': len(active_rules), 'total_rules': len(rules)}
                ))
            else:
                findings.append(SecurityFinding(
                    check_name='Lifecycle',
                    severity=RiskSeverity.LOW,
                    status='INFO',
                    message='No lifecycle policy configured',
                    remediation='Consider configuring lifecycle policies for cost optimization '
                               'and data retention compliance',
                    details={}
                ))

        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')

            if error_code == 'NoSuchLifecycleConfiguration':
                findings.append(SecurityFinding(
                    check_name='Lifecycle',
                    severity=RiskSeverity.LOW,
                    status='INFO',
                    message='No lifecycle configuration found',
                    remediation='Consider configuring lifecycle policies for cost optimization',
                    details={}
                ))
            elif error_code == 'AccessDenied':
                findings.append(SecurityFinding(
                    check_name='Lifecycle',
                    severity=RiskSeverity.INFO,
                    status='SKIPPED',
                    message='Insufficient permissions to check lifecycle',
                    remediation='Grant s3:GetLifecycleConfiguration permission',
                    details={'error': str(e)}
                ))

        return findings
