#!/usr/bin/env python3
"""
AWS S3 Security Misconfiguration Scanner

A comprehensive security auditing tool for AWS S3 buckets that identifies
common misconfigurations and generates compliance reports.

Author: Richard Blea
Institution: CU Denver - Computer Science
Project: Cybersecurity Portfolio

Usage:
    python s3_scanner.py --profile production
    python s3_scanner.py --bucket specific-bucket-name
    python s3_scanner.py --json-report report.json
"""

import argparse
import logging
import sys
from pathlib import Path

from s3_security_scanner import S3SecurityScanner, ReportGenerator
from s3_security_scanner.utils.exceptions import (
    S3ScannerException,
    CredentialsException,
    PermissionException
)


def setup_logging(verbose: bool = False):
    """
    Configure logging for the scanner.

    Args:
        verbose: Enable debug logging if True
    """
    log_level = logging.DEBUG if verbose else logging.INFO
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'

    logging.basicConfig(
        level=log_level,
        format=log_format,
        handlers=[
            logging.StreamHandler(sys.stdout)
        ]
    )

    # Reduce noise from boto3 and botocore
    logging.getLogger('boto3').setLevel(logging.WARNING)
    logging.getLogger('botocore').setLevel(logging.WARNING)
    logging.getLogger('urllib3').setLevel(logging.WARNING)


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description='AWS S3 Security Misconfiguration Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan all buckets using default credentials
  python s3_scanner.py

  # Scan using specific AWS profile
  python s3_scanner.py --profile production

  # Scan specific buckets only
  python s3_scanner.py --bucket my-bucket-1 --bucket my-bucket-2

  # Generate JSON report
  python s3_scanner.py --json-report s3_security_report.json

  # Generate all report formats
  python s3_scanner.py --json-report report.json --csv-report report.csv --html-report report.html

  # Use explicit AWS credentials
  python s3_scanner.py --access-key AKIAIOSFODNN7EXAMPLE --secret-key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

  # Scan with custom concurrency and verbose logging
  python s3_scanner.py --max-workers 20 --verbose

  # Filter report to show only HIGH and CRITICAL findings
  python s3_scanner.py --json-report report.json --min-severity HIGH --no-passed

For more information: https://github.com/rblea5297/Cybersecurity-Projects
        """
    )

    # AWS credentials
    creds_group = parser.add_argument_group('AWS Credentials')
    creds_group.add_argument(
        '--profile',
        type=str,
        help='AWS CLI profile name to use'
    )
    creds_group.add_argument(
        '--access-key',
        type=str,
        help='AWS access key ID (not recommended, use profiles or IAM roles)'
    )
    creds_group.add_argument(
        '--secret-key',
        type=str,
        help='AWS secret access key (not recommended, use profiles or IAM roles)'
    )
    creds_group.add_argument(
        '--session-token',
        type=str,
        help='AWS session token for temporary credentials'
    )
    creds_group.add_argument(
        '--region',
        type=str,
        default='us-east-1',
        help='AWS region (default: us-east-1)'
    )

    # Scan options
    scan_group = parser.add_argument_group('Scan Options')
    scan_group.add_argument(
        '--bucket',
        action='append',
        dest='buckets',
        help='Specific bucket name to scan (can be used multiple times)'
    )
    scan_group.add_argument(
        '--max-workers',
        type=int,
        default=10,
        help='Maximum concurrent bucket scans (default: 10)'
    )
    scan_group.add_argument(
        '--checks',
        nargs='+',
        choices=['PublicAccess', 'Encryption', 'Versioning', 'Logging',
                'MFADelete', 'Replication', 'Lifecycle'],
        help='Specific security checks to run (default: all)'
    )

    # Report options
    report_group = parser.add_argument_group('Report Options')
    report_group.add_argument(
        '--json-report',
        type=str,
        help='Path to JSON report output file'
    )
    report_group.add_argument(
        '--csv-report',
        type=str,
        help='Path to CSV report output file'
    )
    report_group.add_argument(
        '--html-report',
        type=str,
        help='Path to HTML report output file'
    )
    report_group.add_argument(
        '--no-passed',
        action='store_true',
        help='Exclude passed checks from reports'
    )
    report_group.add_argument(
        '--min-severity',
        type=str,
        choices=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
        help='Minimum severity level to include in reports'
    )

    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument(
        '--verbose',
        '-v',
        action='store_true',
        help='Enable verbose debug logging'
    )
    output_group.add_argument(
        '--quiet',
        '-q',
        action='store_true',
        help='Suppress console summary output'
    )

    return parser.parse_args()


def main():
    """Main entry point for the S3 security scanner."""
    args = parse_arguments()

    # Setup logging
    setup_logging(verbose=args.verbose)
    logger = logging.getLogger(__name__)

    try:
        logger.info("=" * 80)
        logger.info("AWS S3 Security Misconfiguration Scanner")
        logger.info("Author: Richard Blea | CU Denver Computer Science")
        logger.info("=" * 80)

        # Initialize scanner
        logger.info("\nInitializing scanner...")

        scanner = S3SecurityScanner(
            profile=args.profile,
            access_key=args.access_key,
            secret_key=args.secret_key,
            session_token=args.session_token,
            region=args.region,
            max_workers=args.max_workers,
            enabled_checks=args.checks
        )

        # Perform scan
        logger.info("\nStarting security scan...")

        if args.buckets:
            logger.info(f"Scanning {len(args.buckets)} specified bucket(s)")
            results = scanner.scan_all_buckets(bucket_names=args.buckets)
        else:
            logger.info("Scanning all S3 buckets in account")
            results = scanner.scan_all_buckets()

        logger.info(f"\nScan complete! Processed {len(results)} bucket(s)")

        # Print console summary
        if not args.quiet:
            scanner.print_summary(results)

        # Generate reports
        if any([args.json_report, args.csv_report, args.html_report]):
            logger.info("\nGenerating reports...")
            report_generator = ReportGenerator()

            if args.json_report:
                report_generator.generate_json_report(
                    results=results,
                    output_path=args.json_report,
                    include_passed=not args.no_passed,
                    min_severity=args.min_severity
                )
                logger.info(f"✓ JSON report: {args.json_report}")

            if args.csv_report:
                report_generator.generate_csv_report(
                    results=results,
                    output_path=args.csv_report,
                    include_passed=not args.no_passed
                )
                logger.info(f"✓ CSV report: {args.csv_report}")

            if args.html_report:
                report_generator.generate_html_report(
                    results=results,
                    output_path=args.html_report,
                    include_passed=not args.no_passed
                )
                logger.info(f"✓ HTML report: {args.html_report}")

        logger.info("\n" + "=" * 80)
        logger.info("Scan completed successfully!")
        logger.info("=" * 80)

        return 0

    except CredentialsException as e:
        logger.error(f"\n❌ Credentials Error: {str(e)}")
        logger.error("\nPlease configure AWS credentials using one of:")
        logger.error("  1. AWS CLI: aws configure")
        logger.error("  2. Environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY")
        logger.error("  3. IAM role (when running on EC2/Lambda)")
        logger.error("  4. Command-line arguments: --access-key and --secret-key")
        return 1

    except PermissionException as e:
        logger.error(f"\n❌ Permission Error: {str(e)}")
        logger.error("\nRequired IAM permissions:")
        logger.error("  - s3:ListAllMyBuckets")
        logger.error("  - s3:GetBucketLocation")
        logger.error("  - s3:GetBucketPublicAccessBlock")
        logger.error("  - s3:GetEncryptionConfiguration")
        logger.error("  - s3:GetBucketVersioning")
        logger.error("  - s3:GetBucketLogging")
        logger.error("  - s3:GetBucketAcl")
        logger.error("  - s3:GetBucketPolicy")
        logger.error("  - s3:GetBucketPolicyStatus")
        logger.error("  - s3:GetReplicationConfiguration")
        logger.error("  - s3:GetLifecycleConfiguration")
        return 1

    except S3ScannerException as e:
        logger.error(f"\n❌ Scanner Error: {str(e)}")
        return 1

    except KeyboardInterrupt:
        logger.warning("\n\n⚠ Scan interrupted by user")
        return 130

    except Exception as e:
        logger.error(f"\n❌ Unexpected Error: {str(e)}", exc_info=args.verbose)
        return 1


if __name__ == '__main__':
    sys.exit(main())
