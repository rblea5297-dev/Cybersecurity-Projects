#!/usr/bin/env python3
"""
Example usage of the S3 Security Scanner programmatically.

This demonstrates how to use the scanner as a library in your own Python code.

Author: Richard Blea
"""

import logging
from s3_security_scanner import S3SecurityScanner, ReportGenerator
from s3_security_scanner.utils.exceptions import CredentialsException, PermissionException

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)


def example_basic_scan():
    """Example 1: Basic scan of all buckets using default credentials."""
    print("\n" + "=" * 80)
    print("Example 1: Basic Scan with Default Credentials")
    print("=" * 80)

    try:
        # Initialize scanner with default credentials
        scanner = S3SecurityScanner()

        # Scan all buckets
        results = scanner.scan_all_buckets()

        # Print summary
        scanner.print_summary(results)

    except (CredentialsException, PermissionException) as e:
        print(f"Error: {e}")


def example_profile_scan():
    """Example 2: Scan using AWS CLI profile."""
    print("\n" + "=" * 80)
    print("Example 2: Scan with AWS Profile")
    print("=" * 80)

    try:
        # Initialize scanner with named profile
        scanner = S3SecurityScanner(profile='production')

        # Scan all buckets
        results = scanner.scan_all_buckets()

        # Generate JSON report
        report_generator = ReportGenerator()
        report_generator.generate_json_report(
            results=results,
            output_path='production_s3_scan.json',
            include_passed=False,  # Only include failures
            min_severity='MEDIUM'  # Only MEDIUM and above
        )

        print("Report generated: production_s3_scan.json")

    except (CredentialsException, PermissionException) as e:
        print(f"Error: {e}")


def example_specific_buckets():
    """Example 3: Scan specific buckets only."""
    print("\n" + "=" * 80)
    print("Example 3: Scan Specific Buckets")
    print("=" * 80)

    try:
        # Initialize scanner
        scanner = S3SecurityScanner()

        # Scan only specific buckets
        target_buckets = ['my-app-data', 'my-app-logs', 'my-app-backups']
        results = scanner.scan_all_buckets(bucket_names=target_buckets)

        # Generate all report formats
        report_generator = ReportGenerator()

        report_generator.generate_json_report(
            results=results,
            output_path='specific_buckets.json'
        )

        report_generator.generate_csv_report(
            results=results,
            output_path='specific_buckets.csv'
        )

        report_generator.generate_html_report(
            results=results,
            output_path='specific_buckets.html'
        )

        print("Reports generated: specific_buckets.{json,csv,html}")

    except (CredentialsException, PermissionException) as e:
        print(f"Error: {e}")


def example_custom_checks():
    """Example 4: Run only specific security checks."""
    print("\n" + "=" * 80)
    print("Example 4: Custom Security Checks")
    print("=" * 80)

    try:
        # Initialize scanner with only specific checks
        scanner = S3SecurityScanner(
            enabled_checks=['PublicAccess', 'Encryption'],
            max_workers=20  # Increase concurrency
        )

        # Scan all buckets
        results = scanner.scan_all_buckets()

        # Filter for critical findings only
        critical_buckets = [
            result for result in results
            if result.get_risk_summary()['CRITICAL'] > 0
        ]

        print(f"\nFound {len(critical_buckets)} buckets with CRITICAL issues:")
        for result in critical_buckets:
            print(f"  - {result.bucket_name}: "
                  f"{result.get_risk_summary()['CRITICAL']} critical finding(s)")

    except (CredentialsException, PermissionException) as e:
        print(f"Error: {e}")


def example_compliance_report():
    """Example 5: Generate compliance-focused report."""
    print("\n" + "=" * 80)
    print("Example 5: Compliance Report Generation")
    print("=" * 80)

    try:
        # Initialize scanner
        scanner = S3SecurityScanner()

        # Scan all buckets
        results = scanner.scan_all_buckets()

        # Generate compliance report (only failures, HIGH and CRITICAL)
        report_generator = ReportGenerator()
        report_generator.generate_html_report(
            results=results,
            output_path='compliance_report.html',
            include_passed=False
        )

        # Calculate compliance score
        total_checks = sum(len(r.findings) for r in results)
        failed_checks = sum(
            len([f for f in r.findings if f.status in ['FAIL', 'WARN']])
            for r in results
        )

        if total_checks > 0:
            compliance_score = ((total_checks - failed_checks) / total_checks) * 100
            print(f"\nCompliance Score: {compliance_score:.1f}%")
            print(f"Total Checks: {total_checks}")
            print(f"Failed Checks: {failed_checks}")
            print(f"Passed Checks: {total_checks - failed_checks}")
        else:
            print("\nNo checks performed")

        print("\nCompliance report generated: compliance_report.html")

    except (CredentialsException, PermissionException) as e:
        print(f"Error: {e}")


def example_error_handling():
    """Example 6: Robust error handling."""
    print("\n" + "=" * 80)
    print("Example 6: Error Handling")
    print("=" * 80)

    try:
        # Initialize scanner
        scanner = S3SecurityScanner()

        # Scan all buckets
        results = scanner.scan_all_buckets()

        # Check for scan failures
        successful = [r for r in results if r.scan_status == 'SUCCESS']
        partial = [r for r in results if r.scan_status == 'PARTIAL']
        failed = [r for r in results if r.scan_status == 'FAILED']

        print(f"\nScan Results:")
        print(f"  Successful: {len(successful)}")
        print(f"  Partial: {len(partial)}")
        print(f"  Failed: {len(failed)}")

        if failed:
            print("\nFailed Buckets:")
            for result in failed:
                print(f"  - {result.bucket_name}: {result.error_message}")

        # Generate report even with some failures
        if successful or partial:
            report_generator = ReportGenerator()
            report_generator.generate_json_report(
                results=results,
                output_path='scan_with_errors.json'
            )
            print("\nReport generated despite some failures: scan_with_errors.json")

    except CredentialsException as e:
        print(f"\nCredentials Error: {e}")
        print("Please configure AWS credentials")

    except PermissionException as e:
        print(f"\nPermission Error: {e}")
        print("Please grant required S3 permissions")

    except Exception as e:
        print(f"\nUnexpected Error: {e}")


if __name__ == '__main__':
    # Run examples
    print("\n" + "=" * 80)
    print("S3 Security Scanner - Python Library Examples")
    print("Author: Richard Blea | CU Denver Computer Science")
    print("=" * 80)

    # Uncomment the examples you want to run:

    # example_basic_scan()
    # example_profile_scan()
    # example_specific_buckets()
    # example_custom_checks()
    # example_compliance_report()
    example_error_handling()

    print("\n" + "=" * 80)
    print("Examples Complete")
    print("=" * 80)
