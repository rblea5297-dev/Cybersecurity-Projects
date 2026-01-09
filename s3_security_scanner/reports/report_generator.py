"""
Report generation for S3 security scan results.

Supports multiple output formats including JSON, CSV, and HTML
with filtering and sorting capabilities.
"""

import json
import csv
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generates compliance and security reports from S3 scan results.

    Supports multiple output formats:
    - JSON: Structured data for programmatic consumption
    - CSV: Tabular format for spreadsheet analysis
    - HTML: Interactive report with styling

    Time Complexity: O(b * f) where b = buckets, f = findings per bucket
    Space Complexity: O(b * f) for full report
    """

    def __init__(self):
        """Initialize report generator."""
        pass

    def generate_json_report(
        self,
        results: List,
        output_path: str,
        include_passed: bool = True,
        min_severity: Optional[str] = None
    ):
        """
        Generate JSON report from scan results.

        Args:
            results: List of BucketScanResult objects
            output_path: Path to output JSON file
            include_passed: Include passed checks in report (default: True)
            min_severity: Minimum severity level to include (CRITICAL, HIGH, MEDIUM, LOW, INFO)

        Time Complexity: O(b * f) where b = buckets, f = findings
        Space Complexity: O(b * f)
        """
        logger.info(f"Generating JSON report: {output_path}")

        # Build report structure
        report = {
            'report_metadata': {
                'generated_at': datetime.utcnow().isoformat(),
                'scanner_version': '1.0.0',
                'report_format': 'json',
                'filters': {
                    'include_passed': include_passed,
                    'min_severity': min_severity
                }
            },
            'scan_summary': self._generate_summary(results),
            'buckets': []
        }

        # Severity ordering for filtering
        severity_order = {
            'CRITICAL': 5,
            'HIGH': 4,
            'MEDIUM': 3,
            'LOW': 2,
            'INFO': 1
        }
        min_severity_level = severity_order.get(min_severity, 0) if min_severity else 0

        # Process each bucket
        for result in results:
            bucket_data = result.to_dict()

            # Filter findings
            if not include_passed or min_severity:
                filtered_findings = []
                for finding in bucket_data['findings']:
                    # Skip passed checks if not including them
                    if not include_passed and finding['status'] == 'PASS':
                        continue

                    # Skip findings below minimum severity
                    if min_severity and severity_order.get(finding['severity'], 0) < min_severity_level:
                        continue

                    filtered_findings.append(finding)

                bucket_data['findings'] = filtered_findings

            report['buckets'].append(bucket_data)

        # Write to file
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)

        logger.info(f"JSON report generated: {output_path}")
        logger.info(f"Report contains {len(report['buckets'])} buckets")

    def generate_csv_report(
        self,
        results: List,
        output_path: str,
        include_passed: bool = False
    ):
        """
        Generate CSV report from scan results.

        Creates a flat table suitable for spreadsheet analysis.

        Args:
            results: List of BucketScanResult objects
            output_path: Path to output CSV file
            include_passed: Include passed checks in report (default: False)

        Time Complexity: O(b * f) where b = buckets, f = findings
        Space Complexity: O(1) - streaming write
        """
        logger.info(f"Generating CSV report: {output_path}")

        # Ensure output directory exists
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        # CSV headers
        headers = [
            'Bucket Name',
            'Bucket Region',
            'Scan Status',
            'Check Name',
            'Severity',
            'Status',
            'Message',
            'Remediation'
        ]

        row_count = 0

        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(headers)

            # Write findings for each bucket
            for result in results:
                for finding in result.findings:
                    # Skip passed checks if not including them
                    if not include_passed and finding.status == 'PASS':
                        continue

                    row = [
                        result.bucket_name,
                        result.bucket_region,
                        result.scan_status,
                        finding.check_name,
                        finding.severity.value,
                        finding.status,
                        finding.message,
                        finding.remediation
                    ]
                    writer.writerow(row)
                    row_count += 1

        logger.info(f"CSV report generated: {output_path}")
        logger.info(f"Report contains {row_count} findings")

    def generate_html_report(
        self,
        results: List,
        output_path: str,
        include_passed: bool = False
    ):
        """
        Generate HTML report from scan results.

        Creates an interactive HTML report with styling and JavaScript.

        Args:
            results: List of BucketScanResult objects
            output_path: Path to output HTML file
            include_passed: Include passed checks in report (default: False)

        Time Complexity: O(b * f) where b = buckets, f = findings
        Space Complexity: O(b * f)
        """
        logger.info(f"Generating HTML report: {output_path}")

        summary = self._generate_summary(results)

        # Build HTML
        html = self._generate_html_header(summary)

        # Add bucket sections
        for result in results:
            risk_summary = result.get_risk_summary()
            total_issues = sum(risk_summary.values()) - risk_summary['INFO']

            # Skip buckets with no issues if not including passed checks
            if not include_passed and total_issues == 0:
                continue

            html += self._generate_bucket_section(result, include_passed)

        html += self._generate_html_footer()

        # Write to file
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, 'w') as f:
            f.write(html)

        logger.info(f"HTML report generated: {output_path}")

    def _generate_summary(self, results: List) -> Dict[str, Any]:
        """
        Generate summary statistics from results.

        Time Complexity: O(b * f)
        Space Complexity: O(1)
        """
        total_buckets = len(results)
        successful_scans = sum(1 for r in results if r.scan_status == 'SUCCESS')
        partial_scans = sum(1 for r in results if r.scan_status == 'PARTIAL')
        failed_scans = sum(1 for r in results if r.scan_status == 'FAILED')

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
            'total_buckets': total_buckets,
            'successful_scans': successful_scans,
            'partial_scans': partial_scans,
            'failed_scans': failed_scans,
            'buckets_with_issues': buckets_with_issues,
            'risk_totals': risk_totals
        }

    def _generate_html_header(self, summary: Dict[str, Any]) -> str:
        """Generate HTML header with summary."""
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>S3 Security Scan Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 15px;
            margin-bottom: 30px;
        }}
        h2 {{
            color: #2c3e50;
            margin: 30px 0 15px 0;
            padding-bottom: 10px;
            border-bottom: 2px solid #ecf0f1;
        }}
        h3 {{
            color: #34495e;
            margin: 20px 0 10px 0;
        }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .summary-card {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .summary-card h3 {{
            color: white;
            font-size: 14px;
            font-weight: normal;
            margin-bottom: 10px;
            opacity: 0.9;
        }}
        .summary-card .value {{
            font-size: 32px;
            font-weight: bold;
        }}
        .risk-summary {{
            display: flex;
            gap: 15px;
            flex-wrap: wrap;
            margin: 20px 0;
        }}
        .risk-badge {{
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 14px;
        }}
        .risk-CRITICAL {{
            background: #e74c3c;
            color: white;
        }}
        .risk-HIGH {{
            background: #e67e22;
            color: white;
        }}
        .risk-MEDIUM {{
            background: #f39c12;
            color: white;
        }}
        .risk-LOW {{
            background: #95a5a6;
            color: white;
        }}
        .risk-INFO {{
            background: #3498db;
            color: white;
        }}
        .bucket {{
            background: #f8f9fa;
            padding: 20px;
            margin: 20px 0;
            border-radius: 8px;
            border-left: 4px solid #3498db;
        }}
        .bucket-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }}
        .bucket-name {{
            font-size: 20px;
            font-weight: bold;
            color: #2c3e50;
        }}
        .bucket-region {{
            color: #7f8c8d;
            font-size: 14px;
        }}
        .finding {{
            background: white;
            padding: 15px;
            margin: 10px 0;
            border-radius: 6px;
            border-left: 4px solid #bdc3c7;
        }}
        .finding-FAIL {{
            border-left-color: #e74c3c;
        }}
        .finding-WARN {{
            border-left-color: #f39c12;
        }}
        .finding-PASS {{
            border-left-color: #27ae60;
        }}
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        .finding-title {{
            font-weight: bold;
            color: #2c3e50;
        }}
        .status-badge {{
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: bold;
        }}
        .status-FAIL {{
            background: #e74c3c;
            color: white;
        }}
        .status-WARN {{
            background: #f39c12;
            color: white;
        }}
        .status-PASS {{
            background: #27ae60;
            color: white;
        }}
        .status-SKIPPED {{
            background: #95a5a6;
            color: white;
        }}
        .finding-message {{
            color: #555;
            margin: 8px 0;
        }}
        .remediation {{
            background: #e8f5e9;
            padding: 10px;
            border-radius: 4px;
            margin-top: 10px;
            color: #2e7d32;
            font-size: 14px;
        }}
        .remediation strong {{
            display: block;
            margin-bottom: 5px;
        }}
        .timestamp {{
            text-align: right;
            color: #7f8c8d;
            font-size: 14px;
            margin-top: 30px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 S3 Security Scan Report</h1>

        <div class="summary">
            <div class="summary-card">
                <h3>Total Buckets</h3>
                <div class="value">{summary['total_buckets']}</div>
            </div>
            <div class="summary-card">
                <h3>Buckets with Issues</h3>
                <div class="value">{summary['buckets_with_issues']}</div>
            </div>
            <div class="summary-card">
                <h3>Successful Scans</h3>
                <div class="value">{summary['successful_scans']}</div>
            </div>
        </div>

        <h2>Findings by Severity</h2>
        <div class="risk-summary">
            <div class="risk-badge risk-CRITICAL">CRITICAL: {summary['risk_totals']['CRITICAL']}</div>
            <div class="risk-badge risk-HIGH">HIGH: {summary['risk_totals']['HIGH']}</div>
            <div class="risk-badge risk-MEDIUM">MEDIUM: {summary['risk_totals']['MEDIUM']}</div>
            <div class="risk-badge risk-LOW">LOW: {summary['risk_totals']['LOW']}</div>
            <div class="risk-badge risk-INFO">INFO: {summary['risk_totals']['INFO']}</div>
        </div>

        <h2>Bucket Details</h2>
"""

    def _generate_bucket_section(self, result, include_passed: bool) -> str:
        """Generate HTML section for a single bucket."""
        risk_summary = result.get_risk_summary()

        html = f"""
        <div class="bucket">
            <div class="bucket-header">
                <div>
                    <div class="bucket-name">{result.bucket_name}</div>
                    <div class="bucket-region">Region: {result.bucket_region} | Status: {result.scan_status}</div>
                </div>
                <div class="risk-summary">
"""

        # Add risk badges
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = risk_summary[severity]
            if count > 0:
                html += f'                    <div class="risk-badge risk-{severity}">{severity}: {count}</div>\n'

        html += """                </div>
            </div>
"""

        # Add findings
        for finding in result.findings:
            if not include_passed and finding.status == 'PASS':
                continue

            html += f"""
            <div class="finding finding-{finding.status}">
                <div class="finding-header">
                    <div class="finding-title">{finding.check_name}</div>
                    <div>
                        <span class="risk-badge risk-{finding.severity.value}">{finding.severity.value}</span>
                        <span class="status-badge status-{finding.status}">{finding.status}</span>
                    </div>
                </div>
                <div class="finding-message">{finding.message}</div>
                <div class="remediation">
                    <strong>Remediation:</strong>
                    {finding.remediation}
                </div>
            </div>
"""

        html += "        </div>\n"
        return html

    def _generate_html_footer(self) -> str:
        """Generate HTML footer."""
        timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
        return f"""
        <div class="timestamp">
            Report generated: {timestamp}<br>
            S3 Security Scanner v1.0.0 | Richard Blea | CU Denver Computer Science
        </div>
    </div>
</body>
</html>
"""
