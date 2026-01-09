"""
AWS S3 Security Misconfiguration Scanner

A comprehensive security auditing tool that scans AWS S3 buckets for common
misconfigurations and generates detailed compliance reports.

Author: Richard Blea
Project: Cybersecurity Portfolio - CU Denver Computer Science
"""

__version__ = "1.0.0"
__author__ = "Richard Blea"

from .core.scanner import S3SecurityScanner
from .reports.report_generator import ReportGenerator

__all__ = ['S3SecurityScanner', 'ReportGenerator']
