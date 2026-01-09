"""
Alert Manager

Handles alert output, formatting, and notification.

Time Complexity: O(1) per alert
Space Complexity: O(1) per alert (streamed to output)
"""

import json
import logging
from typing import List, Optional, TextIO
from datetime import datetime
from abc import ABC, abstractmethod
from pathlib import Path

from ..detectors.detection_engine import DetectionAlert, Severity


logger = logging.getLogger(__name__)


class AlertOutput(ABC):
    """Abstract base class for alert output handlers."""

    @abstractmethod
    def write_alert(self, alert: DetectionAlert):
        """
        Write a single alert to the output.

        Args:
            alert: DetectionAlert to output
        """
        pass

    @abstractmethod
    def close(self):
        """Close the output handler and cleanup resources."""
        pass


class ConsoleAlertOutput(AlertOutput):
    """
    Outputs alerts to console with colored formatting.

    Time Complexity: O(1) per alert
    Space Complexity: O(1)
    """

    # ANSI color codes for severity levels
    COLORS = {
        Severity.CRITICAL: '\033[91m',  # Red
        Severity.HIGH: '\033[93m',      # Yellow
        Severity.MEDIUM: '\033[94m',    # Blue
        Severity.LOW: '\033[92m',       # Green
        Severity.INFO: '\033[97m'       # White
    }
    RESET = '\033[0m'
    BOLD = '\033[1m'

    def __init__(self, use_colors: bool = True):
        """
        Initialize console output.

        Args:
            use_colors: Whether to use ANSI color codes
        """
        self.use_colors = use_colors

    def write_alert(self, alert: DetectionAlert):
        """Write alert to console with formatting."""
        severity_color = self.COLORS.get(alert.severity, '')
        reset = self.RESET if self.use_colors else ''
        bold = self.BOLD if self.use_colors else ''

        if not self.use_colors:
            severity_color = ''

        # Header
        print(f"\n{severity_color}{bold}{'='*80}{reset}")
        print(f"{severity_color}{bold}[{alert.severity.value.upper()}] {alert.rule_name}{reset}")
        print(f"{severity_color}{bold}{'='*80}{reset}")

        # Basic info
        print(f"Rule ID: {alert.rule_id}")
        print(f"Timestamp: {alert.timestamp}")
        print(f"\nDescription:")
        print(f"  {alert.description}")

        # MITRE ATT&CK
        print(f"\nMITRE ATT&CK:")
        print(f"  Technique: {alert.mitre_attack['technique_id']} - {alert.mitre_attack['technique_name']}")
        print(f"  Tactic: {alert.mitre_attack['tactic']}")
        if 'subtechnique' in alert.mitre_attack:
            print(f"  Subtechnique: {alert.mitre_attack['subtechnique']}")

        # Metadata
        if alert.metadata:
            print(f"\nMetadata:")
            for key, value in alert.metadata.items():
                print(f"  {key}: {value}")

        # Evidence
        if alert.evidence:
            print(f"\nEvidence ({len(alert.evidence)} events):")
            for i, evidence in enumerate(alert.evidence[:5], 1):  # Show first 5
                print(f"  {i}. {evidence.get('timestamp')} - "
                      f"{evidence.get('event_type')} - "
                      f"User: {evidence.get('username')} - "
                      f"IP: {evidence.get('source_ip')}")
            if len(alert.evidence) > 5:
                print(f"  ... and {len(alert.evidence) - 5} more events")

        print(f"{severity_color}{bold}{'='*80}{reset}\n")

    def close(self):
        """Console output doesn't need cleanup."""
        pass


class JSONAlertOutput(AlertOutput):
    """
    Outputs alerts as JSON (one per line for easy parsing).

    Time Complexity: O(1) per alert
    Space Complexity: O(1)
    """

    def __init__(self, file_path: Optional[str] = None, stream: Optional[TextIO] = None):
        """
        Initialize JSON output.

        Args:
            file_path: Path to output file (if writing to file)
            stream: Output stream (if not writing to file)
        """
        if file_path:
            self.file_handle = open(file_path, 'a', encoding='utf-8')
            self.should_close = True
        elif stream:
            self.file_handle = stream
            self.should_close = False
        else:
            raise ValueError("Either file_path or stream must be provided")

    def write_alert(self, alert: DetectionAlert):
        """Write alert as JSON line."""
        try:
            alert_dict = alert.to_dict()
            json_line = json.dumps(alert_dict, ensure_ascii=False)
            self.file_handle.write(json_line + '\n')
            self.file_handle.flush()
        except Exception as e:
            logger.error(f"Failed to write JSON alert: {e}")

    def close(self):
        """Close file handle if we opened it."""
        if self.should_close and self.file_handle:
            self.file_handle.close()


class FileAlertOutput(AlertOutput):
    """
    Outputs alerts to a text file with human-readable formatting.

    Time Complexity: O(1) per alert
    Space Complexity: O(1)
    """

    def __init__(self, file_path: str):
        """
        Initialize file output.

        Args:
            file_path: Path to output file
        """
        self.file_path = file_path
        self.file_handle = open(file_path, 'a', encoding='utf-8')

    def write_alert(self, alert: DetectionAlert):
        """Write alert to file."""
        try:
            self.file_handle.write(f"\n{'='*80}\n")
            self.file_handle.write(f"[{alert.severity.value.upper()}] {alert.rule_name}\n")
            self.file_handle.write(f"{'='*80}\n")
            self.file_handle.write(f"Rule ID: {alert.rule_id}\n")
            self.file_handle.write(f"Timestamp: {alert.timestamp}\n")
            self.file_handle.write(f"\nDescription:\n  {alert.description}\n")

            self.file_handle.write(f"\nMITRE ATT&CK:\n")
            self.file_handle.write(f"  Technique: {alert.mitre_attack['technique_id']} - "
                                 f"{alert.mitre_attack['technique_name']}\n")
            self.file_handle.write(f"  Tactic: {alert.mitre_attack['tactic']}\n")
            if 'subtechnique' in alert.mitre_attack:
                self.file_handle.write(f"  Subtechnique: {alert.mitre_attack['subtechnique']}\n")

            if alert.metadata:
                self.file_handle.write(f"\nMetadata:\n")
                for key, value in alert.metadata.items():
                    self.file_handle.write(f"  {key}: {value}\n")

            if alert.evidence:
                self.file_handle.write(f"\nEvidence ({len(alert.evidence)} events):\n")
                for i, evidence in enumerate(alert.evidence[:10], 1):
                    self.file_handle.write(
                        f"  {i}. {evidence.get('timestamp')} - "
                        f"{evidence.get('event_type')} - "
                        f"User: {evidence.get('username')} - "
                        f"IP: {evidence.get('source_ip')}\n"
                    )
                if len(alert.evidence) > 10:
                    self.file_handle.write(f"  ... and {len(alert.evidence) - 10} more events\n")

            self.file_handle.write(f"{'='*80}\n\n")
            self.file_handle.flush()
        except Exception as e:
            logger.error(f"Failed to write file alert: {e}")

    def close(self):
        """Close file handle."""
        if self.file_handle:
            self.file_handle.close()


class AlertManager:
    """
    Manages alert outputs and routing.

    Coordinates multiple output handlers for alerts.

    Time Complexity: O(h) per alert where h is number of handlers
    Space Complexity: O(h) where h is number of handlers
    """

    def __init__(self):
        """Initialize alert manager."""
        self.outputs: List[AlertOutput] = []
        self.stats = {
            'alerts_written': 0,
            'write_errors': 0
        }
        logger.info("Alert manager initialized")

    def add_output(self, output: AlertOutput):
        """
        Add an output handler.

        Args:
            output: AlertOutput implementation to add
        """
        self.outputs.append(output)
        logger.info(f"Added alert output: {type(output).__name__}")

    def write_alert(self, alert: DetectionAlert):
        """
        Write alert to all configured outputs.

        Args:
            alert: DetectionAlert to output

        Time Complexity: O(h) where h is number of output handlers
        """
        for output in self.outputs:
            try:
                output.write_alert(alert)
                self.stats['alerts_written'] += 1
            except Exception as e:
                logger.error(f"Error writing alert to {type(output).__name__}: {e}")
                self.stats['write_errors'] += 1

    def write_alerts(self, alerts: List[DetectionAlert]):
        """
        Write multiple alerts.

        Args:
            alerts: List of alerts to output
        """
        for alert in alerts:
            self.write_alert(alert)

    def get_stats(self) -> dict:
        """Get alert manager statistics."""
        return self.stats.copy()

    def close_all(self):
        """Close all output handlers."""
        for output in self.outputs:
            try:
                output.close()
            except Exception as e:
                logger.error(f"Error closing output {type(output).__name__}: {e}")

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup outputs."""
        self.close_all()
