#!/usr/bin/env python3
"""
SIEM Engine - Main Entry Point

Mini Security Information and Event Management system for analyzing
authentication logs and raising security alerts.

Usage:
    python siem_engine.py <log_file> [--config config.yaml]
    python siem_engine.py --generate-config
    python siem_engine.py --help

Author: Security Team
Version: 1.0.0
"""

import sys
import argparse
import logging
from pathlib import Path
from typing import Optional

from siem_engine.parsers.ssh_parser import SSHLogParser
from siem_engine.detectors.detection_engine import DetectionEngine
from siem_engine.alerts.alert_manager import (
    AlertManager,
    ConsoleAlertOutput,
    FileAlertOutput,
    JSONAlertOutput
)
from siem_engine.config.config_loader import ConfigLoader, ConfigurationError


def setup_logging(config: dict):
    """
    Setup logging based on configuration.

    Args:
        config: Logging configuration dictionary
    """
    log_config = config.get('logging', {})
    level = getattr(logging, log_config.get('level', 'INFO'))
    log_format = log_config.get('format', '%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    log_file = log_config.get('file')

    logging.basicConfig(
        level=level,
        format=log_format,
        handlers=[
            logging.FileHandler(log_file, encoding='utf-8') if log_file else logging.StreamHandler()
        ]
    )


def setup_alert_outputs(config: dict, alert_manager: AlertManager):
    """
    Setup alert output handlers based on configuration.

    Args:
        config: Output configuration dictionary
        alert_manager: AlertManager to configure
    """
    output_config = config.get('output', {})

    # Console output
    if output_config.get('console', {}).get('enabled', True):
        use_colors = output_config['console'].get('use_colors', True)
        alert_manager.add_output(ConsoleAlertOutput(use_colors=use_colors))

    # File output
    if output_config.get('file', {}).get('enabled', False):
        file_path = output_config['file'].get('path', 'alerts.txt')
        alert_manager.add_output(FileAlertOutput(file_path=file_path))

    # JSON output
    if output_config.get('json', {}).get('enabled', False):
        json_path = output_config['json'].get('path', 'alerts.json')
        alert_manager.add_output(JSONAlertOutput(file_path=json_path))


def process_log_file(
    log_file: str,
    config: dict,
    parser: SSHLogParser,
    detection_engine: DetectionEngine,
    alert_manager: AlertManager
):
    """
    Process a log file through the SIEM pipeline.

    Args:
        log_file: Path to SSH authentication log file
        config: Configuration dictionary
        parser: SSH log parser
        detection_engine: Detection engine
        alert_manager: Alert manager

    Time Complexity: O(n * r) where n = events, r = rules
    Space Complexity: O(1) - streaming approach
    """
    logger = logging.getLogger(__name__)

    logger.info(f"Starting log analysis: {log_file}")
    logger.info(f"Active detection rules: {len(detection_engine.rules)}")

    try:
        # Stream events from log file
        event_count = 0
        alert_count = 0

        for event in parser.parse_file(log_file):
            event_count += 1

            # Process event through detection engine
            alerts = detection_engine.process_event(event)

            # Write any generated alerts
            for alert in alerts:
                alert_manager.write_alert(alert)
                alert_count += 1

            # Log progress every 1000 events
            if event_count % 1000 == 0:
                logger.debug(f"Processed {event_count} events...")

        # Print statistics
        logger.info(f"\n{'='*80}")
        logger.info("Analysis Complete")
        logger.info(f"{'='*80}")

        parser_stats = parser.get_stats()
        logger.info(f"Parser Statistics:")
        logger.info(f"  Total lines processed: {parser_stats['total_lines']}")
        logger.info(f"  Events parsed: {parser_stats['parsed_events']}")
        logger.info(f"  Parse errors: {parser_stats['parse_errors']}")
        logger.info(f"  Malformed lines: {parser_stats['malformed_lines']}")

        detection_stats = detection_engine.get_stats()
        logger.info(f"\nDetection Statistics:")
        logger.info(f"  Events processed: {detection_stats['events_processed']}")
        logger.info(f"  Alerts generated: {detection_stats['alerts_generated']}")
        logger.info(f"  Rules loaded: {detection_stats['rules_loaded']}")

        alert_stats = alert_manager.get_stats()
        logger.info(f"\nAlert Statistics:")
        logger.info(f"  Alerts written: {alert_stats['alerts_written']}")
        logger.info(f"  Write errors: {alert_stats['write_errors']}")

        logger.info(f"{'='*80}\n")

        return True

    except FileNotFoundError:
        logger.error(f"Log file not found: {log_file}")
        return False
    except PermissionError:
        logger.error(f"Permission denied reading log file: {log_file}")
        return False
    except Exception as e:
        logger.error(f"Error processing log file: {e}", exc_info=True)
        return False


def generate_default_config(output_path: str = "config.yaml"):
    """
    Generate default configuration file.

    Args:
        output_path: Path to save configuration file
    """
    try:
        config = ConfigLoader.get_default_config()
        ConfigLoader.save_config(config, output_path)
        print(f"Default configuration saved to: {output_path}")
        return True
    except Exception as e:
        print(f"Error generating config: {e}")
        return False


def main():
    """Main entry point for SIEM engine."""
    parser = argparse.ArgumentParser(
        description="SIEM Engine - Analyze SSH authentication logs and detect security threats",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze log file with default configuration
  python siem_engine.py /var/log/auth.log

  # Analyze with custom configuration
  python siem_engine.py /var/log/auth.log --config custom_config.yaml

  # Generate default configuration file
  python siem_engine.py --generate-config

  # Analyze and save alerts to file
  python siem_engine.py /var/log/auth.log --output-file alerts.txt

  # Analyze with JSON output
  python siem_engine.py /var/log/auth.log --output-json alerts.json

For more information, see README.md
        """
    )

    parser.add_argument(
        'log_file',
        nargs='?',
        help='Path to SSH authentication log file (e.g., /var/log/auth.log)'
    )

    parser.add_argument(
        '-c', '--config',
        help='Path to configuration YAML file (default: config.yaml)',
        default=None
    )

    parser.add_argument(
        '--generate-config',
        action='store_true',
        help='Generate default configuration file and exit'
    )

    parser.add_argument(
        '--output-file',
        help='Write alerts to text file (overrides config)',
        default=None
    )

    parser.add_argument(
        '--output-json',
        help='Write alerts to JSON file (overrides config)',
        default=None
    )

    parser.add_argument(
        '--no-color',
        action='store_true',
        help='Disable colored console output'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose debug logging'
    )

    parser.add_argument(
        '--version',
        action='version',
        version='SIEM Engine v1.0.0'
    )

    args = parser.parse_args()

    # Handle generate-config command
    if args.generate_config:
        return 0 if generate_default_config() else 1

    # Validate required arguments
    if not args.log_file:
        parser.error("log_file is required (unless using --generate-config)")

    # Verify log file exists
    log_file_path = Path(args.log_file)
    if not log_file_path.exists():
        print(f"Error: Log file not found: {args.log_file}")
        return 1

    # Load configuration
    try:
        if args.config:
            config = ConfigLoader.load_config(args.config)
        else:
            # Try to load config.yaml from current directory
            default_config_path = Path('config.yaml')
            if default_config_path.exists():
                config = ConfigLoader.load_config(str(default_config_path))
            else:
                config = ConfigLoader.get_default_config()
    except ConfigurationError as e:
        print(f"Configuration error: {e}")
        return 1

    # Override config with command line arguments
    if args.verbose:
        config['logging']['level'] = 'DEBUG'

    if args.no_color:
        config['output']['console']['use_colors'] = False

    if args.output_file:
        config['output']['file']['enabled'] = True
        config['output']['file']['path'] = args.output_file

    if args.output_json:
        config['output']['json']['enabled'] = True
        config['output']['json']['path'] = args.output_json

    # Setup logging
    setup_logging(config)
    logger = logging.getLogger(__name__)

    logger.info("="*80)
    logger.info("SIEM Engine Starting")
    logger.info("="*80)

    # Initialize components
    try:
        # Create parser
        parser_year = config.get('parser', {}).get('year')
        ssh_parser = SSHLogParser(year=parser_year)

        # Create detection engine and load rules
        detection_engine = DetectionEngine()
        detection_engine.load_rules_from_config(config['detection_rules'])

        # Create alert manager and setup outputs
        alert_manager = AlertManager()
        setup_alert_outputs(config, alert_manager)

    except Exception as e:
        logger.error(f"Failed to initialize SIEM components: {e}", exc_info=True)
        return 1

    # Process log file
    try:
        success = process_log_file(
            args.log_file,
            config,
            ssh_parser,
            detection_engine,
            alert_manager
        )
        return 0 if success else 1

    finally:
        # Cleanup
        alert_manager.close_all()


if __name__ == '__main__':
    sys.exit(main())
