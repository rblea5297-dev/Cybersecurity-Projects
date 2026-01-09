"""
Configuration Loader

Loads and validates SIEM engine configuration from YAML files.

Time Complexity: O(n) where n is config file size
Space Complexity: O(n) where n is config size
"""

import yaml
import logging
from typing import Dict, Any, Optional
from pathlib import Path


logger = logging.getLogger(__name__)


class ConfigurationError(Exception):
    """Raised when configuration is invalid."""
    pass


class ConfigLoader:
    """
    Loads and validates SIEM configuration from YAML files.

    Configuration structure:
        detection_rules: List of detection rule configurations
        output: Output configuration (console, file, json)
        logging: Logging configuration
        parser: Parser configuration
    """

    DEFAULT_CONFIG = {
        'detection_rules': [
            {
                'type': 'BruteForceDetection',
                'rule_id': 'ssh_brute_force_001',
                'rule_name': 'SSH Brute Force Detection',
                'enabled': True,
                'config': {
                    'threshold': 5,
                    'time_window': 300,
                    'severity': 'HIGH'
                }
            },
            {
                'type': 'InvalidUserEnumeration',
                'rule_id': 'ssh_user_enum_001',
                'rule_name': 'SSH Username Enumeration',
                'enabled': True,
                'config': {
                    'threshold': 3,
                    'time_window': 300,
                    'severity': 'MEDIUM'
                }
            },
            {
                'type': 'SuccessfulLoginAfterBruteForce',
                'rule_id': 'ssh_success_after_brute_001',
                'rule_name': 'Successful Login After Brute Force',
                'enabled': True,
                'config': {
                    'failed_threshold': 3,
                    'time_window': 600,
                    'severity': 'CRITICAL'
                }
            }
        ],
        'output': {
            'console': {
                'enabled': True,
                'use_colors': True
            },
            'file': {
                'enabled': False,
                'path': 'alerts.txt'
            },
            'json': {
                'enabled': False,
                'path': 'alerts.json'
            }
        },
        'logging': {
            'level': 'INFO',
            'format': '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            'file': None
        },
        'parser': {
            'year': None  # Use current year if None
        }
    }

    @staticmethod
    def load_config(config_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Load configuration from YAML file.

        Args:
            config_path: Path to YAML config file (uses default if None)

        Returns:
            Configuration dictionary

        Raises:
            ConfigurationError: If config is invalid or file not found
        """
        if config_path:
            config_file = Path(config_path)
            if not config_file.exists():
                raise ConfigurationError(f"Configuration file not found: {config_path}")

            try:
                with open(config_file, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f)
                    logger.info(f"Loaded configuration from {config_path}")
            except yaml.YAMLError as e:
                raise ConfigurationError(f"Invalid YAML in config file: {e}")
            except Exception as e:
                raise ConfigurationError(f"Error reading config file: {e}")

            # Merge with defaults
            config = ConfigLoader._merge_with_defaults(config)
        else:
            logger.info("Using default configuration")
            config = ConfigLoader.DEFAULT_CONFIG.copy()

        # Validate configuration
        ConfigLoader._validate_config(config)

        return config

    @staticmethod
    def _merge_with_defaults(config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Merge loaded config with defaults.

        Args:
            config: Loaded configuration

        Returns:
            Merged configuration with defaults filled in
        """
        merged = ConfigLoader.DEFAULT_CONFIG.copy()

        for key, value in config.items():
            if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
                # Deep merge for nested dicts
                merged[key] = {**merged[key], **value}
            else:
                merged[key] = value

        return merged

    @staticmethod
    def _validate_config(config: Dict[str, Any]):
        """
        Validate configuration structure and values.

        Args:
            config: Configuration to validate

        Raises:
            ConfigurationError: If configuration is invalid
        """
        # Validate detection rules
        if 'detection_rules' not in config:
            raise ConfigurationError("Configuration missing 'detection_rules' section")

        if not isinstance(config['detection_rules'], list):
            raise ConfigurationError("'detection_rules' must be a list")

        for i, rule in enumerate(config['detection_rules']):
            if 'type' not in rule:
                raise ConfigurationError(f"Rule {i} missing 'type' field")
            if 'rule_id' not in rule:
                raise ConfigurationError(f"Rule {i} missing 'rule_id' field")
            if 'rule_name' not in rule:
                raise ConfigurationError(f"Rule {i} missing 'rule_name' field")

        # Validate output section
        if 'output' not in config:
            raise ConfigurationError("Configuration missing 'output' section")

        # Validate logging section
        if 'logging' in config:
            valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
            level = config['logging'].get('level', 'INFO')
            if level not in valid_levels:
                raise ConfigurationError(
                    f"Invalid logging level '{level}'. Must be one of {valid_levels}"
                )

        logger.info("Configuration validated successfully")

    @staticmethod
    def save_config(config: Dict[str, Any], config_path: str):
        """
        Save configuration to YAML file.

        Args:
            config: Configuration dictionary to save
            config_path: Path to save config file

        Raises:
            ConfigurationError: If unable to save config
        """
        try:
            with open(config_path, 'w', encoding='utf-8') as f:
                yaml.safe_dump(config, f, default_flow_style=False, sort_keys=False)
            logger.info(f"Saved configuration to {config_path}")
        except Exception as e:
            raise ConfigurationError(f"Error saving config file: {e}")

    @staticmethod
    def get_default_config() -> Dict[str, Any]:
        """
        Get default configuration.

        Returns:
            Default configuration dictionary
        """
        return ConfigLoader.DEFAULT_CONFIG.copy()
