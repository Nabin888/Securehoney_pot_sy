"""
Configuration manager for the Secure Distributed Honeypot System.

This module provides a centralized way to manage application configuration
settings loaded from config files and environment variables.
"""

import os
import configparser
from pathlib import Path
from typing import Any, Dict, Optional


class ConfigManager:
    """Manages application configuration settings."""

    _instance = None
    _config: configparser.ConfigParser

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ConfigManager, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return

        self._config = configparser.ConfigParser()
        self._config_path = self._get_config_path()
        self._load_config()
        self._initialized = True

    def _get_config_path(self) -> Path:
        """Determine the path to the configuration file.

        Returns:
            Path: Path to the configuration file.
        """
        # First check for environment variable
        config_path = os.environ.get("HONEYPOT_CONFIG")
        if config_path and os.path.isfile(config_path):
            return Path(config_path)

        # Then check common locations
        local_config = Path(__file__).parent.parent / "config" / "config.ini"
        if local_config.exists():
            return local_config

        # Default fallback
        return Path("/etc/honeypot/config.ini")

    def _load_config(self) -> None:
        """Load configuration from the config file."""
        try:
            self._config.read(self._config_path)
        except Exception as e:
            raise RuntimeError(f"Failed to load configuration: {e}")

    def get(self, section: str, key: str, default: Any = None) -> Any:
        """Get a configuration value.

        Args:
            section: Configuration section.
            key: Configuration key.
            default: Default value if key is not found.

        Returns:
            The configuration value or default if not found.
        """
        try:
            return self._config.get(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError):
            return default

    def getint(self, section: str, key: str, default: int = 0) -> int:
        """Get a configuration value as an integer.

        Args:
            section: Configuration section.
            key: Configuration key.
            default: Default value if key is not found.

        Returns:
            The configuration value as integer or default if not found.
        """
        try:
            return self._config.getint(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError, ValueError):
            return default

    def getboolean(self, section: str, key: str, default: bool = False) -> bool:
        """Get a configuration value as a boolean.

        Args:
            section: Configuration section.
            key: Configuration key.
            default: Default value if key is not found.

        Returns:
            The configuration value as boolean or default if not found.
        """
        try:
            return self._config.getboolean(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError, ValueError):
            return default

    def get_section(self, section: str) -> Dict[str, str]:
        """Get all key-value pairs from a configuration section.

        Args:
            section: Configuration section.

        Returns:
            Dictionary of key-value pairs from the section.
        """
        try:
            return dict(self._config[section])
        except KeyError:
            return {}

    def set(self, section: str, key: str, value: Any) -> None:
        """Set a configuration value.

        Args:
            section: Configuration section.
            key: Configuration key.
            value: Value to set.
        """
        if section not in self._config:
            self._config[section] = {}
        self._config[section][key] = str(value)

    def save(self) -> None:
        """Save the current configuration to file."""
        try:
            os.makedirs(self._config_path.parent, exist_ok=True)
            with open(self._config_path, 'w') as configfile:
                self._config.write(configfile)
        except Exception as e:
            raise RuntimeError(f"Failed to save configuration: {e}")


# Create a singleton instance
config = ConfigManager()
