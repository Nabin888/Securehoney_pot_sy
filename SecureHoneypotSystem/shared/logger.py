"""
Logging utility for the Secure Distributed Honeypot System.

This module provides a centralized logging system with file and console handlers,
as well as support for structured logging in JSON format.
"""

import json
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Union

from .config_manager import config


class JSONFormatter(logging.Formatter):
    """Custom formatter that outputs logs in JSON format."""

    def format(self, record: logging.LogRecord) -> str:
        """Format the log record as a JSON string.
        
        Args:
            record: The log record to format.
            
        Returns:
            JSON string representation of the log record.
        """
        log_record = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "name": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        
        # Add exception info if present
        if record.exc_info:
            log_record["exception"] = self.formatException(record.exc_info)
            
        # Add any extra attributes from record.__dict__ that aren't in the default LogRecord
        for key, value in record.__dict__.items():
            if key not in logging.LogRecord("", 0, "", 0, "", (), None).__dict__:
                log_record[key] = value
            
        return json.dumps(log_record, default=str)


def setup_logger(
    name: str = "honeypot",
    log_level: Union[int, str] = logging.INFO,
    log_file: Optional[Union[str, Path]] = None,
) -> logging.Logger:
    """Set up and configure a logger instance.
    
    Args:
        name: Logger name.
        log_level: Logging level (e.g., 'DEBUG', 'INFO').
        log_file: Path to the log file. If None, logs to console only.
        
    Returns:
        Configured logger instance.
    """
    # Get log level from config if not provided
    if log_level is None:
        log_level = config.get("logging", "log_level", "INFO")
    
    # Get log file path from config if not provided
    if log_file is None:
        log_file = config.get("logging", "log_file", "./logs/honeypot.log")
    
    # Create logger
    logger = logging.getLogger(name)
    
    # Set log level
    if isinstance(log_level, str):
        log_level = getattr(logging, log_level.upper(), logging.INFO)
    logger.setLevel(log_level)  # type: ignore
    
    # Prevent duplicate handlers
    if logger.handlers:
        return logger
    
    # Create formatters
    console_formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    json_formatter = JSONFormatter()
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    # File handler if log file is specified
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Use RotatingFileHandler for log rotation
        file_handler = logging.handlers.RotatingFileHandler(
            log_path,
            maxBytes=config.getint("logging", "max_file_size", 10 * 1024 * 1024),  # 10MB
            backupCount=config.getint("logging", "backup_count", 5),
            encoding="utf-8",
        )
        file_handler.setFormatter(json_formatter)
        logger.addHandler(file_handler)
    
    return logger


# Create a default logger instance
logger = setup_logger()
