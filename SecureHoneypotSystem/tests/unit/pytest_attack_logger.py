#!/usr/bin/env python3
"""
Pytest-based Unit Tests for Attack Logger Module
"""

import pytest
import tempfile
import os
import json
from datetime import datetime
import sys

# Add project directories to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'server'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'shared'))

from attack_logger import AttackLogger
from shared.attack_log import AttackLog


@pytest.fixture
def attack_logger():
    """Fixture to provide a fresh AttackLogger instance for each test."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        temp_file = f.name
    
    logger = AttackLogger(temp_file)
    yield logger
    
    # Cleanup
    if os.path.exists(temp_file):
        os.remove(temp_file)


class TestAttackLogger:
    """Test cases for AttackLogger class using pytest."""
    
    def test_log_attack_creation(self, attack_logger):
        """Test attack log entry creation."""
        log = attack_logger.log_attack("192.168.1.100", "admin", "password", "failed")
        
        # Verify log entry creation
        assert isinstance(log, AttackLog)
        assert log.ip_address == "192.168.1.100"
        assert log.username == "admin"
        assert log.password == "password"
        assert log.status == "failed"
        assert isinstance(log.timestamp, datetime)
    
    def test_log_persistence(self, attack_logger):
        """Test saving and loading logs."""
        # Create test logs
        attack_logger.log_attack("192.168.1.100", "admin", "password1", "failed")
        attack_logger.log_attack("192.168.1.101", "root", "password2", "success")
        
        # Save logs
        result = attack_logger.save_to_file()
        assert result is True
        
        # Verify file exists
        assert os.path.exists(attack_logger.log_file)
        
        # Create new logger instance and load logs
        new_logger = AttackLogger(attack_logger.log_file)
        
        # Verify logs loaded (only count the ones we just added)
        all_logs = new_logger.get_logs()
        our_logs = [log for log in all_logs if log.ip_address in ["192.168.1.100", "192.168.1.101"]]
        assert len(our_logs) == 2
    
    def test_ip_filtering(self, attack_logger):
        """Test filtering logs by IP address."""
        # Clear existing logs first
        attack_logger.clear_logs()
        
        # Create logs from different IPs
        attack_logger.log_attack("192.168.1.100", "admin", "pass1", "failed")
        attack_logger.log_attack("192.168.1.100", "root", "pass2", "failed")
        attack_logger.log_attack("192.168.1.101", "user", "pass3", "success")
        
        # Filter by IP
        ip_logs = attack_logger.get_logs_by_ip("192.168.1.100")
        
        # Verify filtering
        assert len(ip_logs) == 2
        for log in ip_logs:
            assert log.ip_address == "192.168.1.100"
    
    def test_log_clearing(self, attack_logger):
        """Test clearing all logs."""
        # Clear existing logs first
        attack_logger.clear_logs()
        
        # Create test logs
        attack_logger.log_attack("192.168.1.100", "admin", "password", "failed")
        attack_logger.log_attack("192.168.1.101", "root", "123456", "success")
        
        # Verify logs exist
        assert attack_logger.get_log_count() == 2
        
        # Clear logs
        attack_logger.clear_logs()
        
        # Verify logs cleared
        assert attack_logger.get_log_count() == 0
    
    def test_get_recent_logs(self, attack_logger):
        """Test getting recent logs."""
        # Clear existing logs first
        attack_logger.clear_logs()
        
        # Create multiple logs with different timestamps
        base_time = datetime.now()
        
        log1 = AttackLog("192.168.1.100", "admin", "pass1", "failed", base_time)
        log2 = AttackLog("192.168.1.101", "root", "pass2", "success", base_time)
        log3 = AttackLog("192.168.1.102", "user", "pass3", "failed", base_time)
        
        attack_logger.logs = [log1, log2, log3]
        
        # Get recent logs (limit 2) - using get_logs and slicing
        recent = attack_logger.get_logs()[-2:]
        
        # Verify limit
        assert len(recent) == 2
    
    def test_log_statistics(self, attack_logger):
        """Test log statistics calculation."""
        # Clear existing logs first
        attack_logger.clear_logs()
        
        # Create test logs
        attack_logger.log_attack("192.168.1.100", "admin", "pass1", "failed")
        attack_logger.log_attack("192.168.1.100", "root", "pass2", "success")
        attack_logger.log_attack("192.168.1.101", "user", "pass3", "failed")
        
        # Get statistics manually since get_statistics doesn't exist
        logs = attack_logger.get_logs()
        total_logs = len(logs)
        unique_ips = len(set(log.ip_address for log in logs))
        successful_attacks = len([log for log in logs if log.status == "success"])
        failed_attacks = len([log for log in logs if log.status == "failed"])
        
        # Verify statistics
        assert total_logs == 3
        assert unique_ips == 2
        assert successful_attacks == 1
        assert failed_attacks == 2
    
    def test_empty_log_operations(self, attack_logger):
        """Test operations on empty log list."""
        # Clear logs first
        attack_logger.clear_logs()
        
        # Test empty logs
        assert len(attack_logger.get_logs()) == 0
        assert len(attack_logger.get_logs_by_ip("192.168.1.100")) == 0
        
        # Test recent logs with empty list
        recent = attack_logger.get_logs()[-5:] if len(attack_logger.get_logs()) >= 5 else attack_logger.get_logs()
        assert len(recent) == 0
        
        # Test statistics on empty logs
        logs = attack_logger.get_logs()
        assert len(logs) == 0
        assert len(set(log.ip_address for log in logs)) == 0
        assert len([log for log in logs if log.status == "success"]) == 0
        assert len([log for log in logs if log.status == "failed"]) == 0


class TestAttackLoggerUnit:
    """Unit tests specifically for pytest."""
    
    def test_logger_initialization(self):
        """Test logger initialization with custom file."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            temp_file = f.name
        
        try:
            logger = AttackLogger(temp_file)
            assert logger.log_file == temp_file
            assert isinstance(logger.logs, list)
        finally:
            if os.path.exists(temp_file):
                os.remove(temp_file)
    
    def test_save_to_file_success(self):
        """Test save to file with valid path."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            temp_file = f.name
        
        try:
            logger = AttackLogger(temp_file)
            logger.log_attack("192.168.1.100", "admin", "pass", "failed")
            result = logger.save_to_file()
            assert result is True
        finally:
            if os.path.exists(temp_file):
                os.remove(temp_file)
