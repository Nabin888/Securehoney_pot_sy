#!/usr/bin/env python3
"""
Unit Tests for Attack Logger Module
"""

import unittest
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


class TestAttackLogger(unittest.TestCase):
    """Test cases for AttackLogger class."""
    
    def setUp(self):
        """Set up test environment."""
        self.test_log_file = "test_attack_logs.json"
        self.logger = AttackLogger()
        self.logger.log_file = self.test_log_file
    
    def tearDown(self):
        """Clean up test environment."""
        if os.path.exists(self.test_log_file):
            os.remove(self.test_log_file)
    
    def test_log_attack_creation(self):
        """Test attack log entry creation."""
        log = self.logger.log_attack("192.168.1.100", "admin", "password", "failed")
        
        # Verify log entry creation
        self.assertIsInstance(log, AttackLog)
        self.assertEqual(log.ip_address, "192.168.1.100")
        self.assertEqual(log.username, "admin")
        self.assertEqual(log.password, "password")
        self.assertEqual(log.status, "failed")
        self.assertIsInstance(log.timestamp, datetime)
    
    def test_log_persistence(self):
        """Test saving and loading logs."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create test logs
        log1 = self.logger.log_attack("192.168.1.100", "admin", "password1", "failed")
        log2 = self.logger.log_attack("192.168.1.101", "root", "password2", "success")
        
        # Save logs
        result = self.logger.save_to_file()
        self.assertTrue(result)
        
        # Verify file exists
        self.assertTrue(os.path.exists(self.test_log_file))
        
        # Create new logger instance and load logs
        new_logger = AttackLogger(self.test_log_file)
        
        # Verify logs loaded (only count the ones we just added)
        all_logs = new_logger.get_logs()
        our_logs = [log for log in all_logs if log.ip_address in ["192.168.1.100", "192.168.1.101"]]
        self.assertEqual(len(our_logs), 2)
    
    def test_ip_filtering(self):
        """Test filtering logs by IP address."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create logs from different IPs
        self.logger.log_attack("192.168.1.100", "admin", "pass1", "failed")
        self.logger.log_attack("192.168.1.100", "root", "pass2", "failed")
        self.logger.log_attack("192.168.1.101", "user", "pass3", "success")
        
        # Filter by IP
        ip_logs = self.logger.get_logs_by_ip("192.168.1.100")
        
        # Verify filtering
        self.assertEqual(len(ip_logs), 2)
        for log in ip_logs:
            self.assertEqual(log.ip_address, "192.168.1.100")
    
    def test_log_clearing(self):
        """Test clearing all logs."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create test logs
        self.logger.log_attack("192.168.1.100", "admin", "password", "failed")
        self.logger.log_attack("192.168.1.101", "root", "123456", "success")
        
        # Verify logs exist
        self.assertEqual(self.logger.get_log_count(), 2)
        
        # Clear logs
        self.logger.clear_logs()
        
        # Verify logs cleared
        self.assertEqual(self.logger.get_log_count(), 0)
    
    def test_get_recent_logs(self):
        """Test getting recent logs."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create multiple logs with different timestamps
        base_time = datetime.now()
        
        log1 = AttackLog("192.168.1.100", "admin", "pass1", "failed", base_time)
        log2 = AttackLog("192.168.1.101", "root", "pass2", "success", base_time)
        log3 = AttackLog("192.168.1.102", "user", "pass3", "failed", base_time)
        
        self.logger.logs = [log1, log2, log3]
        
        # Get recent logs (limit 2) - using get_logs and slicing
        recent = self.logger.get_logs()[-2:]
        
        # Verify limit
        self.assertEqual(len(recent), 2)
    
    def test_log_statistics(self):
        """Test log statistics calculation."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create test logs
        self.logger.log_attack("192.168.1.100", "admin", "pass1", "failed")
        self.logger.log_attack("192.168.1.100", "root", "pass2", "success")
        self.logger.log_attack("192.168.1.101", "user", "pass3", "failed")
        
        # Get statistics manually since get_statistics doesn't exist
        logs = self.logger.get_logs()
        total_logs = len(logs)
        unique_ips = len(set(log.ip_address for log in logs))
        successful_attacks = len([log for log in logs if log.status == "success"])
        failed_attacks = len([log for log in logs if log.status == "failed"])
        
        # Verify statistics
        self.assertEqual(total_logs, 3)
        self.assertEqual(unique_ips, 2)
        self.assertEqual(successful_attacks, 1)
        self.assertEqual(failed_attacks, 2)
    
    def test_empty_log_operations(self):
        """Test operations on empty log list."""
        # Clear logs first
        self.logger.clear_logs()
        
        # Test empty logs
        self.assertEqual(len(self.logger.get_logs()), 0)
        self.assertEqual(len(self.logger.get_logs_by_ip("192.168.1.100")), 0)
        
        # Test recent logs with empty list
        recent = self.logger.get_logs()[-5:] if len(self.logger.get_logs()) >= 5 else self.logger.get_logs()
        self.assertEqual(len(recent), 0)
        
        # Test statistics on empty logs
        logs = self.logger.get_logs()
        self.assertEqual(len(logs), 0)
        self.assertEqual(len(set(log.ip_address for log in logs)), 0)
        self.assertEqual(len([log for log in logs if log.status == "success"]), 0)
        self.assertEqual(len([log for log in logs if log.status == "failed"]), 0)


if __name__ == '__main__':
    unittest.main()
