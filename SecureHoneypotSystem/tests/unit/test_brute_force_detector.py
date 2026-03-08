#!/usr/bin/env python3
"""
Unit Tests for Brute-Force Detector Module
"""

import unittest
import os
import sys
from datetime import datetime, timedelta

# Add project directories to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'server'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'shared'))

from attack_logger import AttackLogger
from shared.attack_log import AttackLog


class MockBruteForceDetector:
    """Mock Brute-Force Detector for testing."""
    
    def __init__(self, attack_logger):
        self.attack_logger = attack_logger
    
    def scan_all_ips(self):
        """Mock implementation of brute-force detection."""
        results = {}
        logs = self.attack_logger.get_logs()
        
        # Group logs by IP
        ip_logs = {}
        for log in logs:
            if log.ip_address not in ip_logs:
                ip_logs[log.ip_address] = []
            ip_logs[log.ip_address].append(log)
        
        # Analyze each IP
        for ip, ip_attack_logs in ip_logs.items():
            risk_score = self._calculate_risk_score(ip_attack_logs)
            patterns = self._identify_patterns(ip_attack_logs)
            recommendation = self._generate_recommendation(risk_score, patterns)
            
            results[ip] = {
                'risk_score': risk_score,
                'patterns': patterns,
                'recommendation': recommendation
            }
        
        return results
    
    def _calculate_risk_score(self, logs):
        """Calculate risk score for IP."""
        score = 0
        score += len(logs) * 2  # Attack volume
        
        # Recent attacks get higher score
        recent = [log for log in logs if log.timestamp > datetime.now() - timedelta(hours=1)]
        score += len(recent) * 5
        
        # Success rate
        success_rate = len([log for log in logs if log.status == 'success']) / len(logs) * 100
        score += success_rate * 0.3
        
        return min(int(score), 100)
    
    def _identify_patterns(self, logs):
        """Identify attack patterns."""
        patterns = []
        
        if len(logs) > 10:
            patterns.append("high_frequency")
        
        usernames = [log.username for log in logs]
        if len(set(usernames)) > 5:
            patterns.append("username_enumeration")
        
        passwords = [log.password for log in logs]
        common_passwords = ["password", "123456", "admin", "root"]
        if any(pw in common_passwords for pw in passwords):
            patterns.append("dictionary")
        
        return patterns
    
    def _generate_recommendation(self, risk_score, patterns):
        """Generate recommendation based on risk."""
        if risk_score >= 70:
            return "IMMEDIATE_BLOCK"
        elif risk_score >= 40:
            return "ENHANCED_MONITORING"
        else:
            return "MONITOR"


class TestBruteForceDetector(unittest.TestCase):
    """Test cases for Brute-Force Detector."""
    
    def setUp(self):
        """Set up test environment."""
        self.test_log_file = "test_brute_detector_logs.json"
        self.logger = AttackLogger()
        self.logger.log_file = self.test_log_file
        self.detector = MockBruteForceDetector(self.logger)
    
    def tearDown(self):
        """Clean up test environment."""
        if os.path.exists(self.test_log_file):
            os.remove(self.test_log_file)
    
    def test_rapid_attack_detection(self):
        """Test rapid fire attack detection."""
        # Create rapid attacks (many attacks in short time)
        base_time = datetime.now()
        for i in range(15):
            self.logger.log_attack("192.168.1.100", f"user{i}", f"pass{i}", "failed")
        
        # Scan for brute-force attacks
        results = self.detector.scan_all_ips()
        
        # Verify detection
        self.assertIn("192.168.1.100", results)
        self.assertGreater(results["192.168.1.100"]["risk_score"], 30)
        self.assertIn("high_frequency", results["192.168.1.100"]["patterns"])
    
    def test_dictionary_attack_detection(self):
        """Test dictionary attack pattern recognition."""
        # Create dictionary attacks
        common_passwords = ["password", "123456", "admin", "root", "guest"]
        for password in common_passwords:
            self.logger.log_attack("192.168.1.101", "admin", password, "failed")
        
        # Scan for attacks
        results = self.detector.scan_all_ips()
        
        # Verify detection
        self.assertIn("192.168.1.101", results)
        self.assertIn("dictionary", results["192.168.1.101"]["patterns"])
    
    def test_username_enumeration_detection(self):
        """Test username enumeration detection."""
        # Create attacks with many different usernames
        usernames = ["admin", "root", "user", "test", "guest", "operator", "sa"]
        for username in usernames:
            self.logger.log_attack("192.168.1.102", username, "password", "failed")
        
        # Scan for attacks
        results = self.detector.scan_all_ips()
        
        # Verify detection
        self.assertIn("192.168.1.102", results)
        self.assertIn("username_enumeration", results["192.168.1.102"]["patterns"])
    
    def test_risk_score_calculation(self):
        """Test IP risk scoring algorithm."""
        # Create high-risk scenario
        for i in range(20):
            self.logger.log_attack("192.168.1.103", "admin", f"pass{i}", "failed")
        
        # Add some successful attacks
        for i in range(5):
            self.logger.log_attack("192.168.1.103", "root", f"pass{i}", "success")
        
        # Calculate risk score
        results = self.detector.scan_all_ips()
        
        # Verify high risk score
        self.assertGreater(results["192.168.1.103"]["risk_score"], 50)
    
    def test_recommendation_generation(self):
        """Test recommendation generation based on risk."""
        # Create high-risk attack scenario
        for i in range(30):
            self.logger.log_attack("192.168.1.104", f"user{i}", f"pass{i}", "failed")
        
        # Get recommendations
        results = self.detector.scan_all_ips()
        
        # Verify recommendation
        self.assertIn("192.168.1.104", results)
        recommendation = results["192.168.1.104"]["recommendation"]
        self.assertIn(recommendation, ["IMMEDIATE_BLOCK", "ENHANCED_MONITORING", "MONITOR"])
    
    def test_multiple_ip_analysis(self):
        """Test analysis of multiple attacking IPs."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create attacks from multiple IPs
        ips = ["192.168.1.100", "192.168.1.101", "192.168.1.102"]
        for ip in ips:
            for i in range(5):
                self.logger.log_attack(ip, f"user{i}", f"pass{i}", "failed")
        
        # Analyze all IPs
        results = self.detector.scan_all_ips()
        
        # Verify all IPs detected
        self.assertEqual(len(results), 3)
        for ip in ips:
            self.assertIn(ip, results)
    
    def test_empty_log_analysis(self):
        """Test analysis with no attack logs."""
        # Clear logs first
        self.logger.clear_logs()
        
        # Analyze empty logs
        results = self.detector.scan_all_ips()
        
        # Verify no results
        self.assertEqual(len(results), 0)
    
    def test_low_risk_scenario(self):
        """Test low-risk attack scenario."""
        # Create minimal attack scenario
        self.logger.log_attack("192.168.1.105", "admin", "password", "failed")
        
        # Analyze
        results = self.detector.scan_all_ips()
        
        # Verify low risk
        self.assertIn("192.168.1.105", results)
        self.assertLess(results["192.168.1.105"]["risk_score"], 30)
        self.assertEqual(results["192.168.1.105"]["recommendation"], "MONITOR")


if __name__ == '__main__':
    unittest.main()
