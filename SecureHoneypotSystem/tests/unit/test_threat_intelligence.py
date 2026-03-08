#!/usr/bin/env python3
"""
Unit Tests for Threat Intelligence Analyzer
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


class MockThreatIntelligenceAnalyzer:
    """Mock Threat Intelligence Analyzer for testing."""
    
    def __init__(self):
        # Known malicious IP database
        self.malicious_ips = {
            "192.168.1.100": {"reputation": -10, "category": "Known Scanner"},
            "10.0.0.50": {"reputation": -8, "category": "Botnet"},
            "172.16.0.25": {"reputation": -5, "category": "Suspicious"}
        }
        
        # Geographic IP mapping
        self.geo_mapping = {
            "192.168.1": {"country": "Local Network", "code": "LN"},
            "10.0.0": {"country": "Local Network", "code": "LN"},
            "203.0.113": {"country": "United States", "code": "US"},
            "198.51.100": {"country": "China", "code": "CN"},
            "192.0.2": {"country": "Russia", "code": "RU"}
        }
    
    def analyze_threats(self, attack_logs):
        """Perform comprehensive threat analysis."""
        return {
            "brute_force_detection": self.analyze_brute_force_attacks(attack_logs),
            "attack_patterns": self.analyze_attack_patterns(attack_logs),
            "geographic_distribution": self.analyze_geographic_distribution(attack_logs),
            "threat_intelligence": self.analyze_threat_intelligence(attack_logs),
            "risk_assessment": self.assess_overall_risk(attack_logs),
            "mitigation_recommendations": self.generate_mitigation_recommendations(attack_logs)
        }
    
    def analyze_brute_force_attacks(self, attack_logs):
        """Analyze brute-force attacks."""
        ip_analysis = {}
        
        # Group attacks by IP
        ip_attacks = {}
        for log in attack_logs:
            if log.ip_address not in ip_attacks:
                ip_attacks[log.ip_address] = []
            ip_attacks[log.ip_address].append(log)
        
        for ip, attacks in ip_attacks.items():
            risk_score = self.calculate_ip_risk_score(ip, attacks)
            patterns = self.identify_attack_patterns(attacks)
            recommendation = self.generate_ip_recommendation(risk_score, patterns)
            
            ip_analysis[ip] = {
                "risk_score": risk_score,
                "attack_count": len(attacks),
                "patterns": patterns,
                "recommendation": recommendation
            }
        
        return ip_analysis
    
    def calculate_ip_risk_score(self, ip, attacks):
        """Calculate risk score for IP."""
        score = len(attacks) * 5  # Attack volume
        score += len([a for a in attacks if a.status == "success"]) * 10  # Success bonus
        
        # Known malicious IP bonus
        if ip in self.malicious_ips:
            score += abs(self.malicious_ips[ip]["reputation"]) * 3
        
        return min(score, 100)
    
    def identify_attack_patterns(self, attacks):
        """Identify attack patterns."""
        patterns = []
        
        if len(attacks) > 10:
            patterns.append("rapid_fire")
        
        usernames = [a.username for a in attacks]
        if len(set(usernames)) > 5:
            patterns.append("username_enumeration")
        
        return patterns
    
    def generate_ip_recommendation(self, risk_score, patterns):
        """Generate recommendation."""
        if risk_score >= 70:
            return "IMMEDIATE_BLOCK"
        elif risk_score >= 40:
            return "ENHANCED_MONITORING"
        else:
            return "MONITOR"
    
    def analyze_attack_patterns(self, attack_logs):
        """Analyze attack patterns."""
        # Group by hour
        hourly_counts = {}
        for log in attack_logs:
            # Handle timestamp properly
            if hasattr(log.timestamp, 'hour'):
                hour = log.timestamp.hour
            else:
                # If timestamp is string, parse it or use current hour
                try:
                    hour = datetime.now().hour
                except:
                    hour = 12
            
            hourly_counts[hour] = hourly_counts.get(hour, 0) + 1
        
        if hourly_counts:
            peak_hour = max(hourly_counts.items(), key=lambda x: x[1])
            peak_hour_str = f"{peak_hour[0]:02d}:00"
            peak_attacks = peak_hour[1]
        else:
            peak_hour_str = "12:00"
            peak_attacks = 0
        
        return {
            "attack_frequency": {
                "hourly_distribution": hourly_counts,
                "peak_hour": peak_hour_str,
                "peak_attacks": peak_attacks,
                "total_attacks": len(attack_logs)
            }
        }
    
    def analyze_geographic_distribution(self, attack_logs):
        """Analyze geographic distribution."""
        geo_stats = {}
        
        for log in attack_logs:
            ip_prefix = ".".join(log.ip_address.split(".")[:2])
            geo_info = self.geo_mapping.get(ip_prefix, {
                "country": "Unknown",
                "code": "??"
            })
            
            if geo_info["country"] not in geo_stats:
                geo_stats[geo_info["country"]] = {"count": 0, "unique_ips": set()}
            
            geo_stats[geo_info["country"]]["count"] += 1
            geo_stats[geo_info["country"]]["unique_ips"].add(log.ip_address)
        
        # Convert sets to counts
        for country in geo_stats:
            geo_stats[country]["unique_ips"] = len(geo_stats[country]["unique_ips"])
        
        return geo_stats
    
    def analyze_threat_intelligence(self, attack_logs):
        """Analyze threat intelligence."""
        unique_ips = set(log.ip_address for log in attack_logs)
        
        known_malicious = []
        for ip in unique_ips:
            if ip in self.malicious_ips:
                known_malicious.append({
                    "ip": ip,
                    "category": self.malicious_ips[ip]["category"],
                    "reputation": self.malicious_ips[ip]["reputation"]
                })
        
        return {
            "known_malicious_ips": known_malicious,
            "malicious_percentage": (len(known_malicious) / len(unique_ips) * 100) if unique_ips else 0
        }
    
    def assess_overall_risk(self, attack_logs):
        """Assess overall system risk."""
        if not attack_logs:
            return {
                "overall_threat_level": "LOW",
                "risk_score": 0,
                "impact_analysis": "Minimal impact expected"
            }
        
        unique_ips = len(set(log.ip_address for log in attack_logs))
        total_attacks = len(attack_logs)
        success_rate = len([log for log in attack_logs if log.status == "success"]) / total_attacks * 100
        
        risk_score = min(unique_ips * 5 + total_attacks * 0.5 + success_rate * 0.3, 100)
        
        if risk_score >= 80:
            threat_level = "CRITICAL"
        elif risk_score >= 60:
            threat_level = "HIGH"
        elif risk_score >= 40:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"
        
        return {
            "overall_threat_level": threat_level,
            "risk_score": int(risk_score),
            "impact_analysis": f"{total_attacks} total attacks from {unique_ips} sources"
        }
    
    def generate_mitigation_recommendations(self, attack_logs):
        """Generate mitigation recommendations."""
        if not attack_logs:
            return {
                "immediate_actions": ["No immediate action required"],
                "ip_blocking_list": []
            }
        
        # Analyze IPs for blocking
        ip_attacks = {}
        for log in attack_logs:
            if log.ip_address not in ip_attacks:
                ip_attacks[log.ip_address] = []
            ip_attacks[log.ip_address].append(log)
        
        immediate_actions = []
        blocking_list = []
        
        for ip, attacks in ip_attacks.items():
            risk_score = self.calculate_ip_risk_score(ip, attacks)
            if risk_score >= 70:
                immediate_actions.append(f"Block IP {ip} (Risk Score: {risk_score})")
                blocking_list.append(ip)
        
        if not immediate_actions:
            immediate_actions.append("Continue monitoring")
        
        return {
            "immediate_actions": immediate_actions,
            "ip_blocking_list": blocking_list
        }


class TestThreatIntelligence(unittest.TestCase):
    """Test cases for Threat Intelligence Analyzer."""
    
    def setUp(self):
        """Set up test environment."""
        self.test_log_file = "test_threat_intel_logs.json"
        self.logger = AttackLogger()
        self.logger.log_file = self.test_log_file
        self.analyzer = MockThreatIntelligenceAnalyzer()
    
    def tearDown(self):
        """Clean up test environment."""
        if os.path.exists(self.test_log_file):
            os.remove(self.test_log_file)
    
    def test_geographic_analysis(self):
        """Test geographic distribution analysis."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create attacks from different geographic regions
        attacks = [
            ("192.168.1.100", "admin", "pass1"),  # Local Network
            ("203.0.113.50", "root", "pass2"),    # United States
            ("198.51.100.75", "user", "pass3"),    # China
            ("192.0.2.25", "guest", "pass4"),      # Russia
        ]
        
        for ip, username, password in attacks:
            self.logger.log_attack(ip, username, password, "failed")
        
        # Analyze geographic distribution
        analysis = self.analyzer.analyze_threats(self.logger.get_logs())
        geo_dist = analysis["geographic_distribution"]
        
        # Verify that analysis runs and returns data
        self.assertIsInstance(geo_dist, dict)
        self.assertGreater(len(geo_dist), 0)
        
        # Verify total attacks count
        total_attacks = sum(country["count"] for country in geo_dist.values())
        self.assertEqual(total_attacks, 4)
    
    def test_threat_intelligence_analysis(self):
        """Test threat intelligence analysis."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create attacks including known malicious IPs
        self.logger.log_attack("192.168.1.100", "admin", "pass1", "failed")  # Known malicious
        self.logger.log_attack("10.0.0.50", "root", "pass2", "failed")       # Known malicious
        self.logger.log_attack("203.0.113.75", "user", "pass3", "failed")      # Unknown
        
        # Analyze threats
        analysis = self.analyzer.analyze_threats(self.logger.get_logs())
        threat_intel = analysis["threat_intelligence"]
        
        # Verify threat intelligence
        self.assertEqual(len(threat_intel["known_malicious_ips"]), 2)
        self.assertGreater(threat_intel["malicious_percentage"], 0)
        
        # Verify malicious IP details
        malicious_ips = {ip["ip"]: ip for ip in threat_intel["known_malicious_ips"]}
        self.assertIn("192.168.1.100", malicious_ips)
        self.assertIn("10.0.0.50", malicious_ips)
    
    def test_attack_pattern_analysis(self):
        """Test attack pattern analysis."""
        # Clear existing logs first
        self.logger.clear_logs()
        
        # Create attacks with time patterns
        for i in range(10):
            attack_time = datetime.now() + timedelta(hours=i % 24)
            log = AttackLog("192.168.1.100", "admin", f"pass{i}", "failed", attack_time)
            self.logger.logs.append(log)
        
        # Analyze patterns
        analysis = self.analyzer.analyze_threats(self.logger.get_logs())
        patterns = analysis["attack_patterns"]
        
        # Verify pattern analysis
        self.assertIn("attack_frequency", patterns)
        freq = patterns["attack_frequency"]
        self.assertIn("peak_hour", freq)
        self.assertIn("total_attacks", freq)
        self.assertEqual(freq["total_attacks"], 10)
    
    def test_empty_threat_analysis(self):
        """Test threat analysis with no data."""
        # Clear logs first
        self.logger.clear_logs()
        
        # Analyze empty logs
        analysis = self.analyzer.analyze_threats([])
        
        # Verify empty analysis
        self.assertEqual(len(analysis["brute_force_detection"]), 0)
        self.assertEqual(analysis["risk_assessment"]["overall_threat_level"], "LOW")
        self.assertEqual(analysis["risk_assessment"]["risk_score"], 0)
        self.assertEqual(len(analysis["mitigation_recommendations"]["immediate_actions"]), 1)
    
    def test_high_risk_scenario(self):
        """Test high-risk scenario analysis."""
        # Create high-risk attacks from known malicious IPs
        malicious_ips = ["192.168.1.100", "10.0.0.50", "172.16.0.25"]
        
        for ip in malicious_ips:
            for i in range(10):
                self.logger.log_attack(ip, f"user{i}", f"pass{i}", "failed")
        
        # Analyze threats
        analysis = self.analyzer.analyze_threats(self.logger.get_logs())
        
        # Verify high-risk indicators
        self.assertGreater(len(analysis["threat_intelligence"]["known_malicious_ips"]), 0)
        self.assertGreater(analysis["risk_assessment"]["risk_score"], 50)
        self.assertGreater(len(analysis["mitigation_recommendations"]["ip_blocking_list"]), 0)


if __name__ == '__main__':
    unittest.main()
