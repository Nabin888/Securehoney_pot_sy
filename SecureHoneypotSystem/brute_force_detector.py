#!/usr/bin/env python3
"""
Brute-Force Attack Detection and Simulation System for the Honeypot.
This module provides comprehensive brute-force attack detection capabilities.
"""

import time
import threading
from datetime import datetime, timedelta
from typing import List, Dict, Tuple, Optional
from collections import defaultdict, deque
import random

from server.attack_logger import AttackLogger
from shared.attack_log import AttackLog


class BruteForceDetector:
    """
    Advanced brute-force attack detection system.
    
    This class analyzes attack patterns to identify brute-force attempts using
    multiple detection algorithms and provides real-time alerts.
    """
    
    def __init__(self, attack_logger: AttackLogger):
        """
        Initialize the brute-force detector.
        
        Args:
            attack_logger: The attack logger instance to analyze
        """
        self.attack_logger = attack_logger
        self.detection_thresholds = {
            'max_attempts_per_minute': 10,
            'max_attempts_per_hour': 50,
            'max_unique_usernames': 5,
            'max_password_variations': 20,
            'time_window_minutes': 5
        }
        self.alerts = []
        self.is_monitoring = False
        
    def detect_brute_force_by_ip(self, ip_address: str, time_window_minutes: int = 5) -> Dict:
        """
        Detect brute-force attacks from a specific IP address.
        
        Args:
            ip_address: IP address to analyze
            time_window_minutes: Time window for analysis (default: 5 minutes)
            
        Returns:
            Dictionary containing detection results and metrics
        """
        logs = self.attack_logger.get_logs_by_ip(ip_address)
        
        # Filter logs within time window
        time_threshold = datetime.now() - timedelta(minutes=time_window_minutes)
        recent_logs = [log for log in logs if log.timestamp >= time_threshold]
        
        if not recent_logs:
            return {
                'is_brute_force': False,
                'ip_address': ip_address,
                'total_attempts': 0,
                'time_window': time_window_minutes,
                'detection_methods': []
            }
        
        detection_results = {
            'is_brute_force': False,
            'ip_address': ip_address,
            'total_attempts': len(recent_logs),
            'time_window': time_window_minutes,
            'detection_methods': [],
            'metrics': self._calculate_metrics(recent_logs),
            'risk_score': 0
        }
        
        # Detection Method 1: High frequency attempts
        if len(recent_logs) >= self.detection_thresholds['max_attempts_per_minute']:
            detection_results['is_brute_force'] = True
            detection_results['detection_methods'].append('high_frequency')
            detection_results['risk_score'] += 40
        
        # Detection Method 2: Username enumeration
        unique_usernames = len(set(log.username for log in recent_logs))
        if unique_usernames >= self.detection_thresholds['max_unique_usernames']:
            detection_results['is_brute_force'] = True
            detection_results['detection_methods'].append('username_enumeration')
            detection_results['risk_score'] += 30
        
        # Detection Method 3: Password variation analysis
        unique_passwords = len(set(log.password for log in recent_logs))
        if unique_passwords >= self.detection_thresholds['max_password_variations']:
            detection_results['is_brute_force'] = True
            detection_results['detection_methods'].append('password_variation')
            detection_results['risk_score'] += 20
        
        # Detection Method 4: Pattern analysis (sequential attempts)
        if self._detect_sequential_pattern(recent_logs):
            detection_results['is_brute_force'] = True
            detection_results['detection_methods'].append('sequential_pattern')
            detection_results['risk_score'] += 25
        
        # Detection Method 5: Common password dictionary
        if self._detect_dictionary_attack(recent_logs):
            detection_results['is_brute_force'] = True
            detection_results['detection_methods'].append('dictionary_attack')
            detection_results['risk_score'] += 15
        
        return detection_results
    
    def _calculate_metrics(self, logs: List[AttackLog]) -> Dict:
        """Calculate detailed metrics for the attack logs."""
        if not logs:
            return {}
        
        timestamps = [log.timestamp for log in logs]
        time_span = (max(timestamps) - min(timestamps)).total_seconds() if len(timestamps) > 1 else 0
        
        return {
            'unique_usernames': len(set(log.username for log in logs)),
            'unique_passwords': len(set(log.password for log in logs)),
            'failed_attempts': len([log for log in logs if log.status == 'failed']),
            'successful_attempts': len([log for log in logs if log.status == 'success']),
            'attempts_per_second': len(logs) / max(time_span, 1),
            'most_common_username': self._get_most_common(logs, 'username'),
            'most_common_password': self._get_most_common(logs, 'password'),
            'attack_duration_seconds': time_span
        }
    
    def _get_most_common(self, logs: List[AttackLog], field: str) -> str:
        """Get the most common value for a specific field in logs."""
        values = [getattr(log, field) for log in logs]
        return max(set(values), key=values.count) if values else "N/A"
    
    def _detect_sequential_pattern(self, logs: List[AttackLog]) -> bool:
        """Detect if attacks follow a sequential pattern (common in automated tools)."""
        if len(logs) < 3:
            return False
        
        # Check for password patterns like "password1", "password2", etc.
        passwords = [log.password for log in logs]
        sequential_count = 0
        
        for i in range(len(passwords) - 1):
            if self._is_sequential(passwords[i], passwords[i + 1]):
                sequential_count += 1
        
        return sequential_count >= 2  # At least 2 sequential pairs
    
    def _is_sequential(self, str1: str, str2: str) -> bool:
        """Check if two strings follow a sequential pattern."""
        # Simple sequential detection - can be enhanced
        if str1.isdigit() and str2.isdigit():
            return int(str2) - int(str1) == 1
        
        # Check for patterns like "admin1", "admin2"
        if str1[:-1].isdigit() and str2[:-1].isdigit():
            return str1[:-1] == str2[:-1] and int(str2[-1]) - int(str1[-1]) == 1
        
        return False
    
    def _detect_dictionary_attack(self, logs: List[AttackLog]) -> bool:
        """Detect if passwords match common dictionary words."""
        common_passwords = {
            'password', '123456', 'admin', 'root', 'toor', 'guest', 'test',
            'user', 'login', 'welcome', 'qwerty', 'abc123', 'password123',
            'admin123', 'root123', 'letmein', 'monkey', 'dragon'
        }
        
        passwords = [log.password.lower() for log in logs]
        dictionary_matches = len([p for p in passwords if p in common_passwords])
        
        return dictionary_matches >= len(logs) * 0.7  # 70% dictionary matches
    
    def scan_all_ips(self) -> List[Dict]:
        """Scan all IP addresses for brute-force patterns."""
        all_logs = self.attack_logger.get_logs()
        unique_ips = list(set(log.ip_address for log in all_logs))
        
        results = []
        for ip in unique_ips:
            result = self.detect_brute_force_by_ip(ip)
            if result['is_brute_force']:
                results.append(result)
        
        # Sort by risk score (highest first)
        results.sort(key=lambda x: x['risk_score'], reverse=True)
        return results
    
    def get_top_attackers(self, limit: int = 10) -> List[Dict]:
        """Get the top brute-force attackers ranked by risk score."""
        all_results = []
        all_logs = self.attack_logger.get_logs()
        unique_ips = list(set(log.ip_address for log in all_logs))
        
        for ip in unique_ips:
            result = self.detect_brute_force_by_ip(ip, time_window_minutes=60)  # 1-hour window
            if result['total_attempts'] > 0:  # Include all attackers, not just brute-force
                all_results.append(result)
        
        # Sort by total attempts and risk score
        all_results.sort(key=lambda x: (x['risk_score'], x['total_attempts']), reverse=True)
        return all_results[:limit]


class BruteForceSimulator:
    """
    Brute-force attack simulator for testing the detection system.
    Generates realistic attack patterns for testing purposes.
    """
    
    def __init__(self, attack_logger: AttackLogger):
        self.attack_logger = attack_logger
        self.common_usernames = ['admin', 'root', 'user', 'guest', 'test', 'administrator']
        self.common_passwords = [
            'password', '123456', 'admin', 'root', 'toor', 'guest', 'test',
            'user', 'login', 'welcome', 'qwerty', 'abc123', 'password123',
            'admin123', 'root123', 'letmein', 'monkey', 'dragon', 'password1',
            'password2', 'password3', 'admin1', 'admin2', 'admin3'
        ]
    
    def simulate_brute_force_attack(self, ip_address: str, attack_type: str = "rapid", 
                                  duration_seconds: int = 30) -> int:
        """
        Simulate a brute-force attack.
        
        Args:
            ip_address: IP address of the attacker
            attack_type: Type of attack ('rapid', 'slow', 'dictionary', 'sequential')
            duration_seconds: Duration of the attack simulation
            
        Returns:
            Number of attack attempts made
        """
        if attack_type == "rapid":
            return self._simulate_rapid_brute_force(ip_address, duration_seconds)
        elif attack_type == "slow":
            return self._simulate_slow_brute_force(ip_address, duration_seconds)
        elif attack_type == "dictionary":
            return self._simulate_dictionary_attack(ip_address, duration_seconds)
        elif attack_type == "sequential":
            return self._simulate_sequential_attack(ip_address, duration_seconds)
        else:
            return self._simulate_rapid_brute_force(ip_address, duration_seconds)
    
    def _simulate_rapid_brute_force(self, ip_address: str, duration_seconds: int) -> int:
        """Simulate rapid brute-force attack (many attempts per second)."""
        start_time = time.time()
        attempts = 0
        
        while time.time() - start_time < duration_seconds:
            username = random.choice(self.common_usernames)
            password = random.choice(self.common_passwords)
            
            self.attack_logger.log_attack(ip_address, username, password, "failed")
            attempts += 1
            
            # Very short delay for rapid attack
            time.sleep(0.1)
        
        return attempts
    
    def _simulate_slow_brute_force(self, ip_address: str, duration_seconds: int) -> int:
        """Simulate slow brute-force attack (few attempts per minute)."""
        start_time = time.time()
        attempts = 0
        
        while time.time() - start_time < duration_seconds:
            username = random.choice(self.common_usernames)
            password = random.choice(self.common_passwords)
            
            self.attack_logger.log_attack(ip_address, username, password, "failed")
            attempts += 1
            
            # Longer delay for slow attack
            time.sleep(2)
        
        return attempts
    
    def _simulate_dictionary_attack(self, ip_address: str, duration_seconds: int) -> int:
        """Simulate dictionary-based brute-force attack."""
        start_time = time.time()
        attempts = 0
        password_index = 0
        
        while time.time() - start_time < duration_seconds and password_index < len(self.common_passwords):
            username = random.choice(self.common_usernames)
            password = self.common_passwords[password_index]
            
            self.attack_logger.log_attack(ip_address, username, password, "failed")
            attempts += 1
            password_index += 1
            
            time.sleep(0.5)
        
        return attempts
    
    def _simulate_sequential_attack(self, ip_address: str, duration_seconds: int) -> int:
        """Simulate sequential password attack."""
        start_time = time.time()
        attempts = 0
        
        base_passwords = ['password', 'admin', 'root', 'user']
        
        while time.time() - start_time < duration_seconds:
            for base in base_passwords:
                if time.time() - start_time >= duration_seconds:
                    break
                
                username = random.choice(self.common_usernames)
                
                # Try sequential variations
                for i in range(1, 10):
                    if time.time() - start_time >= duration_seconds:
                        break
                    
                    password = f"{base}{i}"
                    self.attack_logger.log_attack(ip_address, username, password, "failed")
                    attempts += 1
                    time.sleep(0.3)
        
        return attempts
    
    def simulate_multiple_attackers(self, num_attackers: int = 3, 
                                  attack_duration: int = 30) -> Dict[str, int]:
        """Simulate multiple attackers with different patterns."""
        attacker_ips = [f"192.168.1.{100+i}" for i in range(num_attackers)]
        attack_types = ["rapid", "slow", "dictionary", "sequential"]
        results = {}
        
        for i, ip in enumerate(attacker_ips):
            attack_type = attack_types[i % len(attack_types)]
            attempts = self.simulate_brute_force_attack(ip, attack_type, attack_duration)
            results[ip] = attempts
            
            print(f"Attacker {ip} ({attack_type}): {attempts} attempts")
        
        return results


def demonstrate_brute_force_detection():
    """Demonstrate the brute-force detection capabilities."""
    print("🔍 BRUTE-FORCE ATTACK DETECTION DEMONSTRATION")
    print("=" * 60)
    
    # Initialize components
    attack_logger = AttackLogger()
    detector = BruteForceDetector(attack_logger)
    simulator = BruteForceSimulator(attack_logger)
    
    print("1. Simulating various brute-force attack patterns...")
    
    # Simulate different types of attacks
    print("\n🚀 Simulating rapid brute-force attack...")
    rapid_attempts = simulator.simulate_brute_force_attack("192.168.1.100", "rapid", 5)
    print(f"   Rapid attack: {rapid_attempts} attempts in 5 seconds")
    
    print("\n📚 Simulating dictionary attack...")
    dict_attempts = simulator.simulate_brute_force_attack("192.168.1.101", "dictionary", 5)
    print(f"   Dictionary attack: {dict_attempts} attempts in 5 seconds")
    
    print("\n🔢 Simulating sequential attack...")
    seq_attempts = simulator.simulate_brute_force_attack("192.168.1.102", "sequential", 5)
    print(f"   Sequential attack: {seq_attempts} attempts in 5 seconds")
    
    print("\n2. Running brute-force detection analysis...")
    
    # Detect brute-force attacks
    brute_force_results = detector.scan_all_ips()
    
    print(f"\n🎯 DETECTED {len(brute_force_results)} BRUTE-FORCE ATTACKERS:")
    print("-" * 60)
    
    for i, result in enumerate(brute_force_results, 1):
        print(f"\n{i}. IP: {result['ip_address']}")
        print(f"   Risk Score: {result['risk_score']}/100")
        print(f"   Total Attempts: {result['total_attempts']}")
        print(f"   Detection Methods: {', '.join(result['detection_methods'])}")
        
        metrics = result.get('metrics', {})
        if metrics:
            print(f"   Unique Usernames: {metrics.get('unique_usernames', 0)}")
            print(f"   Unique Passwords: {metrics.get('unique_passwords', 0)}")
            print(f"   Attack Rate: {metrics.get('attempts_per_second', 0):.2f} attempts/sec")
    
    print("\n3. Top attackers analysis...")
    top_attackers = detector.get_top_attackers(5)
    
    print(f"\n🏆 TOP 5 ATTACKERS:")
    print("-" * 60)
    for i, attacker in enumerate(top_attackers, 1):
        status = "🚨 BRUTE-FORCE" if attacker['is_brute_force'] else "⚠️ SUSPICIOUS"
        print(f"{i}. {attacker['ip_address']} - {attacker['total_attempts']} attempts - {status}")
    
    print(f"\n✅ Detection system successfully identified {len(brute_force_results)} brute-force attackers!")
    print("🎯 The system is ready for production deployment!")


if __name__ == "__main__":
    demonstrate_brute_force_detection()
