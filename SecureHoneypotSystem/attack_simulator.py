#!/usr/bin/env python3
"""
Simple Attack Simulator for Honeypot System
"""

import random
import threading
import time
from datetime import datetime
import sys
import os

# Add project directories to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'server'))
sys.path.append(os.path.join(os.path.dirname(__file__), 'shared'))

from attack_logger import AttackLogger


class AttackSimulator:
    """Simple attack simulator for testing honeypot system."""
    
    def __init__(self, attack_logger: AttackLogger):
        """Initialize attack simulator."""
        self.attack_logger = attack_logger
    
    def simulate_brute_force_attack(self, ip_address: str, attack_type: str = "rapid", attempts: int = 10) -> int:
        """
        Simulate a brute force attack.
        
        Args:
            ip_address: Source IP address
            attack_type: Type of attack (rapid, dictionary, sequential, multi_attacker)
            attempts: Number of attack attempts
            
        Returns:
            Number of successful attack attempts
        """
        successful_attempts = 0
        
        # Username and password dictionaries
        usernames = ["admin", "root", "user", "test", "guest", "administrator", "operator"]
        passwords = ["password", "123456", "admin", "root", "test", "guest", "password123", "qwerty"]
        
        for i in range(attempts):
            if attack_type == "rapid":
                # Rapid fire attacks
                username = random.choice(usernames)
                password = random.choice(passwords)
                time.sleep(0.1)
                
            elif attack_type == "dictionary":
                # Dictionary-based attacks
                username = usernames[i % len(usernames)]
                password = passwords[i % len(passwords)]
                time.sleep(0.5)
                
            elif attack_type == "sequential":
                # Sequential password attempts
                username = usernames[i % len(usernames)]
                password = f"pass{i:03d}"
                time.sleep(0.3)
                
            elif attack_type == "multi_attacker":
                # Multi-user attack simulation
                username = f"user{i % 5}"
                password = f"pass{i % 5}"
                time.sleep(0.2)
                
            else:
                username = random.choice(usernames)
                password = random.choice(passwords)
                time.sleep(0.2)
            
            # Log the attack attempt
            status = "failed" if i < attempts - 1 else "success"
            self.attack_logger.log_attack(ip_address, username, password, status)
            
            if status == "success":
                successful_attempts += 1
        
        return successful_attempts
    
    def simulate_multiple_attackers(self, num_attackers: int = 5, attempts_per_attacker: int = 10):
        """Simulate attacks from multiple IP addresses."""
        threads = []
        
        for i in range(num_attackers):
            ip = f"192.168.1.{random.randint(100, 200)}"
            attack_type = random.choice(["rapid", "dictionary", "sequential"])
            
            thread = threading.Thread(
                target=self.simulate_brute_force_attack,
                args=(ip, attack_type, attempts_per_attacker)
            )
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        return num_attackers * attempts_per_attacker
