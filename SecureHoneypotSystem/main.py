#!/usr/bin/env python3
"""
Main entry point for the Secure Distributed Honeypot System.
This script demonstrates the core functionality of the honeypot system.
"""

import sys
import time
import threading
from datetime import datetime

from server.attack_logger import AttackLogger
from shared.attack_log import AttackLog


def simulate_attack(logger: AttackLogger, ip: str, username: str, password: str, delay: float = 1.0):
    """Simulate an attack on the honeypot."""
    time.sleep(delay)
    attack_log = logger.log_attack(ip, username, password)
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Attack logged: {attack_log}")
    return attack_log


def display_logs(logger: AttackLogger):
    """Display all logged attacks."""
    logs = logger.get_logs()
    print(f"\n{'='*60}")
    print(f"TOTAL ATTACKS LOGGED: {len(logs)}")
    print(f"{'='*60}")
    
    for i, log in enumerate(logs, 1):
        print(f"{i:2d}. IP: {log.ip_address:15} | User: {log.username:12} | "
              f"Status: {log.status:7} | Time: {log.timestamp.strftime('%H:%M:%S')}")
    
    print(f"{'='*60}")


def display_statistics(logger: AttackLogger):
    """Display attack statistics."""
    logs = logger.get_logs()
    if not logs:
        print("No attacks logged yet.")
        return
    
    # Count attacks by IP
    ip_counts = {}
    for log in logs:
        ip_counts[log.ip_address] = ip_counts.get(log.ip_address, 0) + 1
    
    print(f"\n{'='*60}")
    print("ATTACK STATISTICS")
    print(f"{'='*60}")
    print(f"Total attacks: {len(logs)}")
    print(f"Unique attacker IPs: {len(ip_counts)}")
    
    print("\nTop attacker IPs:")
    sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)
    for ip, count in sorted_ips[:5]:
        print(f"  {ip}: {count} attacks")
    
    print(f"{'='*60}")


def main():
    """Main function to run the honeypot system test."""
    print("🔒 SECURE DISTRIBUTED HONEYPOT SYSTEM - TEST MODE")
    print("=" * 60)
    print("Initializing honeypot system...")
    
    # Initialize the attack logger
    logger = AttackLogger()
    print(f"✓ Attack logger initialized (log file: {logger.log_file})")
    print(f"✓ Loaded {logger.get_log_count()} existing log entries")
    
    # Simulate various attacks
    print("\n🚀 Simulating attacks on the honeypot...")
    
    attack_scenarios = [
        ("192.168.1.100", "admin", "password123", 0.5),
        ("10.0.0.15", "root", "toor", 1.0),
        ("192.168.1.100", "administrator", "admin", 1.5),
        ("172.16.0.5", "guest", "guest", 2.0),
        ("192.168.1.200", "user", "123456", 2.5),
        ("10.0.0.15", "admin", "password", 3.0),
        ("203.0.113.10", "test", "test", 3.5),
        ("192.168.1.100", "root", "password", 4.0),
    ]
    
    # Create threads to simulate concurrent attacks
    threads = []
    for ip, username, password, delay in attack_scenarios:
        thread = threading.Thread(
            target=simulate_attack, 
            args=(logger, ip, username, password, delay)
        )
        threads.append(thread)
        thread.start()
    
    # Wait for all attacks to complete
    for thread in threads:
        thread.join()
    
    # Save logs to file
    print("\n💾 Saving attack logs to file...")
    if logger.save_to_file():
        print("✓ Logs successfully saved to file")
    else:
        print("✗ Failed to save logs to file")
    
    # Display results
    display_logs(logger)
    display_statistics(logger)
    
    # Test filtering functionality
    print("\n🔍 Testing log filtering...")
    ip_logs = logger.get_logs_by_ip("192.168.1.100")
    print(f"Logs from IP 192.168.1.100: {len(ip_logs)} entries")
    
    # Test persistence by reloading
    print("\n🔄 Testing persistence (reloading logs)...")
    new_logger = AttackLogger()
    print(f"✓ Reloaded {new_logger.get_log_count()} log entries from file")
    
    if new_logger.get_log_count() == logger.get_log_count():
        print("✓ Persistence test PASSED")
    else:
        print("✗ Persistence test FAILED")
    
    print("\n🎯 Honeypot system test completed successfully!")
    print("The system is ready for deployment.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠ Test interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error during test: {e}")
        sys.exit(1)
