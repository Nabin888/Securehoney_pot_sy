#!/usr/bin/env python3
"""
Comprehensive Demonstration of the Advanced Honeypot System.
Shows all features including database storage, real-time monitoring, and automated responses.
"""

import time
import threading
from datetime import datetime
import random

from database.database_manager import DatabaseManager
from advanced_monitor import get_monitor
from brute_force_detector import BruteForceDetector, BruteForceSimulator
from server.attack_logger import AttackLogger


def demonstrate_database_features():
    """Demonstrate advanced database features."""
    print("🗄️ DATABASE SYSTEM DEMONSTRATION")
    print("=" * 60)
    
    # Initialize database
    db_manager = DatabaseManager()
    print("✅ Database initialized with SQLite storage")
    
    # Log some test attacks
    print("\n📝 Logging test attacks to database...")
    
    test_attacks = [
        ("192.168.1.100", "admin", "password123", "failed", {"attack_type": "brute_force", "risk_score": 75}),
        ("10.0.0.15", "root", "toor", "failed", {"attack_type": "dictionary", "risk_score": 60}),
        ("192.168.1.100", "administrator", "admin", "failed", {"attack_type": "brute_force", "risk_score": 80}),
        ("172.16.0.5", "guest", "guest", "failed", {"attack_type": "credential_stuffing", "risk_score": 45}),
        ("203.0.113.10", "test", "test123", "success", {"attack_type": "brute_force", "risk_score": 90})
    ]
    
    for ip, username, password, status, extra_data in test_attacks:
        attack_id = db_manager.log_attack(ip, username, password, status, **extra_data)
        print(f"   Logged attack ID {attack_id}: {ip} -> {username}/{password}")
    
    # Get attack statistics
    print("\n📊 Attack Statistics:")
    stats = db_manager.get_attack_statistics("24h")
    print(f"   Total Attacks: {stats['total_attacks']}")
    print(f"   Unique IPs: {stats['unique_ips']}")
    print(f"   Brute-Force Attacks: {stats['brute_force_attacks']}")
    print(f"   Top Attacker: {stats['top_attacker']['ip']} ({stats['top_attacker']['count']} attempts)")
    
    # Get recent attacks
    print("\n🔍 Recent Attacks from Database:")
    recent_attacks = db_manager.get_attacks(limit=5)
    for attack in recent_attacks:
        print(f"   {attack['timestamp'][:19]} | {attack['ip_address']} | {attack['username']}/{attack['password']} | {attack['status']}")
    
    # Test IP blocking
    print("\n🚫 Testing IP Blocking System:")
    success = db_manager.block_ip("192.168.1.100", "Test block for demonstration", hours=1)
    print(f"   Block 192.168.1.100: {'✅ Success' if success else '❌ Failed'}")
    
    # Check if IP is blocked
    is_blocked, block_info = db_manager.is_ip_blocked("192.168.1.100")
    print(f"   Check block status: {'🚫 Blocked' if is_blocked else '✅ Not blocked'}")
    if block_info:
        print(f"   Block reason: {block_info['block_reason']}")
    
    # Log system events
    print("\n📢 System Events:")
    db_manager.log_system_event("test_event", "Demonstration event", {"test": True}, "info")
    db_manager.log_system_event("security_alert", "Test security alert", {"level": "warning"}, "warning")
    
    events = db_manager.get_system_events(limit=3)
    for event in events:
        print(f"   {event['timestamp'][:19]} | {event['event_type']} | {event['event_message']}")
    
    # Export data
    print("\n💾 Data Export:")
    json_data = db_manager.export_data("json", "attacks")
    print(f"   Exported {len(json_data)} characters of JSON data")
    
    print("\n✅ Database features demonstration completed!")


def demonstrate_advanced_monitoring():
    """Demonstrate advanced monitoring capabilities."""
    print("\n🔍 ADVANCED MONITORING DEMONSTRATION")
    print("=" * 60)
    
    # Initialize monitoring system
    db_manager = DatabaseManager()
    monitor = get_monitor(db_manager)
    attack_logger = AttackLogger()
    monitor.set_attack_logger(attack_logger)
    
    print("✅ Advanced monitoring system initialized")
    
    # Start monitoring
    print("\n🚀 Starting advanced monitoring...")
    if monitor.start_monitoring():
        print("✅ Monitoring started successfully")
        
        # Simulate some attacks
        print("\n⚡ Simulating attacks to test monitoring...")
        
        def simulate_attacks():
            time.sleep(2)
            monitor.log_attack("192.168.1.200", "admin", "password123", "failed", 
                            attack_type="brute_force", user_agent="TestBot/1.0")
            
            time.sleep(1)
            monitor.log_attack("192.168.1.200", "root", "toor", "failed",
                            attack_type="dictionary", user_agent="TestBot/1.0")
            
            time.sleep(1)
            monitor.log_attack("192.168.1.200", "administrator", "admin", "failed",
                            attack_type="brute_force", user_agent="TestBot/1.0")
        
        # Run simulation in background
        sim_thread = threading.Thread(target=simulate_attacks, daemon=True)
        sim_thread.start()
        
        # Let monitoring run for a bit
        time.sleep(5)
        
        # Get monitoring status
        print("\n📊 Monitoring Status:")
        status = monitor.get_monitoring_status()
        print(f"   Is Monitoring: {status['is_monitoring']}")
        print(f"   Total Attacks: {status['stats']['total_attacks']}")
        print(f"   Alerts Sent: {status['stats']['alerts_sent']}")
        print(f"   Attacks/Minute: {status['real_time_metrics']['attacks_last_minute']}")
        print(f"   Unique IPs/Hour: {len(status['real_time_metrics']['unique_ips_last_hour'])}")
        print(f"   Uptime: {status['uptime']}")
        
        # Get attack summary
        print("\n📈 Attack Summary:")
        summary = monitor.get_attack_summary(1)  # Last hour
        print(f"   Total Attacks (1h): {summary['total_attacks']}")
        print(f"   Unique IPs (1h): {summary['unique_ips']}")
        print(f"   Brute-Force (1h): {summary['brute_force_attacks']}")
        
        # Stop monitoring
        print("\n⏸️ Stopping monitoring...")
        if monitor.stop_monitoring():
            print("✅ Monitoring stopped successfully")
        
    else:
        print("❌ Failed to start monitoring")
    
    print("\n✅ Advanced monitoring demonstration completed!")


def demonstrate_integrated_system():
    """Demonstrate the complete integrated system."""
    print("\n🎯 INTEGRATED SYSTEM DEMONSTRATION")
    print("=" * 60)
    
    # Initialize all components
    db_manager = DatabaseManager()
    monitor = get_monitor(db_manager)
    attack_logger = AttackLogger()
    brute_detector = BruteForceDetector(attack_logger)
    brute_simulator = BruteForceSimulator(attack_logger)
    
    monitor.set_attack_logger(attack_logger)
    
    print("✅ Integrated system initialized")
    print("   - Database Manager: ✅")
    print("   - Advanced Monitor: ✅")
    print("   - Attack Logger: ✅")
    print("   - Brute-Force Detector: ✅")
    print("   - Attack Simulator: ✅")
    
    # Start comprehensive monitoring
    print("\n🚀 Starting comprehensive monitoring...")
    monitor.start_monitoring()
    
    # Simulate realistic attack scenarios
    print("\n🎭 Simulating realistic attack scenarios...")
    
    scenarios = [
        ("Rapid Brute-Force", "192.168.1.150", "rapid", 8),
        ("Dictionary Attack", "10.0.0.20", "dictionary", 8),
        ("Sequential Attack", "172.16.0.10", "sequential", 8),
        ("Multi-User Targeting", "203.0.113.50", "rapid", 8)
    ]
    
    def run_scenario(name, ip, attack_type, duration):
        print(f"\n   🎬 Running: {name}")
        attempts = brute_simulator.simulate_brute_force_attack(ip, attack_type, duration)
        print(f"      {attempts} attempts from {ip}")
        
        # Log to monitoring system
        for _ in range(min(3, attempts)):  # Log some attacks to monitor
            username = random.choice(['admin', 'root', 'user', 'guest'])
            password = random.choice(['password', '123456', 'admin', 'root'])
            monitor.log_attack(ip, username, password, "failed", 
                            attack_type=attack_type, risk_score=random.randint(40, 80))
    
    # Run scenarios in parallel
    threads = []
    for name, ip, attack_type, duration in scenarios:
        thread = threading.Thread(target=run_scenario, args=(name, ip, attack_type, duration))
        threads.append(thread)
        thread.start()
        time.sleep(1)  # Stagger starts
    
    # Wait for all scenarios to complete
    for thread in threads:
        thread.join()
    
    # Let monitoring process the attacks
    print("\n⏳ Processing attacks and analyzing patterns...")
    time.sleep(3)
    
    # Run brute-force detection
    print("\n🔍 Running brute-force detection analysis...")
    brute_force_results = brute_detector.scan_all_ips()
    
    if brute_force_results:
        print(f"   🚨 Detected {len(brute_force_results)} brute-force attackers!")
        for result in brute_force_results:
            print(f"      - {result['ip_address']}: Risk {result['risk_score']}/100")
            print(f"        Methods: {', '.join(result['detection_methods'])}")
            print(f"        Attempts: {result['total_attempts']}")
    else:
        print("   ✅ No brute-force attacks detected")
    
    # Get final system status
    print("\n📊 Final System Status:")
    status = monitor.get_monitoring_status()
    print(f"   Total Attacks Processed: {status['stats']['total_attacks']}")
    print(f"   IPs Auto-Blocked: {status['stats']['blocked_ips']}")
    print(f"   Alerts Generated: {status['stats']['alerts_sent']}")
    print(f"   Current Attack Rate: {status['real_time_metrics']['attacks_last_minute']}/min")
    
    # Get database statistics
    print("\n🗄️ Database Statistics:")
    db_stats = db_manager.get_attack_statistics("1h")
    print(f"   Attacks in Database: {db_stats['total_attacks']}")
    print(f"   Unique Attackers: {db_stats['unique_ips']}")
    print(f"   Brute-Force Attacks: {db_stats['brute_force_attacks']}")
    print(f"   Top Attacker: {db_stats['top_attacker']['ip']}")
    
    # Get active sessions
    active_sessions = db_manager.get_active_sessions()
    print(f"   Active Sessions: {len(active_sessions)}")
    
    # Stop monitoring
    print("\n⏸️ Stopping integrated system...")
    monitor.stop_monitoring()
    
    print("\n✅ Integrated system demonstration completed!")
    print("🎯 The system is ready for production deployment!")


def main():
    """Run the complete demonstration."""
    print("🔒 ADVANCED HONEYPOT SYSTEM - COMPREHENSIVE DEMO")
    print("=" * 80)
    print("This demonstration showcases all advanced features:")
    print("   ✅ SQLite Database Storage")
    print("   ✅ Real-time Monitoring")
    print("   ✅ Automated Brute-Force Detection")
    print("   ✅ IP Blocking and Auto-Response")
    print("   ✅ System Event Logging")
    print("   ✅ Data Export and Analytics")
    print("   ✅ Multi-threaded Attack Simulation")
    print("=" * 80)
    
    try:
        # Run all demonstrations
        demonstrate_database_features()
        demonstrate_advanced_monitoring()
        demonstrate_integrated_system()
        
        print("\n" + "=" * 80)
        print("🎉 ALL DEMONSTRATIONS COMPLETED SUCCESSFULLY!")
        print("🚀 The Advanced Honeypot System is fully operational!")
        print("\nTo start the GUI, run: python advanced_gui.py")
        print("To run the basic system, run: python main.py")
        print("=" * 80)
        
    except Exception as e:
        print(f"\n❌ Error during demonstration: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
