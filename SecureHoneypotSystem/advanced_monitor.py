#!/usr/bin/env python3
"""
Advanced Honeypot Monitoring System.
Provides real-time monitoring, alerting, and automated response capabilities.
"""

import time
import threading
import queue
import json
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Callable
import smtplib
from email.mime.text import MimeText
from email.mime.multipart import MimeMultipart

from database.database_manager import DatabaseManager
from brute_force_detector import BruteForceDetector
from server.attack_logger import AttackLogger


class AlertManager:
    """Manages alert notifications and responses."""
    
    def __init__(self, config: Dict = None):
        """
        Initialize alert manager.
        
        Args:
            config: Alert configuration
        """
        self.config = config or {
            'email': {
                'enabled': False,
                'smtp_server': 'smtp.gmail.com',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'recipients': []
            },
            'webhook': {
                'enabled': False,
                'url': '',
                'headers': {}
            },
            'thresholds': {
                'brute_force_risk': 50,
                'attack_rate_per_minute': 20,
                'unique_ips_per_hour': 10
            }
        }
        self.alert_queue = queue.Queue()
        self.alert_handlers = []
    
    def add_alert_handler(self, handler: Callable):
        """Add custom alert handler."""
        self.alert_handlers.append(handler)
    
    def send_alert(self, alert_type: str, message: str, data: Dict = None, severity: str = "warning"):
        """
        Send an alert.
        
        Args:
            alert_type: Type of alert
            message: Alert message
            data: Additional alert data
            severity: Alert severity
        """
        alert = {
            'type': alert_type,
            'message': message,
            'data': data or {},
            'severity': severity,
            'timestamp': datetime.now().isoformat()
        }
        
        self.alert_queue.put(alert)
        
        # Process alert
        self._process_alert(alert)
    
    def _process_alert(self, alert: Dict):
        """Process an alert through all handlers."""
        # Email notification
        if self.config['email']['enabled']:
            self._send_email_alert(alert)
        
        # Webhook notification
        if self.config['webhook']['enabled']:
            self._send_webhook_alert(alert)
        
        # Custom handlers
        for handler in self.alert_handlers:
            try:
                handler(alert)
            except Exception as e:
                print(f"Error in alert handler: {e}")
    
    def _send_email_alert(self, alert: Dict):
        """Send email alert."""
        try:
            email_config = self.config['email']
            
            msg = MimeMultipart()
            msg['From'] = email_config['username']
            msg['To'] = ', '.join(email_config['recipients'])
            msg['Subject'] = f"Honeypot Alert: {alert['type'].upper()}"
            
            body = f"""
            Honeypot Security Alert
            
            Type: {alert['type']}
            Severity: {alert['severity']}
            Time: {alert['timestamp']}
            Message: {alert['message']}
            
            Additional Data:
            {json.dumps(alert['data'], indent=2)}
            """
            
            msg.attach(MimeText(body, 'plain'))
            
            server = smtplib.SMTP(email_config['smtp_server'], email_config['smtp_port'])
            server.starttls()
            server.login(email_config['username'], email_config['password'])
            server.send_message(msg)
            server.quit()
            
        except Exception as e:
            print(f"Failed to send email alert: {e}")
    
    def _send_webhook_alert(self, alert: Dict):
        """Send webhook alert."""
        try:
            webhook_config = self.config['webhook']
            
            response = requests.post(
                webhook_config['url'],
                json=alert,
                headers=webhook_config['headers'],
                timeout=10
            )
            response.raise_for_status()
            
        except Exception as e:
            print(f"Failed to send webhook alert: {e}")


class AdvancedMonitor:
    """Advanced honeypot monitoring system with real-time capabilities."""
    
    def __init__(self, db_manager: DatabaseManager):
        """
        Initialize advanced monitor.
        
        Args:
            db_manager: Database manager instance
        """
        self.db_manager = db_manager
        self.alert_manager = AlertManager()
        self.brute_detector = BruteForceDetector(None)  # Will be set later
        self.is_monitoring = False
        self.monitor_thread = None
        self.alert_thread = None
        
        # Monitoring statistics
        self.stats = {
            'total_attacks': 0,
            'blocked_ips': 0,
            'alerts_sent': 0,
            'start_time': None,
            'last_attack_time': None
        }
        
        # Monitoring thresholds
        self.thresholds = {
            'max_attacks_per_minute': 50,
            'max_unique_ips_per_hour': 20,
            'brute_force_risk_threshold': 60,
            'auto_block_threshold': 80
        }
        
        # Real-time metrics
        self.real_time_metrics = {
            'attacks_last_minute': 0,
            'attacks_last_hour': 0,
            'unique_ips_last_hour': set(),
            'active_sessions': []
        }
        
        # Setup default alert handlers
        self._setup_alert_handlers()
    
    def _setup_alert_handlers(self):
        """Setup default alert handlers."""
        def console_alert_handler(alert):
            timestamp = datetime.now().strftime('%H:%M:%S')
            severity_emoji = {
                'info': 'ℹ️',
                'warning': '⚠️',
                'error': '❌',
                'critical': '🚨'
            }
            emoji = severity_emoji.get(alert['severity'], '📢')
            print(f"{emoji} [{timestamp}] {alert['type'].upper()}: {alert['message']}")
        
        self.alert_manager.add_alert_handler(console_alert_handler)
    
    def set_attack_logger(self, attack_logger: AttackLogger):
        """Set attack logger for brute-force detection."""
        self.brute_detector = BruteForceDetector(attack_logger)
    
    def start_monitoring(self):
        """Start the monitoring system."""
        if self.is_monitoring:
            return False
        
        self.is_monitoring = True
        self.stats['start_time'] = datetime.now()
        
        # Start monitoring thread
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        
        # Start alert processing thread
        self.alert_thread = threading.Thread(target=self._alert_processing_loop, daemon=True)
        self.alert_thread.start()
        
        self.alert_manager.send_alert(
            'monitoring_started',
            'Honeypot monitoring system started',
            {'start_time': self.stats['start_time'].isoformat()},
            'info'
        )
        
        self.db_manager.log_system_event(
            'monitoring_started',
            'Advanced monitoring system activated',
            {'start_time': self.stats['start_time'].isoformat()},
            'info'
        )
        
        return True
    
    def stop_monitoring(self):
        """Stop the monitoring system."""
        if not self.is_monitoring:
            return False
        
        self.is_monitoring = False
        
        # Wait for threads to finish
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        if self.alert_thread:
            self.alert_thread.join(timeout=5)
        
        self.alert_manager.send_alert(
            'monitoring_stopped',
            'Honeypot monitoring system stopped',
            {
                'duration': str(datetime.now() - self.stats['start_time']),
                'total_attacks': self.stats['total_attacks']
            },
            'info'
        )
        
        self.db_manager.log_system_event(
            'monitoring_stopped',
            'Advanced monitoring system deactivated',
            {'duration': str(datetime.now() - self.stats['start_time'])},
            'info'
        )
        
        return True
    
    def _monitoring_loop(self):
        """Main monitoring loop."""
        while self.is_monitoring:
            try:
                # Update real-time metrics
                self._update_real_time_metrics()
                
                # Check thresholds
                self._check_thresholds()
                
                # Analyze attack patterns
                self._analyze_attack_patterns()
                
                # Update active sessions
                self._update_active_sessions()
                
                # Sleep for monitoring interval
                time.sleep(10)  # Check every 10 seconds
                
            except Exception as e:
                print(f"Error in monitoring loop: {e}")
                time.sleep(5)
    
    def _alert_processing_loop(self):
        """Process alerts from queue."""
        while self.is_monitoring:
            try:
                # Get alert from queue with timeout
                try:
                    alert = self.alert_manager.alert_queue.get(timeout=1)
                    self.stats['alerts_sent'] += 1
                except queue.Empty:
                    continue
                
                # Process alert
                self.alert_manager._process_alert(alert)
                
            except Exception as e:
                print(f"Error in alert processing: {e}")
    
    def _update_real_time_metrics(self):
        """Update real-time attack metrics."""
        now = datetime.now()
        one_minute_ago = now - timedelta(minutes=1)
        one_hour_ago = now - timedelta(hours=1)
        
        # Get recent attacks
        recent_attacks = self.db_manager.get_attacks(limit=1000, time_filter=1)
        
        # Count attacks in last minute
        attacks_last_minute = [
            attack for attack in recent_attacks
            if datetime.fromisoformat(attack['timestamp']) >= one_minute_ago
        ]
        self.real_time_metrics['attacks_last_minute'] = len(attacks_last_minute)
        
        # Count attacks and unique IPs in last hour
        attacks_last_hour = [
            attack for attack in recent_attacks
            if datetime.fromisoformat(attack['timestamp']) >= one_hour_ago
        ]
        self.real_time_metrics['attacks_last_hour'] = len(attacks_last_hour)
        self.real_time_metrics['unique_ips_last_hour'] = {
            attack['ip_address'] for attack in attacks_last_hour
        }
    
    def _check_thresholds(self):
        """Check monitoring thresholds and trigger alerts."""
        metrics = self.real_time_metrics
        
        # Check attack rate threshold
        if metrics['attacks_last_minute'] > self.thresholds['max_attacks_per_minute']:
            self.alert_manager.send_alert(
                'high_attack_rate',
                f"High attack rate detected: {metrics['attacks_last_minute']} attacks/minute",
                {
                    'attacks_per_minute': metrics['attacks_last_minute'],
                    'threshold': self.thresholds['max_attacks_per_minute']
                },
                'warning'
            )
        
        # Check unique IPs threshold
        if len(metrics['unique_ips_last_hour']) > self.thresholds['max_unique_ips_per_hour']:
            self.alert_manager.send_alert(
                'high_unique_ips',
                f"High number of unique attackers: {len(metrics['unique_ips_last_hour'])} IPs/hour",
                {
                    'unique_ips': len(metrics['unique_ips_last_hour']),
                    'threshold': self.thresholds['max_unique_ips_per_hour']
                },
                'warning'
            )
    
    def _analyze_attack_patterns(self):
        """Analyze attack patterns for advanced threats."""
        try:
            # Get brute-force detection results
            brute_force_results = self.brute_detector.scan_all_ips()
            
            for result in brute_force_results:
                if result['risk_score'] >= self.thresholds['auto_block_threshold']:
                    # Auto-block high-risk attackers
                    self._auto_block_attacker(result)
                elif result['risk_score'] >= self.thresholds['brute_force_risk_threshold']:
                    # Send alert for high-risk attacks
                    self.alert_manager.send_alert(
                        'brute_force_detected',
                        f"Brute-force attack detected from {result['ip_address']}",
                        {
                            'ip_address': result['ip_address'],
                            'risk_score': result['risk_score'],
                            'detection_methods': result['detection_methods'],
                            'total_attempts': result['total_attempts']
                        },
                        'warning'
                    )
        
        except Exception as e:
            print(f"Error analyzing attack patterns: {e}")
    
    def _auto_block_attacker(self, attack_result: Dict):
        """Automatically block high-risk attackers."""
        ip_address = attack_result['ip_address']
        
        # Check if already blocked
        is_blocked, block_info = self.db_manager.is_ip_blocked(ip_address)
        if is_blocked:
            return
        
        # Block the IP
        success = self.db_manager.block_ip(
            ip_address,
            reason=f"Auto-block: Brute-force attack (Risk: {attack_result['risk_score']})",
            hours=24
        )
        
        if success:
            self.stats['blocked_ips'] += 1
            self.alert_manager.send_alert(
                'ip_auto_blocked',
                f"IP {ip_address} automatically blocked due to high-risk activity",
                {
                    'ip_address': ip_address,
                    'risk_score': attack_result['risk_score'],
                    'detection_methods': attack_result['detection_methods'],
                    'block_duration': '24 hours'
                },
                'critical'
            )
    
    def _update_active_sessions(self):
        """Update active attack sessions."""
        self.real_time_metrics['active_sessions'] = self.db_manager.get_active_sessions()
    
    def log_attack(self, ip_address: str, username: str, password: str, 
                  status: str = "failed", **kwargs):
        """
        Log an attack with advanced monitoring.
        
        Args:
            ip_address: Attacker IP
            username: Username attempted
            password: Password attempted
            status: Attack status
            **kwargs: Additional attack data
        """
        # Check if IP is blocked
        is_blocked, block_info = self.db_manager.is_ip_blocked(ip_address)
        if is_blocked:
            self.alert_manager.send_alert(
                'blocked_ip_attempt',
                f"Blocked IP {ip_address} attempted attack",
                {
                    'ip_address': ip_address,
                    'block_reason': block_info.get('block_reason'),
                    'block_time': block_info.get('block_time')
                },
                'warning'
            )
            return
        
        # Perform brute-force detection
        brute_force_result = self.brute_detector.detect_brute_force_by_ip(ip_address)
        
        # Prepare attack data
        attack_data = {
            'attack_type': kwargs.get('attack_type', 'unknown'),
            'user_agent': kwargs.get('user_agent'),
            'risk_score': brute_force_result['risk_score'],
            'is_brute_force': brute_force_result['is_brute_force'],
            'detection_methods': brute_force_result['detection_methods'],
            'session_id': kwargs.get('session_id'),
            'country': kwargs.get('country'),
            'city': kwargs.get('city')
        }
        
        # Log to database
        attack_id = self.db_manager.log_attack(
            ip_address, username, password, status, **attack_data
        )
        
        # Update statistics
        self.stats['total_attacks'] += 1
        self.stats['last_attack_time'] = datetime.now()
        
        # Check for immediate threats
        if brute_force_result['risk_score'] >= 90:
            self.alert_manager.send_alert(
                'critical_threat',
                f"Critical threat detected from {ip_address}",
                {
                    'ip_address': ip_address,
                    'risk_score': brute_force_result['risk_score'],
                    'detection_methods': brute_force_result['detection_methods']
                },
                'critical'
            )
        
        return attack_id
    
    def get_monitoring_status(self) -> Dict:
        """Get current monitoring status."""
        return {
            'is_monitoring': self.is_monitoring,
            'stats': self.stats,
            'real_time_metrics': {
                'attacks_last_minute': self.real_time_metrics['attacks_last_minute'],
                'attacks_last_hour': self.real_time_metrics['attacks_last_hour'],
                'unique_ips_last_hour': len(self.real_time_metrics['unique_ips_last_hour']),
                'active_sessions': len(self.real_time_metrics['active_sessions'])
            },
            'uptime': str(datetime.now() - self.stats['start_time']) if self.stats['start_time'] else 'Not started'
        }
    
    def get_attack_summary(self, hours: int = 24) -> Dict:
        """Get attack summary for specified time period."""
        return self.db_manager.get_attack_statistics(f"{hours}h")
    
    def export_monitoring_data(self, format: str = "json") -> str:
        """Export monitoring data."""
        return self.db_manager.export_data(format, "attacks")


# Global monitor instance
monitor_instance = None


def get_monitor(db_manager: DatabaseManager) -> AdvancedMonitor:
    """Get or create global monitor instance."""
    global monitor_instance
    if monitor_instance is None:
        monitor_instance = AdvancedMonitor(db_manager)
    return monitor_instance
