#!/usr/bin/env python3
"""
Advanced Database Manager for Honeypot System.
Provides SQLite database storage for persistent data management.
"""

import sqlite3
import json
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
import os
from pathlib import Path


class DatabaseManager:
    """
    Advanced database manager for honeypot data storage and analysis.
    
    Provides SQLite-based storage with enhanced querying capabilities
    for attack logs, system events, and analytics data.
    """
    
    def __init__(self, db_path: str = "database/honeypot.db"):
        """
        Initialize database manager.
        
        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self._ensure_database_directory()
        self._initialize_database()
    
    def _ensure_database_directory(self):
        """Ensure database directory exists."""
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
    
    def _initialize_database(self):
        """Initialize database tables."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Attacks table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attacks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    status TEXT DEFAULT 'failed',
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    user_agent TEXT,
                    attack_type TEXT,
                    risk_score INTEGER DEFAULT 0,
                    session_id TEXT,
                    country TEXT,
                    city TEXT,
                    is_brute_force BOOLEAN DEFAULT 0,
                    detection_methods TEXT
                )
            ''')
            
            # Attack sessions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attack_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT UNIQUE NOT NULL,
                    ip_address TEXT NOT NULL,
                    start_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                    end_time DATETIME,
                    total_attempts INTEGER DEFAULT 0,
                    successful_attempts INTEGER DEFAULT 0,
                    unique_usernames INTEGER DEFAULT 0,
                    unique_passwords INTEGER DEFAULT 0,
                    max_risk_score INTEGER DEFAULT 0,
                    attack_patterns TEXT,
                    is_active BOOLEAN DEFAULT 1
                )
            ''')
            
            # Blocked IPs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    block_reason TEXT,
                    block_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                    unblock_time DATETIME,
                    is_permanent BOOLEAN DEFAULT 0,
                    attack_count INTEGER DEFAULT 0,
                    max_risk_score INTEGER DEFAULT 0
                )
            ''')
            
            # System events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS system_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    event_message TEXT,
                    event_data TEXT,
                    severity TEXT DEFAULT 'info',
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Analytics table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analytics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date DATE NOT NULL,
                    total_attacks INTEGER DEFAULT 0,
                    unique_ips INTEGER DEFAULT 0,
                    brute_force_attempts INTEGER DEFAULT 0,
                    blocked_ips INTEGER DEFAULT 0,
                    top_attacker_ip TEXT,
                    top_attack_type TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indexes for better performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_ip ON attacks(ip_address)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_ip ON attack_sessions(ip_address)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_timestamp ON system_events(timestamp)')
            
            conn.commit()
    
    def log_attack(self, ip_address: str, username: str, password: str, 
                  status: str = "failed", **kwargs) -> int:
        """
        Log an attack attempt to the database.
        
        Args:
            ip_address: Attacker IP address
            username: Username attempted
            password: Password attempted
            status: Attack status
            **kwargs: Additional attack data
            
        Returns:
            Attack record ID
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO attacks (ip_address, username, password, status, 
                                   user_agent, attack_type, risk_score, session_id,
                                   country, city, is_brute_force, detection_methods)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                ip_address, username, password, status,
                kwargs.get('user_agent'),
                kwargs.get('attack_type'),
                kwargs.get('risk_score', 0),
                kwargs.get('session_id'),
                kwargs.get('country'),
                kwargs.get('city'),
                kwargs.get('is_brute_force', False),
                json.dumps(kwargs.get('detection_methods', []))
            ))
            
            attack_id = cursor.lastrowid
            
            # Update or create attack session
            self._update_attack_session(ip_address, attack_id)
            
            conn.commit()
            return attack_id
    
    def _update_attack_session(self, ip_address: str, attack_id: int):
        """Update or create attack session for IP."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Check if active session exists
            cursor.execute('''
                SELECT session_id, total_attempts FROM attack_sessions 
                WHERE ip_address = ? AND is_active = 1
                ORDER BY start_time DESC LIMIT 1
            ''', (ip_address,))
            
            session = cursor.fetchone()
            
            if session:
                session_id, total_attempts = session
                # Update existing session
                cursor.execute('''
                    UPDATE attack_sessions 
                    SET total_attempts = total_attempts + 1,
                        end_time = CURRENT_TIMESTAMP
                    WHERE session_id = ?
                ''', (session_id,))
            else:
                # Create new session
                session_id = f"{ip_address}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                cursor.execute('''
                    INSERT INTO attack_sessions (session_id, ip_address, total_attempts)
                    VALUES (?, ?, 1)
                ''', (session_id, ip_address))
    
    def get_attacks(self, limit: int = 100, offset: int = 0, 
                   ip_filter: str = None, time_filter: int = None) -> List[Dict]:
        """
        Get attacks from database with filtering options.
        
        Args:
            limit: Maximum number of records
            offset: Offset for pagination
            ip_filter: Filter by IP address
            time_filter: Filter by time in hours (last N hours)
            
        Returns:
            List of attack dictionaries
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = '''
                SELECT * FROM attacks WHERE 1=1
            '''
            params = []
            
            if ip_filter:
                query += ' AND ip_address = ?'
                params.append(ip_filter)
            
            if time_filter:
                time_threshold = datetime.now() - timedelta(hours=time_filter)
                query += ' AND timestamp >= ?'
                params.append(time_threshold.strftime('%Y-%m-%d %H:%M:%S'))
            
            query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            return [dict(row) for row in rows]
    
    def get_attack_statistics(self, time_period: str = "24h") -> Dict:
        """
        Get comprehensive attack statistics.
        
        Args:
            time_period: Time period (1h, 24h, 7d, 30d)
            
        Returns:
            Dictionary with statistics
        """
        time_mapping = {
            "1h": 1, "24h": 24, "7d": 168, "30d": 720
        }
        hours = time_mapping.get(time_period, 24)
        
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            time_threshold = datetime.now() - timedelta(hours=hours)
            
            # Total attacks
            cursor.execute('''
                SELECT COUNT(*) FROM attacks WHERE timestamp >= ?
            ''', (time_threshold.strftime('%Y-%m-%d %H:%M:%S'),))
            total_attacks = cursor.fetchone()[0]
            
            # Unique IPs
            cursor.execute('''
                SELECT COUNT(DISTINCT ip_address) FROM attacks WHERE timestamp >= ?
            ''', (time_threshold.strftime('%Y-%m-%d %H:%M:%S'),))
            unique_ips = cursor.fetchone()[0]
            
            # Brute-force attacks
            cursor.execute('''
                SELECT COUNT(*) FROM attacks WHERE timestamp >= ? AND is_brute_force = 1
            ''', (time_threshold.strftime('%Y-%m-%d %H:%M:%S'),))
            brute_force_attacks = cursor.fetchone()[0]
            
            # Top attacker
            cursor.execute('''
                SELECT ip_address, COUNT(*) as count FROM attacks 
                WHERE timestamp >= ? GROUP BY ip_address 
                ORDER BY count DESC LIMIT 1
            ''', (time_threshold.strftime('%Y-%m-%d %H:%M:%S'),))
            top_attacker = cursor.fetchone()
            
            # Attack patterns
            cursor.execute('''
                SELECT username, COUNT(*) as count FROM attacks 
                WHERE timestamp >= ? GROUP BY username 
                ORDER BY count DESC LIMIT 5
            ''', (time_threshold.strftime('%Y-%m-%d %H:%M:%S'),))
            top_usernames = cursor.fetchall()
            
            return {
                'total_attacks': total_attacks,
                'unique_ips': unique_ips,
                'brute_force_attacks': brute_force_attacks,
                'top_attacker': {
                    'ip': top_attacker[0] if top_attacker else 'N/A',
                    'count': top_attacker[1] if top_attacker else 0
                },
                'top_usernames': [{'username': row[0], 'count': row[1]} for row in top_usernames],
                'time_period': time_period
            }
    
    def get_active_sessions(self) -> List[Dict]:
        """Get currently active attack sessions."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM attack_sessions WHERE is_active = 1
                ORDER BY start_time DESC
            ''')
            rows = cursor.fetchall()
            
            return [dict(row) for row in rows]
    
    def block_ip(self, ip_address: str, reason: str = "Brute-force attack", 
                 is_permanent: bool = False, hours: int = 24) -> bool:
        """
        Block an IP address.
        
        Args:
            ip_address: IP to block
            reason: Reason for blocking
            is_permanent: Whether block is permanent
            hours: Block duration in hours
            
        Returns:
            Success status
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Get attack stats for this IP
                cursor.execute('''
                    SELECT COUNT(*), MAX(risk_score) FROM attacks WHERE ip_address = ?
                ''', (ip_address,))
                attack_count, max_risk = cursor.fetchone()
                
                # Calculate unblock time
                unblock_time = None if is_permanent else \
                    (datetime.now() + timedelta(hours=hours)).strftime('%Y-%m-%d %H:%M:%S')
                
                cursor.execute('''
                    INSERT OR REPLACE INTO blocked_ips 
                    (ip_address, block_reason, block_time, unblock_time, 
                     is_permanent, attack_count, max_risk_score)
                    VALUES (?, ?, CURRENT_TIMESTAMP, ?, ?, ?, ?)
                ''', (ip_address, reason, unblock_time, is_permanent, 
                      attack_count, max_risk))
                
                # Log system event
                self.log_system_event('ip_blocked', 
                                   f"IP {ip_address} blocked: {reason}", 
                                   {'ip': ip_address, 'reason': reason, 'permanent': is_permanent},
                                   'warning')
                
                conn.commit()
                return True
        except Exception as e:
            print(f"Error blocking IP {ip_address}: {e}")
            return False
    
    def is_ip_blocked(self, ip_address: str) -> Tuple[bool, Optional[Dict]]:
        """
        Check if an IP is blocked.
        
        Args:
            ip_address: IP address to check
            
        Returns:
            Tuple of (is_blocked, block_info_dict)
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                cursor.execute('''
                    SELECT * FROM blocked_ips WHERE ip_address = ? 
                    AND (is_permanent = 1 OR unblock_time > CURRENT_TIMESTAMP)
                ''', (ip_address,))
                
                result = cursor.fetchone()
                
                if result:
                    columns = ['id', 'ip_address', 'block_reason', 'block_time', 
                              'unblock_time', 'is_permanent', 'attack_count', 'max_risk_score']
                    block_info = dict(zip(columns, result))
                    return True, block_info
                
                return False, None
                
        except Exception as e:
            print(f"Error checking if IP {ip_address} is blocked: {e}")
            return False, None
    
    def get_blocked_ips(self) -> List[Dict]:
        """
        Get all currently blocked IPs.
        
        Returns:
            List of dictionaries containing blocked IP information
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                cursor.execute('''
                    SELECT * FROM blocked_ips 
                    WHERE (is_permanent = 1 OR unblock_time > CURRENT_TIMESTAMP)
                    ORDER BY block_time DESC
                ''')
                
                results = cursor.fetchall()
                columns = ['id', 'ip_address', 'block_reason', 'block_time', 
                          'unblock_time', 'is_permanent', 'attack_count', 'max_risk_score']
                
                blocked_ips = []
                for result in results:
                    blocked_ips.append(dict(zip(columns, result)))
                
                return blocked_ips
                
        except Exception as e:
            print(f"Error getting blocked IPs: {e}")
            return []

    def log_system_event(self, event_type: str, message: str, 
                        data: Dict = None, severity: str = "info"):
        """
        Log a system event.
        
        Args:
            event_type: Type of event
            message: Event message
            data: Additional event data
            severity: Event severity (info, warning, error, critical)
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO system_events (event_type, event_message, event_data, severity)
                VALUES (?, ?, ?, ?)
            ''', (event_type, message, json.dumps(data or {}), severity))
            
            conn.commit()
    
    def get_system_events(self, limit: int = 50, severity: str = None) -> List[Dict]:
        """Get system events."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = 'SELECT * FROM system_events WHERE 1=1'
            params = []
            
            if severity:
                query += ' AND severity = ?'
                params.append(severity)
            
            query += ' ORDER BY timestamp DESC LIMIT ?'
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            return [dict(row) for row in rows]
    
    def cleanup_old_data(self, days: int = 30):
        """Clean up old data to maintain database performance."""
        cutoff_date = datetime.now() - timedelta(days=days)
        
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Clean old attacks
            cursor.execute('DELETE FROM attacks WHERE timestamp < ?', 
                         (cutoff_date.strftime('%Y-%m-%d %H:%M:%S'),))
            
            # Clean old events
            cursor.execute('DELETE FROM system_events WHERE timestamp < ?', 
                         (cutoff_date.strftime('%Y-%m-%d %H:%M:%S'),))
            
            # Clean inactive sessions
            cursor.execute('DELETE FROM attack_sessions WHERE is_active = 0 AND end_time < ?', 
                         (cutoff_date.strftime('%Y-%m-%d %H:%M:%S'),))
            
            # Remove expired blocks
            cursor.execute('DELETE FROM blocked_ips WHERE is_permanent = 0 AND unblock_time < CURRENT_TIMESTAMP')
            
            conn.commit()
            
            self.log_system_event('cleanup', f"Cleaned up data older than {days} days", 
                               {'days': days}, 'info')
    
    def export_data(self, format: str = "json", table: str = "attacks") -> str:
        """
        Export data from database.
        
        Args:
            format: Export format (json, csv)
            table: Table to export
            
        Returns:
            Exported data as string
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute(f'SELECT * FROM {table}')
            rows = cursor.fetchall()
            
            if format.lower() == "json":
                data = [dict(row) for row in rows]
                return json.dumps(data, indent=2, default=str)
            elif format.lower() == "csv":
                import csv
                import io
                
                if not rows:
                    return ""
                
                output = io.StringIO()
                writer = csv.DictWriter(output, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows([dict(row) for row in rows])
                return output.getvalue()
            else:
                raise ValueError(f"Unsupported format: {format}")
