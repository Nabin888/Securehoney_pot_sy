#!/usr/bin/env python3
"""
Advanced Honeypot GUI with Real-time Monitoring and Database Integration.
Provides comprehensive control and visualization of honeypot operations.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, List
import json

from database.database_manager import DatabaseManager
from advanced_monitor import AdvancedMonitor, get_monitor
from brute_force_detector import BruteForceDetector, BruteForceSimulator
from server.attack_logger import AttackLogger


class AdvancedHoneypotGUI(ctk.CTk):
    """Advanced GUI with real-time monitoring and database capabilities."""
    
    def __init__(self):
        super().__init__()
        
        # Configure window
        self.title("🔒 ADVANCED HONEYPOT MONITORING SYSTEM")
        self.geometry("1600x1000")
        try:
            self.set_appearance_mode("dark")
        except:
            pass
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Initialize components
        self.db_manager = DatabaseManager()
        self.monitor = get_monitor(self.db_manager)
        self.attack_logger = AttackLogger()
        self.monitor.set_attack_logger(self.attack_logger)
        self.brute_simulator = BruteForceSimulator(self.attack_logger)
        
        # State variables
        self.is_monitoring = False
        self.auto_refresh_enabled = True
        self.current_filter = {}
        
        # Create GUI components
        self.create_sidebar()
        self.create_main_content()
        self.create_bottom_panel()
        self.create_status_bar()
        
        # Load initial data
        self.refresh_all_data()
        
        # Start auto-refresh
        self.start_auto_refresh()
    
    def create_sidebar(self):
        """Create comprehensive sidebar with controls."""
        sidebar_frame = ctk.CTkFrame(self, width=320, corner_radius=0)
        sidebar_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        sidebar_frame.grid_rowconfigure(15, weight=1)
        
        # Title
        title_label = ctk.CTkLabel(sidebar_frame, text="🛡️ HONEYPOT CONTROL", 
                                  font=ctk.CTkFont(size=16, weight="bold"))
        title_label.grid(row=0, column=0, padx=20, pady=(20, 10))
        
        # System Status
        status_frame = ctk.CTkFrame(sidebar_frame)
        status_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        
        self.status_label = ctk.CTkLabel(status_frame, text="● Status: Ready", 
                                        font=ctk.CTkFont(size=12), text_color="#00ff00")
        self.status_label.grid(row=0, column=0, padx=10, pady=5)
        
        # Monitoring Controls
        ctk.CTkButton(sidebar_frame, text="🚀 Start Monitoring", 
                     command=self.start_monitoring, 
                     fg_color="#00ff00", hover_color="#00cc00").grid(row=2, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="⏸️ Stop Monitoring", 
                     command=self.stop_monitoring,
                     fg_color="#ff0000", hover_color="#cc0000").grid(row=3, column=0, padx=20, pady=5)
        
        # Auto-refresh toggle
        self.auto_refresh_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(sidebar_frame, text="Auto-refresh", 
                       variable=self.auto_refresh_var,
                       command=self.toggle_auto_refresh).grid(row=4, column=0, padx=20, pady=5)
        
        # Attack Simulation Section
        separator1 = ttk.Separator(sidebar_frame, orient='horizontal')
        separator1.grid(row=5, column=0, padx=20, pady=10, sticky="ew")
        
        sim_label = ctk.CTkLabel(sidebar_frame, text="🔍 ATTACK SIMULATION", 
                                font=ctk.CTkFont(size=14, weight="bold"))
        sim_label.grid(row=6, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="⚡ Rapid Attack", 
                     command=lambda: self.simulate_attack("rapid")).grid(row=7, column=0, padx=20, pady=3)
        
        ctk.CTkButton(sidebar_frame, text="📚 Dictionary Attack", 
                     command=lambda: self.simulate_attack("dictionary")).grid(row=8, column=0, padx=20, pady=3)
        
        ctk.CTkButton(sidebar_frame, text="🔢 Sequential Attack", 
                     command=lambda: self.simulate_attack("sequential")).grid(row=9, column=0, padx=20, pady=3)
        
        ctk.CTkButton(sidebar_frame, text="🌐 Multi-Attacker", 
                     command=self.simulate_multiple_attackers).grid(row=10, column=0, padx=20, pady=3)
        
        # Data Management Section
        separator2 = ttk.Separator(sidebar_frame, orient='horizontal')
        separator2.grid(row=11, column=0, padx=20, pady=10, sticky="ew")
        
        data_label = ctk.CTkLabel(sidebar_frame, text="💾 DATA MANAGEMENT", 
                                font=ctk.CTkFont(size=14, weight="bold"))
        data_label.grid(row=12, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="📊 Export Data", 
                     command=self.export_data).grid(row=13, column=0, padx=20, pady=3)
        
        ctk.CTkButton(sidebar_frame, text="🗑️ Clear Old Data", 
                     command=self.cleanup_data).grid(row=14, column=0, padx=20, pady=3)
        
        # Statistics Frame
        stats_frame = ctk.CTkFrame(sidebar_frame)
        stats_frame.grid(row=15, column=0, padx=20, pady=10, sticky="nsew")
        stats_frame.grid_rowconfigure(0, weight=1)
        
        ctk.CTkLabel(stats_frame, text="📊 LIVE STATISTICS", 
                    font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        self.stats_labels = {}
        stats_items = [
            ('total_attacks', 'Total Attacks: 0'),
            ('unique_ips', 'Unique IPs: 0'),
            ('brute_force', 'Brute-Force: 0'),
            ('blocked_ips', 'Blocked IPs: 0'),
            ('active_sessions', 'Active Sessions: 0'),
            ('attacks_per_min', 'Attacks/min: 0'),
            ('uptime', 'Uptime: 00:00:00')
        ]
        
        for i, (key, text) in enumerate(stats_items, 1):
            label = ctk.CTkLabel(stats_frame, text=text)
            label.grid(row=i, column=0, padx=10, pady=2, sticky="w")
            self.stats_labels[key] = label
    
    def create_main_content(self):
        """Create main content area with multiple tabs."""
        main_frame = ctk.CTkFrame(self)
        main_frame.grid(row=0, column=1, sticky="nsew", padx=(0, 10), pady=10)
        main_frame.grid_rowconfigure(1, weight=1)
        main_frame.grid_columnconfigure(0, weight=1)
        
        # Create tabview
        self.tabview = ctk.CTkTabview(main_frame)
        self.tabview.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        
        # Add tabs
        self.create_attack_logs_tab()
        self.create_brute_force_tab()
        self.create_sessions_tab()
        self.create_blocked_ips_tab()
        self.create_events_tab()
        
        # Configure tabview style
        self.tabview.set("Attack Logs")
    
    def create_attack_logs_tab(self):
        """Create attack logs tab."""
        tab = self.tabview.add("Attack Logs")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(0, weight=1)
        
        # Filter controls
        filter_frame = ctk.CTkFrame(tab)
        filter_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        
        ctk.CTkLabel(filter_frame, text="IP Filter:").grid(row=0, column=0, padx=5)
        self.ip_filter_entry = ctk.CTkEntry(filter_frame, width=150)
        self.ip_filter_entry.grid(row=0, column=1, padx=5)
        
        ctk.CTkLabel(filter_frame, text="Time Filter:").grid(row=0, column=2, padx=5)
        self.time_filter_combo = ctk.CTkComboBox(filter_frame, values=["All", "1h", "6h", "24h", "7d"])
        self.time_filter_combo.set("24h")
        self.time_filter_combo.grid(row=0, column=3, padx=5)
        
        ctk.CTkButton(filter_frame, text="Apply", command=self.apply_filters).grid(row=0, column=4, padx=5)
        ctk.CTkButton(filter_frame, text="Clear", command=self.clear_filters).grid(row=0, column=5, padx=5)
        
        # Logs table
        table_frame = ctk.CTkFrame(tab)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)
        
        # Create Treeview
        self.logs_tree = ttk.Treeview(table_frame, 
                                   columns=('ID', 'IP', 'Username', 'Password', 'Status', 'Risk', 'Time'), 
                                   show='headings', height=25)
        
        # Configure columns
        columns_config = [
            ('ID', 60),
            ('IP', 140),
            ('Username', 120),
            ('Password', 120),
            ('Status', 80),
            ('Risk', 60),
            ('Time', 160)
        ]
        
        for col, width in columns_config:
            self.logs_tree.heading(col, text=col)
            self.logs_tree.column(col, width=width)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(table_frame, orient='vertical', command=self.logs_tree.yview)
        self.logs_tree.configure(yscrollcommand=scrollbar.set)
        
        self.logs_tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Treeview', background='#2b2b2b', foreground='white', 
                       fieldbackground='#2b2b2b', bordercolor='#2b2b2b')
        style.configure('Treeview.Heading', background='#3c3c3c', foreground='white')
    
    def create_brute_force_tab(self):
        """Create brute-force detection tab."""
        tab = self.tabview.add("Brute-Force Detection")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(0, weight=1)
        
        # Header
        header_label = ctk.CTkLabel(tab, text="🚨 BRUTE-FORCE ATTACK DETECTION", 
                                  font=ctk.CTkFont(size=16, weight="bold"))
        header_label.grid(row=0, column=0, padx=10, pady=10)
        
        # Detection results
        results_frame = ctk.CTkFrame(tab)
        results_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        results_frame.grid_rowconfigure(0, weight=1)
        results_frame.grid_columnconfigure(0, weight=1)
        
        self.brute_force_text = ctk.CTkTextbox(results_frame, height=400)
        self.brute_force_text.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
    
    def create_sessions_tab(self):
        """Create active sessions tab."""
        tab = self.tabview.add("Active Sessions")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(0, weight=1)
        
        # Sessions table
        table_frame = ctk.CTkFrame(tab)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)
        
        self.sessions_tree = ttk.Treeview(table_frame, 
                                       columns=('Session ID', 'IP', 'Start Time', 'Attempts', 'Risk'), 
                                       show='headings', height=25)
        
        for col in ['Session ID', 'IP', 'Start Time', 'Attempts', 'Risk']:
            self.sessions_tree.heading(col, text=col)
            self.sessions_tree.column(col, width=120)
        
        scrollbar2 = ttk.Scrollbar(table_frame, orient='vertical', command=self.sessions_tree.yview)
        self.sessions_tree.configure(yscrollcommand=scrollbar2.set)
        
        self.sessions_tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar2.grid(row=0, column=1, sticky="ns", pady=10)
    
    def create_blocked_ips_tab(self):
        """Create blocked IPs tab."""
        tab = self.tabview.add("Blocked IPs")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(0, weight=1)
        
        # Controls
        controls_frame = ctk.CTkFrame(tab)
        controls_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        
        ctk.CTkButton(controls_frame, text="🔄 Refresh", 
                     command=self.refresh_blocked_ips).grid(row=0, column=0, padx=5)
        
        ctk.CTkButton(controls_frame, text="➕ Manual Block", 
                     command=self.manual_block_ip).grid(row=0, column=1, padx=5)
        
        # Blocked IPs table
        table_frame = ctk.CTkFrame(tab)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)
        
        self.blocked_tree = ttk.Treeview(table_frame, 
                                       columns=('IP', 'Reason', 'Block Time', 'Expires', 'Permanent'), 
                                       show='headings', height=25)
        
        for col, width in [('IP', 120), ('Reason', 200), ('Block Time', 160), 
                           ('Expires', 160), ('Permanent', 80)]:
            self.blocked_tree.heading(col, text=col)
            self.blocked_tree.column(col, width=width)
        
        scrollbar3 = ttk.Scrollbar(table_frame, orient='vertical', command=self.blocked_tree.yview)
        self.blocked_tree.configure(yscrollcommand=scrollbar3.set)
        
        self.blocked_tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar3.grid(row=0, column=1, sticky="ns", pady=10)
    
    def create_events_tab(self):
        """Create system events tab."""
        tab = self.tabview.add("System Events")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(0, weight=1)
        
        # Events text area
        self.events_text = ctk.CTkTextbox(tab, height=500)
        self.events_text.grid(row=1, column=0, padx=10, pady=10, sticky="nsew")
    
    def create_bottom_panel(self):
        """Create bottom panel with additional information."""
        bottom_frame = ctk.CTkFrame(self, height=200)
        bottom_frame.grid(row=2, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 10))
        bottom_frame.grid_rowconfigure(0, weight=1)
        bottom_frame.grid_columnconfigure(0, weight=1)
        
        # Create notebook for bottom tabs
        bottom_notebook = ttk.Notebook(bottom_frame)
        bottom_notebook.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        # Real-time metrics tab
        metrics_frame = ctk.CTkFrame(bottom_notebook)
        bottom_notebook.add(metrics_frame, text="Real-time Metrics")
        
        self.metrics_text = ctk.CTkTextbox(metrics_frame, height=150)
        self.metrics_text.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        # Attack patterns tab
        patterns_frame = ctk.CTkFrame(bottom_notebook)
        bottom_notebook.add(patterns_frame, text="Attack Patterns")
        
        self.patterns_text = ctk.CTkTextbox(patterns_frame, height=150)
        self.patterns_text.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
    
    def create_status_bar(self):
        """Create status bar."""
        status_frame = ctk.CTkFrame(self, height=30)
        status_frame.grid(row=3, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 10))
        
        self.status_text = ctk.CTkLabel(status_frame, text="System Ready | Last Update: " + 
                                     datetime.now().strftime("%H:%M:%S"))
        self.status_text.grid(row=0, column=0, padx=10, pady=5)
    
    def start_monitoring(self):
        """Start the monitoring system."""
        if self.monitor.start_monitoring():
            self.is_monitoring = True
            self.status_label.configure(text="● Status: Monitoring", text_color="#00ff00")
            messagebox.showinfo("Monitoring", "Advanced monitoring system started!")
        else:
            messagebox.showerror("Error", "Failed to start monitoring!")
    
    def stop_monitoring(self):
        """Stop the monitoring system."""
        if self.monitor.stop_monitoring():
            self.is_monitoring = False
            self.status_label.configure(text="● Status: Stopped", text_color="#ff0000")
            messagebox.showinfo("Monitoring", "Advanced monitoring system stopped!")
        else:
            messagebox.showerror("Error", "Failed to stop monitoring!")
    
    def toggle_auto_refresh(self):
        """Toggle auto-refresh."""
        self.auto_refresh_enabled = self.auto_refresh_var.get()
    
    def simulate_attack(self, attack_type: str):
        """Simulate a specific attack type."""
        import random
        ip = f"192.168.1.{random.randint(100, 200)}"
        
        def run_simulation():
            attempts = self.brute_simulator.simulate_brute_force_attack(ip, attack_type, 10)
            self.after(0, lambda: self.after_simulation(ip, attack_type, attempts))
        
        threading.Thread(target=run_simulation, daemon=True).start()
        messagebox.showinfo("Attack Simulation", f"Starting {attack_type} attack from {ip}...")
    
    def simulate_multiple_attackers(self):
        """Simulate multiple attackers."""
        def run_simulation():
            results = self.brute_simulator.simulate_multiple_attackers(3, 15)
            self.after(0, lambda: self.after_multi_simulation(results))
        
        threading.Thread(target=run_simulation, daemon=True).start()
        messagebox.showinfo("Multi-Attacker", "Simulating 3 simultaneous attackers...")
    
    def after_simulation(self, ip: str, attack_type: str, attempts: int):
        """Handle post-simulation updates."""
        self.refresh_all_data()
        messagebox.showinfo("Attack Complete", 
                           f"{attack_type.title()} attack completed:\n"
                           f"IP: {ip}\n"
                           f"Attempts: {attempts}")
    
    def after_multi_simulation(self, results: Dict):
        """Handle post-multi-simulation updates."""
        self.refresh_all_data()
        summary = "\n".join([f"IP {ip}: {attempts} attempts" for ip, attempts in results.items()])
        messagebox.showinfo("Multi-Attacker Complete", f"Simulation results:\n{summary}")
    
    def apply_filters(self):
        """Apply filters to attack logs."""
        ip_filter = self.ip_filter_entry.get().strip()
        time_filter = self.time_filter_combo.get()
        
        self.current_filter = {
            'ip': ip_filter if ip_filter else None,
            'time': time_filter if time_filter != "All" else None
        }
        
        self.refresh_attack_logs()
    
    def clear_filters(self):
        """Clear all filters."""
        self.ip_filter_entry.delete(0, 'end')
        self.time_filter_combo.set("All")
        self.current_filter = {}
        self.refresh_attack_logs()
    
    def refresh_attack_logs(self):
        """Refresh attack logs display."""
        # Clear existing items
        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)
        
        # Get filtered data
        ip_filter = self.current_filter.get('ip')
        time_filter_map = {'1h': 1, '6h': 6, '24h': 24, '7d': 168}
        time_filter = time_filter_map.get(self.current_filter.get('time'))
        
        attacks = self.db_manager.get_attacks(
            limit=1000,
            ip_filter=ip_filter,
            time_filter=time_filter
        )
        
        # Populate tree
        for attack in attacks:
            self.logs_tree.insert('', 'end', values=(
                attack['id'],
                attack['ip_address'],
                attack['username'],
                attack['password'],
                attack['status'],
                attack.get('risk_score', 0),
                attack['timestamp'][:19] if attack['timestamp'] else 'N/A'
            ))
    
    def refresh_brute_force(self):
        """Refresh brute-force detection results."""
        self.brute_force_text.delete("1.0", "end")
        
        # Get brute-force results
        brute_force_results = self.brute_detector.scan_all_ips()
        
        if not brute_force_results:
            self.brute_force_text.insert("end", "✅ No brute-force attacks detected\n")
            return
        
        for result in brute_force_results:
            report = f"🚨 BRUTE-FORCE DETECTED!\n"
            report += f"   IP: {result['ip_address']}\n"
            report += f"   Risk Score: {result['risk_score']}/100\n"
            report += f"   Total Attempts: {result['total_attempts']}\n"
            report += f"   Detection Methods: {', '.join(result['detection_methods'])}\n"
            report += f"   Time Window: {result['time_window']} minutes\n"
            
            metrics = result.get('metrics', {})
            if metrics:
                report += f"   Attack Rate: {metrics.get('attempts_per_second', 0):.2f} attempts/sec\n"
                report += f"   Unique Usernames: {metrics.get('unique_usernames', 0)}\n"
                report += f"   Unique Passwords: {metrics.get('unique_passwords', 0)}\n"
            
            report += "-" * 50 + "\n\n"
            self.brute_force_text.insert("end", report)
    
    def refresh_sessions(self):
        """Refresh active sessions."""
        # Clear existing items
        for item in self.sessions_tree.get_children():
            self.sessions_tree.delete(item)
        
        # Get active sessions
        sessions = self.db_manager.get_active_sessions()
        
        for session in sessions:
            self.sessions_tree.insert('', 'end', values=(
                session['session_id'][:20] + "...",
                session['ip_address'],
                session['start_time'][:19] if session['start_time'] else 'N/A',
                session['total_attempts'],
                session.get('max_risk_score', 0)
            ))
    
    def refresh_blocked_ips(self):
        """Refresh blocked IPs list."""
        # Clear existing items
        for item in self.blocked_tree.get_children():
            self.blocked_tree.delete(item)
        
        # Get blocked IPs (this would need to be implemented in DatabaseManager)
        # For now, show placeholder
        pass
    
    def refresh_events(self):
        """Refresh system events."""
        self.events_text.delete("1.0", "end")
        
        events = self.db_manager.get_system_events(limit=50)
        
        for event in events:
            timestamp = event['timestamp'][:19] if event['timestamp'] else 'N/A'
            severity_emoji = {
                'info': 'ℹ️',
                'warning': '⚠️',
                'error': '❌',
                'critical': '🚨'
            }
            emoji = severity_emoji.get(event['severity'], '📢')
            
            event_text = f"{emoji} [{timestamp}] {event['event_type'].upper()}: {event['event_message']}\n"
            self.events_text.insert("end", event_text)
    
    def refresh_statistics(self):
        """Update statistics display."""
        # Get monitoring status
        status = self.monitor.get_monitoring_status()
        
        # Update stats labels
        self.stats_labels['total_attacks'].configure(
            text=f"Total Attacks: {status['stats']['total_attacks']}")
        self.stats_labels['blocked_ips'].configure(
            text=f"Blocked IPs: {status['stats']['blocked_ips']}")
        self.stats_labels['active_sessions'].configure(
            text=f"Active Sessions: {status['real_time_metrics']['active_sessions']}")
        self.stats_labels['attacks_per_min'].configure(
            text=f"Attacks/min: {status['real_time_metrics']['attacks_last_minute']}")
        self.stats_labels['uptime'].configure(
            text=f"Uptime: {status['uptime']}")
        
        # Get attack summary
        summary = self.monitor.get_attack_summary(24)
        self.stats_labels['unique_ips'].configure(
            text=f"Unique IPs: {summary['unique_ips']}")
        self.stats_labels['brute_force'].configure(
            text=f"Brute-Force: {summary['brute_force_attacks']}")
    
    def refresh_real_time_metrics(self):
        """Refresh real-time metrics display."""
        self.metrics_text.delete("1.0", "end")
        
        status = self.monitor.get_monitoring_status()
        metrics = status['real_time_metrics']
        
        metrics_report = f"""
🔍 REAL-TIME METRICS
{'='*40}

Attack Rate:
  Attacks/Minute: {metrics['attacks_last_minute']}
  Attacks/Hour: {metrics['attacks_last_hour']}
  Unique IPs/Hour: {metrics['unique_ips_last_hour']}

Active Sessions: {metrics['active_sessions']}

System Status:
  Monitoring: {'Active' if self.is_monitoring else 'Inactive'}
  Auto-refresh: {'Enabled' if self.auto_refresh_enabled else 'Disabled'}
  Last Update: {datetime.now().strftime('%H:%M:%S')}

Alert Statistics:
  Total Alerts Sent: {status['stats']['alerts_sent']}
  IPs Auto-blocked: {status['stats']['blocked_ips']}
"""
        
        self.metrics_text.insert("end", metrics_report)
    
    def refresh_attack_patterns(self):
        """Refresh attack patterns analysis."""
        self.patterns_text.delete("1.0", "end")
        
        # Get attack summary for pattern analysis
        summary = self.monitor.get_attack_summary(24)
        
        patterns_report = f"""
📊 ATTACK PATTERN ANALYSIS
{'='*40}

Top Attackers:
  1. {summary['top_attacker']['ip']} ({summary['top_attacker']['count']} attempts)

Most Targeted Usernames:
"""
        
        for i, username_data in enumerate(summary['top_usernames'][:5], 1):
            patterns_report += f"  {i}. {username_data['username']} ({username_data['count']} attempts)\n"
        
        patterns_report += f"""
Attack Statistics:
  Total Attacks: {summary['total_attacks']}
  Brute-Force Attacks: {summary['brute_force_attacks']}
  Unique Attackers: {summary['unique_ips']}
  Brute-Force Ratio: {(summary['brute_force_attacks']/max(summary['total_attacks'], 1)*100):.1f}%

Time Period: Last 24 hours
Analysis Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
        
        self.patterns_text.insert("end", patterns_report)
    
    def refresh_all_data(self):
        """Refresh all data displays."""
        self.refresh_attack_logs()
        self.refresh_brute_force()
        self.refresh_sessions()
        self.refresh_events()
        self.refresh_statistics()
        self.refresh_real_time_metrics()
        self.refresh_attack_patterns()
        
        # Update status bar
        self.status_text.configure(
            text=f"System Ready | Monitoring: {'Active' if self.is_monitoring else 'Inactive'} | "
                 f"Last Update: {datetime.now().strftime('%H:%M:%S')}"
        )
    
    def export_data(self):
        """Export monitoring data."""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("CSV files", "*.csv"), ("All files", "*.*")]
        )
        
        if file_path:
            try:
                format = "json" if file_path.endswith('.json') else "csv"
                data = self.monitor.export_monitoring_data(format)
                
                with open(file_path, 'w') as f:
                    f.write(data)
                
                messagebox.showinfo("Export Success", f"Data exported to {file_path}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export data: {e}")
    
    def cleanup_data(self):
        """Clean up old data."""
        result = messagebox.askyesno(
            "Clean Up Data", 
            "This will remove data older than 30 days. Continue?"
        )
        
        if result:
            try:
                self.db_manager.cleanup_old_data(30)
                self.refresh_all_data()
                messagebox.showinfo("Cleanup Complete", "Old data cleaned up successfully")
            except Exception as e:
                messagebox.showerror("Cleanup Error", f"Failed to cleanup data: {e}")
    
    def manual_block_ip(self):
        """Manually block an IP address."""
        dialog = BlockIPDialog(self)
        self.wait_window(dialog)
        
        if dialog.result:
            ip, reason, permanent, hours = dialog.result
            
            success = self.db_manager.block_ip(ip, reason, permanent, hours)
            if success:
                messagebox.showinfo("Success", f"IP {ip} blocked successfully")
                self.refresh_blocked_ips()
            else:
                messagebox.showerror("Error", f"Failed to block IP {ip}")
    
    def start_auto_refresh(self):
        """Start auto-refresh loop."""
        if self.auto_refresh_enabled:
            self.refresh_all_data()
        self.after(5000, self.start_auto_refresh)  # Refresh every 5 seconds


class BlockIPDialog(ctk.CTkToplevel):
    """Dialog for manually blocking IP addresses."""
    
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Block IP Address")
        self.geometry("400x300")
        self.result = None
        
        # Make dialog modal
        self.transient(parent)
        self.grab_set()
        
        # Create form
        frame = ctk.CTkFrame(self)
        frame.pack(padx=20, pady=20, fill="both", expand=True)
        
        # IP Address
        ctk.CTkLabel(frame, text="IP Address:").grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.ip_entry = ctk.CTkEntry(frame, width=200)
        self.ip_entry.grid(row=0, column=1, padx=10, pady=10)
        
        # Reason
        ctk.CTkLabel(frame, text="Reason:").grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.reason_entry = ctk.CTkEntry(frame, width=200)
        self.reason_entry.grid(row=1, column=1, padx=10, pady=10)
        self.reason_entry.insert(0, "Manual block")
        
        # Permanent block
        self.permanent_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(frame, text="Permanent block", 
                       variable=self.permanent_var).grid(row=2, column=1, padx=10, pady=10, sticky="w")
        
        # Duration (if not permanent)
        ctk.CTkLabel(frame, text="Duration (hours):").grid(row=3, column=0, padx=10, pady=10, sticky="w")
        self.hours_entry = ctk.CTkEntry(frame, width=200)
        self.hours_entry.grid(row=3, column=1, padx=10, pady=10)
        self.hours_entry.insert(0, "24")
        
        # Buttons
        button_frame = ctk.CTkFrame(frame)
        button_frame.grid(row=4, column=0, columnspan=2, pady=20)
        
        ctk.CTkButton(button_frame, text="Block IP", command=self.block_ip).pack(side="left", padx=10)
        ctk.CTkButton(button_frame, text="Cancel", command=self.destroy).pack(side="left", padx=10)
    
    def block_ip(self):
        """Get form data and close dialog."""
        ip = self.ip_entry.get().strip()
        reason = self.reason_entry.get().strip()
        permanent = self.permanent_var.get()
        
        try:
            hours = int(self.hours_entry.get()) if not permanent else 0
        except ValueError:
            messagebox.showerror("Error", "Please enter a valid number for hours")
            return
        
        if ip and reason:
            self.result = (ip, reason, permanent, hours)
            self.destroy()
        else:
            messagebox.showerror("Error", "Please fill in IP address and reason")


def main():
    """Main function to run the advanced GUI."""
    app = AdvancedHoneypotGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
