#!/usr/bin/env python3
"""
Enhanced GUI with Brute-Force Attack Detection for the Honeypot System.
Provides real-time monitoring and visualization of brute-force attacks.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import customtkinter as ctk
import threading
import time
from datetime import datetime
from typing import List
import json

from server.attack_logger import AttackLogger
from brute_force_detector import BruteForceDetector, BruteForceSimulator


class BruteForceGUI(ctk.CTk):
    """Enhanced GUI with brute-force detection capabilities."""
    
    def __init__(self):
        super().__init__()
        
        # Configure window
        self.title("🔒 HONEYPOT - Brute-Force Detection System")
        self.geometry("1400x900")
        try:
            self.set_appearance_mode("dark")
        except:
            pass
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Initialize components
        self.attack_logger = AttackLogger()
        self.brute_detector = BruteForceDetector(self.attack_logger)
        self.brute_simulator = BruteForceSimulator(self.attack_logger)
        self.is_monitoring = False
        self.monitor_thread = None
        
        # Create GUI components
        self.create_sidebar()
        self.create_main_content()
        create_brute_force_panel(self)
        self.create_status_bar()
        
        # Load existing data
        self.refresh_logs()
        self.update_statistics()
        self.update_brute_force_alerts()
        
        # Start auto-refresh
        self.auto_refresh()
    
    def create_sidebar(self):
        """Create the sidebar with controls."""
        sidebar_frame = ctk.CTkFrame(self, width=280, corner_radius=0)
        sidebar_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        sidebar_frame.grid_rowconfigure(10, weight=1)
        
        # Title
        title_label = ctk.CTkLabel(sidebar_frame, text="🛡️ HONEYPOT CONTROL", 
                                  font=ctk.CTkFont(size=16, weight="bold"))
        title_label.grid(row=0, column=0, padx=20, pady=(20, 10))
        
        # System Status
        status_frame = ctk.CTkFrame(sidebar_frame)
        status_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        
        self.status_label = ctk.CTkLabel(status_frame, text="● Status: Ready", 
                                        font=ctk.CTkFont(size=12))
        self.status_label.grid(row=0, column=0, padx=10, pady=5)
        
        # Control Buttons
        ctk.CTkButton(sidebar_frame, text="🚀 Start Monitoring", 
                     command=self.start_monitoring).grid(row=2, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="⏸️ Stop Monitoring", 
                     command=self.stop_monitoring).grid(row=3, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="🔄 Refresh Logs", 
                     command=self.refresh_logs).grid(row=4, column=0, padx=20, pady=5)
        
        # Brute-Force Simulation Section
        separator1 = ttk.Separator(sidebar_frame, orient='horizontal')
        separator1.grid(row=5, column=0, padx=20, pady=10, sticky="ew")
        
        bf_label = ctk.CTkLabel(sidebar_frame, text="🔍 BRUTE-FORCE TESTS", 
                               font=ctk.CTkFont(size=14, weight="bold"))
        bf_label.grid(row=6, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="⚡ Rapid Attack", 
                     command=lambda: self.simulate_attack("rapid")).grid(row=7, column=0, padx=20, pady=3)
        
        ctk.CTkButton(sidebar_frame, text="📚 Dictionary Attack", 
                     command=lambda: self.simulate_attack("dictionary")).grid(row=8, column=0, padx=20, pady=3)
        
        ctk.CTkButton(sidebar_frame, text="🔢 Sequential Attack", 
                     command=lambda: self.simulate_attack("sequential")).grid(row=9, column=0, padx=20, pady=3)
        
        # Statistics Frame
        stats_frame = ctk.CTkFrame(sidebar_frame)
        stats_frame.grid(row=10, column=0, padx=20, pady=10, sticky="nsew")
        
        ctk.CTkLabel(stats_frame, text="📊 STATISTICS", 
                    font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        self.total_attacks_label = ctk.CTkLabel(stats_frame, text="Total Attacks: 0")
        self.total_attacks_label.grid(row=1, column=0, padx=10, pady=2)
        
        self.unique_ips_label = ctk.CTkLabel(stats_frame, text="Unique IPs: 0")
        self.unique_ips_label.grid(row=2, column=0, padx=10, pady=2)
        
        self.brute_force_label = ctk.CTkLabel(stats_frame, text="Brute-Force: 0")
        self.brute_force_label.grid(row=3, column=0, padx=10, pady=2)
        
        self.top_attacker_label = ctk.CTkLabel(stats_frame, text="Top Attacker: -")
        self.top_attacker_label.grid(row=4, column=0, padx=10, pady=2)
    
    def create_main_content(self):
        """Create the main content area with logs display."""
        main_frame = ctk.CTkFrame(self)
        main_frame.grid(row=0, column=1, sticky="nsew", padx=(0, 10), pady=10)
        main_frame.grid_rowconfigure(2, weight=1)
        main_frame.grid_columnconfigure(0, weight=1)
        
        # Header
        header_frame = ctk.CTkFrame(main_frame)
        header_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        
        ctk.CTkLabel(header_frame, text="🔍 ATTACK LOGS", 
                    font=ctk.CTkFont(size=18, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        # Filter controls
        filter_frame = ctk.CTkFrame(header_frame)
        filter_frame.grid(row=0, column=1, padx=10, pady=10)
        
        ctk.CTkLabel(filter_frame, text="Filter by IP:").grid(row=0, column=0, padx=5)
        self.ip_filter_entry = ctk.CTkEntry(filter_frame, width=150)
        self.ip_filter_entry.grid(row=0, column=1, padx=5)
        
        ctk.CTkButton(filter_frame, text="Apply", 
                     command=self.apply_filter).grid(row=0, column=2, padx=5)
        
        ctk.CTkButton(filter_frame, text="Clear", 
                     command=self.clear_filter).grid(row=0, column=3, padx=5)
        
        # Brute-Force Alerts Section
        self.alerts_frame = ctk.CTkFrame(main_frame, height=150)
        self.alerts_frame.grid(row=1, column=0, sticky="ew", padx=10, pady=5)
        self.alerts_frame.grid_rowconfigure(0, weight=1)
        self.alerts_frame.grid_columnconfigure(0, weight=1)
        
        alerts_label = ctk.CTkLabel(self.alerts_frame, text="🚨 BRUTE-FORCE ALERTS", 
                                   font=ctk.CTkFont(size=16, weight="bold"))
        alerts_label.grid(row=0, column=0, padx=10, pady=5)
        
        # Alerts text area
        self.alerts_text = ctk.CTkTextbox(self.alerts_frame, height=100)
        self.alerts_text.grid(row=1, column=0, padx=10, pady=5, sticky="ew")
        
        # Logs Table
        table_frame = ctk.CTkFrame(main_frame)
        table_frame.grid(row=2, column=0, sticky="nsew", padx=10, pady=10)
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)
        
        # Create Treeview for logs
        self.logs_tree = ttk.Treeview(table_frame, columns=('IP', 'Username', 'Password', 'Status', 'Timestamp'), 
                                     show='headings', height=20)
        
        # Configure columns
        self.logs_tree.heading('IP', text='IP Address')
        self.logs_tree.heading('Username', text='Username')
        self.logs_tree.heading('Password', text='Password')
        self.logs_tree.heading('Status', text='Status')
        self.logs_tree.heading('Timestamp', text='Timestamp')
        
        self.logs_tree.column('IP', width=150)
        self.logs_tree.column('Username', width=120)
        self.logs_tree.column('Password', width=120)
        self.logs_tree.column('Status', width=80)
        self.logs_tree.column('Timestamp', width=180)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(table_frame, orient='vertical', command=self.logs_tree.yview)
        self.logs_tree.configure(yscrollcommand=scrollbar.set)
        
        self.logs_tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        
        # Configure style for dark theme
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Treeview', background='#2b2b2b', foreground='white', 
                       fieldbackground='#2b2b2b', bordercolor='#2b2b2b')
        style.configure('Treeview.Heading', background='#3c3c3c', foreground='white')
    
    def create_status_bar(self):
        """Create the status bar at the bottom."""
        status_frame = ctk.CTkFrame(self, height=30)
        status_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 10))
        
        self.status_text = ctk.CTkLabel(status_frame, text="System Ready | Last Update: " + 
                                       datetime.now().strftime("%H:%M:%S"))
        self.status_text.grid(row=0, column=0, padx=10, pady=5)
    
    def simulate_attack(self, attack_type: str):
        """Simulate a specific type of brute-force attack."""
        # Generate a random IP for the attack
        import random
        ip = f"192.168.1.{random.randint(100, 200)}"
        
        # Run simulation in background thread
        def run_simulation():
            attempts = self.brute_simulator.simulate_brute_force_attack(ip, attack_type, 10)
            
            # Update GUI in main thread
            self.after(0, lambda: self.after_simulation(ip, attack_type, attempts))
        
        threading.Thread(target=run_simulation, daemon=True).start()
        messagebox.showinfo("Attack Simulation", f"Starting {attack_type} attack from {ip}...")
    
    def after_simulation(self, ip: str, attack_type: str, attempts: int):
        """Handle post-simulation updates."""
        self.refresh_logs()
        self.update_statistics()
        self.update_brute_force_alerts()
        
        messagebox.showinfo("Attack Complete", 
                           f"{attack_type.title()} attack completed:\n"
                           f"IP: {ip}\n"
                           f"Attempts: {attempts}")
    
    def update_brute_force_alerts(self):
        """Update the brute-force alerts display."""
        self.alerts_text.delete("1.0", "end")
        
        # Detect brute-force attacks
        brute_force_results = self.brute_detector.scan_all_ips()
        
        if not brute_force_results:
            self.alerts_text.insert("end", "✅ No brute-force attacks detected\n")
            return
        
        # Display alerts
        for result in brute_force_results:
            alert_text = f"🚨 BRUTE-FORCE DETECTED!\n"
            alert_text += f"   IP: {result['ip_address']}\n"
            alert_text += f"   Risk Score: {result['risk_score']}/100\n"
            alert_text += f"   Attempts: {result['total_attempts']}\n"
            alert_text += f"   Methods: {', '.join(result['detection_methods'])}\n"
            alert_text += f"   Time: {datetime.now().strftime('%H:%M:%S')}\n"
            alert_text += "-" * 40 + "\n"
            
            self.alerts_text.insert("end", alert_text)
    
    def start_monitoring(self):
        """Start monitoring for attacks."""
        if not self.is_monitoring:
            self.is_monitoring = True
            self.status_label.configure(text="● Status: Monitoring", text_color="#00ff00")
            self.monitor_thread = threading.Thread(target=self.monitor_loop, daemon=True)
            self.monitor_thread.start()
            messagebox.showinfo("Monitoring", "Attack monitoring started!")
    
    def stop_monitoring(self):
        """Stop monitoring for attacks."""
        self.is_monitoring = False
        self.status_label.configure(text="● Status: Stopped", text_color="#ff0000")
        messagebox.showinfo("Monitoring", "Attack monitoring stopped!")
    
    def monitor_loop(self):
        """Background monitoring loop with random attacks."""
        while self.is_monitoring:
            # Simulate random attacks for demonstration
            if time.time() % 8 < 1:  # Roughly every 8 seconds
                self.simulate_random_attack()
            time.sleep(1)
    
    def simulate_random_attack(self):
        """Simulate a random attack."""
        import random
        
        ips = ["192.168.1.100", "10.0.0.15", "172.16.0.5", "203.0.113.10"]
        usernames = ["admin", "root", "user", "guest"]
        passwords = ["password", "123456", "admin", "root"]
        
        ip = random.choice(ips)
        username = random.choice(usernames)
        password = random.choice(passwords)
        
        self.attack_logger.log_attack(ip, username, password)
        self.after(0, self.refresh_logs)
    
    def refresh_logs(self):
        """Refresh the logs display."""
        # Clear existing items
        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)
        
        # Get logs and populate tree
        logs = self.attack_logger.get_logs()
        
        for log in reversed(logs):  # Show newest first
            self.logs_tree.insert('', 'end', values=(
                log.ip_address,
                log.username,
                log.password,
                log.status,
                log.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            ))
        
        # Update status
        self.status_text.configure(text=f"System Ready | Logs: {len(logs)} | Last Update: " + 
                                 datetime.now().strftime("%H:%M:%S"))
    
    def update_statistics(self):
        """Update statistics display."""
        logs = self.attack_logger.get_logs()
        
        # Total attacks
        self.total_attacks_label.configure(text=f"Total Attacks: {len(logs)}")
        
        # Unique IPs
        unique_ips = len(set(log.ip_address for log in logs))
        self.unique_ips_label.configure(text=f"Unique IPs: {unique_ips}")
        
        # Brute-force attacks
        brute_force_results = self.brute_detector.scan_all_ips()
        self.brute_force_label.configure(text=f"Brute-Force: {len(brute_force_results)}")
        
        # Top attacker
        if logs:
            top_attackers = self.brute_detector.get_top_attackers(1)
            if top_attackers:
                top = top_attackers[0]
                self.top_attacker_label.configure(
                    text=f"Top Attacker: {top['ip_address']} ({top['total_attempts']} attacks)"
                )
        else:
            self.top_attacker_label.configure(text="Top Attacker: -")
    
    def apply_filter(self):
        """Apply IP filter to logs."""
        filter_ip = self.ip_filter_entry.get().strip()
        if not filter_ip:
            self.refresh_logs()
            return
        
        # Clear existing items
        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)
        
        # Get filtered logs
        filtered_logs = self.attack_logger.get_logs_by_ip(filter_ip)
        
        for log in reversed(filtered_logs):
            self.logs_tree.insert('', 'end', values=(
                log.ip_address,
                log.username,
                log.password,
                log.status,
                log.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            ))
    
    def clear_filter(self):
        """Clear the IP filter."""
        self.ip_filter_entry.delete(0, 'end')
        self.refresh_logs()
    
    def auto_refresh(self):
        """Auto-refresh the display every 3 seconds."""
        if self.is_monitoring:
            self.refresh_logs()
            self.update_statistics()
            self.update_brute_force_alerts()
        self.after(3000, self.auto_refresh)


def create_brute_force_panel(gui):
    """Create additional brute-force control panel."""
    # This function can be extended to add more specialized controls
    pass


def main():
    """Main function to run the enhanced GUI."""
    app = BruteForceGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
