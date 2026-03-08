#!/usr/bin/env python3
"""
GUI Application for the Secure Distributed Honeypot System.
Provides a modern interface for monitoring and managing the honeypot.
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import customtkinter as ctk
import threading
import time
from datetime import datetime
from typing import List
import json

from server.attack_logger import AttackLogger
from shared.attack_log import AttackLog


class HoneypotGUI(ctk.CTk):
    """Main GUI application for the Honeypot System."""
    
    def __init__(self):
        super().__init__()
        
        # Configure window
        self.title("🔒 Secure Distributed Honeypot System")
        self.geometry("1200x800")
        try:
            self.set_appearance_mode("dark")
        except:
            pass  # Fallback if theme setting fails
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Initialize components
        self.attack_logger = AttackLogger()
        self.is_monitoring = False
        self.monitor_thread = None
        
        # Create GUI components
        self.create_sidebar()
        self.create_main_content()
        self.create_status_bar()
        
        # Load existing data
        self.refresh_logs()
        self.update_statistics()
        
        # Start auto-refresh
        self.auto_refresh()
    
    def create_sidebar(self):
        """Create the sidebar with controls."""
        sidebar_frame = ctk.CTkFrame(self, width=250, corner_radius=0)
        sidebar_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        sidebar_frame.grid_rowconfigure(8, weight=1)
        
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
        
        ctk.CTkButton(sidebar_frame, text="🧪 Simulate Attack", 
                     command=self.simulate_attack).grid(row=5, column=0, padx=20, pady=5)
        
        ctk.CTkButton(sidebar_frame, text="🗑️ Clear Logs", 
                     command=self.clear_logs).grid(row=6, column=0, padx=20, pady=5)
        
        # Separator
        separator = ttk.Separator(sidebar_frame, orient='horizontal')
        separator.grid(row=7, column=0, padx=20, pady=10, sticky="ew")
        
        # Statistics Frame
        stats_frame = ctk.CTkFrame(sidebar_frame)
        stats_frame.grid(row=8, column=0, padx=20, pady=10, sticky="nsew")
        
        ctk.CTkLabel(stats_frame, text="📊 STATISTICS", 
                    font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        self.total_attacks_label = ctk.CTkLabel(stats_frame, text="Total Attacks: 0")
        self.total_attacks_label.grid(row=1, column=0, padx=10, pady=2)
        
        self.unique_ips_label = ctk.CTkLabel(stats_frame, text="Unique IPs: 0")
        self.unique_ips_label.grid(row=2, column=0, padx=10, pady=2)
        
        self.top_attacker_label = ctk.CTkLabel(stats_frame, text="Top Attacker: -")
        self.top_attacker_label.grid(row=3, column=0, padx=10, pady=2)
    
    def create_main_content(self):
        """Create the main content area with logs display."""
        main_frame = ctk.CTkFrame(self)
        main_frame.grid(row=0, column=1, sticky="nsew", padx=(0, 10), pady=10)
        main_frame.grid_rowconfigure(1, weight=1)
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
        
        # Logs Table
        table_frame = ctk.CTkFrame(main_frame)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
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
        """Background monitoring loop."""
        while self.is_monitoring:
            # Simulate random attacks for demonstration
            if time.time() % 5 < 1:  # Roughly every 5 seconds
                self.simulate_random_attack()
            time.sleep(1)
    
    def simulate_random_attack(self):
        """Simulate a random attack."""
        import random
        
        ips = ["192.168.1.100", "10.0.0.15", "172.16.0.5", "203.0.113.10", "192.168.1.200"]
        usernames = ["admin", "root", "user", "guest", "test"]
        passwords = ["password", "123456", "admin", "root", "toor"]
        
        ip = random.choice(ips)
        username = random.choice(usernames)
        password = random.choice(passwords)
        
        self.attack_logger.log_attack(ip, username, password)
        self.after(0, self.refresh_logs)
    
    def simulate_attack(self):
        """Simulate an attack from user input."""
        dialog = AttackSimulationDialog(self)
        self.wait_window(dialog)
        
        if dialog.result:
            ip, username, password = dialog.result
            self.attack_logger.log_attack(ip, username, password)
            self.refresh_logs()
            self.update_statistics()
    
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
        
        # Top attacker
        if logs:
            ip_counts = {}
            for log in logs:
                ip_counts[log.ip_address] = ip_counts.get(log.ip_address, 0) + 1
            
            top_ip = max(ip_counts.items(), key=lambda x: x[1])
            self.top_attacker_label.configure(text=f"Top Attacker: {top_ip[0]} ({top_ip[1]} attacks)")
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
    
    def clear_logs(self):
        """Clear all logs."""
        if messagebox.askyesno("Clear Logs", "Are you sure you want to clear all attack logs?"):
            self.attack_logger.clear_logs()
            self.attack_logger.save_to_file()
            self.refresh_logs()
            self.update_statistics()
            messagebox.showinfo("Success", "All logs cleared!")
    
    def auto_refresh(self):
        """Auto-refresh the display every 5 seconds."""
        if self.is_monitoring:
            self.refresh_logs()
            self.update_statistics()
        self.after(5000, self.auto_refresh)


class AttackSimulationDialog(ctk.CTkToplevel):
    """Dialog for simulating attacks."""
    
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Simulate Attack")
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
        self.ip_entry.insert(0, "192.168.1.100")
        
        # Username
        ctk.CTkLabel(frame, text="Username:").grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.username_entry = ctk.CTkEntry(frame, width=200)
        self.username_entry.grid(row=1, column=1, padx=10, pady=10)
        self.username_entry.insert(0, "admin")
        
        # Password
        ctk.CTkLabel(frame, text="Password:").grid(row=2, column=0, padx=10, pady=10, sticky="w")
        self.password_entry = ctk.CTkEntry(frame, width=200, show="*")
        self.password_entry.grid(row=2, column=1, padx=10, pady=10)
        self.password_entry.insert(0, "password")
        
        # Buttons
        button_frame = ctk.CTkFrame(frame)
        button_frame.grid(row=3, column=0, columnspan=2, pady=20)
        
        ctk.CTkButton(button_frame, text="Simulate", command=self.simulate).pack(side="left", padx=10)
        ctk.CTkButton(button_frame, text="Cancel", command=self.destroy).pack(side="left", padx=10)
    
    def simulate(self):
        """Get form data and close dialog."""
        ip = self.ip_entry.get().strip()
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()
        
        if ip and username and password:
            self.result = (ip, username, password)
            self.destroy()
        else:
            messagebox.showerror("Error", "Please fill in all fields!")


def main():
    """Main function to run the GUI."""
    app = HoneypotGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
