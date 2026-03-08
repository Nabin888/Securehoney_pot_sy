#!/usr/bin/env python3
"""
Enhanced Honeypot Dashboard with Advanced UI/UX Features.
Professional-grade monitoring interface with real-time capabilities.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
import threading
import time
import json
import os
from datetime import datetime
from typing import Optional, List, Dict
import math

from database.database_manager import DatabaseManager
from brute_force_detector import BruteForceDetector, BruteForceSimulator
from server.attack_logger import AttackLogger


class ModernDashboard(ctk.CTk):
    """Modern, professional honeypot monitoring dashboard."""
    
    def __init__(self):
        super().__init__()
        
        # Configure window
        self.title("🛡️ HONEYPOT COMMAND CENTER - PROFESSIONAL EDITION")
        self.geometry("1800x1200")
        try:
            self.set_appearance_mode("dark")
        except:
            pass
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # Initialize components
        self.db_manager = DatabaseManager()
        self.attack_logger = AttackLogger()
        self.brute_detector = BruteForceDetector(self.attack_logger)
        self.brute_simulator = BruteForceSimulator(self.attack_logger)
        
        # State variables
        self.is_monitoring = False
        self.auto_refresh_enabled = True
        self.alert_thresholds = {
            'attacks_per_minute': 20,
            'risk_score_threshold': 70,
            'unique_ips_per_hour': 15,
            'auto_block_enabled': True,
            'email_alerts': False,
            'webhook_alerts': False
        }
        
        # Real-time data
        self.real_time_data = {
            'current_attacks_per_minute': 0,
            'total_attacks_today': 0,
            'active_threats': 0,
            'blocked_ips': 0,
            'system_health': 'operational',
            'last_update': datetime.now()
        }
        
        # Create enhanced UI
        self.create_header_bar()
        self.create_sidebar()
        self.create_main_dashboard()
        self.create_bottom_status_bar()
        
        # Load initial data
        self.refresh_all_data()
        
        # Start auto-refresh
        self.start_auto_refresh()
        
        # Apply modern styling
        self.apply_modern_styling()
    
    def apply_modern_styling(self):
        """Apply modern styling to the interface."""
        # Configure custom colors
        self.colors = {
            'primary': '#00ff41',
            'secondary': '#ff0040',
            'warning': '#ffaa00',
            'info': '#00aaff',
            'success': '#00ff88',
            'danger': '#ff4444',
            'dark_bg': '#1a1a1a',
            'panel_bg': '#2d2d2d',
            'border': '#444444'
        }
    
    def create_header_bar(self):
        """Create professional header bar."""
        header_frame = ctk.CTkFrame(self, height=80, corner_radius=0)
        header_frame.grid(row=0, column=0, columnspan=2, sticky="ew", padx=10, pady=(10, 5))
        header_frame.grid_rowconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=1)
        
        # Logo and title
        logo_frame = ctk.CTkFrame(header_frame)
        logo_frame.grid(row=0, column=0, padx=20, pady=10)
        
        title_label = ctk.CTkLabel(logo_frame, text="🛡️ HONEYPOT COMMAND CENTER", 
                                  font=ctk.CTkFont(size=24, weight="bold"))
        title_label.grid(row=0, column=0, padx=10, pady=5)
        
        subtitle_label = ctk.CTkLabel(logo_frame, text="Professional Threat Intelligence Platform", 
                                     font=ctk.CTkFont(size=12), text_color="#888888")
        subtitle_label.grid(row=1, column=0, padx=10, pady=2)
        
        # Status indicators
        status_frame = ctk.CTkFrame(header_frame)
        status_frame.grid(row=0, column=1, padx=20, pady=10, sticky="e")
        
        # System status
        self.system_status_label = ctk.CTkLabel(status_frame, text="● SYSTEM: OPERATIONAL", 
                                              font=ctk.CTkFont(size=14, weight="bold"),
                                              text_color="#00ff41")
        self.system_status_label.grid(row=0, column=0, padx=10, pady=5)
        
        # Monitoring status
        self.monitoring_status_label = ctk.CTkLabel(status_frame, text="● MONITORING: ACTIVE", 
                                                 font=ctk.CTkFont(size=14, weight="bold"),
                                                 text_color="#00ff41")
        self.monitoring_status_label.grid(row=0, column=1, padx=10, pady=5)
        
        # Current time
        self.time_label = ctk.CTkLabel(status_frame, text="", font=ctk.CTkFont(size=12))
        self.time_label.grid(row=0, column=2, padx=10, pady=5)
        self.update_time_display()
    
    def create_sidebar(self):
        """Create enhanced sidebar with controls."""
        sidebar_frame = ctk.CTkScrollableFrame(self, width=350, fg_color="#2d2d2d", corner_radius=10,
                                             scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        sidebar_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=5)
        sidebar_frame.grid_rowconfigure(20, weight=1)
        
        # Monitoring Control Section
        control_section = ctk.CTkFrame(sidebar_frame)
        control_section.grid(row=0, column=0, padx=15, pady=15, sticky="ew")
        
        ctk.CTkLabel(control_section, text="🎮 MONITORING CONTROL", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        # Start/Stop buttons
        button_frame = ctk.CTkFrame(control_section)
        button_frame.grid(row=1, column=0, padx=10, pady=10)
        
        self.start_button = ctk.CTkButton(button_frame, text="🚀 START MONITORING", 
                                        command=self.start_monitoring,
                                        fg_color="#00ff41", hover_color="#00cc33",
                                        width=140, height=40)
        self.start_button.grid(row=0, column=0, padx=5, pady=5)
        
        self.stop_button = ctk.CTkButton(button_frame, text="⏸️ STOP MONITORING", 
                                       command=self.stop_monitoring,
                                       fg_color="#ff4444", hover_color="#cc3333",
                                       width=140, height=40)
        self.stop_button.grid(row=0, column=1, padx=5, pady=5)
        
        # Auto-refresh toggle
        self.auto_refresh_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(control_section, text="🔄 Auto-refresh (5s)", 
                       variable=self.auto_refresh_var,
                       command=self.toggle_auto_refresh).grid(row=2, column=0, padx=10, pady=5)
        
        # Alert Configuration Section
        alert_section = ctk.CTkFrame(sidebar_frame)
        alert_section.grid(row=2, column=0, padx=15, pady=15, sticky="ew")
        
        ctk.CTkLabel(alert_section, text="🚨 ALERT CONFIGURATION", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        # Alert thresholds
        thresholds = [
            ("Attacks/Minute:", "attacks_per_minute", 20),
            ("Risk Score:", "risk_score_threshold", 70),
            ("Unique IPs/Hour:", "unique_ips_per_hour", 15)
        ]
        
        self.threshold_entries = {}
        for i, (label, key, default) in enumerate(thresholds, 1):
            ctk.CTkLabel(alert_section, text=label).grid(row=i, column=0, padx=10, pady=5, sticky="w")
            entry = ctk.CTkEntry(alert_section, width=100)
            entry.grid(row=i, column=1, padx=10, pady=5)
            entry.insert(0, str(default))
            self.threshold_entries[key] = entry
        
        # Alert options
        self.auto_block_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(alert_section, text="🚫 Auto-block high-risk IPs", 
                       variable=self.auto_block_var).grid(row=4, column=0, columnspan=2, padx=10, pady=5)
        
        ctk.CTkButton(alert_section, text="💾 Save Configuration", 
                     command=self.save_alert_config).grid(row=5, column=0, columnspan=2, padx=10, pady=10)
        
        # Attack Simulation Section
        sim_section = ctk.CTkFrame(sidebar_frame)
        sim_section.grid(row=3, column=0, padx=15, pady=15, sticky="ew")
        
        ctk.CTkLabel(sim_section, text="🎭 ATTACK SIMULATION", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        sim_buttons = [
            ("⚡ Rapid Attack", "rapid"),
            ("📚 Dictionary", "dictionary"),
            ("🔢 Sequential", "sequential"),
            ("🌐 Multi-Attacker", "multi")
        ]
        
        for i, (text, attack_type) in enumerate(sim_buttons, 1):
            ctk.CTkButton(sim_section, text=text, 
                         command=lambda t=attack_type: self.simulate_attack(t)).grid(
                row=i, column=0, padx=10, pady=3, sticky="ew")
        
        # Data Management Section
        data_section = ctk.CTkFrame(sidebar_frame)
        data_section.grid(row=4, column=0, padx=15, pady=15, sticky="ew")
        
        ctk.CTkLabel(data_section, text="💾 DATA MANAGEMENT", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        data_buttons = [
            ("📊 Export Data", self.export_data),
            ("🗑️ Cleanup Data", self.cleanup_data),
            ("🔄 Reset Dashboard", self.reset_dashboard)
        ]
        
        for i, (text, command) in enumerate(data_buttons, 1):
            ctk.CTkButton(data_section, text=text, command=command).grid(
                row=i, column=0, padx=10, pady=3, sticky="ew")
        
        # Live Statistics Panel
        stats_section = ctk.CTkFrame(sidebar_frame)
        stats_section.grid(row=5, column=0, padx=15, pady=15, sticky="nsew")
        
        ctk.CTkLabel(stats_section, text="📊 LIVE STATISTICS", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=0, padx=10, pady=10)
        
        self.stats_labels = {}
        stats_items = [
            ('total_attacks', 'Total Attacks:', '0'),
            ('unique_ips', 'Unique IPs:', '0'),
            ('brute_force', 'Brute-Force:', '0'),
            ('blocked_ips', 'Blocked IPs:', '0'),
            ('threat_level', 'Threat Level:', 'LOW'),
            ('uptime', 'Uptime:', '00:00:00')
        ]
        
        for i, (key, label, default) in enumerate(stats_items, 1):
            frame = ctk.CTkFrame(stats_section)
            frame.grid(row=i, column=0, padx=10, pady=5, sticky="ew")
            
            ctk.CTkLabel(frame, text=label).grid(row=0, column=0, padx=5, sticky="w")
            value_label = ctk.CTkLabel(frame, text=default, font=ctk.CTkFont(size=12, weight="bold"))
            value_label.grid(row=0, column=1, padx=5, sticky="e")
            self.stats_labels[key] = value_label
    
    def create_main_dashboard(self):
        """Create main dashboard with multiple panels."""
        main_frame = ctk.CTkFrame(self)
        main_frame.grid(row=1, column=1, sticky="nsew", padx=(5, 10), pady=5)
        main_frame.grid_rowconfigure(1, weight=1)
        main_frame.grid_columnconfigure(0, weight=1)
        
        # Create tabbed interface
        self.dashboard_tabs = ctk.CTkTabview(main_frame)
        self.dashboard_tabs.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        
        # Add tabs
        self.create_overview_tab()
        self.create_attack_logs_tab()
        self.create_threat_analysis_tab()
        self.create_network_map_tab()
        self.create_alerts_tab()
        
        # Set default tab
        self.dashboard_tabs.set("Overview")
        
        # Initialize dashboard with real data
        self.refresh_all_data()
        
        # Start auto-refresh
        self.start_auto_refresh()
    
    def create_overview_tab(self):
        """Create overview dashboard tab with modern card-based layout."""
        tab = self.dashboard_tabs.add("Overview")
        tab.grid_rowconfigure(2, weight=1)
        tab.grid_columnconfigure(2, weight=1)
        
        # Key Metrics Row - Enhanced Cards
        metrics_frame = ctk.CTkFrame(tab, fg_color="#1a1a1a", corner_radius=15)
        metrics_frame.grid(row=0, column=0, columnspan=3, sticky="ew", padx=15, pady=15)
        metrics_frame.grid_rowconfigure(0, weight=1)
        metrics_frame.grid_columnconfigure(3, weight=1)
        
        # Section Header
        header_label = ctk.CTkLabel(metrics_frame, text="📊 SYSTEM OVERVIEW", 
                                  font=ctk.CTkFont(size=18, weight="bold"))
        header_label.grid(row=0, column=0, columnspan=4, padx=20, pady=(15, 10))
        
        # Create enhanced metric cards
        self.metric_cards = {}
        metrics = [
            ("attacks_today", "Attacks Today", "0", "#00ff41", "🎯"),
            ("active_threats", "Active Threats", "0", "#ffaa00", "🚨"),
            ("blocked_ips", "Blocked IPs", "0", "#ff4444", "🚫"),
            ("detection_rate", "Detection Rate", "100%", "#00aaff", "📈")
        ]
        
        for i, (key, title, value, color, icon) in enumerate(metrics):
            card = self.create_enhanced_metric_card(metrics_frame, title, value, color, icon)
            card.grid(row=1, column=i, padx=10, pady=10, sticky="nsew")
            self.metric_cards[key] = card
        
        # Main Content Area - Two Column Layout
        content_frame = ctk.CTkFrame(tab, fg_color="#1a1a1a", corner_radius=15)
        content_frame.grid(row=1, column=0, columnspan=3, sticky="nsew", padx=15, pady=10)
        content_frame.grid_rowconfigure(0, weight=1)
        content_frame.grid_columnconfigure(1, weight=1)
        
        # Left Column - Attack Activity
        left_column = ctk.CTkFrame(content_frame, fg_color="#2d2d2d", corner_radius=12)
        left_column.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        left_column.grid_rowconfigure(1, weight=1)
        left_column.grid_columnconfigure(0, weight=1)
        
        # Attack Activity Header
        activity_header = ctk.CTkFrame(left_column, fg_color="#3d3d3d", corner_radius=8)
        activity_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        activity_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(activity_header, text="📈", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(activity_header, text="REAL-TIME ATTACK ACTIVITY", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        # Enhanced Attack Chart
        self.attack_chart = self.create_enhanced_attack_chart(left_column)
        self.attack_chart.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Right Column - Activity Feed & Top Attackers
        right_column = ctk.CTkFrame(content_frame, fg_color="#2d2d2d", corner_radius=12)
        right_column.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        right_column.grid_rowconfigure(1, weight=1)
        right_column.grid_columnconfigure(0, weight=1)
        
        # Live Activity Feed
        activity_feed_frame = ctk.CTkFrame(right_column, fg_color="#3d3d3d", corner_radius=8)
        activity_feed_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        activity_feed_frame.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(activity_feed_frame, text="📡", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(activity_feed_frame, text="LIVE ACTIVITY FEED", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        self.activity_feed = ctk.CTkTextbox(right_column, fg_color="#1a1a1a", border_width=2, border_color="#444444", 
                                           corner_radius=8, font=ctk.CTkFont(size=11))
        self.activity_feed.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Top Attackers Panel
        attackers_frame = ctk.CTkFrame(tab, fg_color="#1a1a1a", corner_radius=15)
        attackers_frame.grid(row=2, column=0, columnspan=3, sticky="ew", padx=15, pady=(10, 15))
        attackers_frame.grid_rowconfigure(1, weight=1)
        attackers_frame.grid_columnconfigure(0, weight=1)
        
        # Attackers Header
        attackers_header = ctk.CTkFrame(attackers_frame, fg_color="#3d3d3d", corner_radius=8)
        attackers_header.grid(row=0, column=0, sticky="ew", padx=15, pady=15)
        attackers_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(attackers_header, text="🏆", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(attackers_header, text="TOP ATTACKERS LEADERBOARD", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        # Enhanced Attackers Tree
        self.attackers_tree = self.create_enhanced_attackers_tree(attackers_frame)
        self.attackers_tree.grid(row=1, column=0, padx=15, pady=(0, 15), sticky="nsew")
    
    def create_attack_logs_tab(self):
        """Create enhanced attack logs tab."""
        tab = self.dashboard_tabs.add("Attack Logs")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(0, weight=1)
        
        # Filter controls
        filter_frame = ctk.CTkFrame(tab)
        filter_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        
        ctk.CTkLabel(filter_frame, text="🔍 FILTERS").grid(row=0, column=0, padx=10, pady=5)
        
        ctk.CTkLabel(filter_frame, text="IP:").grid(row=0, column=1, padx=5)
        self.ip_filter_entry = ctk.CTkEntry(filter_frame, width=150)
        self.ip_filter_entry.grid(row=0, column=2, padx=5)
        
        ctk.CTkLabel(filter_frame, text="Time:").grid(row=0, column=3, padx=5)
        self.time_filter_combo = ctk.CTkComboBox(filter_frame, values=["All", "1h", "6h", "24h", "7d"])
        self.time_filter_combo.set("24h")
        self.time_filter_combo.grid(row=0, column=4, padx=5)
        
        ctk.CTkButton(filter_frame, text="Apply", command=self.apply_filters).grid(row=0, column=5, padx=5)
        ctk.CTkButton(filter_frame, text="Clear", command=self.clear_filters).grid(row=0, column=6, padx=5)
        
        # Enhanced logs table
        table_frame = ctk.CTkFrame(tab)
        table_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)
        
        self.logs_tree = self.create_enhanced_logs_tree(table_frame)
        self.logs_tree.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
    
    def create_threat_analysis_tab(self):
        """Create enhanced threat analysis tab with modern layout."""
        tab = self.dashboard_tabs.add("Threat Analysis")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(2, weight=1)
        
        # Main Container
        main_container = ctk.CTkFrame(tab, fg_color="#1a1a1a", corner_radius=15)
        main_container.grid(row=0, column=0, columnspan=3, sticky="nsew", padx=15, pady=15)
        main_container.grid_rowconfigure(1, weight=1)
        main_container.grid_columnconfigure(2, weight=1)
        
        # Section Header
        header_label = ctk.CTkLabel(main_container, text="🔍 THREAT INTELLIGENCE ANALYSIS", 
                                  font=ctk.CTkFont(size=18, weight="bold"))
        header_label.grid(row=0, column=0, columnspan=3, padx=20, pady=(15, 10))
        
        # Brute-Force Detection Results - Enhanced Card
        bf_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        bf_frame.grid(row=1, column=0, columnspan=3, sticky="nsew", padx=10, pady=10)
        bf_frame.grid_rowconfigure(1, weight=1)
        bf_frame.grid_columnconfigure(0, weight=1)
        
        # BF Detection Header
        bf_header = ctk.CTkFrame(bf_frame, fg_color="#3d3d3d", corner_radius=8)
        bf_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        bf_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(bf_header, text="🚨", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(bf_header, text="BRUTE-FORCE DETECTION RESULTS", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        # Enhanced BF Results Display
        self.bf_results_frame = ctk.CTkScrollableFrame(bf_frame, fg_color="#1a1a1a", corner_radius=8, 
                                                     scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.bf_results_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Second Row - Attack Patterns & Threat Geography
        # Attack Patterns
        patterns_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        patterns_frame.grid(row=2, column=0, sticky="nsew", padx=10, pady=10)
        patterns_frame.grid_rowconfigure(1, weight=1)
        patterns_frame.grid_columnconfigure(0, weight=1)
        
        patterns_header = ctk.CTkFrame(patterns_frame, fg_color="#3d3d3d", corner_radius=8)
        patterns_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        patterns_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(patterns_header, text="📊", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(patterns_header, text="ATTACK PATTERNS ANALYSIS", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        self.patterns_frame = ctk.CTkScrollableFrame(patterns_frame, fg_color="#1a1a1a", corner_radius=8,
                                                   scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.patterns_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Geographic Distribution
        geo_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        geo_frame.grid(row=2, column=1, sticky="nsew", padx=10, pady=10)
        geo_frame.grid_rowconfigure(1, weight=1)
        geo_frame.grid_columnconfigure(0, weight=1)
        
        geo_header = ctk.CTkFrame(geo_frame, fg_color="#3d3d3d", corner_radius=8)
        geo_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        geo_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(geo_header, text="🌍", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(geo_header, text="THREAT GEOGRAPHY", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        self.geo_frame = ctk.CTkScrollableFrame(geo_frame, fg_color="#1a1a1a", corner_radius=8,
                                              scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.geo_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Threat Statistics Panel
        stats_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        stats_frame.grid(row=2, column=2, sticky="nsew", padx=10, pady=10)
        stats_frame.grid_rowconfigure(1, weight=1)
        stats_frame.grid_columnconfigure(0, weight=1)
        
        stats_header = ctk.CTkFrame(stats_frame, fg_color="#3d3d3d", corner_radius=8)
        stats_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        stats_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(stats_header, text="📈", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(stats_header, text="THREAT STATISTICS", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        self.stats_frame = ctk.CTkScrollableFrame(stats_frame, fg_color="#1a1a1a", corner_radius=8,
                                                  scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.stats_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
    
    def create_network_map_tab(self):
        """Create enhanced network map tab with modern visualization."""
        tab = self.dashboard_tabs.add("Network Map")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(2, weight=1)
        
        # Main Container
        main_container = ctk.CTkFrame(tab, fg_color="#1a1a1a", corner_radius=15)
        main_container.grid(row=0, column=0, columnspan=3, sticky="nsew", padx=15, pady=15)
        main_container.grid_rowconfigure(1, weight=1)
        main_container.grid_columnconfigure(2, weight=1)
        
        # Section Header
        header_label = ctk.CTkLabel(main_container, text="🗺️ NETWORK THREAT INTELLIGENCE", 
                                  font=ctk.CTkFont(size=18, weight="bold"))
        header_label.grid(row=0, column=0, columnspan=3, padx=20, pady=(15, 10))
        
        # Network Threat Map - Main Visualization
        map_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        map_frame.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=10, pady=10)
        map_frame.grid_rowconfigure(1, weight=1)
        map_frame.grid_columnconfigure(0, weight=1)
        
        # Map Header
        map_header = ctk.CTkFrame(map_frame, fg_color="#3d3d3d", corner_radius=8)
        map_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        map_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(map_header, text="🗺️", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(map_header, text="NETWORK THREAT DISTRIBUTION", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        # Enhanced Network Map Display
        self.network_map_frame = ctk.CTkScrollableFrame(map_frame, fg_color="#1a1a1a", corner_radius=8,
                                                      scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.network_map_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Network Statistics Panel
        network_stats_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        network_stats_frame.grid(row=1, column=2, sticky="nsew", padx=10, pady=10)
        network_stats_frame.grid_rowconfigure(1, weight=1)
        network_stats_frame.grid_columnconfigure(0, weight=1)
        
        # Stats Header
        stats_header = ctk.CTkFrame(network_stats_frame, fg_color="#3d3d3d", corner_radius=8)
        stats_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        stats_header.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(stats_header, text="📊", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(stats_header, text="NETWORK STATISTICS", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        # Network Stats Content
        self.network_stats_frame = ctk.CTkScrollableFrame(network_stats_frame, fg_color="#1a1a1a", corner_radius=8,
                                                         scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.network_stats_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        
        # Initialize network map
        self.update_network_map()
    
    def create_alerts_tab(self):
        """Create enhanced alerts tab with modern layout."""
        tab = self.dashboard_tabs.add("Alerts")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_columnconfigure(2, weight=1)
        
        # Main Container
        main_container = ctk.CTkFrame(tab, fg_color="#1a1a1a", corner_radius=15)
        main_container.grid(row=0, column=0, columnspan=3, sticky="nsew", padx=15, pady=15)
        main_container.grid_rowconfigure(2, weight=1)
        main_container.grid_columnconfigure(2, weight=1)
        
        # Section Header
        header_label = ctk.CTkLabel(main_container, text="🚨 SECURITY ALERTS CENTER", 
                                  font=ctk.CTkFont(size=18, weight="bold"))
        header_label.grid(row=0, column=0, columnspan=3, padx=20, pady=(15, 10))
        
        # Alert Statistics Row
        stats_row = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        stats_row.grid(row=1, column=0, columnspan=3, sticky="ew", padx=10, pady=10)
        stats_row.grid_columnconfigure(3, weight=1)
        
        # Alert Stats Cards
        alert_stats = [
            ("critical_alerts", "Critical", "0", "#ff4444", "🚨"),
            ("warning_alerts", "Warnings", "0", "#ffaa00", "⚠️"),
            ("info_alerts", "Info", "0", "#00aaff", "ℹ️"),
            ("resolved_alerts", "Resolved", "0", "#00ff41", "✅")
        ]
        
        self.alert_stat_cards = {}
        for i, (key, title, value, color, icon) in enumerate(alert_stats):
            card = self.create_alert_stat_card(stats_row, title, value, color, icon)
            card.grid(row=0, column=i, padx=10, pady=10, sticky="ew")
            self.alert_stat_cards[key] = card
        
        # Main Alerts Display
        alerts_display_frame = ctk.CTkFrame(main_container, fg_color="#2d2d2d", corner_radius=12)
        alerts_display_frame.grid(row=2, column=0, columnspan=3, sticky="nsew", padx=10, pady=10)
        alerts_display_frame.grid_rowconfigure(1, weight=1)
        alerts_display_frame.grid_columnconfigure(0, weight=1)
        
        # Alerts Header
        alerts_header = ctk.CTkFrame(alerts_display_frame, fg_color="#3d3d3d", corner_radius=8)
        alerts_header.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        alerts_header.grid_columnconfigure(2, weight=1)
        
        ctk.CTkLabel(alerts_header, text="🚨", font=ctk.CTkFont(size=20)).grid(row=0, column=0, padx=10, pady=8)
        ctk.CTkLabel(alerts_header, text="RECENT SECURITY ALERTS", 
                    font=ctk.CTkFont(size=16, weight="bold")).grid(row=0, column=1, padx=10, pady=8, sticky="w")
        
        # Alert Controls
        ctk.CTkButton(alerts_header, text="🔄 Refresh", command=self.refresh_alerts,
                     fg_color="#00ff41", hover_color="#00cc33", width=80, height=30).grid(row=0, column=2, padx=10, pady=5, sticky="e")
        
        # Enhanced Alerts Display
        self.alerts_frame = ctk.CTkScrollableFrame(alerts_display_frame, fg_color="#1a1a1a", corner_radius=8,
                                                 scrollbar_button_color="#00ff41", scrollbar_button_hover_color="#00cc33")
        self.alerts_frame.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
    
    def create_enhanced_metric_card(self, parent, title, value, color, icon):
        """Create an enhanced metric card widget with icon and modern styling."""
        card = ctk.CTkFrame(parent, fg_color="#2d2d2d", corner_radius=12, border_width=2, border_color=color)
        card.grid_rowconfigure(1, weight=1)
        card.grid_columnconfigure(1, weight=1)
        
        # Icon
        icon_label = ctk.CTkLabel(card, text=icon, font=ctk.CTkFont(size=24), text_color=color)
        icon_label.grid(row=0, column=0, padx=15, pady=(15, 5), sticky="w")
        
        # Title
        title_label = ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=12), text_color="#888888")
        title_label.grid(row=0, column=1, padx=15, pady=(15, 5), sticky="e")
        
        # Value
        value_label = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=28, weight="bold"), text_color=color)
        value_label.grid(row=1, column=0, columnspan=2, padx=15, pady=(0, 15))
        
        return card
    
    def create_alert_stat_card(self, parent, title, value, color, icon):
        """Create an alert statistics card."""
        card = ctk.CTkFrame(parent, fg_color="#1a1a1a", corner_radius=10, border_width=1, border_color=color)
        card.grid_rowconfigure(1, weight=1)
        card.grid_columnconfigure(1, weight=1)
        
        # Icon and Title
        icon_label = ctk.CTkLabel(card, text=icon, font=ctk.CTkFont(size=18), text_color=color)
        icon_label.grid(row=0, column=0, padx=10, pady=(10, 5), sticky="w")
        
        title_label = ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=11, weight="bold"), text_color="#cccccc")
        title_label.grid(row=0, column=1, padx=10, pady=(10, 5), sticky="e")
        
        # Value
        value_label = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=20, weight="bold"), text_color=color)
        value_label.grid(row=1, column=0, columnspan=2, padx=10, pady=(0, 10))
        
        return card
    
    def create_enhanced_attack_chart(self, parent):
        """Create enhanced attack activity chart."""
        chart_frame = ctk.CTkFrame(parent, fg_color="#1a1a1a", corner_radius=8)
        chart_frame.grid_rowconfigure(0, weight=1)
        chart_frame.grid_columnconfigure(0, weight=1)
        
        # Enhanced chart display
        self.chart_text = ctk.CTkTextbox(chart_frame, fg_color="#0a0a0a", border_width=1, border_color="#333333", 
                                       corner_radius=6, font=ctk.CTkFont(size=10, family="Courier"))
        self.chart_text.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        return chart_frame
    
    def create_enhanced_attackers_tree(self, parent):
        """Create enhanced top attackers tree view."""
        tree_frame = ctk.CTkFrame(parent, fg_color="#1a1a1a", corner_radius=8)
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        
        columns = ('Rank', 'IP Address', 'Attempts', 'Risk Score', 'Status', 'Last Activity')
        tree = ttk.Treeview(tree_frame, columns=columns, show='headings', height=12)
        
        column_widths = {'Rank': 60, 'IP Address': 140, 'Attempts': 80, 'Risk Score': 90, 'Status': 100, 'Last Activity': 120}
        
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=column_widths.get(col, 100))
        
        scrollbar = ttk.Scrollbar(tree_frame, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        
        tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        
        # Enhanced style
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Treeview', background='#0a0a0a', foreground='white', 
                       fieldbackground='#0a0a0a', bordercolor='#333333')
        style.configure('Treeview.Heading', background='#2d2d2d', foreground='white', font=('Arial', 10, 'bold'))
        style.map('Treeview', background=[('selected', '#00ff41')], foreground=[('selected', '#000000')])
        
        return tree
    
    def create_attack_chart(self, parent):
        """Create attack activity chart."""
        chart_frame = ctk.CTkFrame(parent)
        chart_frame.grid_rowconfigure(0, weight=1)
        chart_frame.grid_columnconfigure(0, weight=1)
        
        # Simple text-based chart (can be enhanced with matplotlib)
        self.chart_text = ctk.CTkTextbox(chart_frame, height=200)
        self.chart_text.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        return chart_frame
    
    def create_attackers_tree(self, parent):
        """Create top attackers tree view."""
        tree_frame = ctk.CTkFrame(parent)
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        
        columns = ('IP', 'Attempts', 'Risk Score', 'Status', 'Last Seen')
        tree = ttk.Treeview(tree_frame, columns=columns, show='headings', height=10)
        
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=100)
        
        scrollbar = ttk.Scrollbar(tree_frame, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        
        tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Treeview', background='#2d2d2d', foreground='white', 
                       fieldbackground='#2d2d2d', bordercolor='#2d2d2d')
        style.configure('Treeview.Heading', background='#3d3d3d', foreground='white')
        
        return tree
    
    def create_enhanced_logs_tree(self, parent):
        """Create enhanced attack logs tree view."""
        tree_frame = ctk.CTkFrame(parent)
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        
        columns = ('ID', 'Timestamp', 'IP', 'Username', 'Password', 'Status', 'Risk', 'Type')
        tree = ttk.Treeview(tree_frame, columns=columns, show='headings', height=25)
        
        column_widths = {'ID': 60, 'Timestamp': 150, 'IP': 120, 'Username': 100, 
                        'Password': 100, 'Status': 80, 'Risk': 60, 'Type': 120}
        
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=column_widths.get(col, 100))
        
        scrollbar = ttk.Scrollbar(tree_frame, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        
        tree.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        scrollbar.grid(row=0, column=1, sticky="ns", pady=10)
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Treeview', background='#2d2d2d', foreground='white', 
                       fieldbackground='#2d2d2d', bordercolor='#2d2d2d')
        style.configure('Treeview.Heading', background='#3d3d3d', foreground='white')
        
        return tree
    
    def create_bottom_status_bar(self):
        """Create bottom status bar."""
        status_frame = ctk.CTkFrame(self, height=40, corner_radius=0)
        status_frame.grid(row=2, column=0, columnspan=2, sticky="ew", padx=10, pady=(5, 10))
        status_frame.grid_rowconfigure(0, weight=1)
        status_frame.grid_columnconfigure(1, weight=1)
        
        # Status indicators
        self.status_text = ctk.CTkLabel(status_frame, text="System Ready", font=ctk.CTkFont(size=12))
        self.status_text.grid(row=0, column=0, padx=15, pady=10)
        
        # Performance metrics
        self.performance_text = ctk.CTkLabel(status_frame, text="", font=ctk.CTkFont(size=12))
        self.performance_text.grid(row=0, column=1, padx=15, pady=10, sticky="e")
    
    def update_time_display(self):
        """Update time display."""
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.time_label.configure(text=f"🕐 {current_time}")
        self.after(1000, self.update_time_display)
    
    def start_monitoring(self):
        """Start monitoring system."""
        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitoring_status_label.configure(text="● MONITORING: ACTIVE", text_color="#00ff41")
            self.system_status_label.configure(text="● SYSTEM: MONITORING", text_color="#00ff41")
            
            # Start monitoring thread
            self.monitoring_thread = threading.Thread(target=self.monitoring_loop, daemon=True)
            self.monitoring_thread.start()
            
            self.add_activity_feed_entry("🚀 Monitoring system started", "info")
            self.db_manager.log_system_event("monitoring_started", "Professional dashboard monitoring activated", {}, "info")
    
    def stop_monitoring(self):
        """Stop monitoring system."""
        if self.is_monitoring:
            self.is_monitoring = False
            self.monitoring_status_label.configure(text="● MONITORING: STOPPED", text_color="#ff4444")
            self.system_status_label.configure(text="● SYSTEM: OPERATIONAL", text_color="#00ff41")
            
            self.add_activity_feed_entry("⏸️ Monitoring system stopped", "warning")
            self.db_manager.log_system_event("monitoring_stopped", "Professional dashboard monitoring deactivated", {}, "warning")
    
    def monitoring_loop(self):
        """Main monitoring loop."""
        while self.is_monitoring:
            try:
                # Simulate random attacks for demonstration
                if time.time() % 12 < 2:  # Every 12 seconds for 2 seconds
                    self.simulate_random_attack()
                
                # Update real-time metrics
                self.update_real_time_metrics()
                
                time.sleep(2)
            except Exception as e:
                print(f"Monitoring error: {e}")
                time.sleep(5)
    
    def simulate_random_attack(self):
        """Simulate random attack."""
        import random
        
        ips = ["192.168.1.100", "10.0.0.15", "172.16.0.5", "203.0.113.10", "192.168.1.200"]
        usernames = ["admin", "root", "user", "guest", "test", "administrator"]
        passwords = ["password", "123456", "admin", "root", "toor", "guest"]
        
        ip = random.choice(ips)
        username = random.choice(usernames)
        password = random.choice(passwords)
        
        self.attack_logger.log_attack(ip, username, password)
        self.add_activity_feed_entry(f"🎯 Attack from {ip}: {username}/{password}", "warning")
    
    def simulate_attack(self, attack_type):
        """Simulate specific attack type."""
        import random
        ip = f"192.168.1.{random.randint(100, 200)}"
        
        def run_simulation():
            attempts = self.brute_simulator.simulate_brute_force_attack(ip, attack_type, 10)
            self.after(0, lambda: self.after_simulation(ip, attack_type, attempts))
            self.update_real_time_statistics()  # Add this line to trigger real-time statistics updates
        
        threading.Thread(target=run_simulation, daemon=True).start()
        self.add_activity_feed_entry(f"🎭 {attack_type.upper()} attack simulation started from {ip}", "info")
    
    def after_simulation(self, ip, attack_type, attempts):
        """Handle post-simulation updates."""
        # Add activity feed entry
        self.add_activity_feed_entry(f"✅ {attack_type.upper()} attack simulation completed: {attempts} attempts from {ip}", "success")
        
        # Force immediate refresh of all data
        self.refresh_all_data()
        
        # Update specific components
        try:
            self.update_real_time_statistics()
            self.refresh_attack_logs()
            self.refresh_brute_force_results()
            self.refresh_top_attackers()
        except Exception as e:
            print(f"Error in post-simulation update: {e}")
    
    def add_activity_feed_entry(self, message, level="info"):
        """Add entry to activity feed."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        level_emoji = {
            "info": "📢",
            "warning": "⚠️",
            "error": "❌",
            "success": "✅",
            "critical": "🚨"
        }
        
        emoji = level_emoji.get(level, "📢")
        
        entry = f"{emoji} [{timestamp}] {message}\n"
        self.activity_feed.insert("end", entry)
        self.activity_feed.see("end")
        
        # Limit feed size
        lines = self.activity_feed.get("1.0", "end").split('\n')
        if len(lines) > 50:
            self.activity_feed.delete("1.0", "2.0")
    
    def update_real_time_metrics(self):
        """Update real-time metrics."""
        # Get current statistics
        all_logs = self.attack_logger.get_logs()
        
        # Calculate metrics
        self.real_time_data['total_attacks_today'] = len(all_logs)
        self.real_time_data['unique_ips'] = len(set(log.ip_address for log in all_logs))
        
        # Get brute-force results
        bf_results = self.brute_detector.scan_all_ips()
        self.real_time_data['active_threats'] = len(bf_results)
        
        # Update metric cards
        self.metric_cards['attacks_today'].children[1].configure(text=str(len(all_logs)))
        self.metric_cards['active_threats'].children[1].configure(text=str(len(bf_results)))
        
        # Update statistics panel
        self.stats_labels['total_attacks'].configure(text=str(len(all_logs)))
        self.stats_labels['unique_ips'].configure(text=str(len(set(log.ip_address for log in all_logs))))
        self.stats_labels['brute_force'].configure(text=str(len(bf_results)))
        
        # Update threat level
        threat_level = "LOW"
        if len(bf_results) > 5:
            threat_level = "HIGH"
        elif len(bf_results) > 2:
            threat_level = "MEDIUM"
        
        threat_colors = {"LOW": "#00ff41", "MEDIUM": "#ffaa00", "HIGH": "#ff4444"}
        self.stats_labels['threat_level'].configure(text=threat_level, text_color=threat_colors.get(threat_level, "#00ff41"))
    
    def refresh_all_data(self):
        """Refresh all dashboard data."""
        try:
            # Update attack logs
            self.refresh_attack_logs()
            
            # Update real-time statistics
            self.update_real_time_statistics()
            
            # Update brute-force detection
            self.refresh_brute_force_results()
            
            # Update top attackers
            self.refresh_top_attackers()
            
            # Update attack patterns
            self.refresh_attack_patterns()
            
            # Update alerts
            self.refresh_alerts()
            
            # Update network map
            self.update_network_map()
            
            # Update attack chart
            self.update_attack_chart()
            
            # Update status bar
            self.update_status_bar()
            
        except Exception as e:
            print(f"Error refreshing data: {e}")
    
    def update_real_time_statistics(self):
        """Update real-time statistics on main dashboard."""
        try:
            # Get current statistics
            all_logs = self.attack_logger.get_logs()
            bf_results = self.brute_detector.scan_all_ips()
            
            # Calculate attacks today
            today = datetime.now().date()
            attacks_today = len([log for log in all_logs if log.timestamp.date() == today])
            
            # Calculate active threats
            active_threats = len(bf_results)
            
            # Calculate blocked IPs (from database or simulate)
            try:
                # Try to get from database
                blocked_ips = len(self.db_manager.get_blocked_ips())
            except AttributeError:
                # Fallback to simulation
                blocked_ips = len(set(log.ip_address for log in all_logs if log.status == 'blocked'))
            except Exception:
                blocked_ips = 0
            
            # Calculate detection rate (simulate)
            detection_rate = "98.5%" if attacks_today > 0 else "100%"
            
            # Update metric cards if they exist
            if hasattr(self, 'metric_cards') and self.metric_cards:
                try:
                    # Update attacks today
                    if 'attacks_today' in self.metric_cards:
                        card = self.metric_cards['attacks_today']
                        if len(card.winfo_children()) > 1:
                            card.children[1].configure(text=str(attacks_today))
                    
                    # Update active threats
                    if 'active_threats' in self.metric_cards:
                        card = self.metric_cards['active_threats']
                        if len(card.winfo_children()) > 1:
                            card.children[1].configure(text=str(active_threats))
                    
                    # Update blocked IPs
                    if 'blocked_ips' in self.metric_cards:
                        card = self.metric_cards['blocked_ips']
                        if len(card.winfo_children()) > 1:
                            card.children[1].configure(text=str(blocked_ips))
                    
                    # Update detection rate
                    if 'detection_rate' in self.metric_cards:
                        card = self.metric_cards['detection_rate']
                        if len(card.winfo_children()) > 1:
                            card.children[1].configure(text=detection_rate)
                except Exception as card_error:
                    print(f"Error updating metric cards: {card_error}")
            
            # Update live statistics panel
            if hasattr(self, 'stats_labels'):
                try:
                    self.stats_labels['total_attacks'].configure(text=str(len(all_logs)))
                    self.stats_labels['unique_ips'].configure(text=str(len(set(log.ip_address for log in all_logs)))
                    self.stats_labels['brute_force'].configure(text=str(active_threats))
                    self.stats_labels['threat_level'].configure(text="HIGH" if active_threats > 5 else "MEDIUM" if active_threats > 2 else "LOW")
                except Exception as stats_error:
                    print(f"Error updating stats labels: {stats_error}")
            
            # Add activity feed entry for significant events
            if attacks_today > 0 and attacks_today % 10 == 0:
                self.add_activity_feed_entry(f"📊 {attacks_today} attacks detected today", "info")
            
            if active_threats > 0:
                self.add_activity_feed_entry(f"🚨 {active_threats} active threats detected", "warning")
                
        except Exception as e:
            print(f"Error updating real-time statistics: {e}")
            import traceback
            traceback.print_exc()
    
    def refresh_attack_logs(self):
        """Refresh attack logs display."""
        # Clear existing items
        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)
        
        # Get recent logs
        logs = self.attack_logger.get_logs()[-50:]  # Last 50 logs
        
        for log in reversed(logs):
            self.logs_tree.insert('', 'end', values=(
                len(self.attack_logger.get_logs()) - logs.index(log),  # ID
                log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                log.ip_address,
                log.username,
                log.password,
                log.status,
                "N/A",  # Risk score (would need detection)
                "Unknown"  # Attack type
            ))
    
    def refresh_brute_force_results(self):
        """Refresh brute-force detection results with enhanced display."""
        # Clear existing widgets from scrollable frame
        for widget in self.bf_results_frame.winfo_children():
            widget.destroy()
        
        bf_results = self.brute_detector.scan_all_ips()
        
        if not bf_results:
            # No results message
            no_results_frame = ctk.CTkFrame(self.bf_results_frame, fg_color="#2d2d2d", corner_radius=8)
            no_results_frame.pack(fill="x", padx=10, pady=10)
            
            ctk.CTkLabel(no_results_frame, text="✅", font=ctk.CTkFont(size=20), text_color="#00ff41").pack(side="left", padx=10, pady=10)
            ctk.CTkLabel(no_results_frame, text="No brute-force attacks detected", 
                        font=ctk.CTkFont(size=14, weight="bold"), text_color="#00ff41").pack(side="left", padx=10, pady=10)
            return
        
        # Display each result as a card
        for i, result in enumerate(bf_results):
            result_card = ctk.CTkFrame(self.bf_results_frame, fg_color="#2d2d2d", corner_radius=10, 
                                     border_width=1, border_color="#ff4444")
            result_card.pack(fill="x", padx=10, pady=5)
            result_card.grid_columnconfigure(2, weight=1)
            
            # Threat level indicator
            risk_score = result['risk_score']
            if risk_score >= 80:
                threat_color = "#ff4444"
                threat_icon = "🚨"
                threat_text = "CRITICAL"
            elif risk_score >= 60:
                threat_color = "#ffaa00"
                threat_icon = "⚠️"
                threat_text = "HIGH"
            else:
                threat_color = "#ffaa00"
                threat_icon = "⚠️"
                threat_text = "MEDIUM"
            
            # Header row
            header_frame = ctk.CTkFrame(result_card, fg_color="#3d3d3d", corner_radius=6)
            header_frame.grid(row=0, column=0, columnspan=3, sticky="ew", padx=5, pady=5)
            header_frame.grid_columnconfigure(1, weight=1)
            
            ctk.CTkLabel(header_frame, text=threat_icon, font=ctk.CTkFont(size=16), text_color=threat_color).grid(row=0, column=0, padx=8, pady=5)
            ctk.CTkLabel(header_frame, text=f"ATTACKER: {result['ip_address']}", 
                        font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=1, padx=8, pady=5, sticky="w")
            ctk.CTkLabel(header_frame, text=f"{threat_text}", 
                        font=ctk.CTkFont(size=12, weight="bold"), text_color=threat_color).grid(row=0, column=2, padx=8, pady=5)
            
            # Details row
            details_frame = ctk.CTkFrame(result_card, fg_color="#1a1a1a", corner_radius=6)
            details_frame.grid(row=1, column=0, columnspan=3, sticky="ew", padx=5, pady=(0, 5))
            details_frame.grid_columnconfigure(1, weight=1)
            
            # Left column - Risk and attempts
            left_col = ctk.CTkFrame(details_frame, fg_color="transparent")
            left_col.grid(row=0, column=0, padx=10, pady=8, sticky="w")
            
            ctk.CTkLabel(left_col, text=f"Risk Score: {risk_score}/100", 
                        font=ctk.CTkFont(size=11), text_color=threat_color).pack(anchor="w")
            ctk.CTkLabel(left_col, text=f"Total Attempts: {result['total_attempts']}", 
                        font=ctk.CTkFont(size=11), text_color="#cccccc").pack(anchor="w")
            ctk.CTkLabel(left_col, text=f"Time Window: {result['time_window']} min", 
                        font=ctk.CTkFont(size=11), text_color="#888888").pack(anchor="w")
            
            # Right column - Detection methods
            right_col = ctk.CTkFrame(details_frame, fg_color="transparent")
            right_col.grid(row=0, column=1, padx=10, pady=8, sticky="ew")
            right_col.grid_columnconfigure(0, weight=1)
            
            ctk.CTkLabel(right_col, text="Detection Methods:", 
                        font=ctk.CTkFont(size=11, weight="bold"), text_color="#888888").pack(anchor="w")
            methods_text = ", ".join(result['detection_methods'])
            ctk.CTkLabel(right_col, text=methods_text, 
                        font=ctk.CTkFont(size=10), text_color="#cccccc", wraplength=200).pack(anchor="w")
            
            # Metrics if available
            metrics = result.get('metrics', {})
            if metrics:
                metrics_frame = ctk.CTkFrame(details_frame, fg_color="#0a0a0a", corner_radius=4)
                metrics_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 8))
                
                metrics_text = f"Rate: {metrics.get('attempts_per_second', 0):.1f}/s | " \
                               f"Users: {metrics.get('unique_usernames', 0)} | " \
                               f"Passwords: {metrics.get('unique_passwords', 0)}"
                ctk.CTkLabel(metrics_frame, text=metrics_text, 
                            font=ctk.CTkFont(size=10), text_color="#888888").pack(padx=8, pady=4)
    
    def refresh_top_attackers(self):
        """Refresh top attackers display."""
        # Clear existing items
        for item in self.attackers_tree.get_children():
            self.attackers_tree.delete(item)
        
        # Get top attackers
        top_attackers = self.brute_detector.get_top_attackers(10)
        
        for attacker in top_attackers:
            status = "🚨 THREAT" if attacker['is_brute_force'] else "⚠️ SUSPICIOUS"
            risk_score = attacker.get('risk_score', 0)
            
            self.attackers_tree.insert('', 'end', values=(
                attacker['ip_address'],
                attacker['total_attempts'],
                f"{risk_score}/100",
                status,
                "Recent"  # Would need timestamp
            ))
    
    def refresh_attack_patterns(self):
        """Refresh attack patterns analysis with enhanced display."""
        # Clear existing widgets
        for widget in self.patterns_frame.winfo_children():
            widget.destroy()
        
        # Get attack statistics
        all_logs = self.attack_logger.get_logs()
        
        if not all_logs:
            no_data_frame = ctk.CTkFrame(self.patterns_frame, fg_color="#2d2d2d", corner_radius=8)
            no_data_frame.pack(fill="x", padx=10, pady=10)
            
            ctk.CTkLabel(no_data_frame, text="📊", font=ctk.CTkFont(size=20), text_color="#00aaff").pack(side="left", padx=10, pady=10)
            ctk.CTkLabel(no_data_frame, text="No attack data available for analysis", 
                        font=ctk.CTkFont(size=14), text_color="#00aaff").pack(side="left", padx=10, pady=10)
            return
        
        # Analyze patterns
        username_counts = {}
        password_counts = {}
        ip_counts = {}
        
        for log in all_logs:
            username_counts[log.username] = username_counts.get(log.username, 0) + 1
            password_counts[log.password] = password_counts.get(log.password, 0) + 1
            ip_counts[log.ip_address] = ip_counts.get(log.ip_address, 0) + 1
        
        # Create analysis cards
        
        # Summary Card
        summary_card = ctk.CTkFrame(self.patterns_frame, fg_color="#2d2d2d", corner_radius=10)
        summary_card.pack(fill="x", padx=10, pady=5)
        
        summary_header = ctk.CTkFrame(summary_card, fg_color="#3d3d3d", corner_radius=6)
        summary_header.pack(fill="x", padx=5, pady=5)
        
        ctk.CTkLabel(summary_header, text="📊", font=ctk.CTkFont(size=16), text_color="#00aaff").pack(side="left", padx=8, pady=5)
        ctk.CTkLabel(summary_header, text="ATTACK PATTERN SUMMARY", 
                    font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=8, pady=5)
        
        summary_content = ctk.CTkFrame(summary_card, fg_color="#1a1a1a", corner_radius=6)
        summary_content.pack(fill="x", padx=5, pady=(0, 5))
        
        stats_text = f"Total Attacks: {len(all_logs)} | Unique Usernames: {len(username_counts)} | " \
                   f"Unique Passwords: {len(password_counts)} | Unique IPs: {len(ip_counts)}"
        ctk.CTkLabel(summary_content, text=stats_text, 
                    font=ctk.CTkFont(size=11), text_color="#cccccc").pack(padx=10, pady=8)
        
        # Top Usernames Card
        self._create_top_items_card(self.patterns_frame, "👥", "TOP TARGETED USERNAMES", 
                                   username_counts, "#ffaa00")
        
        # Top Passwords Card
        self._create_top_items_card(self.patterns_frame, "🔑", "MOST USED PASSWORDS", 
                                   password_counts, "#ff4444")
        
        # Top IPs Card
        self._create_top_items_card(self.patterns_frame, "🌐", "MOST ACTIVE IPS", 
                                   ip_counts, "#00ff41")
    
    def _create_top_items_card(self, parent, icon, title, items_dict, color):
        """Helper method to create top items card."""
        card = ctk.CTkFrame(parent, fg_color="#2d2d2d", corner_radius=10)
        card.pack(fill="x", padx=10, pady=5)
        
        header = ctk.CTkFrame(card, fg_color="#3d3d3d", corner_radius=6)
        header.pack(fill="x", padx=5, pady=5)
        
        ctk.CTkLabel(header, text=icon, font=ctk.CTkFont(size=16), text_color=color).pack(side="left", padx=8, pady=5)
        ctk.CTkLabel(header, text=title, font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=8, pady=5)
        
        content = ctk.CTkFrame(card, fg_color="#1a1a1a", corner_radius=6)
        content.pack(fill="x", padx=5, pady=(0, 5))
        
        # Show top 5 items
        top_items = sorted(items_dict.items(), key=lambda x: x[1], reverse=True)[:5]
        for i, (item, count) in enumerate(top_items, 1):
            item_frame = ctk.CTkFrame(content, fg_color="transparent")
            item_frame.pack(fill="x", padx=10, pady=2)
            
            ctk.CTkLabel(item_frame, text=f"{i}.", font=ctk.CTkFont(size=10), 
                        text_color="#888888").pack(side="left", padx=(0, 5))
            ctk.CTkLabel(item_frame, text=str(item), font=ctk.CTkFont(size=11), 
                        text_color="#cccccc").pack(side="left", padx=5)
            ctk.CTkLabel(item_frame, text=f"({count} attempts)", font=ctk.CTkFont(size=10), 
                        text_color=color).pack(side="right", padx=5)
    
    def refresh_alerts(self):
        """Refresh alerts display with enhanced interface."""
        # Clear existing widgets
        for widget in self.alerts_frame.winfo_children():
            widget.destroy()
        
        # Get system events
        events = self.db_manager.get_system_events(limit=20)
        
        if not events:
            no_alerts_frame = ctk.CTkFrame(self.alerts_frame, fg_color="#2d2d2d", corner_radius=8)
            no_alerts_frame.pack(fill="x", padx=10, pady=10)
            
            ctk.CTkLabel(no_alerts_frame, text="ℹ️", font=ctk.CTkFont(size=20), text_color="#00aaff").pack(side="left", padx=10, pady=10)
            ctk.CTkLabel(no_alerts_frame, text="No recent alerts", 
                        font=ctk.CTkFont(size=14), text_color="#00aaff").pack(side="left", padx=10, pady=10)
            return
        
        # Count alert types for statistics
        critical_count = sum(1 for e in events if e['severity'] == 'critical')
        warning_count = sum(1 for e in events if e['severity'] == 'warning')
        info_count = sum(1 for e in events if e['severity'] == 'info')
        
        # Update alert statistics cards
        if hasattr(self, 'alert_stat_cards'):
            self.alert_stat_cards['critical_alerts'].children[1].configure(text=str(critical_count))
            self.alert_stat_cards['warning_alerts'].children[1].configure(text=str(warning_count))
            self.alert_stat_cards['info_alerts'].children[1].configure(text=str(info_count))
        
        # Display alerts as cards
        for event in events:
            alert_card = self._create_alert_card(event)
            alert_card.pack(fill="x", padx=10, pady=5)
    
    def _create_alert_card(self, event):
        """Create an individual alert card."""
        # Determine alert styling based on severity
        severity_config = {
            'critical': {'color': '#ff4444', 'icon': '🚨', 'bg': '#2d1a1a'},
            'warning': {'color': '#ffaa00', 'icon': '⚠️', 'bg': '#2d2a1a'},
            'error': {'color': '#ff4444', 'icon': '❌', 'bg': '#2d1a1a'},
            'info': {'color': '#00aaff', 'icon': 'ℹ️', 'bg': '#1a1a2d'}
        }
        
        config = severity_config.get(event['severity'], severity_config['info'])
        
        card = ctk.CTkFrame(self.alerts_frame, fg_color=config['bg'], corner_radius=10, 
                           border_width=1, border_color=config['color'])
        
        # Header
        header_frame = ctk.CTkFrame(card, fg_color="#3d3d3d", corner_radius=6)
        header_frame.pack(fill="x", padx=5, pady=5)
        header_frame.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(header_frame, text=config['icon'], font=ctk.CTkFont(size=16), 
                    text_color=config['color']).grid(row=0, column=0, padx=8, pady=5)
        ctk.CTkLabel(header_frame, text=event['event_type'].upper(), 
                    font=ctk.CTkFont(size=12, weight="bold"), 
                    text_color=config['color']).grid(row=0, column=1, padx=8, pady=5, sticky="w")
        
        timestamp = event['timestamp'][:19] if event['timestamp'] else 'N/A'
        ctk.CTkLabel(header_frame, text=timestamp, 
                    font=ctk.CTkFont(size=10), text_color="#888888").grid(row=0, column=2, padx=8, pady=5)
        
        # Message
        message_frame = ctk.CTkFrame(card, fg_color="#1a1a1a", corner_radius=6)
        message_frame.pack(fill="x", padx=5, pady=(0, 5))
        
        ctk.CTkLabel(message_frame, text=event['event_message'], 
                    font=ctk.CTkFont(size=11), text_color="#cccccc", 
                    wraplength=400).pack(padx=10, pady=8)
        
        return card
    
    def update_network_map(self):
        """Update network threat map with enhanced display."""
        # Clear existing widgets
        for widget in self.network_map_frame.winfo_children():
            widget.destroy()
        
        for widget in self.network_stats_frame.winfo_children():
            widget.destroy()
        
        # Get attack data for geographic analysis
        all_logs = self.attack_logger.get_logs()
        
        if not all_logs:
            no_data_frame = ctk.CTkFrame(self.network_map_frame, fg_color="#2d2d2d", corner_radius=8)
            no_data_frame.pack(fill="x", padx=10, pady=10)
            
            ctk.CTkLabel(no_data_frame, text="🗺️", font=ctk.CTkFont(size=20), text_color="#00aaff").pack(side="left", padx=10, pady=10)
            ctk.CTkLabel(no_data_frame, text="No network data available", 
                        font=ctk.CTkFont(size=14), text_color="#00aaff").pack(side="left", padx=10, pady=10)
            
            # Update stats frame
            stats_text = "Total Networks: 0\nTotal Attacks: 0\nActive Sources: 0"
            self._create_network_stats_display(stats_text)
            return
        
        # Simulate geographic distribution
        ip_ranges = {
            "192.168.1.0/24": "Local Network",
            "10.0.0.0/8": "Private Network", 
            "172.16.0.0/12": "Private Network",
            "203.0.113.0/24": "Test Network",
            "198.51.100.0/24": "Documentation Network",
            "192.0.2.0/24": "Test Net-2"
        }
        
        # Count attacks by network
        network_counts = {}
        network_details = {}
        
        for log in all_logs:
            for ip_range, network_name in ip_ranges.items():
                if self.ip_in_range(log.ip_address, ip_range):
                    network_counts[network_name] = network_counts.get(network_name, 0) + 1
                    
                    if network_name not in network_details:
                        network_details[network_name] = {'ips': set(), 'attacks': 0}
                    network_details[network_name]['ips'].add(log.ip_address)
                    network_details[network_name]['attacks'] += 1
                    break
        
        # Create network distribution cards
        for network, count in sorted(network_counts.items(), key=lambda x: x[1], reverse=True):
            self._create_network_card(network, count, network_details.get(network, {}))
        
        # Update network statistics
        total_networks = len(network_counts)
        total_attacks = sum(network_counts.values())
        total_sources = sum(len(details['ips']) for details in network_details.values())
        
        stats_text = f"Total Networks: {total_networks}\nTotal Attacks: {total_attacks}\nActive Sources: {total_sources}"
        self._create_network_stats_display(stats_text)
    
    def _create_network_card(self, network_name, attack_count, details):
        """Create a network threat card."""
        # Determine threat level
        if attack_count > 20:
            threat_color = "#ff4444"
            threat_icon = "🚨"
            threat_level = "HIGH"
            bg_color = "#2d1a1a"
        elif attack_count > 10:
            threat_color = "#ffaa00"
            threat_icon = "⚠️"
            threat_level = "MEDIUM"
            bg_color = "#2d2a1a"
        else:
            threat_color = "#00ff41"
            threat_icon = "📍"
            threat_level = "LOW"
            bg_color = "#1a2d1a"
        
        card = ctk.CTkFrame(self.network_map_frame, fg_color=bg_color, corner_radius=10, 
                           border_width=1, border_color=threat_color)
        card.pack(fill="x", padx=10, pady=5)
        card.grid_columnconfigure(2, weight=1)
        
        # Header
        header_frame = ctk.CTkFrame(card, fg_color="#3d3d3d", corner_radius=6)
        header_frame.grid(row=0, column=0, columnspan=3, sticky="ew", padx=5, pady=5)
        header_frame.grid_columnconfigure(1, weight=1)
        
        ctk.CTkLabel(header_frame, text=threat_icon, font=ctk.CTkFont(size=16), 
                    text_color=threat_color).grid(row=0, column=0, padx=8, pady=5)
        ctk.CTkLabel(header_frame, text=network_name.upper(), 
                    font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=1, padx=8, pady=5, sticky="w")
        ctk.CTkLabel(header_frame, text=f"{threat_level}", 
                    font=ctk.CTkFont(size=12, weight="bold"), text_color=threat_color).grid(row=0, column=2, padx=8, pady=5)
        
        # Details
        details_frame = ctk.CTkFrame(card, fg_color="#1a1a1a", corner_radius=6)
        details_frame.grid(row=1, column=0, columnspan=3, sticky="ew", padx=5, pady=(0, 5))
        
        unique_ips = len(details.get('ips', set()))
        details_text = f"Attacks: {attack_count} | Unique IPs: {unique_ips} | Threat Level: {threat_level}"
        ctk.CTkLabel(details_frame, text=details_text, 
                    font=ctk.CTkFont(size=11), text_color="#cccccc").pack(padx=10, pady=8)
    
    def _create_network_stats_display(self, stats_text):
        """Create network statistics display."""
        stats_card = ctk.CTkFrame(self.network_stats_frame, fg_color="#2d2d2d", corner_radius=10)
        stats_card.pack(fill="x", padx=10, pady=10)
        
        stats_header = ctk.CTkFrame(stats_card, fg_color="#3d3d3d", corner_radius=6)
        stats_header.pack(fill="x", padx=5, pady=5)
        
        ctk.CTkLabel(stats_header, text="📊", font=ctk.CTkFont(size=16), 
                    text_color="#00ff41").pack(side="left", padx=8, pady=5)
        ctk.CTkLabel(stats_header, text="NETWORK STATISTICS", 
                    font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=8, pady=5)
        
        stats_content = ctk.CTkFrame(stats_card, fg_color="#1a1a1a", corner_radius=6)
        stats_content.pack(fill="x", padx=5, pady=(0, 5))
        
        for line in stats_text.split("\n"):
            if line.strip():
                ctk.CTkLabel(stats_content, text=line, 
                            font=ctk.CTkFont(size=11), text_color="#cccccc").pack(padx=10, pady=2)
    
    def ip_in_range(self, ip, network_range):
        """Check if IP is in network range (simplified)."""
        if "/" not in network_range:
            return ip.startswith(network_range)
        
        network, prefix = network_range.split("/")
        return ip.startswith(network)
    
    def update_attack_chart(self):
        """Update attack activity chart."""
        self.chart_text.delete("1.0", "end")
        
        # Get recent attacks for chart
        all_logs = self.attack_logger.get_logs()
        
        if not all_logs:
            self.chart_text.insert("end", "No attack data available\n")
            return
        
        # Create simple ASCII chart
        chart_text = "📈 ATTACK ACTIVITY TIMELINE\n"
        chart_text += "=" * 50 + "\n\n"
        
        # Group attacks by hour
        hour_counts = {}
        for log in all_logs[-24:]:  # Last 24 attacks
            hour = log.timestamp.hour
            hour_counts[hour] = hour_counts.get(hour, 0) + 1
        
        # Create chart
        max_count = max(hour_counts.values()) if hour_counts else 1
        
        for hour in range(24):
            count = hour_counts.get(hour, 0)
            bar_length = int((count / max_count) * 30) if max_count > 0 else 0
            bar = "█" * bar_length
            chart_text += f"{hour:02d}:00 |{bar} {count}\n"
        
        self.chart_text.insert("end", chart_text)
    
    def update_status_bar(self):
        """Update status bar."""
        status_text = f"Monitoring: {'Active' if self.is_monitoring else 'Inactive'} | "
        status_text += f"Auto-refresh: {'Enabled' if self.auto_refresh_enabled else 'Disabled'} | "
        status_text += f"Last Update: {datetime.now().strftime('%H:%M:%S')}"
        
        self.status_text.configure(text=status_text)
        
        # Performance metrics
        all_logs = self.attack_logger.get_logs()
        performance_text = f"Attacks: {len(all_logs)} | "
        performance_text += f"Threats: {len(self.brute_detector.scan_all_ips())} | "
        performance_text += f"Memory: Normal"
        
        self.performance_text.configure(text=performance_text)
    
    def toggle_auto_refresh(self):
        """Toggle auto-refresh."""
        self.auto_refresh_enabled = self.auto_refresh_var.get()
        if self.auto_refresh_enabled:
            self.add_activity_feed_entry("🔄 Auto-refresh enabled", "info")
        else:
            self.add_activity_feed_entry("⏸️ Auto-refresh disabled", "warning")
    
    def apply_filters(self):
        """Apply filters to data."""
        ip_filter = self.ip_filter_entry.get().strip()
        time_filter = self.time_filter_combo.get()
        
        self.add_activity_feed_entry(f"🔍 Filters applied: IP={ip_filter}, Time={time_filter}", "info")
        # Implementation would filter the displayed data
        self.refresh_attack_logs()
    
    def clear_filters(self):
        """Clear all filters."""
        self.ip_filter_entry.delete(0, 'end')
        self.time_filter_combo.set("All")
        self.add_activity_feed_entry("🧹 Filters cleared", "info")
        self.refresh_attack_logs()
    
    def save_alert_config(self):
        """Save alert configuration with clear feedback on save location."""
        try:
            # Get configuration values
            self.alert_thresholds['attacks_per_minute'] = int(self.threshold_entries['attacks_per_minute'].get())
            self.alert_thresholds['risk_score_threshold'] = int(self.threshold_entries['risk_score_threshold'].get())
            self.alert_thresholds['unique_ips_per_hour'] = int(self.threshold_entries['unique_ips_per_hour'].get())
            self.alert_thresholds['auto_block_enabled'] = self.auto_block_var.get()
            
            # Save to configuration file
            config_file = "database/alert_config.json"
            os.makedirs(os.path.dirname(config_file), exist_ok=True)
            
            with open(config_file, 'w') as f:
                json.dump(self.alert_thresholds, f, indent=2)
            
            # Show clear feedback about save location
            self.add_activity_feed_entry(f"💾 Alert configuration saved to: {config_file}", "success")
            
            # Show detailed success message
            message = f"Alert configuration saved successfully!\n\n"
            message += f"📁 Save Location: {config_file}\n\n"
            message += f"⚙️ Settings Saved:\n"
            message += f"   • Attacks/Minute: {self.alert_thresholds['attacks_per_minute']}\n"
            message += f"   • Risk Score: {self.alert_thresholds['risk_score_threshold']}\n"
            message += f"   • Unique IPs/Hour: {self.alert_thresholds['unique_ips_per_hour']}\n"
            message += f"   • Auto-Block: {'Enabled' if self.alert_thresholds['auto_block_enabled'] else 'Disabled'}"
            
            messagebox.showinfo("Configuration Saved", message)
            
        except ValueError:
            messagebox.showerror("Error", "Please enter valid numeric values for thresholds")
        except Exception as e:
            messagebox.showerror("Save Error", f"Failed to save configuration: {e}")
    
    def export_data(self):
        """Export dashboard data."""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("CSV files", "*.csv"), ("All files", "*.*")]
        )
        
        if file_path:
            try:
                # Export attack logs
                data = {
                    'attacks': [log.to_dict() for log in self.attack_logger.get_logs()],
                    'brute_force_results': self.brute_detector.scan_all_ips(),
                    'statistics': self.real_time_data,
                    'export_time': datetime.now().isoformat()
                }
                
                with open(file_path, 'w') as f:
                    json.dump(data, f, indent=2, default=str)
                
                self.add_activity_feed_entry(f"📊 Data exported to {file_path}", "success")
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
                self.add_activity_feed_entry("🗑️ Old data cleaned up", "info")
                self.refresh_all_data()
                messagebox.showinfo("Success", "Old data cleaned up successfully")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to cleanup data: {e}")
    
    def reset_dashboard(self):
        """Reset dashboard to initial state."""
        result = messagebox.askyesno(
            "Reset Dashboard", 
            "This will reset all dashboard data. Continue?"
        )
        
        if result:
            self.attack_logger.clear_logs()
            self.add_activity_feed_entry("🔄 Dashboard reset", "warning")
            self.refresh_all_data()
            messagebox.showinfo("Success", "Dashboard reset successfully")
    
    def start_auto_refresh(self):
        """Start auto-refresh loop."""
        if self.auto_refresh_enabled:
            self.refresh_all_data()
        self.after(5000, self.start_auto_refresh)  # Refresh every 5 seconds


def main():
    """Main function to run the enhanced dashboard."""
    app = ModernDashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
