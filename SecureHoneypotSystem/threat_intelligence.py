#!/usr/bin/env python3
"""
Advanced Threat Intelligence Analyzer for Honeypot System
"""

import json
import random
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Dict, List, Tuple
import re


class ThreatIntelligenceAnalyzer:
    """Advanced threat intelligence and analysis system."""
    
    def __init__(self):
        """Initialize threat intelligence analyzer."""
        # Known malicious IP database (simulated)
        self.malicious_ips = {
            "192.168.1.100": {"reputation": -10, "category": "Known Scanner"},
            "10.0.0.50": {"reputation": -8, "category": "Botnet"},
            "172.16.0.25": {"reputation": -5, "category": "Suspicious"}
        }
        
        # Geographic IP mapping (simulated)
        self.geo_mapping = {
            "192.168.1": {"country": "Local Network", "code": "LN", "asn": "Private"},
            "10.0.0": {"country": "Local Network", "code": "LN", "asn": "Private"},
            "172.16.0": {"country": "Local Network", "code": "LN", "asn": "Private"},
            "203.0.113": {"country": "United States", "code": "US", "asn": "AS12345"},
            "198.51.100": {"country": "China", "code": "CN", "asn": "AS67890"},
            "192.0.2": {"country": "Russia", "code": "RU", "asn": "AS54321"}
        }
        
        # Attack pattern signatures
        self.attack_signatures = {
            "rapid": {"pattern": r"^(admin|root|user)$", "risk": 3},
            "dictionary": {"pattern": r"^(password|123456|admin)$", "risk": 2},
            "sequential": {"pattern": r"^pass\d{3}$", "risk": 4},
            "enumeration": {"pattern": r"^(user|admin|test|guest)\d*$", "risk": 2}
        }
    
    def analyze_threats(self, attack_logs) -> Dict:
        """Perform comprehensive threat analysis."""
        analysis = {
            "brute_force_detection": self.analyze_brute_force_attacks(attack_logs),
            "attack_patterns": self.analyze_attack_patterns(attack_logs),
            "geographic_distribution": self.analyze_geographic_distribution(attack_logs),
            "threat_intelligence": self.analyze_threat_intelligence(attack_logs),
            "behavioral_analysis": self.analyze_behavioral_patterns(attack_logs),
            "risk_assessment": self.assess_overall_risk(attack_logs),
            "mitigation_recommendations": self.generate_mitigation_recommendations(attack_logs),
            "trend_analysis": self.analyze_attack_trends(attack_logs)
        }
        
        return analysis
    
    def analyze_brute_force_attacks(self, attack_logs) -> Dict:
        """Analyze brute-force attack patterns and risk scores."""
        ip_analysis = {}
        
        # Group attacks by IP
        ip_attacks = defaultdict(list)
        for log in attack_logs:
            ip_attacks[log.ip_address].append(log)
        
        for ip, attacks in ip_attacks.items():
            # Calculate risk score
            risk_score = self.calculate_ip_risk_score(ip, attacks)
            
            # Identify attack patterns
            patterns = self.identify_attack_patterns(attacks)
            
            # Generate recommendation
            recommendation = self.generate_ip_recommendation(risk_score, patterns)
            
            ip_analysis[ip] = {
                "risk_score": risk_score,
                "attack_count": len(attacks),
                "patterns": patterns,
                "recommendation": recommendation,
                "first_seen": min(attacks, key=lambda x: x.timestamp).timestamp,
                "last_seen": max(attacks, key=lambda x: x.timestamp).timestamp,
                "success_rate": len([a for a in attacks if a.status == "success"]) / len(attacks) * 100
            }
        
        return ip_analysis
    
    def calculate_ip_risk_score(self, ip: str, attacks: List) -> int:
        """Calculate risk score for an IP address (0-100)."""
        score = 0
        
        # Base score from attack volume
        attack_count = len(attacks)
        score += min(attack_count * 2, 30)
        
        # Time-based risk (recent attacks = higher risk)
        recent_attacks = [a for a in attacks if a.timestamp > datetime.now() - timedelta(hours=1)]
        score += len(recent_attacks) * 5
        
        # Success rate risk
        success_rate = len([a for a in attacks if a.status == "success"]) / len(attacks) * 100
        score += success_rate * 0.3
        
        # Pattern diversity risk
        unique_usernames = len(set(a.username for a in attacks))
        unique_passwords = len(set(a.password for a in attacks))
        score += (unique_usernames + unique_passwords) * 2
        
        # Known malicious IP risk
        if ip in self.malicious_ips:
            score += abs(self.malicious_ips[ip]["reputation"]) * 5
        
        return min(int(score), 100)
    
    def identify_attack_patterns(self, attacks: List) -> List[str]:
        """Identify specific attack patterns."""
        patterns = []
        
        usernames = [a.username for a in attacks]
        passwords = [a.password for a in attacks]
        
        # Rapid fire detection
        if len(attacks) > 10:
            time_span = (max(attacks, key=lambda x: x.timestamp).timestamp - 
                        min(attacks, key=lambda x: x.timestamp).timestamp).total_seconds()
            if time_span < 60 and len(attacks) > 20:
                patterns.append("rapid_fire")
        
        # Dictionary attack detection
        common_passwords = ["password", "123456", "admin", "root", "guest"]
        if any(pw in common_passwords for pw in passwords):
            patterns.append("dictionary")
        
        # Sequential attack detection
        sequential_passwords = [pw for pw in passwords if re.match(r"^pass\d{3}$", pw)]
        if len(sequential_passwords) > 3:
            patterns.append("sequential")
        
        # Username enumeration
        if len(set(usernames)) > 5:
            patterns.append("username_enumeration")
        
        # Multi-vector attack
        if len(set(usernames)) > 3 and len(set(passwords)) > 10:
            patterns.append("multi_vector")
        
        return patterns
    
    def generate_ip_recommendation(self, risk_score: int, patterns: List[str]) -> str:
        """Generate recommendation for IP address."""
        if risk_score >= 80:
            return "IMMEDIATE_BLOCK"
        elif risk_score >= 60:
            return "BLOCK_AND_MONITOR"
        elif risk_score >= 40:
            return "ENHANCED_MONITORING"
        elif "rapid_fire" in patterns or "multi_vector" in patterns:
            return "TEMPORARY_BLOCK"
        else:
            return "MONITOR"
    
    def analyze_attack_patterns(self, attack_logs) -> Dict:
        """Analyze detailed attack patterns."""
        analysis = {
            "attack_frequency": self.analyze_attack_frequency(attack_logs),
            "username_enumeration": self.analyze_username_enumeration(attack_logs),
            "password_variation": self.analyze_password_patterns(attack_logs),
            "sequential_attacks": self.analyze_sequential_attacks(attack_logs)
        }
        
        return analysis
    
    def analyze_attack_frequency(self, attack_logs) -> Dict:
        """Analyze attack frequency over time."""
        # Group by hour
        hourly_counts = defaultdict(int)
        for log in attack_logs:
            hour = log.timestamp.strftime("%H:00")
            hourly_counts[hour] += 1
        
        # Peak hours
        peak_hour = max(hourly_counts.items(), key=lambda x: x[1]) if hourly_counts else ("00:00", 0)
        
        return {
            "hourly_distribution": dict(hourly_counts),
            "peak_hour": peak_hour[0],
            "peak_attacks": peak_hour[1],
            "total_attacks": len(attack_logs),
            "average_per_hour": len(attack_logs) / 24 if hourly_counts else 0
        }
    
    def analyze_username_enumeration(self, attack_logs) -> Dict:
        """Analyze username enumeration attempts."""
        username_counts = Counter(log.username for log in attack_logs)
        
        # Common admin usernames
        admin_usernames = ["admin", "administrator", "root", "operator", "sa"]
        admin_attempts = {user: count for user, count in username_counts.items() 
                          if user in admin_usernames}
        
        # Unique usernames
        unique_usernames = list(username_counts.keys())
        
        return {
            "unique_usernames": unique_usernames,
            "username_frequency": dict(username_counts.most_common(10)),
            "admin_attempts": admin_attempts,
            "enumeration_detected": len(unique_usernames) > 5
        }
    
    def analyze_password_patterns(self, attack_logs) -> Dict:
        """Analyze password patterns and variations."""
        password_counts = Counter(log.password for log in attack_logs)
        
        # Common weak passwords
        weak_passwords = ["password", "123456", "admin", "root", "guest", "qwerty"]
        weak_attempts = {pw: count for pw, count in password_counts.items() 
                         if pw in weak_passwords}
        
        # Numeric passwords
        numeric_passwords = [pw for pw in password_counts if pw.isdigit()]
        
        # Sequential patterns
        sequential_patterns = [pw for pw in password_counts if re.match(r"^(pass|admin|user)\d+", pw)]
        
        return {
            "unique_passwords": list(password_counts.keys()),
            "password_frequency": dict(password_counts.most_common(10)),
            "weak_attempts": weak_attempts,
            "numeric_passwords": len(numeric_passwords),
            "sequential_patterns": sequential_patterns
        }
    
    def analyze_sequential_attacks(self, attack_logs) -> Dict:
        """Analyze sequential/ordered attack patterns."""
        sequential_attacks = []
        
        # Group by IP
        ip_attacks = defaultdict(list)
        for log in attack_logs:
            ip_attacks[log.ip_address].append(log)
        
        for ip, attacks in ip_attacks.items():
            # Sort by timestamp
            attacks.sort(key=lambda x: x.timestamp)
            
            # Check for sequential patterns
            for i in range(len(attacks) - 1):
                current = attacks[i]
                next_attack = attacks[i + 1]
                
                # Sequential password detection
                if re.match(r"^pass\d{3}$", current.password) and re.match(r"^pass\d{3}$", next_attack.password):
                    sequential_attacks.append({
                        "ip": ip,
                        "pattern": "sequential_passwords",
                        "start_time": current.timestamp,
                        "sequence": [current.password, next_attack.password]
                    })
        
        return {
            "sequential_attacks": sequential_attacks,
            "total_sequential": len(sequential_attacks),
            "affected_ips": list(set(attack["ip"] for attack in sequential_attacks))
        }
    
    def analyze_geographic_distribution(self, attack_logs) -> Dict:
        """Analyze geographic distribution of attacks."""
        geo_stats = defaultdict(lambda: {"count": 0, "ips": set()})
        
        for log in attack_logs:
            # Get geographic info (simulated)
            ip_prefix = ".".join(log.ip_address.split(".")[:2])
            geo_info = self.geo_mapping.get(ip_prefix, {
                "country": "Unknown",
                "code": "??",
                "asn": "Unknown"
            })
            
            geo_stats[geo_info["country"]]["count"] += 1
            geo_stats[geo_info["country"]]["ips"].add(log.ip_address)
            geo_stats[geo_info["country"]]["asn"] = geo_info["asn"]
        
        # Convert sets to counts
        for country in geo_stats:
            geo_stats[country]["unique_ips"] = len(geo_stats[country]["ips"])
            del geo_stats[country]["ips"]
        
        # Sort by attack count
        sorted_countries = dict(sorted(geo_stats.items(), key=lambda x: x[1]["count"], reverse=True))
        
        return {
            "country_distribution": sorted_countries,
            "total_countries": len(sorted_countries),
            "top_source": max(sorted_countries.items(), key=lambda x: x[1]["count"]) if sorted_countries else None
        }
    
    def analyze_threat_intelligence(self, attack_logs) -> Dict:
        """Analyze threat intelligence data."""
        unique_ips = set(log.ip_address for log in attack_logs)
        
        known_malicious = []
        reputation_scores = {}
        
        for ip in unique_ips:
            if ip in self.malicious_ips:
                known_malicious.append({
                    "ip": ip,
                    "category": self.malicious_ips[ip]["category"],
                    "reputation": self.malicious_ips[ip]["reputation"]
                })
            
            # Simulate reputation lookup
            reputation_scores[ip] = random.randint(-10, 10)
        
        # Attribution analysis (simulated)
        attribution = {}
        for ip in unique_ips:
            if ip in self.malicious_ips:
                attribution[ip] = self.malicious_ips[ip]["category"]
            else:
                attribution[ip] = "Unknown"
        
        return {
            "known_malicious_ips": known_malicious,
            "reputation_scores": reputation_scores,
            "attack_attribution": attribution,
            "malicious_percentage": (len(known_malicious) / len(unique_ips) * 100) if unique_ips else 0
        }
    
    def analyze_behavioral_patterns(self, attack_logs) -> Dict:
        """Analyze behavioral patterns of attackers."""
        # Time pattern analysis
        hour_distribution = defaultdict(int)
        for log in attack_logs:
            hour = log.timestamp.hour
            hour_distribution[hour] += 1
        
        peak_hours = sorted(hour_distribution.items(), key=lambda x: x[1], reverse=True)[:3]
        
        # Persistence analysis
        ip_persistence = defaultdict(int)
        for log in attack_logs:
            ip_persistence[log.ip_address] += 1
        
        persistent_ips = {ip: count for ip, count in ip_persistence.items() if count > 10}
        
        # Multi-vector detection
        ip_vectors = defaultdict(set)
        for log in attack_logs:
            ip_vectors[log.ip_address].add(log.username)
        
        multi_vector_ips = {ip: len(vectors) for ip, vectors in ip_vectors.items() if len(vectors) > 3}
        
        return {
            "time_patterns": {
                "hourly_distribution": dict(hour_distribution),
                "peak_hours": peak_hours,
                "business_hours_attacks": sum(count for hour, count in hour_distribution.items() if 9 <= hour <= 17),
                "after_hours_attacks": sum(count for hour, count in hour_distribution.items() if hour < 9 or hour > 17)
            },
            "persistence_analysis": {
                "persistent_ips": persistent_ips,
                "repeat_offenders": len(persistent_ips),
                "persistence_rate": (len(persistent_ips) / len(ip_persistence) * 100) if ip_persistence else 0
            },
            "multi_vector_analysis": {
                "multi_vector_ips": multi_vector_ips,
                "complex_attackers": len(multi_vector_ips),
                "vector_diversity": sum(multi_vector_ips.values()) / len(multi_vector_ips) if multi_vector_ips else 0
            }
        }
    
    def assess_overall_risk(self, attack_logs) -> Dict:
        """Assess overall system risk."""
        if not attack_logs:
            return {
                "overall_threat_level": "LOW",
                "risk_score": 0,
                "vulnerability_assessment": "No current threats detected",
                "impact_analysis": "Minimal impact expected"
            }
        
        # Calculate risk factors
        unique_ips = len(set(log.ip_address for log in attack_logs))
        total_attacks = len(attack_logs)
        success_rate = len([log for log in attack_logs if log.status == "success"]) / total_attacks * 100
        
        # Risk score calculation
        risk_score = min(unique_ips * 5 + total_attacks * 0.5 + success_rate * 0.3, 100)
        
        # Threat level determination
        if risk_score >= 80:
            threat_level = "CRITICAL"
        elif risk_score >= 60:
            threat_level = "HIGH"
        elif risk_score >= 40:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"
        
        # Vulnerability assessment
        vulnerabilities = []
        if success_rate > 10:
            vulnerabilities.append("High success rate indicates weak credentials")
        if unique_ips > 20:
            vulnerabilities.append("Large number of unique attackers")
        if total_attacks > 100:
            vulnerabilities.append("High attack volume")
        
        # Impact analysis
        impact_level = "LOW"
        if risk_score >= 60:
            impact_level = "MEDIUM"
        if risk_score >= 80:
            impact_level = "HIGH"
        
        return {
            "overall_threat_level": threat_level,
            "risk_score": int(risk_score),
            "vulnerability_assessment": "; ".join(vulnerabilities) if vulnerabilities else "No critical vulnerabilities detected",
            "impact_analysis": f"{impact_level} impact potential - {total_attacks} total attacks from {unique_ips} sources"
        }
    
    def generate_mitigation_recommendations(self, attack_logs) -> Dict:
        """Generate mitigation recommendations."""
        if not attack_logs:
            return {
                "immediate_actions": ["No immediate action required"],
                "long_term_strategies": ["Continue monitoring"],
                "ip_blocking_list": []
            }
        
        unique_ips = set(log.ip_address for log in attack_logs)
        ip_attacks = defaultdict(list)
        for log in attack_logs:
            ip_attacks[log.ip_address].append(log)
        
        # Immediate actions
        immediate_actions = []
        blocking_list = []
        
        for ip, attacks in ip_attacks.items():
            risk_score = self.calculate_ip_risk_score(ip, attacks)
            if risk_score >= 70:
                immediate_actions.append(f"Block IP {ip} (Risk Score: {risk_score})")
                blocking_list.append(ip)
            elif risk_score >= 50:
                immediate_actions.append(f"Enhanced monitoring for IP {ip}")
        
        # Long-term strategies
        strategies = [
            "Implement multi-factor authentication",
            "Strengthen password policies",
            "Deploy rate limiting mechanisms",
            "Set up automated IP blocking",
            "Enhance monitoring and alerting"
        ]
        
        return {
            "immediate_actions": immediate_actions,
            "long_term_strategies": strategies,
            "ip_blocking_list": blocking_list
        }
    
    def analyze_attack_trends(self, attack_logs) -> Dict:
        """Analyze attack trends over time."""
        if not attack_logs:
            return {
                "attack_trends": "No historical data available",
                "emerging_threats": [],
                "seasonal_patterns": "Insufficient data for pattern analysis"
            }
        
        # Time-based analysis
        recent_attacks = [log for log in attack_logs if log.timestamp > datetime.now() - timedelta(days=7)]
        older_attacks = [log for log in attack_logs if log.timestamp <= datetime.now() - timedelta(days=7)]
        
        # Trend calculation
        recent_rate = len(recent_attacks) / 7  # attacks per day
        older_rate = len(older_attacks) / max(len(older_attacks) / 7, 1)  # attacks per day
        
        if recent_rate > older_rate * 1.5:
            trend = "Increasing"
        elif recent_rate < older_rate * 0.5:
            trend = "Decreasing"
        else:
            trend = "Stable"
        
        # Emerging threats (new attack patterns in recent attacks)
        recent_patterns = set()
        for ip, attacks in defaultdict(list).items():
            if any(log.timestamp > datetime.now() - timedelta(days=7) for log in attacks):
                recent_patterns.update(self.identify_attack_patterns(attacks))
        
        emerging_threats = list(recent_patterns)
        
        # Seasonal patterns (hourly/weekly)
        hourly_pattern = defaultdict(int)
        for log in attack_logs:
            hour = log.timestamp.hour
            hourly_pattern[hour] += 1
        
        peak_hour = max(hourly_pattern.items(), key=lambda x: x[1])[0] if hourly_pattern else 12
        
        return {
            "attack_trends": f"{trend} trend - {recent_rate:.1f} attacks/day (recent) vs {older_rate:.1f} attacks/day (historical)",
            "emerging_threats": emerging_threats,
            "seasonal_patterns": f"Peak attack hour: {peak_hour:02d}:00 - {hourly_pattern.get(peak_hour, 0)} attacks"
        }
