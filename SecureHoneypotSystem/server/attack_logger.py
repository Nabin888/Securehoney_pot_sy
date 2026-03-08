import json
import os
from typing import List
from datetime import datetime

from shared.attack_log import AttackLog


class AttackLogger:
    """
    A class to manage attack logs for the honeypot system.
    
    This class handles storage, retrieval, and persistence of attack logs
    using in-memory storage and file-based persistence.
    """
    
    def __init__(self, log_file: str = "database/logs.json"):
        """
        Initialize the AttackLogger with specified log file.
        
        Args:
            log_file (str): Path to the JSON log file. Defaults to "database/logs.json"
        """
        self.log_file = log_file
        self.logs: List[AttackLog] = []
        self._ensure_directory_exists()
        self.load_logs()
    
    def _ensure_directory_exists(self):
        """Ensure the directory for the log file exists."""
        directory = os.path.dirname(self.log_file)
        if directory and not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)
    
    def log_attack(self, ip: str, username: str, password: str, status: str = "failed") -> AttackLog:
        """
        Add a new attack log entry.
        
        Args:
            ip (str): IP address of the attacker
            username (str): Username used in the attack
            password (str): Password used in the attack
            status (str): Status of the attack attempt
            
        Returns:
            AttackLog: The created attack log entry
        """
        attack_log = AttackLog(ip_address=ip, username=username, 
                              password=password, status=status)
        self.logs.append(attack_log)
        return attack_log
    
    def save_to_file(self) -> bool:
        """
        Save all logs to the JSON file.
        
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            logs_data = [log.to_dict() for log in self.logs]
            with open(self.log_file, 'w', encoding='utf-8') as file:
                json.dump(logs_data, file, indent=2, ensure_ascii=False)
            return True
        except (IOError, TypeError) as e:
            print(f"Error saving logs to file: {e}")
            return False
    
    def load_logs(self) -> bool:
        """
        Load logs from the JSON file.
        
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            if not os.path.exists(self.log_file):
                return True
            
            with open(self.log_file, 'r', encoding='utf-8') as file:
                logs_data = json.load(file)
                
            self.logs = []
            for log_data in logs_data:
                timestamp = None
                if log_data.get('timestamp'):
                    try:
                        timestamp = datetime.fromisoformat(log_data['timestamp'])
                    except ValueError:
                        timestamp = datetime.now()
                
                attack_log = AttackLog(
                    ip_address=log_data.get('ip_address', ''),
                    username=log_data.get('username', ''),
                    password=log_data.get('password', ''),
                    timestamp=timestamp,
                    status=log_data.get('status', 'failed')
                )
                self.logs.append(attack_log)
            
            return True
        except (IOError, json.JSONDecodeError, KeyError) as e:
            print(f"Error loading logs from file: {e}")
            return False
    
    def get_logs(self) -> List[AttackLog]:
        """
        Get all attack logs.
        
        Returns:
            List[AttackLog]: List of all attack log entries
        """
        return self.logs.copy()
    
    def get_logs_by_ip(self, ip: str) -> List[AttackLog]:
        """
        Get all logs for a specific IP address.
        
        Args:
            ip (str): IP address to filter by
            
        Returns:
            List[AttackLog]: List of logs for the specified IP
        """
        return [log for log in self.logs if log.ip_address == ip]
    
    def clear_logs(self):
        """Clear all logs from memory."""
        self.logs = []
    
    def get_log_count(self) -> int:
        """
        Get the total number of logs.
        
        Returns:
            int: Number of log entries
        """
        return len(self.logs)