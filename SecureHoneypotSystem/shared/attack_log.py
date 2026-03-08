from datetime import datetime
from typing import Dict, Any, Optional


class AttackLog:
    """
    A class to represent and manage attack log entries for the honeypot system.
    
    This class encapsulates attack data and provides methods for data manipulation
    and conversion, following Object-Oriented Programming principles.
    """
    
    def __init__(self, ip_address: str, username: str, password: str, 
                 timestamp: Optional[datetime] = None, status: str = "failed"):
        """
        Initialize an AttackLog instance.
        
        Args:
            ip_address (str): The IP address of the attacker
            username (str): The username used in the attack attempt
            password (str): The password used in the attack attempt
            timestamp (datetime, optional): Timestamp of the attack. 
                                          Defaults to current time if None.
            status (str, optional): Status of the attack attempt. 
                                   Defaults to "failed".
        """
        self.ip_address = ip_address
        self.username = username
        self.password = password
        self.timestamp = timestamp or datetime.now()
        self.status = status
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert the AttackLog object to a dictionary representation.
        
        Returns:
            Dict[str, Any]: Dictionary containing all attack log attributes
        """
        return {
            'ip_address': self.ip_address,
            'username': self.username,
            'password': self.password,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'status': self.status
        }
    
    def __str__(self) -> str:
        """
        String representation of the AttackLog object.
        
        Returns:
            str: Formatted string representation
        """
        return f"AttackLog(ip={self.ip_address}, user={self.username}, status={self.status}, time={self.timestamp})"
    
    def __repr__(self) -> str:
        """
        Official string representation of the AttackLog object.
        
        Returns:
            str: Detailed string representation for debugging
        """
        return f"AttackLog(ip_address='{self.ip_address}', username='{self.username}', password='{self.password}', timestamp={self.timestamp}, status='{self.status}')"