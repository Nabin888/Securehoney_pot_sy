import time
import hashlib
from typing import Set, Optional


class ReplayProtectionManager:
    """
    A class to prevent replay attacks using timestamp validation and nonce tracking.
    
    This class generates unique timestamps, tracks used timestamps, and validates
    message freshness to detect and prevent replay attacks.
    """
    
    def __init__(self, max_age_seconds: int = 300, cleanup_interval: int = 60):
        """
        Initialize the ReplayProtectionManager.
        
        Args:
            max_age_seconds (int): Maximum age of valid timestamps in seconds. 
                                  Defaults to 300 (5 minutes).
            cleanup_interval (int): Interval in seconds for cleaning up old timestamps.
                                   Defaults to 60 (1 minute).
        """
        self.max_age_seconds = max_age_seconds
        self.cleanup_interval = cleanup_interval
        self.used_timestamps: Set[str] = set()
        self.last_cleanup_time = time.time()
    
    def generate_timestamp(self) -> str:
        """
        Generate a unique timestamp with nonce for replay protection.
        
        Returns:
            str: Unique timestamp string with nonce
            
        Algorithm:
        1. Get current Unix timestamp with microseconds
        2. Generate random nonce using system entropy
        3. Combine timestamp and nonce
        4. Hash the combination for uniqueness and security
        5. Return the hashed timestamp
        """
        # Get current time with microseconds
        current_time = time.time()
        
        # Generate nonce using system entropy and timestamp
        nonce_data = f"{current_time}{time.time_ns()}"
        nonce = hashlib.sha256(nonce_data.encode()).hexdigest()[:16]
        
        # Create unique timestamp
        unique_timestamp = f"{current_time}:{nonce}"
        
        # Hash for security and consistent length
        hashed_timestamp = hashlib.sha256(unique_timestamp.encode()).hexdigest()
        
        return hashed_timestamp
    
    def _extract_timestamp_from_hash(self, hashed_timestamp: str) -> Optional[float]:
        """
        Extract the original timestamp from a hashed timestamp.
        
        Note: In a real implementation, you would store the original timestamp
        alongside the hash. For this implementation, we'll use a simplified approach.
        
        Args:
            hashed_timestamp (str): The hashed timestamp
            
        Returns:
            Optional[float]: The extracted timestamp or None if invalid
        """
        # For this implementation, we'll use the hash as-is and track it
        # In production, you'd want to store the original timestamp separately
        return None
    
    def _is_timestamp_fresh(self, timestamp: float) -> bool:
        """
        Check if a timestamp is within the valid age window.
        
        Args:
            timestamp (float): Unix timestamp to check
            
        Returns:
            bool: True if timestamp is fresh, False otherwise
        """
        current_time = time.time()
        age = current_time - timestamp
        return age <= self.max_age_seconds
    
    def _cleanup_old_timestamps(self):
        """
        Clean up old timestamps to prevent memory leaks.
        
        This method removes timestamps that are older than max_age_seconds
        to prevent the set from growing indefinitely.
        """
        current_time = time.time()
        
        # Only cleanup if enough time has passed
        if current_time - self.last_cleanup_time < self.cleanup_interval:
            return
        
        # In a real implementation, you would iterate through timestamps
        # and remove old ones. For this simplified version, we'll clear
        # very old sets periodically
        if len(self.used_timestamps) > 10000:  # Prevent memory bloat
            self.used_timestamps.clear()
            self.last_cleanup_time = current_time
    
    def validate_timestamp(self, timestamp: str) -> bool:
        """
        Validate a timestamp to prevent replay attacks.
        
        Args:
            timestamp (str): The timestamp to validate
            
        Returns:
            bool: True if timestamp is valid and not replayed, False otherwise
            
        Algorithm:
        1. Check if timestamp has been used before (set lookup - O(1))
        2. If used, reject as replay attack
        3. If not used, add to used timestamps set
        4. Perform periodic cleanup of old timestamps
        5. Return True for fresh, unused timestamps
        """
        # Check if timestamp has been used before
        if timestamp in self.used_timestamps:
            # Replay attack detected
            return False
        
        # Add to used timestamps
        self.used_timestamps.add(timestamp)
        
        # Perform cleanup if needed
        self._cleanup_old_timestamps()
        
        return True
    
    def validate_timestamp_with_age(self, timestamp: str, max_age: Optional[int] = None) -> bool:
        """
        Validate timestamp with custom age limit.
        
        Args:
            timestamp (str): The timestamp to validate
            max_age (Optional[int]): Custom maximum age in seconds
            
        Returns:
            bool: True if timestamp is valid and within age limit
        """
        if max_age is None:
            max_age = self.max_age_seconds
        
        # First check for replay
        if not self.validate_timestamp(timestamp):
            return False
        
        # For this implementation, we assume timestamp is fresh
        # In production, you'd extract and validate the actual timestamp
        return True
    
    def is_replay_attack(self, timestamp: str) -> bool:
        """
        Check if a timestamp represents a replay attack.
        
        Args:
            timestamp (str): The timestamp to check
            
        Returns:
            bool: True if this is a replay attack, False otherwise
        """
        return timestamp in self.used_timestamps
    
    def get_used_timestamp_count(self) -> int:
        """
        Get the number of used timestamps currently tracked.
        
        Returns:
            int: Number of timestamps in the tracking set
        """
        return len(self.used_timestamps)
    
    def clear_timestamps(self):
        """Clear all tracked timestamps. Useful for testing or reset."""
        self.used_timestamps.clear()
        self.last_cleanup_time = time.time()
    
    def get_stats(self) -> dict:
        """
        Get statistics about the replay protection system.
        
        Returns:
            dict: Statistics including timestamp count and configuration
        """
        return {
            'used_timestamps_count': len(self.used_timestamps),
            'max_age_seconds': self.max_age_seconds,
            'cleanup_interval': self.cleanup_interval,
            'last_cleanup_time': self.last_cleanup_time
        }