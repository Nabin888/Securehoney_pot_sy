import hashlib
import secrets
from typing import Dict, Tuple


class AuthenticationManager:
    """
    A class to manage user authentication for the honeypot monitoring dashboard.
    
    This class provides secure password hashing and user authentication using SHA256
    with salt for enhanced security.
    """
    
    def __init__(self):
        """
        Initialize the AuthenticationManager with default admin credentials.
        
        The credentials are stored in a dictionary with username as key and
        (salt, hashed_password) tuple as value.
        """
        self.users: Dict[str, Tuple[str, str]] = {}
        self._create_default_admin()
    
    def _create_default_admin(self):
        """Create a default admin user for initial access."""
        default_username = "admin"
        default_password = "admin123"
        
        salt, hashed_password = self.hash_password(default_password)
        self.users[default_username] = (salt, hashed_password)
    
    def hash_password(self, password: str) -> Tuple[str, str]:
        """
        Hash a password using SHA256 with salt for security.
        
        Args:
            password (str): The plain text password to hash
            
        Returns:
            Tuple[str, str]: A tuple containing (salt, hashed_password)
            
        Algorithm:
        1. Generate a random 32-byte salt using secrets module
        2. Combine salt with password
        3. Apply SHA256 hash to the combined string
        4. Return both salt and hash for storage
        """
        # Generate a secure random salt
        salt = secrets.token_hex(32)  # 64-character hex string
        
        # Combine salt with password
        salted_password = salt + password
        
        # Apply SHA256 hash
        hashed_password = hashlib.sha256(salted_password.encode()).hexdigest()
        
        return salt, hashed_password
    
    def authenticate(self, username: str, password: str) -> bool:
        """
        Authenticate a user by verifying their credentials.
        
        Args:
            username (str): The username to authenticate
            password (str): The plain text password to verify
            
        Returns:
            bool: True if authentication successful, False otherwise
            
        Algorithm:
        1. Check if username exists in the user dictionary
        2. Retrieve the stored salt and hashed password
        3. Hash the provided password with the stored salt
        4. Compare the computed hash with the stored hash
        5. Return True if hashes match, False otherwise
        """
        # Check if user exists
        if username not in self.users:
            return False
        
        # Get stored salt and hashed password
        stored_salt, stored_hash = self.users[username]
        
        # Hash the provided password with the stored salt
        salted_password = stored_salt + password
        computed_hash = hashlib.sha256(salted_password.encode()).hexdigest()
        
        # Compare hashes using constant-time comparison to prevent timing attacks
        return secrets.compare_digest(computed_hash, stored_hash)
    
    def add_user(self, username: str, password: str) -> bool:
        """
        Add a new user to the authentication system.
        
        Args:
            username (str): The username for the new user
            password (str): The plain text password for the new user
            
        Returns:
            bool: True if user added successfully, False if username already exists
        """
        if username in self.users:
            return False
        
        salt, hashed_password = self.hash_password(password)
        self.users[username] = (salt, hashed_password)
        return True
    
    def remove_user(self, username: str) -> bool:
        """
        Remove a user from the authentication system.
        
        Args:
            username (str): The username to remove
            
        Returns:
            bool: True if user removed successfully, False if user doesn't exist
        """
        if username not in self.users:
            return False
        
        del self.users[username]
        return True
    
    def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        """
        Change a user's password.
        
        Args:
            username (str): The username whose password to change
            old_password (str): The current password for verification
            new_password (str): The new password to set
            
        Returns:
            bool: True if password changed successfully, False otherwise
        """
        # First verify the old password
        if not self.authenticate(username, old_password):
            return False
        
        # Generate new salt and hash for new password
        salt, hashed_password = self.hash_password(new_password)
        self.users[username] = (salt, hashed_password)
        return True
    
    def user_exists(self, username: str) -> bool:
        """
        Check if a user exists in the system.
        
        Args:
            username (str): The username to check
            
        Returns:
            bool: True if user exists, False otherwise
        """
        return username in self.users
    
    def get_user_count(self) -> int:
        """
        Get the total number of users in the system.
        
        Returns:
            int: Number of registered users
        """
        return len(self.users)