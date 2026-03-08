import hashlib
import base64
import hmac
import binascii
from typing import Tuple, Optional


class EncryptionManager:
    """
    A class to manage message encryption, decryption, and integrity verification.
    
    This class provides secure message handling with SHA256 hashing and HMAC
    to prevent Man-in-the-Middle (MITM) attacks through message integrity verification.
    """
    
    def __init__(self, secret_key: str):
        """
        Initialize the EncryptionManager with a secret key.
        
        Args:
            secret_key (str): Secret key used for encryption and HMAC generation
        """
        self.secret_key = secret_key.encode('utf-8')
    
    def _generate_hmac(self, message: str) -> str:
        """
        Generate HMAC-SHA256 for message integrity verification.
        
        Args:
            message (str): The message to generate HMAC for
            
        Returns:
            str: Hexadecimal HMAC digest
        """
        return hmac.new(
            self.secret_key,
            message.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
    
    def encrypt(self, message: str) -> str:
        """
        Encrypt a message with integrity protection.
        
        Args:
            message (str): The plain text message to encrypt
            
        Returns:
            str: Base64 encoded encrypted message with HMAC
            
        Algorithm:
        1. Generate HMAC for the original message
        2. Combine message with HMAC: message + "::" + hmac
        3. Encode the combined string using base64
        4. Return base64 encoded string
        """
        # Generate HMAC for message integrity
        message_hmac = self._generate_hmac(message)
        
        # Combine message with HMAC using separator
        combined_message = f"{message}:::{message_hmac}"
        
        # Encode using base64
        encrypted_message = base64.b64encode(
            combined_message.encode('utf-8')
        ).decode('utf-8')
        
        return encrypted_message
    
    def decrypt(self, encrypted_message: str) -> Tuple[Optional[str], bool]:
        """
        Decrypt a message and verify its integrity.
        
        Args:
            encrypted_message (str): Base64 encoded encrypted message with HMAC
            
        Returns:
            Tuple[Optional[str], bool]: (decrypted_message, integrity_valid)
            
        Algorithm:
        1. Decode base64 to get combined message
        2. Split message and HMAC using separator
        3. Generate new HMAC for the message
        4. Compare with received HMAC using constant-time comparison
        5. If HMACs match: return message and True (integrity verified)
        6. If HMACs don't match: return None and False (MITM attack detected)
        """
        try:
            # Decode base64
            decoded_bytes = base64.b64decode(encrypted_message.encode('utf-8'))
            combined_message = decoded_bytes.decode('utf-8')
            
            # Split message and HMAC
            parts = combined_message.split(':::')
            if len(parts) != 2:
                return None, False
            
            message, received_hmac = parts
            
            # Generate HMAC for verification
            expected_hmac = self._generate_hmac(message)
            
            # Verify integrity using constant-time comparison
            integrity_valid = hmac.compare_digest(expected_hmac, received_hmac)
            
            if integrity_valid:
                return message, True
            else:
                # MITM attack detected - HMAC mismatch
                return None, False
                
        except (ValueError, UnicodeDecodeError, binascii.Error):
            # Invalid base64 or corrupted message
            return None, False
    
    def verify_message_integrity(self, encrypted_message: str) -> bool:
        """
        Verify the integrity of an encrypted message without decrypting it.
        
        Args:
            encrypted_message (str): Base64 encoded encrypted message
            
        Returns:
            bool: True if message integrity is valid, False otherwise
        """
        _, integrity_valid = self.decrypt(encrypted_message)
        return integrity_valid
    
    def create_secure_channel(self, partner_key: str) -> 'EncryptionManager':
        """
        Create a secure channel by combining both secret keys.
        
        Args:
            partner_key (str): The secret key of the communication partner
            
        Returns:
            EncryptionManager: New instance with combined secret key
        """
        # Combine both keys using SHA256
        combined_key = hashlib.sha256(
            (self.secret_key.decode('utf-8') + partner_key).encode('utf-8')
        ).hexdigest()
        
        return EncryptionManager(combined_key)
    
    def get_key_fingerprint(self) -> str:
        """
        Get a fingerprint of the secret key for verification purposes.
        
        Returns:
            str: SHA256 hash of the secret key (first 8 characters)
        """
        return hashlib.sha256(self.secret_key).hexdigest()[:8]