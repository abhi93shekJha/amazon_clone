"""
RSA Key Management Module for RS256 JWT Authentication

This module provides utilities for generating, loading, and managing RSA key pairs
used for RS256 JWT token signing and verification.
"""

import os
import time
import hashlib
import base64
from pathlib import Path
from typing import Dict, Any, Optional
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from jose import jwk


class RSAKeyManager:
    """Manages RSA key pairs for JWT signing and JWKS generation."""
    
    def __init__(self, key_dir: str = "keys"):
        """Initialize key manager with specified key directory."""
        self.key_dir = Path(key_dir)
        self.key_dir.mkdir(exist_ok=True)
        self._private_key = None
        self._public_key = None
        self._kid = None
    
    def generate_key_pair(self, key_size: int = 2048) -> Dict[str, str]:
        """
        Generate a new RSA key pair and save to files.
        
        Args:
            key_size: RSA key size (default: 2048)
            
        Returns:
            Dictionary with paths to private and public key files
        """
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        
        # Get public key
        public_key = private_key.public_key()
        
        # Generate key ID based on public key
        kid = self._generate_kid(public_key)
        
        # Serialize private key
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        # Serialize public key
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Save keys to files
        private_key_path = self.key_dir / f"private_key_{kid}.pem"
        public_key_path = self.key_dir / f"public_key_{kid}.pem"
        
        with open(private_key_path, 'wb') as f:
            f.write(private_pem)
        
        with open(public_key_path, 'wb') as f:
            f.write(public_pem)
        
        # Set restrictive permissions on private key
        os.chmod(private_key_path, 0o600)
        
        return {
            "private_key_path": str(private_key_path),
            "public_key_path": str(public_key_path),
            "kid": kid
        }
    
    def _generate_kid(self, public_key) -> str:
        """Generate a unique key ID for the public key."""
        public_numbers = public_key.public_numbers()
        key_data = f"{public_numbers.n}{public_numbers.e}"
        return hashlib.sha256(key_data.encode()).hexdigest()[:16]
    
    def load_private_key(self, key_path: Optional[str] = None) -> Any:
        """
        Load private key from file.
        
        Args:
            key_path: Path to private key file. If None, looks for latest key.
            
        Returns:
            Loaded private key object
        """
        if key_path is None:
            key_path = self._find_latest_private_key()
        
        if not key_path or not os.path.exists(key_path):
            raise FileNotFoundError(f"Private key not found at {key_path}")
        
        with open(key_path, 'rb') as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=None,
                backend=default_backend()
            )
        
        self._private_key = private_key
        return private_key
    
    def load_public_key(self, key_path: Optional[str] = None) -> Any:
        """
        Load public key from file.
        
        Args:
            key_path: Path to public key file. If None, looks for latest key.
            
        Returns:
            Loaded public key object
        """
        if key_path is None:
            key_path = self._find_latest_public_key()
        
        if not key_path or not os.path.exists(key_path):
            raise FileNotFoundError(f"Public key not found at {key_path}")
        
        with open(key_path, 'rb') as f:
            public_key = serialization.load_pem_public_key(
                f.read(),
                backend=default_backend()
            )
        
        self._public_key = public_key
        return public_key
    
    def _find_latest_private_key(self) -> Optional[str]:
        """Find the latest private key file."""
        private_keys = list(self.key_dir.glob("private_key_*.pem"))
        if not private_keys:
            return None
        return str(max(private_keys, key=os.path.getctime))
    
    def _find_latest_public_key(self) -> Optional[str]:
        """Find the latest public key file."""
        public_keys = list(self.key_dir.glob("public_key_*.pem"))
        if not public_keys:
            return None
        return str(max(public_keys, key=os.path.getctime))
    
    def get_current_kid(self) -> Optional[str]:
        """Get the key ID for the current key pair."""
        if self._kid:
            return self._kid
        
        # Extract kid from filename
        private_key_path = self._find_latest_private_key()
        if private_key_path:
            filename = os.path.basename(private_key_path)
            # Extract kid from filename like "private_key_abc123.pem"
            self._kid = filename.replace("private_key_", "").replace(".pem", "")
            return self._kid
        return None
    
    def create_jwk(self, public_key=None) -> Dict[str, Any]:
        """
        Create JWK (JSON Web Key) from public key.
        
        Args:
            public_key: Public key object. If None, uses loaded public key.
            
        Returns:
            JWK dictionary
        """
        if public_key is None:
            if self._public_key is None:
                self.load_public_key()
            public_key = self._public_key
        
        # Get public key numbers
        public_numbers = public_key.public_numbers()
        
        # Convert to base64url format
        def int_to_base64url(value: int) -> str:
            byte_length = (value.bit_length() + 7) // 8
            value_bytes = value.to_bytes(byte_length, byteorder='big')
            return base64.urlsafe_b64encode(value_bytes).decode('ascii').rstrip('=')
        
        kid = self.get_current_kid() or self._generate_kid(public_key)
        
        jwk_dict = {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": int_to_base64url(public_numbers.n),
            "e": int_to_base64url(public_numbers.e)
        }
        
        return jwk_dict
    
    def create_jwks(self) -> Dict[str, Any]:
        """
        Create JWKS (JSON Web Key Set) containing all available public keys.
        
        Returns:
            JWKS dictionary
        """
        keys = []
        
        # Find all public keys
        public_key_files = list(self.key_dir.glob("public_key_*.pem"))
        
        for key_file in public_key_files:
            try:
                with open(key_file, 'rb') as f:
                    public_key = serialization.load_pem_public_key(
                        f.read(),
                        backend=default_backend()
                    )
                
                # Extract kid from filename
                filename = os.path.basename(key_file)
                kid = filename.replace("public_key_", "").replace(".pem", "")
                
                # Create JWK
                jwk_dict = self.create_jwk(public_key)
                jwk_dict["kid"] = kid  # Ensure correct kid
                
                keys.append(jwk_dict)
                
            except Exception as e:
                print(f"Error processing key file {key_file}: {e}")
                continue
        
        return {"keys": keys}
    
    def initialize_keys(self) -> Dict[str, str]:
        """
        Initialize key pair if none exists.
        
        Returns:
            Dictionary with key information
        """
        if not self._find_latest_private_key():
            print("No RSA keys found. Generating new key pair...")
            return self.generate_key_pair()
        else:
            print("RSA keys already exist.")
            return {
                "private_key_path": self._find_latest_private_key(),
                "public_key_path": self._find_latest_public_key(),
                "kid": self.get_current_kid()
            }


# Global key manager instance
key_manager = RSAKeyManager()