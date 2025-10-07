"""
JWKS (JSON Web Key Set) Service

This service manages JWKS endpoints and provides public keys for token verification.
It handles both our own RS256 keys and external JWKS (like Firebase).
"""

import time
import httpx
from typing import Dict, Any, List, Optional
from jose import jwt, jwk
from core.config import Settings
from core.key_manager import key_manager

settings = Settings()

class JWKSService:
    """Service for managing JWKS operations."""
    
    def __init__(self):
        """Initialize JWKS service with caching."""
        # Cache for external JWKS (like Firebase)
        self._external_jwks_cache = {
            "keys": None, 
            "fetched_at": 0, 
            "ttl": settings.JWKS_CACHE_TTL
        }
        
        # Cache for our own JWKS
        self._local_jwks_cache = {
            "keys": None,
            "generated_at": 0,
            "ttl": settings.JWKS_CACHE_TTL
        }
    
    async def get_external_jwks(self, jwks_url: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
        """
        Fetch external JWKS (like Firebase), with caching.
        
        Args:
            jwks_url: URL to fetch JWKS from
            force_refresh: Force refresh cache
            
        Returns:
            List of JWK dictionaries
        """
        now = time.time()
        
        if (
            force_refresh
            or self._external_jwks_cache["keys"] is None
            or (now - self._external_jwks_cache["fetched_at"]) > self._external_jwks_cache["ttl"]
        ):
            try:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(jwks_url)
                    resp.raise_for_status()
                    jwks_data = resp.json()
                    
                    self._external_jwks_cache["keys"] = jwks_data.get("keys", [])
                    self._external_jwks_cache["fetched_at"] = now
                    
            except Exception as e:
                print(f"Error fetching external JWKS from {jwks_url}: {e}")
                # Return cached data if available, otherwise empty list
                return self._external_jwks_cache.get("keys", [])
        
        return self._external_jwks_cache["keys"]
    
    def get_local_jwks(self, force_refresh: bool = False) -> Dict[str, Any]:
        """
        Get our own JWKS for RS256 tokens.
        
        Args:
            force_refresh: Force regeneration of JWKS
            
        Returns:
            JWKS dictionary
        """
        now = time.time()
        
        if (
            force_refresh
            or self._local_jwks_cache["keys"] is None
            or (now - self._local_jwks_cache["generated_at"]) > self._local_jwks_cache["ttl"]
        ):
            try:
                # Generate JWKS from our RSA keys
                if settings.AUTO_GENERATE_KEYS:
                    key_manager.initialize_keys()
                
                jwks = key_manager.create_jwks()
                
                self._local_jwks_cache["keys"] = jwks
                self._local_jwks_cache["generated_at"] = now
                
            except Exception as e:
                print(f"Error generating local JWKS: {e}")
                # Return cached data if available, otherwise empty JWKS
                return self._local_jwks_cache.get("keys", {"keys": []})
        
        return self._local_jwks_cache["keys"]
    
    def find_key_by_kid(self, keys: List[Dict[str, Any]], kid: str) -> Optional[Dict[str, Any]]:
        """
        Find a specific key by its Key ID (kid).
        
        Args:
            keys: List of JWK dictionaries
            kid: Key ID to search for
            
        Returns:
            JWK dictionary if found, None otherwise
        """
        for key in keys:
            if key.get("kid") == kid:
                return key
        return None
    
    def construct_rsa_key(self, jwk_data: Dict[str, Any]):
        """
        Construct RSA key from JWK data.
        
        Args:
            jwk_data: JWK dictionary
            
        Returns:
            Constructed RSA key object
        """
        return jwk.construct(jwk_data)
    
    async def verify_token_with_external_jwks(
        self, 
        token: str, 
        jwks_url: str, 
        audience: str, 
        issuer: str
    ) -> Dict[str, Any]:
        """
        Verify JWT token using external JWKS (like Firebase).
        
        Args:
            token: JWT token to verify
            jwks_url: URL to fetch JWKS from
            audience: Expected audience
            issuer: Expected issuer
            
        Returns:
            Decoded token claims
            
        Raises:
            ValueError: If token verification fails
        """
        # Get unverified header to find kid
        try:
            unverified_header = jwt.get_unverified_header(token)
            kid = unverified_header.get("kid")
            
            if not kid:
                raise ValueError("Token missing 'kid' in header")
            
            # Try with cached keys first
            keys = await self.get_external_jwks(jwks_url)
            jwk_data = self.find_key_by_kid(keys, kid)
            
            if jwk_data:
                try:
                    rsa_key = self.construct_rsa_key(jwk_data)
                    return jwt.decode(
                        token,
                        rsa_key,
                        algorithms=["RS256"],
                        audience=audience,
                        issuer=issuer
                    )
                except Exception as e:
                    print(f"JWT decode error with cached keys: {e}")
            
            # Fallback: force refresh keys and try again
            keys = await self.get_external_jwks(jwks_url, force_refresh=True)
            jwk_data = self.find_key_by_kid(keys, kid)
            
            if jwk_data:
                try:
                    rsa_key = self.construct_rsa_key(jwk_data)
                    return jwt.decode(
                        token,
                        rsa_key,
                        algorithms=["RS256"],
                        audience=audience,
                        issuer=issuer
                    )
                except Exception as e:
                    print(f"JWT decode error with refreshed keys: {e}")
            
            raise ValueError("Unable to find matching key for token verification")
            
        except Exception as e:
            raise ValueError(f"Token verification failed: {str(e)}")
    
    def verify_token_with_local_jwks(self, token: str) -> Dict[str, Any]:
        """
        Verify JWT token using our own local JWKS.
        
        Args:
            token: JWT token to verify
            
        Returns:
            Decoded token claims
            
        Raises:
            ValueError: If token verification fails
        """
        try:
            # Get unverified header to find kid
            unverified_header = jwt.get_unverified_header(token)
            kid = unverified_header.get("kid")
            
            if not kid:
                raise ValueError("Token missing 'kid' in header")
            
            # Get our local JWKS
            local_jwks = self.get_local_jwks()
            keys = local_jwks.get("keys", [])
            
            # Find matching key
            jwk_data = self.find_key_by_kid(keys, kid)
            
            if not jwk_data:
                # Try refreshing local JWKS
                local_jwks = self.get_local_jwks(force_refresh=True)
                keys = local_jwks.get("keys", [])
                jwk_data = self.find_key_by_kid(keys, kid)
            
            if not jwk_data:
                raise ValueError(f"Unable to find key with kid: {kid}")
            
            # Construct RSA key and verify token
            rsa_key = self.construct_rsa_key(jwk_data)
            
            return jwt.decode(
                token,
                rsa_key,
                algorithms=["RS256"],
                audience=settings.AUD,
                issuer=settings.ISS
            )
            
        except Exception as e:
            raise ValueError(f"Local token verification failed: {str(e)}")


# Global JWKS service instance
jwks_service = JWKSService()