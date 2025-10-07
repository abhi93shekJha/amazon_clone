import time, uuid
from typing import Optional, Dict, Any
from jose import jwt, JWTError
from .config import Settings
from .key_manager import key_manager

settings = Settings()

def _get_signing_key():
    """Get the appropriate signing key based on algorithm."""
    if settings.APP_ALGO == "RS256":
        # Initialize keys if auto-generation is enabled
        if settings.AUTO_GENERATE_KEYS:
            key_manager.initialize_keys()
        
        # Load private key for signing
        private_key_path = settings.RSA_PRIVATE_KEY_PATH or None
        private_key = key_manager.load_private_key(private_key_path)
        return private_key
    else:
        # Fallback to HS256 with secret
        return settings.APP_SECRET

def _get_verification_key():
    """Get the appropriate verification key based on algorithm."""
    if settings.APP_ALGO == "RS256":
        # For RS256, we can use public key for verification
        public_key_path = settings.RSA_PUBLIC_KEY_PATH or None
        public_key = key_manager.load_public_key(public_key_path)
        return public_key
    else:
        # Fallback to HS256 with secret
        return settings.APP_SECRET

def create_access_token(*, sub: str, roles: list[str], tenant_id: Optional[str] = None) -> str:
    now = int(time.time())
    
    # Add kid (key id) to header for RS256
    extra_headers = {}
    if settings.APP_ALGO == "RS256":
        kid = key_manager.get_current_kid()
        if kid:
            extra_headers["kid"] = kid
    
    claims: Dict[str, Any] = {
        "sub": sub,
        "roles": roles,
        "tenant_id": tenant_id,
        "iat": now,
        "exp": now + settings.ACCESS_TTL,
        "iss": settings.ISS,
        "aud": settings.AUD,
    }
    
    signing_key = _get_signing_key()
    return jwt.encode(claims, signing_key, algorithm=settings.APP_ALGO, headers=extra_headers)


def create_refresh_token(*, sub: str):
    now = int(time.time())
    jti = str(uuid.uuid4())
    
    # Add kid (key id) to header for RS256
    extra_headers = {}
    if settings.APP_ALGO == "RS256":
        kid = key_manager.get_current_kid()
        if kid:
            extra_headers["kid"] = kid
    
    claims = {
        "sub": sub,
        "jti": jti,
        "iat": now,
        "exp": now + settings.REFRESH_TTL,
        "iss": settings.ISS,
        "aud": settings.AUD,
    }
    
    signing_key = _get_signing_key()
    token = jwt.encode(claims, signing_key, algorithm=settings.APP_ALGO, headers=extra_headers)
    return {"refresh_token": token, "jti": jti, "exp": claims["exp"]}


def decode_token(token: str) -> dict:
    """Decode and validate JWT token."""
    try:
        verification_key = _get_verification_key()
        claims = jwt.decode(
            token, 
            verification_key, 
            algorithms=[settings.APP_ALGO],
            audience=settings.AUD,
            issuer=settings.ISS
        )
        # Check if token has expired
        now = int(time.time())
        if claims.get("exp", 0) < now:
            raise JWTError("Token has expired")
        return claims
    except JWTError:
        raise ValueError("Invalid or expired token")


def get_current_kid() -> Optional[str]:
    """Get the current key ID for RS256 tokens."""
    if settings.APP_ALGO == "RS256":
        return key_manager.get_current_kid()
    return None

