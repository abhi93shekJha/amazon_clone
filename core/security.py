import time, uuid
from typing import Optional, Dict, Any
from jose import jwt, JWTError
from .config import Settings

settings = Settings()

def create_access_token(*, sub: str, roles: list[str], tenant_id: Optional[str] = None) -> str:
    now = int(time.time())
    claims: Dict[str, Any] = {
        "sub": sub,
        "roles": roles,
        "tenant_id": tenant_id,
        "iat": now,
        "exp": now + settings.ACCESS_TTL,
        "iss": settings.ISS,
        "aud": settings.AUD,
    }
    return jwt.encode(claims, settings.APP_SECRET, algorithm=settings.APP_ALGO)


def create_refresh_token(*, sub: str):
    now = int(time.time())
    jti = str(uuid.uuid4())
    claims = {
        "sub": sub,
        "jti": jti,
        "iat": now,
        "exp": now + settings.REFRESH_TTL,
        "iss": settings.ISS,
        "aud": settings.AUD,
    }
    token = jwt.encode(claims, settings.APP_SECRET, algorithm=settings.APP_ALGO)
    return {"refresh_token": token, "jti": jti, "exp": claims["exp"]}


def decode_token(token: str) -> dict:
    """Decode and validate JWT token."""
    try:
        claims = jwt.decode(
            token, 
            settings.APP_SECRET, 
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

