import httpx
from jose import jwt, jwk
from jose.utils import base64url_decode
from core.config import Settings
import time
from core import security
from core.jwks_service import jwks_service
from authentication.repo import user_repo

# simple async cache
JWKS_CACHE = {"keys": None, "fetched_at": 0, "ttl": 3600}  # cache for 1 hour

settings = Settings()


async def get_jwks(force_refresh: bool = False):
    """Fetch JWKS (JSON Web Key Set), with optional forced refresh."""
    # This is now delegated to jwks_service for external JWKS
    return await jwks_service.get_external_jwks(settings.FIREBASE_JWKS_URL, force_refresh)


def _try_decode(fb_id_token: str, jwks: list) -> dict | None:
    """Try decoding token with given JWKS keys."""
    unverified_header = jwt.get_unverified_header(fb_id_token)
    kid = unverified_header.get("kid")

    for jwk_data in jwks:
        if jwk_data.get("kid") == kid:
            try:
                # Construct RSA key from JWK
                rsa_key = jwk.construct(jwk_data)
                
                return jwt.decode(
                    fb_id_token,
                    rsa_key,  # Properly constructed RSA key
                    algorithms=["RS256"],
                    audience=settings.FIREBASE_PROJECT_ID,
                    issuer=f"https://securetoken.google.com/{settings.FIREBASE_PROJECT_ID}",
                )
            except Exception as e:
                print(f"JWT decode error: {e}")  # For debugging
                return None
    return None


async def verify_firebase(fb_id_token: str) -> dict:
    """Verify Firebase ID token with caching and fallback refresh."""
    # Use the new JWKS service for Firebase token verification
    try:
        return await jwks_service.verify_token_with_external_jwks(
            token=fb_id_token,
            jwks_url=settings.FIREBASE_JWKS_URL,
            audience=settings.FIREBASE_PROJECT_ID,
            issuer=f"https://securetoken.google.com/{settings.FIREBASE_PROJECT_ID}"
        )
    except Exception as e:
        raise ValueError(f"Invalid Firebase id token: {str(e)}")


async def verify_local_token(token: str) -> dict:
    """
    Verify JWT tokens issued by our own service using RS256.
    
    Args:
        token: JWT token to verify
        
    Returns:
        Decoded token claims
        
    Raises:
        ValueError: If token verification fails
    """
    if settings.APP_ALGO == "RS256":
        # Use JWKS service for RS256 verification
        return jwks_service.verify_token_with_local_jwks(token)
    else:
        # Fallback to the original security module for HS256
        return security.decode_token(token)


async def issue_tokens(user: dict):
    """Issue access and refresh tokens for a user."""
    access = security.create_access_token(sub=user["id"], roles=user["roles"], tenant_id=user["tenant_id"])
    refresh_info = security.create_refresh_token(sub=user["id"])
    user_repo.save_refresh_token(user["id"], refresh_info["jti"], refresh_info["exp"])
    return {"access_token": access, "refresh_token": refresh_info["refresh_token"], "token_type": "bearer"}


async def refresh_tokens(refresh_token: str):
    """Refresh access and refresh tokens using valid refresh token."""
    try:
        # Decode the refresh token using our local verification
        claims = await verify_local_token(refresh_token)
        jti = claims.get("jti")
        user_id = claims.get("sub")
        
        if not jti or not user_id:
            raise ValueError("Invalid token claims")
        
        # Check if refresh token exists and is not revoked
        stored_token = user_repo.get_refresh_token(jti)
        if not stored_token or stored_token["revoked"] or stored_token["user_id"] != user_id:
            raise ValueError("Invalid or revoked refresh token")
        
        # Check if token has expired
        import time
        if stored_token["exp"] < int(time.time()):
            raise ValueError("Refresh token has expired")
        
        # Revoke old refresh token
        user_repo.revoke_refresh_token(jti)
        
        # Get user info to create new tokens
        # For now, we'll reconstruct user from stored data
        # In a real app, you'd fetch from database
        user = {
            "id": user_id,
            "roles": ["user"],  # You might want to fetch this from database
            "tenant_id": "tenant-A"  # You might want to fetch this from database
        }
        
        # Issue new tokens
        access = security.create_access_token(sub=user["id"], roles=user["roles"], tenant_id=user["tenant_id"])
        refresh_info = security.create_refresh_token(sub=user["id"])
        user_repo.save_refresh_token(user["id"], refresh_info["jti"], refresh_info["exp"])
        
        return {"access_token": access, "refresh_token": refresh_info["refresh_token"], "token_type": "bearer"}
        
    except Exception as e:
        raise ValueError(f"Token refresh failed: {str(e)}")


def get_token_info() -> dict:
    """
    Get information about our token configuration.
    
    Returns:
        Dictionary with token configuration details
    """
    return {
        "algorithm": settings.APP_ALGO,
        "issuer": settings.ISS,
        "audience": settings.AUD,
        "access_ttl": settings.ACCESS_TTL,
        "refresh_ttl": settings.REFRESH_TTL,
        "jwks_endpoint": "/.well-known/jwks.json" if settings.APP_ALGO == "RS256" else None,
        "current_kid": security.get_current_kid() if settings.APP_ALGO == "RS256" else None
    }
