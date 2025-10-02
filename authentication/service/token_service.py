import httpx
from jose import jwt, jwk
from jose.utils import base64url_decode
from core.config import Settings
import time
from core import security
from authentication.repo import user_repo

# simple async cache
JWKS_CACHE = {"keys": None, "fetched_at": 0, "ttl": 3600}  # cache for 1 hour

settings = Settings()


async def get_jwks(force_refresh: bool = False):
    """Fetch JWKS (JSON Web Key Set), with optional forced refresh."""
    now = time.time()
    if (
        force_refresh
        or JWKS_CACHE["keys"] is None
        or (now - JWKS_CACHE["fetched_at"]) > JWKS_CACHE["ttl"]
    ):
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(settings.FIREBASE_JWKS_URL)
            JWKS_CACHE["keys"] = resp.json().get("keys", [])
            JWKS_CACHE["fetched_at"] = now
    return JWKS_CACHE["keys"]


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
    # first try with cached keys
    jwks = await get_jwks()     # jwks = json web key set, set of public keys
    claims = _try_decode(fb_id_token, jwks)
    if claims:
        return claims

    # fallback: force refresh keys and try again
    jwks = await get_jwks(force_refresh=True)
    claims = _try_decode(fb_id_token, jwks)
    if claims:
        return claims

    raise ValueError("Invalid Firebase id token")


async def issue_tokens(user: dict):
    access = security.create_access_token(sub=user["id"], roles=user["roles"], tenant_id=user["tenant_id"])
    refresh_info = security.create_refresh_token(sub=user["id"])
    user_repo.save_refresh_token(user["id"], refresh_info["jti"], refresh_info["exp"])
    return {"access_token": access, "refresh_token": refresh_info["refresh_token"], "token_type": "bearer"}


def refresh_tokens(refresh_token: str):
    """Refresh access and refresh tokens using valid refresh token."""
    try:
        # Decode the refresh token
        claims = security.decode_token(refresh_token)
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
