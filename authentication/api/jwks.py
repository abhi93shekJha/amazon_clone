"""
JWKS (JSON Web Key Set) API endpoints

Provides public keys for other services to verify JWT tokens issued by this service.
"""

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from typing import Dict, Any
from core.jwks_service import jwks_service
from core.config import Settings

router = APIRouter()
settings = Settings()

@router.get("/.well-known/jwks.json", response_model=Dict[str, Any])
async def get_jwks():
    """
    Get JWKS (JSON Web Key Set) containing public keys for token verification.
    
    This endpoint exposes the public keys that other services can use to verify
    JWT tokens issued by this authentication service.
    
    Returns:
        JWKS dictionary containing public keys
    """
    try:
        # Get our local JWKS (public keys for our RS256 tokens)
        jwks = jwks_service.get_local_jwks()
        
        if not jwks or not jwks.get("keys"):
            raise HTTPException(
                status_code=503, 
                detail="JWKS not available. Service may be initializing."
            )
        
        # Return JWKS with proper headers for caching
        return JSONResponse(
            content=jwks,
            headers={
                "Cache-Control": f"public, max-age={settings.JWKS_CACHE_TTL}",
                "Content-Type": "application/json"
            }
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve JWKS: {str(e)}"
        )

@router.get("/jwks", response_model=Dict[str, Any])
async def get_jwks_alternate():
    """
    Alternate JWKS endpoint (same as /.well-known/jwks.json).
    
    Some services might expect JWKS at /jwks instead of the standard location.
    """
    return await get_jwks()

@router.get("/auth/jwks", response_model=Dict[str, Any])
async def get_jwks_auth():
    """
    Another alternate JWKS endpoint under /auth namespace.
    """
    return await get_jwks()

@router.get("/auth/public-keys", response_model=Dict[str, Any])
async def get_public_keys():
    """
    Human-readable endpoint to view public keys information.
    
    Returns:
        Public keys with additional metadata
    """
    try:
        jwks = jwks_service.get_local_jwks()
        
        if not jwks or not jwks.get("keys"):
            raise HTTPException(
                status_code=503, 
                detail="Public keys not available. Service may be initializing."
            )
        
        # Add metadata for human consumption
        response = {
            "service": "auth-service",
            "algorithm": "RS256",
            "issuer": settings.ISS,
            "audience": settings.AUD,
            "key_count": len(jwks.get("keys", [])),
            "jwks": jwks,
            "usage": {
                "description": "Use these public keys to verify JWT tokens issued by this service",
                "standard_endpoint": "/.well-known/jwks.json",
                "verification_algorithm": "RS256"
            }
        }
        
        return JSONResponse(content=response)
        
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve public keys: {str(e)}"
        )