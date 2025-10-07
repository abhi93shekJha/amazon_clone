from fastapi import APIRouter, HTTPException
from authentication.models.schemas import RefreshIn, TokenPair
from authentication.service import token_service

router = APIRouter(prefix="/auth", tags=["auth"])

@router.post("/refresh_token", response_model=TokenPair)
async def refresh_tokens(body: RefreshIn):
    try:
        return await token_service.refresh_tokens(body.refresh_token)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
