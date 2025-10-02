from fastapi import APIRouter, Depends
from core.deps import get_current_claims
from authentication.models.schemas import UserClaims

router = APIRouter(tags=["me"])

@router.get("/me", response_model=UserClaims)
def me(claims: dict = Depends(get_current_claims)):
    return {
        "user_id": claims["sub"],
        "roles": claims.get("roles", []),
        "tenant_id": claims.get("tenant_id")
    }
