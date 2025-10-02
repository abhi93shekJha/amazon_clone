from fastapi import APIRouter, HTTPException
from authentication.models.schemas import FirebaseToken, TokenPair
from authentication.service import user_service, token_service

router = APIRouter(
    prefix='/auth',
    tags=["verify firebase token"]
)

@router.post('/verify_firebase_token', response_model=TokenPair)
async def verify_firebase_token(body: FirebaseToken):
    firebase_jwt_token = body.firebase_jwt_token
    firebase_refresh_token = body.firebase_refresh_token

    try:
        claims = await token_service.verify_firebase(firebase_jwt_token)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid Firebase token!!")    

    user = user_service.get_or_create_user(claims["sub"], claims.get("email", ""))
    return await token_service.issue_tokens(user)
