from pydantic import BaseModel
from typing import List, Optional

class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class RefreshIn(BaseModel):
    refresh_token: str

class UserClaims(BaseModel):
    user_id: str
    roles: List[str]
    tenant_id: Optional[str] = None

class FirebaseToken(BaseModel):
    firebase_jwt_token: str
    firebase_refresh_token: str    
