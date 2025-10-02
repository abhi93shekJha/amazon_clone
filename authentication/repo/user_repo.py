_USERS = {}
_REFRESH_STORE = {}

def upsert_user(firebase_uid: str, email: str) -> dict:
    if firebase_uid not in _USERS:
        _USERS[firebase_uid] = {
            "id": firebase_uid,
            "email": email,
            "roles": ["user"],
            "tenant_id": "tenant-A"
        }
    return _USERS[firebase_uid]

def save_refresh_token(user_id: str, jti: str, exp: int):
    _REFRESH_STORE[jti] = {"user_id": user_id, "exp": exp, "revoked": False}

def get_refresh_token(jti: str):
    return _REFRESH_STORE.get(jti)

def revoke_refresh_token(jti: str):
    if jti in _REFRESH_STORE:
        _REFRESH_STORE[jti]["revoked"] = True