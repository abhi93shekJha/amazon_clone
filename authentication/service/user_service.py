from authentication.repo import user_repo

def get_or_create_user(firebase_uid: str, email: str):
    return user_repo.upsert_user(firebase_uid, email)