# no need to get env using os.getenv('var', 'default_val')
# does the validation at the time of app loading. so, if str is mentioned, env variables cannot be set to an int
# no need to load env file, does this automatically
from pydantic_settings import BaseSettings
import os

class Settings(BaseSettings):
    FIREBASE_JWKS_URL: str = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    APP_SECRET: str = "dev_secret_please_rotate"
    APP_ALGO: str = os.getenv("APP_JWT_ALGO", "HS256")
    FIREBASE_PROJECT_ID: str = os.getenv("FIREBASE_PROJECT_ID", "AMAZON-CLONE")
    ACCESS_TTL: int = int(os.getenv("APP_ACCESS_TTL", "900")) # 900 seconds or 15 minutes
    REFRESH_TTL: int = int(os.getenv("APP_REFRESH_TTL", "604800")) 
    ISS: str = "auth-service"
    AUD: str = "my-apis"


    class Config:
        env_file = ".env"
        # other settings can also be specified.
