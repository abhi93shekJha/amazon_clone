# no need to get env using os.getenv('var', 'default_val')
# does the validation at the time of app loading. so, if str is mentioned, env variables cannot be set to an int
# no need to load env file, does this automatically
from pydantic_settings import BaseSettings
import os

class Settings(BaseSettings):
    # Firebase configuration
    FIREBASE_JWKS_URL: str = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    FIREBASE_PROJECT_ID: str = os.getenv("FIREBASE_PROJECT_ID", "AMAZON-CLONE")
    
    # JWT configuration - now supporting RS256
    APP_SECRET: str = "dev_secret_please_rotate"  # Legacy - used for fallback HS256
    APP_ALGO: str = os.getenv("APP_JWT_ALGO", "RS256")  # Default to RS256
    
    # RSA Key configuration for RS256
    RSA_PRIVATE_KEY_PATH: str = os.getenv("RSA_PRIVATE_KEY_PATH", "")
    RSA_PUBLIC_KEY_PATH: str = os.getenv("RSA_PUBLIC_KEY_PATH", "")
    KEYS_DIRECTORY: str = os.getenv("KEYS_DIRECTORY", "keys")
    
    # JWT token settings
    ACCESS_TTL: int = int(os.getenv("APP_ACCESS_TTL", "900")) # 900 seconds or 15 minutes
    REFRESH_TTL: int = int(os.getenv("APP_REFRESH_TTL", "604800"))  # 7 days
    ISS: str = "auth-service"
    AUD: str = "my-apis"
    
    # JWKS configuration
    JWKS_CACHE_TTL: int = int(os.getenv("JWKS_CACHE_TTL", "3600"))  # 1 hour
    AUTO_GENERATE_KEYS: bool = os.getenv("AUTO_GENERATE_KEYS", "true").lower() == "true"


    class Config:
        env_file = ".env"
        # other settings can also be specified.
