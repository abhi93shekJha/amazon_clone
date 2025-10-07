from fastapi import FastAPI
from authentication.api import verify_firebase_token, me, refresh_token, jwks

app = FastAPI(title="Domain-driven Auth Service")

app.include_router(verify_firebase_token.router)
app.include_router(me.router)
app.include_router(refresh_token.router)
app.include_router(jwks.router)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="debug"
    )
