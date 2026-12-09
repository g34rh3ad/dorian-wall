import base64
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import server.database as database
from server.config import settings
from server.database import init_db, purge_expired_sessions
from server.services.auth import (
    init_limiter, register_limiter, login_limiter,
)
from server.services.crypto import FileVault, TokenAuthority, KEM_ALG, SIG_ALG
from server.services.admin import SystemSettings
from server.services.kms import KMSClient, KMSUnavailable
from server.routers import auth, drive, admin, ui
from server.security import SecurityHeadersMiddleware, RequestIDMiddleware, setup_logging


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Setup logging first
    setup_logging(settings.log_level, settings.log_json)

    # Initialize database
    init_db()
    SystemSettings.initialize()
    purge_expired_sessions()

    # Token authority with DB-backed session record/lookup
    def record_session(token_hash: str, subject: str, scope_json: str, issued: int, expires: int):
        with database.SessionLocal() as db:
            from server.models import Session as SessionModel
            import json
            session = SessionModel(
                token_hash=token_hash,
                account_id=subject,
                scope=scope_json,
                issued_at=issued,
                expires_at=expires,
            )
            db.add(session)

    def lookup_session(token_hash: str):
        with database.SessionLocal() as db:
            from server.models import Session as SessionModel
            session = db.query(SessionModel).filter(SessionModel.token_hash == token_hash).first()
            if session:
                return {
                    "revoked": session.revoked,
                    "expires_at": session.expires_at,
                }
            return None

    app.state.token_authority = TokenAuthority(
        record_func=record_session,
        lookup_func=lookup_session,
        ttl_seconds=settings.token_ttl_seconds,
        key_file=settings.token_signing_key_file,
    )

    # File vault with KMS (optional for local dev)
    try:
        app.state.file_vault = FileVault(KMSClient())
    except KMSUnavailable as e:
        print(f"Warning: KMS unavailable - {e}")
        print("Running without KMS (envelope encryption disabled)")
        app.state.file_vault = None

    # Rate limiters
    app.state.init_limiter = init_limiter
    app.state.register_limiter = register_limiter
    app.state.login_limiter = login_limiter

    # Storage directory
    settings.storage_dir.mkdir(parents=True, exist_ok=True)

    yield


app = FastAPI(
    title="The Dorian Wall",
    description="Post-quantum encrypted cloud storage",
    version="2.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)

# Middleware
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestIDMiddleware)

# Routers
app.include_router(auth.router)
app.include_router(drive.router)
app.include_router(admin.router)
app.include_router(ui.router)

# Static files
app.mount("/static", StaticFiles(directory=str(settings.static_dir)), name="static")


@app.get("/")
def root():
    return {
        "service": "dorian-wall",
        "version": "2.0.0",
        "kem_alg": KEM_ALG,
        "sig_alg": SIG_ALG,
        "server_sig_public_key_b64": base64.urlsafe_b64encode(app.state.token_authority.public_key).decode(),
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.host,
        port=settings.port,
        ssl_certfile=str(settings.cert_file),
        ssl_keyfile=str(settings.key_file),
        reload=False,
    )
