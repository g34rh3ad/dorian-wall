#!/usr/bin/env python3
"""
Backend API Server - Port 8444
Pure FastAPI backend, no static files
"""
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from server.config import settings
from server.database import init_db
from server.routers import auth, drive, admin
from server.services.crypto import TokenAuthority, FileVault
from server.services.admin import SystemSettings
from server.services.kms import KMSClient, KMSUnavailable
from server.services.auth import (
    init_limiter, register_limiter, login_limiter
)
from server.database import purge_expired_sessions
from server.database import get_db
from server.models import Session as SessionModel
from server.security import SecurityHeadersMiddleware, RequestIDMiddleware, setup_logging
import json
import time


# Initialize database
init_db()
SystemSettings.initialize()
purge_expired_sessions()

# Setup logging
setup_logging(settings.log_level, settings.log_json)

# Create FastAPI app
app = FastAPI(
    title="The Dorian Wall API",
    description="Post-quantum encrypted cloud storage API",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security middleware
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestIDMiddleware)

# Token authority
def record_session(token_hash: str, subject: str, scope_json: str, issued: int, expires: int):
    with get_db() as db:
        session = SessionModel(
            token_hash=token_hash,
            account_id=subject,
            scope=scope_json,
            issued_at=issued,
            expires_at=expires,
        )
        db.add(session)

def lookup_session(token_hash: str):
    with get_db() as db:
        session = db.query(SessionModel).filter(SessionModel.token_hash == token_hash).first()
        if session:
            return {"revoked": session.revoked, "expires_at": session.expires_at}
        return None

app.state.token_authority = TokenAuthority(
    record_func=record_session,
    lookup_func=lookup_session,
    ttl_seconds=settings.token_ttl_seconds,
    key_file=settings.token_signing_key_file,
)

# File vault with KMS (optional)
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

# Include routers
app.include_router(auth.router, prefix="/api")
app.include_router(drive.router, prefix="/api")
app.include_router(admin.router, prefix="/api")


@app.get("/health")
def health():
    return {"status": "ok", "service": "dorian-wall-api", "version": "2.0.0"}


@app.get("/")
def root():
    return {
        "service": "dorian-wall-api",
        "version": "2.0.0",
        "docs": "/docs",
        "port": settings.port
    }


if __name__ == "__main__":
    uvicorn.run(
        "backend_server:app",
        host=settings.host,
        port=settings.port,
        ssl_certfile=str(settings.cert_file),
        ssl_keyfile=str(settings.key_file),
        reload=False,
    )
