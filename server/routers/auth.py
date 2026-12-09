import base64
import hashlib
from fastapi import APIRouter, Header, HTTPException, Request, Form
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from server.config import settings
from server.database import get_db
from server.deps import require_token, check_rate_limit, get_client_ip
from server.models import Account
from server.services.auth import (
    register_account, begin_handshake, complete_handshake, logout,
    change_password, revoke_all_sessions,
    pending_handshake_account_id,
    ValidationError,
    decode_public_key, decode_kem_public_key,
)
from server.services.crypto import KEM_ALG, SIG_ALG, OQS_AVAILABLE
from server.services.admin import SystemSettings
from server.security import log_security_event

if OQS_AVAILABLE:
    import oqs
else:
    from server.services.pqc_mock import oqs

router = APIRouter(tags=["auth"])


class RegisterRequest(BaseModel):
    account_id: str
    password: str
    sig_public_key_b64: str
    kem_public_key_b64: str


class SessionInitRequest(BaseModel):
    account_id: str
    kem_public_key_b64: str


class SessionAuthRequest(BaseModel):
    session_id: str
    password: str
    signature_b64: str


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str


@router.post("/register")
def register(req: RegisterRequest, request: Request):
    if SystemSettings.get("maintenance_mode") is True:
        raise HTTPException(503, "Service is in maintenance mode; new registrations are temporarily disabled.")
    if SystemSettings.get("registration_enabled") is False:
        raise HTTPException(403, "New account registration is disabled.")

    ip = get_client_ip(request)
    try:
        check_rate_limit(request, request.app.state.register_limiter, ip)
    except Exception as e:
        raise HTTPException(429, f"Rate limit: {e}")

    try:
        sig_pub = decode_public_key(req.sig_public_key_b64)
        kem_pub = decode_kem_public_key(req.kem_public_key_b64)
    except ValidationError as e:
        raise HTTPException(400, f"Key validation: {e}")

    try:
        account = register_account(req.account_id, req.password, sig_pub, kem_pub, ip)
    except ValidationError as e:
        raise HTTPException(409 if "already exists" in str(e) else 400, f"Registration: {e}")
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(500, f"Server error: {type(e).__name__}: {e}")

    return {"status": "registered", "account_id": account.account_id, "sig_alg": SIG_ALG, "kem_alg": KEM_ALG}


@router.post("/session/init")
def session_init(req: SessionInitRequest, request: Request):
    ip = get_client_ip(request)
    check_rate_limit(request, request.app.state.init_limiter, ip)

    try:
        client_kem_pub = decode_kem_public_key(req.kem_public_key_b64)
    except ValidationError as e:
        raise HTTPException(400, str(e))

    # Check account exists. During maintenance, regular user logins are blocked;
    # administrators retain access so they can disable maintenance mode.
    maintenance_mode = SystemSettings.get("maintenance_mode") is True
    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == req.account_id).first()
        if maintenance_mode and not (account and account.is_admin):
            raise HTTPException(503, "Service is in maintenance mode; regular user logins are temporarily disabled.")
        if not account:
            log_security_event("handshake_account_not_found", account_id=req.account_id, ip=ip)
            raise HTTPException(404, "Account not found")

    try:
        result = begin_handshake(req.account_id, client_kem_pub, ip)
    except ValidationError as e:
        raise HTTPException(429 if "Too many" in str(e) else 400, str(e))

    return result


@router.post("/session/auth")
def session_auth(req: SessionAuthRequest, request: Request):
    if SystemSettings.get("maintenance_mode") is True:
        account_id = pending_handshake_account_id(req.session_id)
        with get_db() as db:
            account = db.query(Account).filter(Account.account_id == account_id).first() if account_id else None
        if not (account and account.is_admin):
            raise HTTPException(503, "Service is in maintenance mode; regular user logins are temporarily disabled.")

    ip = get_client_ip(request)
    user_agent = request.headers.get("User-Agent")
    check_rate_limit(request, request.app.state.login_limiter, ip)

    try:
        result = complete_handshake(req.session_id, req.password, req.signature_b64, ip, user_agent)
    except ValidationError as e:
        status = 429 if "locked" in str(e).lower() or "too many" in str(e).lower() else 401
        raise HTTPException(status, str(e))

    response = JSONResponse(result)
    response.set_cookie(
        key="auth_session",
        value=hashlib.sha256(result["token"].encode()).hexdigest(),
        max_age=settings.token_ttl_seconds,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    response.delete_cookie(
        key="auth_token",
        path="/",
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
    )
    return response


@router.post("/session/logout")
def session_logout(request: Request, authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    token = authorization.removeprefix("Bearer ")
    ip = get_client_ip(request)
    revoked = logout(token, ip)
    response = JSONResponse({"status": "revoked" if revoked else "already_inactive"})
    response.delete_cookie(
        key="auth_token",
        path="/",
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
    )
    response.delete_cookie(
        key="auth_session",
        path="/",
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
    )
    return response


@router.post("/password/change")
def change_password(req: ChangePasswordRequest, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        success = change_password(payload.sub, req.old_password, req.new_password, ip)
    except ValidationError as e:
        raise HTTPException(400, str(e))

    if not success:
        raise HTTPException(401, "Current password incorrect")
    return {"status": "changed"}


@router.post("/sessions/revoke-all")
def revoke_sessions(request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)
    count = revoke_all_sessions(payload.sub, ip)
    return {"revoked": count}
