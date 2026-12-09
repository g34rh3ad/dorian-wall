import base64
import binascii
import json
import secrets
import time
import uuid
from pathlib import Path
from typing import Optional, Dict, Any

from server.config import settings
from server.database import get_db
from server.models import Account, Session as SessionModel, AuditLog
from server.services.crypto import (
    KEM_ALG, SIG_ALG, derive_session_key, simulated_qrng_bytes,
    hash_password, verify_password, needs_rehash, unb64,
    TokenAuthority, OQS_AVAILABLE,
)
from server.services.kms import KMSClient, KMSUnavailable

if OQS_AVAILABLE:
    import oqs
else:
    from server.services.pqc_mock import oqs


# In-memory session store for handshake state (Redis alternative for local dev)
_pending_sessions: Dict[str, Dict[str, Any]] = {}
_pending_timestamps: Dict[str, float] = {}


def _cleanup_expired_sessions():
    """Remove expired handshake sessions."""
    now = time.time()
    expired = [
        sid for sid, ts in _pending_timestamps.items()
        if now - ts > settings.handshake_ttl_seconds
    ]
    for sid in expired:
        _pending_sessions.pop(sid, None)
        _pending_timestamps.pop(sid, None)


def store_handshake(session_id: str, account_id: str, shared_secret: bytes, challenge: bytes):
    _cleanup_expired_sessions()
    payload = {
        "account_id": account_id,
        "shared_secret": base64.b64encode(shared_secret).decode(),
        "challenge": base64.b64encode(challenge).decode(),
        "created": time.time(),
    }
    _pending_sessions[session_id] = payload
    _pending_timestamps[session_id] = time.time()


def consume_handshake(session_id: str) -> Optional[dict]:
    _cleanup_expired_sessions()
    payload = _pending_sessions.pop(session_id, None)
    _pending_timestamps.pop(session_id, None)
    if payload is None:
        return None
    payload["shared_secret"] = base64.b64decode(payload["shared_secret"])
    payload["challenge"] = base64.b64decode(payload["challenge"])
    return payload


def pending_handshake_account_id(session_id: str) -> Optional[str]:
    """Return the account for a live handshake without consuming it."""
    _cleanup_expired_sessions()
    handshake = _pending_sessions.get(session_id)
    return handshake.get("account_id") if handshake else None


def ping_redis() -> bool:
    """Compatibility function - always returns True for in-memory store."""
    return True


# Rate limiting (simple in-memory, per IP)
class RateLimiter:
    def __init__(self, limit: int, window_seconds: int = 60):
        self.limit = limit
        self.window = window_seconds
        self._buckets: dict[str, list[float]] = {}

    def check(self, key: str) -> bool:
        now = time.time()
        bucket = self._buckets.get(key, [])
        # Remove expired
        bucket = [t for t in bucket if now - t < self.window]
        if len(bucket) >= self.limit:
            self._buckets[key] = bucket
            return False
        bucket.append(now)
        self._buckets[key] = bucket
        return True

    def retry_after(self, key: str) -> int:
        now = time.time()
        bucket = self._buckets.get(key, [])
        if not bucket:
            return 0
        oldest = min(bucket)
        return max(1, int(self.window - (now - oldest)) + 1)


init_limiter = RateLimiter(settings.rate_limit_init_per_min)
register_limiter = RateLimiter(settings.rate_limit_register_per_min)
login_limiter = RateLimiter(settings.rate_limit_login_per_min)


# Validation
class ValidationError(ValueError):
    pass


ACCOUNT_ID_RE = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
ML_DSA_65_PUBLIC_KEY_BYTES = 1952
ML_KEM_768_PUBLIC_KEY_BYTES = 1184
ML_KEM_768_CIPHERTEXT_BYTES = 1088
WRAPPED_KEY_BYTES = 60


def _decode_urlsafe_b64(encoded: str) -> bytes:
    if not isinstance(encoded, str):
        raise ValidationError("Invalid base64 data")
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValidationError("Invalid base64 data") from exc


def validate_account_id(account_id: str) -> str:
    account_id = (account_id or "").strip()
    if not ACCOUNT_ID_RE.match(account_id):
        raise ValidationError("Account ID must be 1-64 chars, start with alphanumeric, contain only alphanumeric/._-")
    if account_id in (".", "..") or "/" in account_id or "\\" in account_id:
        raise ValidationError("Invalid account ID")
    return account_id


def validate_password(password: str, account_id: str) -> None:
    if len(password) < settings.password_min_length:
        raise ValidationError(f"Password must be at least {settings.password_min_length} characters")
    if len(password) > settings.password_max_length:
        raise ValidationError(f"Password must not exceed {settings.password_max_length} characters")
    # No common password checks for simplicity


def decode_public_key(b64_str: str) -> bytes:
    if not b64_str or len(b64_str) > 4096:
        raise ValidationError("Invalid public key")
    raw = _decode_urlsafe_b64(b64_str)
    if len(raw) != ML_DSA_65_PUBLIC_KEY_BYTES:
        raise ValidationError(f"ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_KEY_BYTES} bytes")
    return raw


def decode_kem_public_key(b64_str: str) -> bytes:
    if not b64_str or len(b64_str) > 4096:
        raise ValidationError("Invalid KEM public key")
    raw = _decode_urlsafe_b64(b64_str)
    if len(raw) != ML_KEM_768_PUBLIC_KEY_BYTES:
        raise ValidationError(f"ML-KEM-768 public key must be {ML_KEM_768_PUBLIC_KEY_BYTES} bytes")
    return raw


def decode_kem_ciphertext(b64_str: str) -> bytes:
    if not b64_str or len(b64_str) > 8192:
        raise ValidationError("Invalid KEM ciphertext")
    raw = _decode_urlsafe_b64(b64_str)
    if len(raw) != ML_KEM_768_CIPHERTEXT_BYTES:
        raise ValidationError(f"ML-KEM-768 ciphertext must be {ML_KEM_768_CIPHERTEXT_BYTES} bytes")
    return raw


def decode_wrapped_key(b64_str: str) -> bytes:
    if not b64_str or len(b64_str) > 256:
        raise ValidationError("Invalid wrapped key")
    raw = _decode_urlsafe_b64(b64_str)
    if len(raw) != WRAPPED_KEY_BYTES:
        raise ValidationError(f"Wrapped key must be {WRAPPED_KEY_BYTES} bytes")
    return raw


def sanitize_filename(filename: str) -> str:
    name = (filename or "").strip().replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if __import__("unicodedata").category(ch)[0] != "C")
    name = __import__("re").sub(r'[<>:"|?*\x7f]', "", name).strip(". ")
    return name[:200] or "untitled"


def safe_account_dir(account_id: str) -> Path:
    root = settings.storage_dir.resolve()
    candidate = (root / account_id).resolve()
    if candidate != root and not candidate.is_relative_to(root):
        raise ValidationError("Invalid account ID")
    return candidate


# Audit logging
def log_audit(event: str, account_id: str = None, ip: str = None, details: dict = None, severity: str = "info", db=None):
    if db is None:
        with get_db() as db:
            log = AuditLog(
                event=event,
                account_id=account_id,
                ip_address=ip,
                details=__import__("json").dumps(details) if details else None,
                severity=severity,
            )
            db.add(log)
    else:
        log = AuditLog(
            event=event,
            account_id=account_id,
            ip_address=ip,
            details=__import__("json").dumps(details) if details else None,
            severity=severity,
        )
        db.add(log)


# Core auth operations
def register_account(account_id: str, password: str, sig_pub: bytes, kem_pub: bytes, ip: str) -> Account:
    validate_account_id(account_id)
    validate_password(password, account_id)

    with get_db() as db:
        if db.query(Account).filter(Account.account_id == account_id).first():
            log_audit("register_conflict", account_id=account_id, ip=ip, severity="warning", db=db)
            raise ValidationError(f"Account '{account_id}' already exists")

        account = Account(
            account_id=account_id,
            password_hash=hash_password(password),
            sig_public_key=sig_pub,
            sig_alg=SIG_ALG,
            kem_public_key=kem_pub,
        )
        db.add(account)
        db.flush()  # Ensure account is flushed before audit log
        log_audit("register_success", account_id=account_id, ip=ip, db=db)
        return account


def begin_handshake(account_id: str, client_kem_pub: bytes, ip: str) -> dict:
    if not init_limiter.check(ip):
        raise ValidationError("Too many handshake attempts")

    kem = oqs.KeyEncapsulation(KEM_ALG)
    ciphertext, shared_secret = kem.encap_secret(client_kem_pub)
    challenge = secrets.token_bytes(32)
    session_id = str(uuid.uuid4())

    store_handshake(session_id, account_id, shared_secret, challenge)

    return {
        "session_id": session_id,
        "kem_alg": KEM_ALG,
        "ciphertext_b64": base64.urlsafe_b64encode(ciphertext).decode(),
        "challenge_b64": base64.urlsafe_b64encode(challenge).decode(),
    }


def complete_handshake(session_id: str, password: str, signature_b64: str, ip: str, user_agent: str = None) -> dict:
    if not login_limiter.check(ip):
        raise ValidationError("Too many login attempts")

    handshake = consume_handshake(session_id)
    if not handshake:
        raise ValidationError("Unknown or expired session")

    account_id = handshake["account_id"]

    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == account_id).first()
        now = int(time.time())

        if account and account.locked_until > now:
            log_audit("login_locked_out", account_id=account_id, ip=ip, severity="warning")
            raise ValidationError(f"Account locked for {account.locked_until - now}s")

        password_ok = bool(account) and verify_password(account.password_hash, password)

        signature_ok = False
        if account:
            verifier = oqs.Signature(SIG_ALG)
            try:
                signature_ok = verifier.verify(
                    handshake["challenge"], unb64(signature_b64), bytes(account.sig_public_key)
                )
            except Exception:
                signature_ok = False

        if not (password_ok and signature_ok):
            if account:
                account.failed_attempts += 1
                if account.failed_attempts >= settings.max_failed_logins:
                    account.locked_until = now + settings.lockout_seconds
            log_audit("login_failed", account_id=account_id, ip=ip,
                      details={"password_ok": password_ok, "signature_ok": signature_ok}, severity="warning", db=db)
            # Persist the lockout counter and audit record before raising;
            # get_db rolls back its transaction on exceptions.
            db.commit()
            raise ValidationError("Invalid credentials")

        if account:
            account.failed_attempts = 0
            account.locked_until = 0
            if needs_rehash(account.password_hash):
                account.password_hash = hash_password(password)

        qrng = simulated_qrng_bytes(32)
        session_key = derive_session_key(
            kem_shared_secret=handshake["shared_secret"],
            qrng_bytes=qrng,
            context=account_id.encode(),
        )
        session_key_fp = session_key.hex()[:16]

        scope = ["drive:read", "drive:write"]
        if account.is_admin:
            scope.append("admin")

        # Get token authority from app state (set up in main.py)
        from server.main import app
        token = app.state.token_authority.issue_token(subject=account_id, scope=scope)

        # Record session in DB
        session_rec = SessionModel(
            token_hash=__import__("hashlib").sha256(token.encode()).hexdigest(),
            account_id=account_id,
            scope=__import__("json").dumps(scope),
            issued_at=now,
            expires_at=now + settings.token_ttl_seconds,
            ip_address=ip,
            user_agent=user_agent,
        )
        db.add(session_rec)

        log_audit("login_success", account_id=account_id, ip=ip, details={"scope": scope}, db=db)
        return {
            "token": token,
            "account_id": account_id,
            "scope": scope,
            "session_key_fingerprint": session_key_fp,
        }


def logout(token: str, ip: str) -> bool:
    from server.services.crypto import token_fingerprint
    token_hash = token_fingerprint(token)
    with get_db() as db:
        session = db.query(SessionModel).filter(SessionModel.token_hash == token_hash).first()
        if session and not session.revoked:
            session.revoked = True
            log_audit("logout", account_id=session.account_id, ip=ip, db=db)
            return True
    return False


def change_password(account_id: str, old_password: str, new_password: str, ip: str) -> bool:
    validate_password(new_password, account_id)
    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == account_id).first()
        if not account or not verify_password(account.password_hash, old_password):
            log_audit("password_change_failed", account_id=account_id, ip=ip, severity="warning", db=db)
            return False
        account.password_hash = hash_password(new_password)
        account.password_changed_at = int(time.time())
        log_audit("password_changed", account_id=account_id, ip=ip, db=db)
        return True


def revoke_all_sessions(account_id: str, ip: str) -> int:
    with get_db() as db:
        count = db.query(SessionModel).filter(
            SessionModel.account_id == account_id,
            SessionModel.revoked == False
        ).update({"revoked": True})
        log_audit("sessions_revoked", account_id=account_id, ip=ip, details={"count": count}, db=db)
        return count
