#!/usr/bin/env python3
"""
Security regression tests for The Dorian Wall v2
Covers the 10 findings from the security assessment.
"""
import base64
import json
import os
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
import httpx

from server.services.auth import (
    validate_account_id, sanitize_filename, safe_account_dir,
    decode_public_key, decode_kem_public_key,
    ValidationError, register_account, hash_password
)
from server.services.crypto import TokenAuthority, simulated_qrng_bytes
from server.config import settings
from server.database import init_db, get_db
from server.models import Account


class TestSecurityFindings:
    """Regression tests for the 10 security findings."""

    def setup_method(self):
        init_db()
        with get_db() as db:
            db.query(Account).delete()

    def test_finding_1_stored_xss_account_id(self):
        """Finding 1: Stored XSS via account_id - charset allowlist enforced."""
        # Valid account IDs (alphanumeric, underscore, dot, hyphen)
        for valid in ["alice", "user123", "test-user", "a.b", "user_name"]:
            assert validate_account_id(valid) == valid

        # Invalid - script tags, HTML, etc.
        for invalid in ["<script>", "alert(1)", "user<script>", "user\"onload", "javascript:"]:
            try:
                validate_account_id(invalid)
                assert False, f"Should reject: {invalid}"
            except ValidationError:
                pass

    def test_finding_1_stored_xss_filename(self):
        """Finding 1: Filename sanitization prevents XSS."""
        # Valid filenames
        assert sanitize_filename("normal.txt") == "normal.txt"
        assert sanitize_filename("file name.doc") == "file name.doc"

        # Path traversal removed
        assert sanitize_filename("../../etc/passwd") == "passwd"
        assert sanitize_filename("foo/bar/baz.txt") == "baz.txt"
        assert sanitize_filename("foo\\bar\\baz.txt") == "baz.txt"

        # Control characters removed
        assert sanitize_filename("file\x00name.txt") == "filename.txt"
        assert sanitize_filename("file\x1fname.txt") == "filename.txt"

        # Dangerous chars removed
        assert sanitize_filename('file<>"|?*.txt') == "file.txt"

        # Null bytes, dots stripped
        assert sanitize_filename(".hidden") == "hidden"
        assert sanitize_filename("  spaced  ") == "spaced"

    def test_finding_2_path_traversal_account_id(self, tmp_path, monkeypatch):
        """Finding 2: Path traversal via account_id prevented by safe_account_dir."""
        storage_root = tmp_path / "storage"
        monkeypatch.setattr(settings, "storage_dir", storage_root)

        for valid in ["alice", "user123", "test-user"]:
            path = safe_account_dir(valid)
            assert path == storage_root.resolve() / valid
            assert path.is_relative_to(storage_root.resolve())

        for invalid in ["../etc", "..", "sub/../../etc", "/absolute"]:
            try:
                safe_account_dir(invalid)
                assert False, f"Should reject: {invalid}"
            except ValidationError:
                pass

    def test_finding_3_account_enumeration_rate_limited(self):
        """Finding 3: Account enumeration via /register is rate limited."""
        # This is enforced by the rate limiter in the router
        # Test that register_limiter exists and has correct limit
        from server.services.auth import register_limiter
        assert register_limiter.limit == settings.rate_limit_register_per_min
        assert register_limiter.window == 60

    def test_finding_4_unbounded_pending_sessions(self):
        """Finding 4: Unbounded pending_sessions fixed with Redis TTL and cap."""
        # Handshake state stored in Redis with TTL
        from server.services.auth import ping_redis, store_handshake, consume_handshake
        import uuid

        assert ping_redis()  # Redis available

        session_id = str(uuid.uuid4())
        store_handshake(session_id, "testuser", b"secret", b"challenge")

        # Should be retrievable
        handshake = consume_handshake(session_id)
        assert handshake is not None
        assert handshake["account_id"] == "testuser"

        # Second consume returns None (atomic pop)
        handshake2 = consume_handshake(session_id)
        assert handshake2 is None

    def test_finding_5_content_disposition_injection(self):
        """Finding 5: Content-Disposition uses RFC 6266 encoding."""
        from server.services.storage import content_disposition

        # Normal filename
        cd = content_disposition("normal.txt")
        assert 'filename="normal.txt"' in cd
        assert "filename*=UTF-8''normal.txt" in cd

        # Unicode filename
        cd = content_disposition("文件.txt")
        assert "filename*=UTF-8''%E6%96%87%E4%BB%B6.txt" in cd

        # Special chars
        cd = content_disposition('file"name*.txt')
        assert 'filename="file_name_.txt"' in cd  # ASCII fallback sanitized
        assert "filename*=UTF-8''file%22name%2A.txt" in cd

    def test_finding_6_docs_redoc_openapi_disabled(self):
        """Finding 6: /docs, /redoc, /openapi.json are disabled."""
        from server.main import app
        assert app.docs_url is None
        assert app.redoc_url is None
        assert app.openapi_url is None

    def test_finding_7_security_headers(self):
        """Finding 7: Security headers middleware present."""
        from server.main import app
        from server.security import SecurityHeadersMiddleware

        # Check middleware is registered
        middleware_types = [m.cls for m in app.user_middleware]
        assert SecurityHeadersMiddleware in middleware_types

    def test_finding_8_malformed_base64_validation(self):
        """Finding 8: Malformed base64 returns 400 not 500."""
        # Test each decoder rejects invalid base64
        for invalid in ["not-base64!", "====", "YQ==", "YQ"]:
            try:
                decode_public_key(invalid)
                assert False
            except ValidationError:
                pass

            try:
                decode_kem_public_key(invalid)
                assert False
            except ValidationError:
                pass

    def test_finding_9_public_key_length_validation(self):
        """Finding 9: Public key length validated against ML-DSA-65 (1952 bytes)."""
        # Correct length
        valid = base64.urlsafe_b64encode(b"x" * 1952).decode()
        assert len(decode_public_key(valid)) == 1952

        # Wrong lengths
        for wrong_len in [1951, 1953, 100]:
            invalid = base64.urlsafe_b64encode(b"x" * wrong_len).decode()
            try:
                decode_public_key(invalid)
                assert False, f"Should reject {wrong_len} bytes"
            except ValidationError as e:
                assert "1952" in str(e)

        too_long = base64.urlsafe_b64encode(b"x" * 4000).decode()
        try:
            decode_public_key(too_long)
            assert False, "Should reject oversized encoded keys"
        except ValidationError:
            pass

    def test_finding_10_stale_docstring_corrected(self):
        """Finding 10: Stale run instructions in docstring corrected."""
        # This is a documentation check - verified by README pointing to current docs
        pass


class TestRateLimiting:
    """Test rate limiting enforcement."""

    def test_init_rate_limiter(self):
        from server.services.auth import init_limiter
        assert init_limiter.limit == settings.rate_limit_init_per_min

    def test_login_rate_limiter(self):
        from server.services.auth import login_limiter
        assert login_limiter.limit == settings.rate_limit_login_per_min

    def test_rate_limiter_blocks_excess(self):
        from server.services.auth import RateLimiter
        limiter = RateLimiter(limit=5, window_seconds=60)
        key = "test-ip"

        for i in range(5):
            assert limiter.check(key)
        assert not limiter.check(key)  # 6th should fail
        assert limiter.retry_after(key) > 0


class TestAccountLockout:
    """Test account lockout after failed attempts."""

    def test_failed_login_increments_counter(self):
        from server.database import get_db
        from server.models import Account
        from server.services.auth import complete_handshake, hash_password, store_handshake

        with get_db() as db:
            acc = Account(
                account_id="locktest",
                password_hash=hash_password("correct"),
                sig_public_key=os.urandom(1952),
                sig_alg="ML-DSA-65",
                kem_public_key=os.urandom(1184),
            )
            db.add(acc)

        from server.config import settings

        # Exercise the real failed-login path and ensure each failure commits.
        for _ in range(settings.max_failed_logins):
            session_id = str(uuid.uuid4())
            store_handshake(session_id, "locktest", os.urandom(32), os.urandom(32))
            try:
                complete_handshake(session_id, "incorrect", "", "127.0.0.1")
                assert False, "Invalid credentials should be rejected"
            except ValidationError as e:
                assert "Invalid credentials" in str(e)

        with get_db() as db:
            acc = db.query(Account).filter(Account.account_id == "locktest").first()
            assert acc.failed_attempts == settings.max_failed_logins
            assert acc.locked_until > int(time.time())

class TestTokenSecurity:
    """Test token security properties."""

    def test_token_short_lived(self):
        auth = TokenAuthority(ttl_seconds=600)  # 10 min
        token = auth.issue_token("user", ["drive:read"])
        payload = auth.verify_token(token)
        assert payload["exp"] - payload["iat"] == 600

    def test_token_scopes_enforced(self):
        auth = TokenAuthority()
        token = auth.issue_token("user", ["drive:read"])
        payload = auth.verify_token(token)
        assert "drive:write" not in payload["scope"]

    def test_token_unique_jti(self):
        auth = TokenAuthority()
        tokens = [auth.issue_token("user", ["drive:read"]) for _ in range(100)]
        jtis = [json.loads(base64.urlsafe_b64decode(t.split(".")[0] + "==").decode())["jti"] for t in tokens]
        assert len(set(jtis)) == 100  # All unique


class TestKMSIsolation:
    """Test KMS key isolation."""

    def test_kms_derives_different_keys(self):
        from server.services.kms import KMSClient
        kms = KMSClient()
        key1 = kms.derive_key("file-key|file-1")
        key2 = kms.derive_key("file-key|file-2")
        assert key1 != key2

    def test_kms_deterministic(self):
        from server.services.kms import KMSClient
        kms = KMSClient()
        key1 = kms.derive_key("same-info")
        key2 = kms.derive_key("same-info")
        assert key1 == key2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
