#!/usr/bin/env python3
"""
Authentication tests for The Dorian Wall v2
Tests: registration, handshake, token lifecycle, logout
"""
import base64
import json
import time
import uuid
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
import httpx

from server.config import settings
from server.services.crypto import (
    KEM_ALG, SIG_ALG, ClientCrypto, TokenAuthority,
    hash_password, verify_password, needs_rehash, oqs
)
from server.services.auth import (
    validate_account_id, validate_password,
    decode_public_key, decode_kem_public_key,
    ValidationError
)


class TestCryptoPrimitives:
    """Test low-level cryptographic operations."""

    def test_kem_keypair_generation(self):
        pub, priv = ClientCrypto.generate_kem_keypair()
        assert len(pub) == 1184  # ML-KEM-768 public key
        assert len(priv) == 2400  # ML-KEM-768 private key

    def test_sig_keypair_generation(self):
        pub, priv = ClientCrypto.generate_sig_keypair()
        assert len(pub) == 1952  # ML-DSA-65 public key
        assert len(priv) == 4032  # ML-DSA-65 private key

    def test_kem_encap_decap(self):
        kem = oqs.KeyEncapsulation(KEM_ALG)
        pub, priv = kem.generate_keypair(), kem.export_secret_key()
        ct, shared1 = kem.encap_secret(pub)
        kem.import_secret_key(priv)
        shared2 = kem.decap_secret(ct)
        assert shared1 == shared2
        assert len(shared1) == 32
        assert len(ct) == 1088

    def test_sig_sign_verify(self):
        sig = oqs.Signature(SIG_ALG)
        pub, priv = sig.generate_keypair(), sig.export_secret_key()
        msg = b"test message"
        sig.import_secret_key(priv)
        signature = sig.sign(msg)
        assert sig.verify(msg, signature, pub)
        assert not sig.verify(b"wrong", signature, pub)
        assert len(signature) == 3309  # ML-DSA-65 signature

    def test_aes_gcm_encrypt_decrypt(self):
        key = ClientCrypto.derive_file_key()
        nonce, ct = ClientCrypto.encrypt_file(key, b"hello world")
        pt = ClientCrypto.decrypt_file(key, nonce, ct)
        assert pt == b"hello world"

    def test_file_key_wrap_unwrap(self):
        file_key = ClientCrypto.derive_file_key()
        kem_pub, kem_priv = ClientCrypto.generate_kem_keypair()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, kem_pub)
        recovered = ClientCrypto.unwrap_file_key(kem_priv, kem_ct, wrapped)
        assert recovered == file_key


class TestPasswordHashing:
    """Test Argon2id password hashing."""

    def test_hash_verify(self):
        pwd = "correct-horse-battery-staple-123"
        h = hash_password(pwd)
        assert verify_password(h, pwd)
        assert not verify_password(h, "wrong")

    def test_needs_rehash(self):
        pwd = "test-password-123"
        h = hash_password(pwd)
        # Should not need rehash with current params
        assert not needs_rehash(h)

    def test_different_hashes(self):
        pwd = "same-password-123"
        h1 = hash_password(pwd)
        h2 = hash_password(pwd)
        assert h1 != h2  # Different salts
        assert verify_password(h1, pwd)
        assert verify_password(h2, pwd)


class TestValidation:
    """Test input validation functions."""

    def test_valid_account_ids(self):
        for aid in ["alice", "user123", "test-user", "a.b", "a" * 64]:
            assert validate_account_id(aid) == aid

    def test_invalid_account_ids(self):
        for aid in ["", "a" * 65, "-user", "user@", "user name", "..", "/etc"]:
            try:
                validate_account_id(aid)
                assert False, f"Should have failed: {aid}"
            except ValidationError:
                pass

    def test_password_policy(self):
        validate_password("a" * 12, "user")  # Min length
        validate_password("a" * 128, "user")  # Max length
        try:
            validate_password("short", "user")
            assert False
        except ValidationError:
            pass
        try:
            validate_password("a" * 129, "user")
            assert False
        except ValidationError:
            pass

    def test_public_key_decoding(self):
        # Valid ML-DSA-65 key
        valid_sig = b"x" * 1952
        assert len(decode_public_key(base64.urlsafe_b64encode(valid_sig).decode())) == 1952

        # Valid ML-KEM-768 key
        valid_kem = b"y" * 1184
        assert len(decode_kem_public_key(base64.urlsafe_b64encode(valid_kem).decode())) == 1184

        # Invalid lengths
        try:
            decode_public_key(base64.urlsafe_b64encode(b"short").decode())
            assert False
        except ValidationError:
            pass


class TestTokenAuthority:
    """Test ML-DSA signed token issuance and verification."""

    def setup_method(self):
        self.recorded = []
        self.lookup_results = {}

        def record(token_hash, subject, scope_json, issued, expires):
            self.recorded.append((token_hash, subject, scope_json, issued, expires))
            self.lookup_results[token_hash] = {"revoked": False, "expires_at": expires}

        def lookup(token_hash):
            return self.lookup_results.get(token_hash)

        self.auth = TokenAuthority(record_func=record, lookup_func=lookup)

    def test_issue_verify(self):
        token = self.auth.issue_token("alice", ["drive:read", "drive:write"])
        payload = self.auth.verify_token(token)
        assert payload["sub"] == "alice"
        assert payload["scope"] == ["drive:read", "drive:write"]
        assert "exp" in payload
        assert "jti" in payload

    def test_token_expiry(self):
        auth = TokenAuthority(ttl_seconds=1)  # 1 second TTL
        token = auth.issue_token("bob", ["drive:read"])
        time.sleep(1.1)
        try:
            auth.verify_token(token)
            assert False, "Should have expired"
        except ValueError as e:
            assert "expired" in str(e)

    def test_token_revocation(self):
        token = self.auth.issue_token("charlie", ["drive:read"])
        fp = self.auth.token_fingerprint(token) if hasattr(self.auth, 'token_fingerprint') else __import__('hashlib').sha256(token.encode()).hexdigest()
        self.lookup_results[fp] = {"revoked": True}
        try:
            self.auth.verify_token(token)
            assert False, "Should be revoked"
        except ValueError as e:
            assert "revoked" in str(e)

    def test_malformed_token(self):
        try:
            self.auth.verify_token("not.a.token")
            assert False
        except ValueError as e:
            assert "malformed" in str(e)

    def test_bad_signature(self):
        token = self.auth.issue_token("dave", ["drive:read"])
        # Corrupt signature
        parts = token.split(".")
        bad_token = parts[0] + "." + "X" * len(parts[1])
        try:
            self.auth.verify_token(bad_token)
            assert False
        except ValueError as e:
            assert "signature" in str(e).lower()


class TestSessionKeyDerivation:
    """Test HKDF session key derivation."""

    def test_derive_deterministic(self):
        kem_secret = b"a" * 32
        qrng = b"b" * 32
        ctx = b"context"
        key1 = __import__('server.services.crypto', fromlist=['derive_session_key']).derive_session_key(kem_secret, qrng, ctx)
        key2 = __import__('server.services.crypto', fromlist=['derive_session_key']).derive_session_key(kem_secret, qrng, ctx)
        assert key1 == key2
        assert len(key1) == 32

    def test_different_inputs_different_keys(self):
        kem_secret = b"a" * 32
        qrng = b"b" * 32
        key1 = __import__('server.services.crypto', fromlist=['derive_session_key']).derive_session_key(kem_secret, qrng, b"ctx1")
        key2 = __import__('server.services.crypto', fromlist=['derive_session_key']).derive_session_key(kem_secret, qrng, b"ctx2")
        assert key1 != key2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
