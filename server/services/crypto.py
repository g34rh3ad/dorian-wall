import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from pathlib import Path
from typing import Optional

# Use liboqs when installed; local development falls back to the test mock.
try:
    import oqs
    OQS_AVAILABLE = True
except ImportError:
    from server.services.pqc_mock import oqs
    OQS_AVAILABLE = False

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from server.config import settings

# Algorithm constants
KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"
TOKEN_TTL_SECONDS = settings.token_ttl_seconds

# Argon2id hasher
_ph = PasswordHasher(
    time_cost=settings.argon2_time_cost,
    memory_cost=settings.argon2_memory_cost,
    parallelism=settings.argon2_parallelism,
    hash_len=32,
    salt_len=16,
)


def simulated_qrng_bytes(n: int) -> bytes:
    """Simulated QRNG — replace with hardware source in production."""
    return os.urandom(n)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha384).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, counter = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha384).digest()
        out += t
        counter += 1
    return out[:length]


def derive_session_key(kem_shared_secret: bytes, qrng_bytes: bytes, context: bytes) -> bytes:
    prk = hkdf_extract(salt=qrng_bytes, ikm=kem_shared_secret)
    return hkdf_expand(prk, info=b"dorian-wall|session-key|" + context, length=32)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def unb64(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode())


def token_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# Password hashing
def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def needs_rehash(password_hash: str) -> bool:
    return _ph.check_needs_rehash(password_hash)


# Token Authority (ML-DSA signed JWT-like tokens)
class TokenAuthority:
    def __init__(self, record_func=None, lookup_func=None, ttl_seconds: int = TOKEN_TTL_SECONDS, key_file: Optional[Path] = None):
        if key_file:
            self._sig, self.public_key = self._load_or_create_keypair(Path(key_file).expanduser())
        else:
            self._sig = oqs.Signature(SIG_ALG)
            self.public_key = self._sig.generate_keypair()
        self._record = record_func
        self._lookup = lookup_func
        self._ttl_seconds = ttl_seconds

    @staticmethod
    def _load_or_create_keypair(path: Path):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)

        def load_existing():
            try:
                os.chmod(path, 0o600)
                key_data = json.loads(path.read_text(encoding="utf-8"))
                if key_data.get("alg") != SIG_ALG:
                    raise ValueError("unexpected signing algorithm")
                public_key = unb64(key_data["public_key"])
                secret_key = unb64(key_data["secret_key"])
                signer = oqs.Signature(SIG_ALG, secret_key=secret_key)
                return signer, public_key
            except Exception as exc:
                raise RuntimeError(f"Could not load token signing key at {path}: {exc}") from exc

        if path.exists():
            return load_existing()

        signer = oqs.Signature(SIG_ALG)
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()
        key_data = json.dumps({
            "alg": SIG_ALG,
            "public_key": b64(public_key),
            "secret_key": b64(secret_key),
        }).encode("utf-8")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return load_existing()
        try:
            with os.fdopen(fd, "wb") as key_stream:
                key_stream.write(key_data)
                key_stream.flush()
                os.fsync(key_stream.fileno())
            os.chmod(path, 0o600)
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return signer, public_key

    def issue_token(self, subject: str, scope: list[str]) -> str:
        now = int(time.time())
        exp = now + self._ttl_seconds
        payload = {
            "sub": subject,
            "scope": scope,
            "iat": now,
            "exp": exp,
            "jti": b64(os.urandom(12)),
            "alg": SIG_ALG,
        }
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        signature = self._sig.sign(payload_bytes)
        token = f"{b64(payload_bytes)}.{b64(signature)}"

        if self._record:
            self._record(token_fingerprint(token), subject, json.dumps(scope), now, exp)
        return token

    def verify_token(self, token: str) -> dict:
        try:
            payload_b64, sig_b64 = token.split(".")
        except ValueError:
            raise ValueError("malformed token")
        payload_bytes = unb64(payload_b64)
        signature = unb64(sig_b64)

        verifier = oqs.Signature(SIG_ALG)
        if not verifier.verify(payload_bytes, signature, self.public_key):
            raise ValueError("bad ML-DSA signature")

        payload = json.loads(payload_bytes)
        if payload["exp"] < time.time():
            raise ValueError("token expired")

        if self._lookup:
            row = self._lookup(token_fingerprint(token))
            if row is None:
                raise ValueError("session not found")
            if row.get("revoked"):
                raise ValueError("session revoked")

        return payload

    def get_public_key_b64(self) -> str:
        return b64(self.public_key)


# File Vault (server-side envelope encryption via KMS)
class FileVault:
    def __init__(self, kms_client):
        self._kms = kms_client
        self._kms.ping()

    def _data_key(self, file_id: str) -> bytes:
        return self._kms.derive_key(f"file-key|{file_id}")

    def encrypt(self, file_id: str, plaintext: bytes) -> bytes:
        key = self._data_key(file_id)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data=file_id.encode())
        return nonce + ciphertext

    def decrypt(self, file_id: str, blob: bytes) -> bytes:
        key = self._data_key(file_id)
        nonce, ciphertext = blob[:12], blob[12:]
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data=file_id.encode())


# Client-side E2E helpers (used by browser JS, mirrored here for CLI tests)
class ClientCrypto:
    @staticmethod
    def generate_kem_keypair() -> tuple[bytes, bytes]:
        kem = oqs.KeyEncapsulation(KEM_ALG)
        pub = kem.generate_keypair()
        priv = kem.export_secret_key()
        return pub, priv

    @staticmethod
    def generate_sig_keypair() -> tuple[bytes, bytes]:
        sig = oqs.Signature(SIG_ALG)
        pub = sig.generate_keypair()
        priv = sig.export_secret_key()
        return pub, priv

    @staticmethod
    def encapsulate(kem_public_key: bytes) -> tuple[bytes, bytes]:
        kem = oqs.KeyEncapsulation(KEM_ALG)
        return kem.encap_secret(kem_public_key)

    @staticmethod
    def decapsulate(kem_private_key: bytes, ciphertext: bytes) -> bytes:
        kem = oqs.KeyEncapsulation(KEM_ALG)
        kem.import_secret_key(kem_private_key)
        return kem.decap_secret(ciphertext)

    @staticmethod
    def sign(sig_private_key: bytes, data: bytes) -> bytes:
        sig = oqs.Signature(SIG_ALG)
        sig.import_secret_key(sig_private_key)
        return sig.sign(data)

    @staticmethod
    def verify(sig_public_key: bytes, data: bytes, signature: bytes) -> bool:
        sig = oqs.Signature(SIG_ALG)
        return sig.verify(data, signature, sig_public_key)

    @staticmethod
    def encrypt_file(file_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        nonce = os.urandom(12)
        ciphertext = AESGCM(file_key).encrypt(nonce, plaintext, associated_data=b"")
        return nonce, ciphertext

    @staticmethod
    def decrypt_file(file_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        return AESGCM(file_key).decrypt(nonce, ciphertext, associated_data=b"")

    @staticmethod
    def derive_file_key() -> bytes:
        return os.urandom(32)

    @staticmethod
    def wrap_file_key(file_key: bytes, kem_public_key: bytes) -> tuple[bytes, bytes]:
        kem_ct, shared = ClientCrypto.encapsulate(kem_public_key)
        # The public KEM ciphertext is available to the recipient and binds
        # the wrapping key to this encapsulation without storing another salt.
        wrap_key = hkdf_expand(hkdf_extract(salt=kem_ct, ikm=shared), b"wrap", 32)
        nonce = os.urandom(12)
        wrapped = AESGCM(wrap_key).encrypt(nonce, file_key, associated_data=b"")
        return kem_ct, nonce + wrapped

    @staticmethod
    def unwrap_file_key(kem_private_key: bytes, kem_ciphertext: bytes, wrapped_key: bytes) -> bytes:
        shared = ClientCrypto.decapsulate(kem_private_key, kem_ciphertext)
        wrap_key = hkdf_expand(hkdf_extract(salt=kem_ciphertext, ikm=shared), b"wrap", 32)
        nonce, ciphertext = wrapped_key[:12], wrapped_key[12:]
        return AESGCM(wrap_key).decrypt(nonce, ciphertext, associated_data=b"")
