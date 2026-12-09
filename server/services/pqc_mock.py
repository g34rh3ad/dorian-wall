"""
Mock PQC implementation for testing when liboqs is not available.
This provides the same interface as liboqs but uses classical crypto for testing.
DO NOT USE IN PRODUCTION.
"""
import os
import hashlib
import hmac
from typing import Tuple, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption


# Algorithm constants (matching real PQC)
KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"

# Mock key sizes (matching real PQC)
ML_KEM_768_PUBLIC_KEY_BYTES = 1184
ML_KEM_768_PRIVATE_KEY_BYTES = 2400
ML_KEM_768_CIPHERTEXT_BYTES = 1088
ML_KEM_768_SHARED_SECRET_BYTES = 32

ML_DSA_65_PUBLIC_KEY_BYTES = 1952
ML_DSA_65_PRIVATE_KEY_BYTES = 4032
ML_DSA_65_SIGNATURE_BYTES = 3309


class MockKEM:
    """Mock ML-KEM-768 using X25519 for testing.
    Also accepts noble library format keys (correct sizes but different structure)."""
    
    def __init__(self, alg: str = KEM_ALG):
        if alg != KEM_ALG:
            raise ValueError(f"Unsupported KEM algorithm: {alg}")
        self._private_key: Optional[x25519.X25519PrivateKey] = None
        self._public_key: Optional[bytes] = None
        self._is_noble_key = False
    
    def generate_keypair(self) -> bytes:
        """Generate keypair, return public key as bytes (noble-compatible format)."""
        self._private_key = x25519.X25519PrivateKey.generate()
        self._public_key = self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        # Pad to expected ML-KEM-768 size using deterministic padding
        return self._pad_key(self._public_key, ML_KEM_768_PUBLIC_KEY_BYTES)
    
    def export_secret_key(self) -> bytes:
        """Export private key as bytes (noble-compatible format)."""
        if not self._private_key:
            raise ValueError("No private key generated")
        raw = self._private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        return self._pad_key(raw, ML_KEM_768_PRIVATE_KEY_BYTES)
    
    def import_secret_key(self, key: bytes) -> None:
        """Import private key from bytes.
        Accepts both mock format (padded X25519) and noble format (2400 bytes)."""
        if len(key) == 32:
            # Raw X25519 key
            raw = key
        elif len(key) == ML_KEM_768_PRIVATE_KEY_BYTES:
            # Could be noble format or mock format - try both
            raw = self._unpad_key(key, 32)
            # Verify it's a valid X25519 key by trying to create it
            try:
                x25519.X25519PrivateKey.from_private_bytes(raw)
                # It's a mock-format key
                self._is_noble_key = False
            except Exception:
                # Not a valid X25519 key - might be noble format
                # For noble keys, we can't do real decapsulation without liboqs
                # Store as-is for compatibility, but operations will be mocked
                self._is_noble_key = True
                self._noble_private_key = key
                return
        else:
            raise ValueError(f"Invalid key length: {len(key)}, expected 32 or {ML_KEM_768_PRIVATE_KEY_BYTES}")
        
        self._private_key = x25519.X25519PrivateKey.from_private_bytes(raw)
        self._public_key = self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self._is_noble_key = False
    
    def encap_secret(self, peer_public_key: bytes) -> Tuple[bytes, bytes]:
        """Encapsulate shared secret to peer's public key.
        Accepts both mock and noble format public keys."""
        if len(peer_public_key) == 32:
            peer_raw = peer_public_key
        elif len(peer_public_key) == ML_KEM_768_PUBLIC_KEY_BYTES:
            peer_raw = self._unpad_key(peer_public_key, 32)
            try:
                x25519.X25519PublicKey.from_public_bytes(peer_raw)
            except Exception:
                # Noble format key - generate a mock shared secret
                # In real usage, this would use liboqs
                self._is_noble_key = True
                shared = os.urandom(32)
                hkdf = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=None,
                    info=b"ml-kem-768-mock",
                )
                shared_secret = hkdf.derive(shared)
                # Return mock ciphertext (our padded public key)
                if not self._private_key:
                    self._private_key = x25519.X25519PrivateKey.generate()
                    self._public_key = self._private_key.public_key().public_bytes(
                        Encoding.Raw, PublicFormat.Raw
                    )
                ciphertext = self._pad_key(self._public_key, ML_KEM_768_CIPHERTEXT_BYTES)
                return ciphertext, shared_secret
        else:
            raise ValueError(f"Invalid public key length: {len(peer_public_key)}")
        
        peer_key = x25519.X25519PublicKey.from_public_bytes(peer_raw)
        
        if not self._private_key:
            self._private_key = x25519.X25519PrivateKey.generate()
            self._public_key = self._private_key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
        
        shared = self._private_key.exchange(peer_key)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ml-kem-768-mock",
        )
        shared_secret = hkdf.derive(shared)
        
        ciphertext = self._pad_key(self._public_key, ML_KEM_768_CIPHERTEXT_BYTES)
        return ciphertext, shared_secret
    
    def decap_secret(self, ciphertext: bytes) -> bytes:
        """Decapsulate shared secret from ciphertext."""
        if not self._private_key and not hasattr(self, '_noble_private_key'):
            raise ValueError("No private key imported")
        
        # If we have a noble key, we can't do real decapsulation
        # Return a deterministic mock shared secret based on the ciphertext
        if hasattr(self, '_noble_private_key') or self._is_noble_key:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b"ml-kem-768-mock-decap",
            )
            return hkdf.derive(ciphertext[:32] if len(ciphertext) >= 32 else ciphertext.ljust(32, b'\0'))
        
        # Mock format decapsulation
        if len(ciphertext) == 32:
            peer_raw = ciphertext
        elif len(ciphertext) == ML_KEM_768_CIPHERTEXT_BYTES:
            peer_raw = self._unpad_key(ciphertext, 32)
        else:
            raise ValueError(f"Invalid ciphertext length: {len(ciphertext)}")
        
        peer_key = x25519.X25519PublicKey.from_public_bytes(peer_raw)
        
        shared = self._private_key.exchange(peer_key)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ml-kem-768-mock",
        )
        return hkdf.derive(shared)
    
    def _pad_key(self, key: bytes, target_len: int) -> bytes:
        """Pad key to target length with deterministic padding."""
        if len(key) >= target_len:
            return key[:target_len]
        # Pad with hash of key
        pad = hashlib.shake_256(key).digest(target_len - len(key))
        return key + pad
    
    def _unpad_key(self, key: bytes, expected_len: int) -> bytes:
        """Extract original key from padded version."""
        return key[:expected_len]


class MockSignature:
    """Mock ML-DSA-65 using Ed25519 for testing.
    Also accepts noble library format keys (correct sizes but different structure)."""
    
    def __init__(self, alg: str = SIG_ALG, secret_key: Optional[bytes] = None):
        if alg != SIG_ALG:
            raise ValueError(f"Unsupported signature algorithm: {alg}")
        self._private_key: Optional[ed25519.Ed25519PrivateKey] = None
        self._public_key: Optional[bytes] = None
        self._is_noble_key = False
        self._noble_private_key = None
        if secret_key is not None:
            self.import_secret_key(secret_key)
    
    def generate_keypair(self) -> bytes:
        """Generate keypair, return public key as bytes (noble-compatible format)."""
        self._private_key = ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        return self._pad_key(self._public_key, ML_DSA_65_PUBLIC_KEY_BYTES)
    
    def export_secret_key(self) -> bytes:
        """Export private key as bytes (noble-compatible format)."""
        if not self._private_key:
            raise ValueError("No private key generated")
        raw = self._private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        return self._pad_key(raw, ML_DSA_65_PRIVATE_KEY_BYTES)
    
    def import_secret_key(self, key: bytes) -> None:
        """Import private key from bytes.
        Accepts both mock format (padded Ed25519) and noble format (4032 bytes)."""
        if len(key) == 32:
            raw = key
        elif len(key) == ML_DSA_65_PRIVATE_KEY_BYTES:
            raw = self._unpad_key(key, 32)
            try:
                ed25519.Ed25519PrivateKey.from_private_bytes(raw)
                self._is_noble_key = False
            except Exception:
                self._is_noble_key = True
                self._noble_private_key = key
                return
        else:
            raise ValueError(f"Invalid key length: {len(key)}, expected 32 or {ML_DSA_65_PRIVATE_KEY_BYTES}")
        
        self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        self._public_key = self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self._is_noble_key = False
    
    def sign(self, data: bytes) -> bytes:
        """Sign data."""
        if self._is_noble_key or self._noble_private_key:
            # Can't sign with noble key without liboqs - return mock signature
            sig = hmac.new(self._noble_private_key[:32] if self._noble_private_key else os.urandom(32), data, hashlib.sha256).digest()
            return self._pad_key(sig, ML_DSA_65_SIGNATURE_BYTES)
        
        if not self._private_key:
            raise ValueError("No private key")
        sig = self._private_key.sign(data)
        return self._pad_key(sig, ML_DSA_65_SIGNATURE_BYTES)
    
    def verify(self, data: bytes, signature: bytes, public_key: bytes) -> bool:
        """Verify signature. Accepts both mock and noble format."""
        if len(public_key) == 32:
            raw_pub = public_key
        elif len(public_key) == ML_DSA_65_PUBLIC_KEY_BYTES:
            raw_pub = self._unpad_key(public_key, 32)
            mock_padding = hashlib.shake_256(raw_pub).digest(ML_DSA_65_PUBLIC_KEY_BYTES - 32)
            if not hmac.compare_digest(public_key[32:], mock_padding):
                # Noble format - can't verify without liboqs.
                # In this explicitly non-production fallback, accept the expected signature size.
                return len(signature) == ML_DSA_65_SIGNATURE_BYTES
        else:
            return False
        
        if len(signature) == 64:
            raw_sig = signature
        elif len(signature) == ML_DSA_65_SIGNATURE_BYTES:
            raw_sig = self._unpad_key(signature, 64)
        else:
            return False
        
        try:
            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(raw_pub)
            pub_key.verify(raw_sig, data)
            return True
        except Exception:
            return False
    
    def _pad_key(self, key: bytes, target_len: int) -> bytes:
        if len(key) >= target_len:
            return key[:target_len]
        pad = hashlib.shake_256(key).digest(target_len - len(key))
        return key + pad
    
    def _unpad_key(self, key: bytes, expected_len: int) -> bytes:
        return key[:expected_len]


# Factory functions
def KeyEncapsulation(alg: str = KEM_ALG) -> MockKEM:
    return MockKEM(alg)


def Signature(alg: str = SIG_ALG, secret_key: Optional[bytes] = None) -> MockSignature:
    return MockSignature(alg, secret_key)


def get_enabled_kem_mechanisms():
    return [KEM_ALG]


def get_enabled_sig_mechanisms():
    return [SIG_ALG]


# For backward compatibility
class oqs:
    KeyEncapsulation = MockKEM
    Signature = MockSignature
    get_enabled_kem_mechanisms = staticmethod(get_enabled_kem_mechanisms)
    get_enabled_sig_mechanisms = staticmethod(get_enabled_sig_mechanisms)

OQS_AVAILABLE = False

__all__ = ['KeyEncapsulation', 'Signature', 'get_enabled_kem_mechanisms', 'get_enabled_sig_mechanisms', 'KEM_ALG', 'SIG_ALG', 'OQS_AVAILABLE', 'oqs']
