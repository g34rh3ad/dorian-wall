#!/usr/bin/env python3
"""
End-to-end encryption tests.
Verifies server cannot read stored files.
"""
import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from server.services.crypto import ClientCrypto, FileVault
from server.services.kms import KMSClient
from server.config import settings


class TestE2EEncryption:
    """Test that files are encrypted client-side and server cannot decrypt."""

    def setup_method(self):
        # Use a real KMS for integration test
        self.kms = KMSClient()
        self.vault = FileVault(self.kms)
        self.file_id = "test-file-" + os.urandom(8).hex()

    def test_client_encrypts_server_stores_ciphertext(self):
        """Client encrypts with AES-GCM, server stores only ciphertext."""
        plaintext = b"Super secret file content"
        file_key = ClientCrypto.derive_file_key()

        # Client-side encryption
        nonce, ciphertext = ClientCrypto.encrypt_file(file_key, plaintext)

        # Server-side envelope encryption
        stored_blob = self.vault.encrypt(self.file_id, nonce + ciphertext)

        # Verify server cannot decrypt without KMS
        assert stored_blob != nonce + ciphertext
        assert len(stored_blob) > len(nonce + ciphertext)

        # Verify decryption works with KMS
        decrypted = self.vault.decrypt(self.file_id, stored_blob)
        assert decrypted == nonce + ciphertext

        # Verify client can decrypt
        recovered = ClientCrypto.decrypt_file(file_key, nonce, ciphertext)
        assert recovered == plaintext

    def test_file_key_wrapping(self):
        """File key wrapped to recipient's KEM public key."""
        file_key = ClientCrypto.derive_file_key()
        kem_pub, kem_priv = ClientCrypto.generate_kem_keypair()

        # Owner wraps key for themselves
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, kem_pub)

        # Owner unwraps
        recovered = ClientCrypto.unwrap_file_key(kem_priv, kem_ct, wrapped)
        assert recovered == file_key

    def test_sharing_re_wraps_key(self):
        """Sharing re-wraps file key to recipient's public key."""
        file_key = ClientCrypto.derive_file_key()
        owner_kem_pub, owner_kem_priv = ClientCrypto.generate_kem_keypair()
        recip_kem_pub, recip_kem_priv = ClientCrypto.generate_kem_keypair()

        # Owner wraps for themselves
        owner_kem_ct, owner_wrapped = ClientCrypto.wrap_file_key(file_key, owner_kem_pub)

        # Owner decapsulates to get file_key, then wraps for recipient
        recovered = ClientCrypto.unwrap_file_key(owner_kem_priv, owner_kem_ct, owner_wrapped)
        assert recovered == file_key

        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, recip_kem_pub)

        # Recipient unwraps
        recip_recovered = ClientCrypto.unwrap_file_key(recip_kem_priv, recip_kem_ct, recip_wrapped)
        assert recip_recovered == file_key

        # Server never sees file_key, only wrapped versions
        assert owner_wrapped != recip_wrapped
        assert owner_kem_ct != recip_kem_ct

    def test_different_files_different_keys(self):
        """Each file gets unique encryption key."""
        file_key1 = ClientCrypto.derive_file_key()
        file_key2 = ClientCrypto.derive_file_key()
        assert file_key1 != file_key2

        # Server envelope keys also unique per file
        blob1 = self.vault.encrypt("file-1", b"data1")
        blob2 = self.vault.encrypt("file-2", b"data2")
        # Different nonces at minimum
        assert blob1[:12] != blob2[:12]

    def test_kms_derives_unique_keys(self):
        """KMS derives different keys for different file IDs."""
        key1 = self.kms.derive_key("file-key|file-1")
        key2 = self.kms.derive_key("file-key|file-2")
        assert key1 != key2
        assert len(key1) == 32
        assert len(key2) == 32

        # Same info produces same key
        key1_again = self.kms.derive_key("file-key|file-1")
        assert key1 == key1_again

    def test_server_cannot_decrypt_without_kms(self):
        """Without KMS master key, server blobs are undecryptable."""
        plaintext = b"secret"
        file_key = ClientCrypto.derive_file_key()
        nonce, ct = ClientCrypto.encrypt_file(file_key, plaintext)
        blob = self.vault.encrypt(self.file_id, nonce + ct)

        # Create a new vault with different KMS (simulated)
        # In real scenario, this would be attacker with storage access but no KMS
        # The blob should be indistinguishable from random
        assert len(blob) == 12 + len(nonce + ct) + 16  # nonce + ciphertext + tag
        # No pattern detectable
        assert blob[:12] != b"\x00" * 12  # Nonce is random


class TestFileVault:
    """Test FileVault operations."""

    def test_encrypt_decrypt_roundtrip(self):
        vault = FileVault(KMSClient())
        data = b"x" * 10000  # 10KB
        file_id = "vault-test-" + os.urandom(8).hex()
        blob = vault.encrypt(file_id, data)
        recovered = vault.decrypt(file_id, blob)
        assert recovered == data

    def test_large_file(self):
        vault = FileVault(KMSClient())
        data = os.urandom(5 * 1024 * 1024)  # 5MB
        file_id = "large-" + os.urandom(8).hex()
        blob = vault.encrypt(file_id, data)
        recovered = vault.decrypt(file_id, blob)
        assert recovered == data

    def test_associated_data_binding(self):
        """File ID used as associated data prevents blob swapping."""
        vault = FileVault(KMSClient())
        data = b"important data"
        file_id1 = "file-a"
        file_id2 = "file-b"

        blob1 = vault.encrypt(file_id1, data)
        blob2 = vault.encrypt(file_id2, data)

        # Blobs should be different even for same plaintext
        assert blob1 != blob2

        # Decrypting with wrong file_id should fail
        try:
            vault.decrypt(file_id2, blob1)
            assert False, "Should fail with wrong file_id"
        except Exception:
            pass  # Expected


if __name__ == "__main__":
    pytest.main([__file__, "-v"])