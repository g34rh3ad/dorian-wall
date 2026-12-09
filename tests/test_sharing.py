#!/usr/bin/env python3
"""
Sharing tests for The Dorian Wall v2
Tests: share, revoke, permissions, cleanup on delete
"""
import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest

from server.services.crypto import ClientCrypto
from server.services.storage import (
    upload_file, list_files, get_file, download_file, delete_file,
    share_file, list_shares, revoke_share, list_shared_with_me, get_file_key
)
from server.services.auth import register_account, hash_password
from server.config import settings
from server.database import init_db, get_db
from server.models import Account, File, Share, FileKey


class TestSharing:
    """Test file sharing functionality."""

    def setup_method(self):
        init_db()
        with get_db() as db:
            # Clean up
            db.query(FileKey).delete()
            db.query(Share).delete()
            db.query(File).delete()
            db.query(Account).delete()

        # Create test accounts
        self.owner_id = "owner-" + os.urandom(4).hex()
        self.recipient_id = "recipient-" + os.urandom(4).hex()
        self.other_id = "other-" + os.urandom(4).hex()

        pwd_hash = hash_password("test-password-123")
        for aid in [self.owner_id, self.recipient_id, self.other_id]:
            register_account(aid, "test-password-123", os.urandom(1952), os.urandom(1184), "127.0.0.1")

    def teardown_method(self):
        with get_db() as db:
            db.query(FileKey).delete()
            db.query(Share).delete()
            db.query(File).delete()
            db.query(Account).delete()

    def test_owner_can_share_file(self):
        """Owner can share file with another account."""
        # Upload file as owner
        file_key = ClientCrypto.derive_file_key()
        kem_pub = os.urandom(1184)  # Mock recipient KEM pub
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, kem_pub)

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"shared content",
            filename="shared.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        # Share with recipient
        recip_kem_pub = os.urandom(1184)
        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, recip_kem_pub)

        share_file(file_meta.file_id, self.owner_id, self.recipient_id, recip_kem_ct, recip_wrapped, "127.0.0.1")

        # Verify share exists
        shares = list_shares(file_meta.file_id, self.owner_id)
        assert len(shares) == 1
        assert shares[0].shared_with == self.recipient_id
        assert shares[0].shared_by == self.owner_id

        # Verify recipient can see file
        shared_files = list_shared_with_me(self.recipient_id)
        assert len(shared_files) == 1
        assert shared_files[0].file_id == file_meta.file_id

        # Verify recipient has key grant
        grant = get_file_key(file_meta.file_id, self.recipient_id)
        assert grant is not None

    def test_non_owner_cannot_share(self):
        """Non-owner cannot share a file."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"private",
            filename="private.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        # Recipient tries to share (should fail)
        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
        try:
            share_file(file_meta.file_id, self.recipient_id, self.other_id, recip_kem_ct, recip_wrapped, "127.0.0.1")
            assert False, "Should have failed"
        except ValueError as e:
            assert "only the owner" in str(e).lower()

    def test_cannot_share_with_self(self):
        """Owner cannot share file with themselves."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"test",
            filename="test.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        try:
            share_file(file_meta.file_id, self.owner_id, self.owner_id, kem_ct, wrapped, "127.0.0.1")
            assert False, "Should have failed"
        except ValueError as e:
            assert "yourself" in str(e).lower()

    def test_revoke_share_removes_access(self):
        """Revoking share removes recipient's key grant and access."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"test",
            filename="test.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        # Share
        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
        share_file(file_meta.file_id, self.owner_id, self.recipient_id, recip_kem_ct, recip_wrapped, "127.0.0.1")

        # Verify share exists
        assert len(list_shares(file_meta.file_id, self.owner_id)) == 1
        assert get_file_key(file_meta.file_id, self.recipient_id) is not None

        # Revoke
        revoke_share(file_meta.file_id, self.owner_id, self.recipient_id, "127.0.0.1")

        # Verify share removed
        assert len(list_shares(file_meta.file_id, self.owner_id)) == 0
        assert get_file_key(file_meta.file_id, self.recipient_id) is None

        # Recipient can no longer see file
        shared_files = list_shared_with_me(self.recipient_id)
        assert len(shared_files) == 0

    def test_delete_file_removes_shares(self):
        """Deleting a file removes all its shares."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"test",
            filename="test.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        # Share with multiple recipients
        for recip in [self.recipient_id, self.other_id]:
            r_ct, r_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
            share_file(file_meta.file_id, self.owner_id, recip, r_ct, r_wrapped, "127.0.0.1")

        assert len(list_shares(file_meta.file_id, self.owner_id)) == 2

        # Delete file
        delete_file(file_meta.file_id, self.owner_id, "127.0.0.1")

        # The file no longer exists, so check its grants directly in storage.
        with get_db() as db:
            assert db.query(Share).filter(Share.file_id == file_meta.file_id).count() == 0
            assert db.query(FileKey).filter(FileKey.file_id == file_meta.file_id).count() == 0

    def test_recipient_cannot_reshare(self):
        """Recipient cannot re-share a file they only have read access to."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"test",
            filename="test.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        # Share with recipient
        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
        share_file(file_meta.file_id, self.owner_id, self.recipient_id, recip_kem_ct, recip_wrapped, "127.0.0.1")

        # Recipient tries to share with third party
        third_kem_ct, third_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
        try:
            share_file(file_meta.file_id, self.recipient_id, self.other_id, third_kem_ct, third_wrapped, "127.0.0.1")
            assert False, "Should have failed"
        except ValueError as e:
            assert "only the owner" in str(e).lower()

    def test_owner_can_download_own_file(self):
        """Owner can download their own file."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"owner content",
            filename="owner.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        content = download_file(file_meta.file_id, self.owner_id)
        assert content == b"owner content"

    def test_recipient_can_download_shared_file(self):
        """Recipient can download file shared with them."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"shared content",
            filename="shared.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
        share_file(file_meta.file_id, self.owner_id, self.recipient_id, recip_kem_ct, recip_wrapped, "127.0.0.1")

        content = download_file(file_meta.file_id, self.recipient_id)
        assert content == b"shared content"

    def test_unauthorized_cannot_download(self):
        """Unauthorized user cannot download file."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"private",
            filename="private.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        try:
            download_file(file_meta.file_id, self.other_id)
            assert False, "Should have failed"
        except ValueError as e:
            assert "not your file" in str(e).lower()

    def test_list_files_shows_share_count(self):
        """File listing includes share count for owner."""
        file_key = ClientCrypto.derive_file_key()
        kem_ct, wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))

        file_meta = upload_file(
            owner=self.owner_id,
            file_data=b"test",
            filename="test.txt",
            content_type="text/plain",
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=None,
            ip="127.0.0.1"
        )

        files = list_files(self.owner_id, None)
        assert len(files) == 1
        assert files[0].shared_with_count == 0

        # Share
        recip_kem_ct, recip_wrapped = ClientCrypto.wrap_file_key(file_key, os.urandom(1184))
        share_file(file_meta.file_id, self.owner_id, self.recipient_id, recip_kem_ct, recip_wrapped, "127.0.0.1")

        files = list_files(self.owner_id, None)
        assert files[0].shared_with_count == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
