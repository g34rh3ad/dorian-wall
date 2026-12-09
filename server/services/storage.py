import base64
import time
import uuid
from pathlib import Path
from typing import Optional, List
from urllib.parse import quote
import re
from sqlalchemy import func

from server.config import settings
from server.database import get_db
from server.models import Account, Folder, File, Share, FileKey, AuditLog
from server.services.auth import (
    safe_account_dir, sanitize_filename, validate_account_id,
    decode_kem_ciphertext, decode_wrapped_key, log_audit,
)
from server.services.crypto import FileVault
from server.services.kms import KMSClient


def content_disposition(filename: str) -> str:
    ascii_fallback = re.sub(r'[^A-Za-z0-9._-]', "_", filename) or "download"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


def purge_file_blob(file_id: str, owner: str):
    try:
        owner_dir = safe_account_dir(owner)
        (owner_dir / f"{file_id}.enc").unlink(missing_ok=True)
    except Exception:
        pass


# Folder operations
def create_folder(owner: str, name: str, parent_id: Optional[str], ip: str) -> Folder:
    name = name.strip()
    if not name or len(name) > 200:
        raise ValueError("Folder name must be 1-200 characters")

    if parent_id:
        with get_db() as db:
            parent = db.query(Folder).filter(Folder.folder_id == parent_id).first()
            if not parent or parent.owner != owner:
                raise ValueError("Parent folder not found")

    folder_id = str(uuid.uuid4())
    with get_db() as db:
        folder = Folder(
            folder_id=folder_id,
            owner=owner,
            name=name,
            parent_id=parent_id,
        )
        db.add(folder)
        log_audit("folder_created", account_id=owner, ip=ip, details={"folder_id": folder_id, "name": name})
        return folder


def get_folder(folder_id: str) -> Optional[Folder]:
    with get_db() as db:
        return db.query(Folder).filter(Folder.folder_id == folder_id).first()


def list_folders(owner: str, parent_id: Optional[str]) -> List[Folder]:
    with get_db() as db:
        return db.query(Folder).filter(
            Folder.owner == owner,
            Folder.parent_id == parent_id if parent_id else Folder.parent_id.is_(None)
        ).order_by(Folder.name).all()


def delete_folder(folder_id: str, owner: str, ip: str) -> bool:
    with get_db() as db:
        folder = db.query(Folder).filter(Folder.folder_id == folder_id).first()
        if not folder:
            raise ValueError("Folder not found")
        if folder.owner != owner:
            raise ValueError("Only the owner can delete this folder")

        # Check empty
        has_children = db.query(Folder).filter(Folder.parent_id == folder_id).first()
        has_files = db.query(File).filter(File.folder_id == folder_id).first()
        if has_children or has_files:
            raise ValueError("Folder is not empty")

        db.delete(folder)
        log_audit("folder_deleted", account_id=owner, ip=ip, details={"folder_id": folder_id})
        return True


# File operations
def upload_file(
    owner: str,
    file_data: bytes,
    filename: str,
    content_type: str,
    kem_ciphertext: bytes,
    wrapped_key: bytes,
    folder_id: Optional[str],
    ip: str
) -> File:
    if len(file_data) > settings.max_upload_bytes:
        raise ValueError(f"File exceeds {settings.max_upload_mb}MB limit")

    if folder_id:
        folder = get_folder(folder_id)
        if not folder or folder.owner != owner:
            raise ValueError("Folder not found")

    clean_name = sanitize_filename(filename)
    file_id = str(uuid.uuid4())

    # Server-side envelope encryption (if KMS available)
    try:
        vault = FileVault(KMSClient())
        encrypted = vault.encrypt(file_id, file_data)
    except Exception:
        # KMS not available - store client ciphertext directly
        encrypted = file_data

    # Store encrypted blob
    account_dir = safe_account_dir(owner)
    account_dir.mkdir(parents=True, exist_ok=True)
    (account_dir / f"{file_id}.enc").write_bytes(encrypted)

    # Check for existing file with same name in same folder (versioning)
    with get_db() as db:
        existing = db.query(File).filter(
            File.owner == owner,
            File.filename == clean_name,
            File.folder_id == folder_id if folder_id else File.folder_id.is_(None)
        ).order_by(File.version.desc()).first()

        group_id = existing.group_id if existing else file_id
        version = (existing.version + 1) if existing else 1

        file_meta = File(
            file_id=file_id,
            owner=owner,
            filename=clean_name,
            content_type=content_type or "application/octet-stream",
            size=len(file_data),
            folder_id=folder_id,
            group_id=group_id,
            version=version,
        )
        db.add(file_meta)

        # Store E2E key grant for owner
        file_key = FileKey(
            file_id=file_id,
            account_id=owner,
            kem_ciphertext=kem_ciphertext,
            wrapped_key=wrapped_key,
        )
        db.add(file_key)

        log_audit("file_uploaded", account_id=owner, ip=ip,
                  details={"file_id": file_id, "filename": clean_name, "size": len(file_data), "version": version})
        return file_meta


def list_files(owner: str, folder_id: Optional[str]) -> List[File]:
    with get_db() as db:
        # Get latest version of each group
        subq = db.query(
            File.group_id,
            func.max(File.version).label("max_version")
        ).filter(
            File.owner == owner,
            File.folder_id == folder_id if folder_id else File.folder_id.is_(None)
        ).group_by(File.group_id).subquery()

        files = db.query(File).join(
            subq,
            (File.group_id == subq.c.group_id) & (File.version == subq.c.max_version)
        ).order_by(File.created.desc()).all()

        # Add share counts
        share_counts = db.query(
            Share.file_id,
            func.count(Share.shared_with).label("cnt")
        ).join(File, File.file_id == Share.file_id).filter(
            File.owner == owner
        ).group_by(Share.file_id).all()
        counts = {fc.file_id: fc.cnt for fc in share_counts}

        for f in files:
            f.shared_with_count = counts.get(f.file_id, 0)

        return files


def get_file(file_id: str) -> Optional[File]:
    with get_db() as db:
        return db.query(File).filter(File.file_id == file_id).first()


def list_versions(group_id: str) -> List[File]:
    with get_db() as db:
        return db.query(File).filter(File.group_id == group_id).order_by(File.version.desc()).all()


def download_file(file_id: str, requester: str) -> bytes:
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            raise ValueError("File not found")

        # Check access
        if file_meta.owner != requester:
            share = db.query(Share).filter(
                Share.file_id == file_id,
                Share.shared_with == requester
            ).first()
            if not share:
                raise ValueError("Not your file")

    # Decrypt server-side envelope (if KMS available)
    owner_dir = safe_account_dir(file_meta.owner)
    blob_path = owner_dir / f"{file_id}.enc"
    if not blob_path.is_file():
        raise ValueError("File not found")

    encrypted = blob_path.read_bytes()
    try:
        vault = FileVault(KMSClient())
        return vault.decrypt(file_id, encrypted)
    except Exception:
        # KMS not available - return raw (client-encrypted) data
        return encrypted


def delete_file(file_id: str, owner: str, ip: str):
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            raise ValueError("File not found")
        if file_meta.owner != owner:
            raise ValueError("Only the owner can delete this file")

        purge_file_blob(file_id, owner)
        db.delete(file_meta)
        log_audit("file_deleted", account_id=owner, ip=ip, details={"file_id": file_id, "filename": file_meta.filename})


# Sharing
def share_file(file_id: str, owner: str, recipient: str, kem_ciphertext: bytes, wrapped_key: bytes, ip: str):
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            raise ValueError("File not found")
        if file_meta.owner != owner:
            raise ValueError("Only the owner can share this file")
        if recipient == owner:
            raise ValueError("Cannot share with yourself")

        recipient_acc = db.query(Account).filter(Account.account_id == recipient).first()
        if not recipient_acc:
            raise ValueError(f"Account '{recipient}' not found")

        # Re-sharing replaces an existing recipient grant. This also lets an
        # owner repair shares created by older clients that copied the owner's
        # KEM grant instead of wrapping the file key for the recipient.
        share = db.query(Share).filter(
            Share.file_id == file_id,
            Share.shared_with == recipient,
        ).first()
        if not share:
            db.add(Share(file_id=file_id, shared_with=recipient, shared_by=owner))

        file_key = db.query(FileKey).filter(
            FileKey.file_id == file_id,
            FileKey.account_id == recipient,
        ).first()
        if file_key:
            file_key.kem_ciphertext = kem_ciphertext
            file_key.wrapped_key = wrapped_key
        else:
            db.add(FileKey(
                file_id=file_id,
                account_id=recipient,
                kem_ciphertext=kem_ciphertext,
                wrapped_key=wrapped_key,
            ))

        log_audit("file_shared", account_id=owner, ip=ip,
                  details={"file_id": file_id, "shared_with": recipient})


def list_shares(file_id: str, owner: str) -> List[Share]:
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            raise ValueError("File not found")
        if file_meta.owner != owner:
            raise ValueError("Only the owner can view shares")

        return db.query(Share).filter(Share.file_id == file_id).order_by(Share.created).all()


def revoke_share(file_id: str, owner: str, recipient: str, ip: str):
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            raise ValueError("File not found")
        if file_meta.owner != owner:
            raise ValueError("Only the owner can revoke shares")

        share = db.query(Share).filter(
            Share.file_id == file_id,
            Share.shared_with == recipient
        ).first()
        if not share:
            raise ValueError("No such share")

        db.delete(share)
        db.query(FileKey).filter(
            FileKey.file_id == file_id,
            FileKey.account_id == recipient
        ).delete()

        log_audit("share_revoked", account_id=owner, ip=ip,
                  details={"file_id": file_id, "shared_with": recipient})


def list_shared_with_me(account_id: str) -> List[File]:
    with get_db() as db:
        shares = db.query(Share).filter(Share.shared_with == account_id).all()
        file_ids = [s.file_id for s in shares]
        if not file_ids:
            return []
        files = db.query(File).filter(File.file_id.in_(file_ids)).all()
        # Attach share metadata
        share_map = {(s.file_id, s.shared_with): s for s in shares}
        for f in files:
            f.shared_at = share_map.get((f.file_id, account_id), {}).created
        return files


def get_file_key(file_id: str, account_id: str) -> Optional[FileKey]:
    with get_db() as db:
        return db.query(FileKey).filter(
            FileKey.file_id == file_id,
            FileKey.account_id == account_id
        ).first()


def get_kem_public_key(account_id: str) -> Optional[bytes]:
    with get_db() as db:
        acc = db.query(Account).filter(Account.account_id == account_id).first()
        return bytes(acc.kem_public_key) if acc and acc.kem_public_key else None
