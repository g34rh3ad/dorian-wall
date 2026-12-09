import base64
import time
from typing import Optional, List
from fastapi import APIRouter, Form, Header, HTTPException, Request, UploadFile, File as FastAPIFile
from fastapi.responses import Response
from pydantic import BaseModel

from server.config import settings
from server.database import get_db
from server.deps import require_token, get_client_ip
from server.models import Account
from server.services.auth import (
    safe_account_dir, sanitize_filename, validate_account_id,
    decode_kem_ciphertext, decode_wrapped_key, log_audit,
)
from server.services.storage import (
    create_folder, get_folder, list_folders, delete_folder,
    upload_file, list_files, get_file, list_versions, download_file, delete_file,
    share_file, list_shares, revoke_share, list_shared_with_me, get_file_key, get_kem_public_key,
)
from server.services.crypto import KEM_ALG
from server.security import log_security_event

router = APIRouter(tags=["drive"])


class ShareRequest(BaseModel):
    account_id: str
    kem_ciphertext_b64: str
    wrapped_key_b64: str


class FolderRequest(BaseModel):
    name: str
    parent_id: Optional[str] = None


# Folder endpoints
@router.post("/drive/folders")
def create_folder_endpoint(req: FolderRequest, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        folder = create_folder(payload.sub, req.name, req.parent_id, ip)
    except ValueError as e:
        raise HTTPException(400 if "name" in str(e).lower() else 404, str(e))

    return {"folder_id": folder.folder_id, "name": folder.name, "parent_id": folder.parent_id, "created": folder.created}


@router.get("/drive/folders")
def list_folders_endpoint(request: Request, parent_id: Optional[str] = None, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    folders = list_folders(payload.sub, parent_id)
    return {"folders": [
        {"folder_id": f.folder_id, "name": f.name, "parent_id": f.parent_id, "created": f.created}
        for f in folders
    ]}


@router.delete("/drive/folders/{folder_id}")
def delete_folder_endpoint(folder_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        delete_folder(folder_id, payload.sub, ip)
    except ValueError as e:
        raise HTTPException(404 if "not found" in str(e).lower() else 403, str(e))
    return {"status": "deleted", "folder_id": folder_id}


# File endpoints
@router.post("/drive/upload")
async def upload_file_endpoint(
    request: Request,
    file: UploadFile = FastAPIFile(...),
    kem_ciphertext_b64: str = Form(...),
    wrapped_key_b64: str = Form(...),
    filename: str = Form(...),
    content_type: str = Form("application/octet-stream"),
    folder_id: Optional[str] = Form(None),
    authorization: str = Header(None),
):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        kem_ct = decode_kem_ciphertext(kem_ciphertext_b64)
        wrapped = decode_wrapped_key(wrapped_key_b64)
    except ValidationError as e:
        raise HTTPException(400, str(e))

    contents = await file.read()
    try:
        file_meta = upload_file(
            owner=payload.sub,
            file_data=contents,
            filename=filename,
            content_type=content_type,
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped,
            folder_id=folder_id,
            ip=ip,
        )
    except ValueError as e:
        raise HTTPException(413 if "exceeds" in str(e) else 400, str(e))

    return {
        "file_id": file_meta.file_id,
        "filename": file_meta.filename,
        "content_type": file_meta.content_type,
        "size": file_meta.size,
        "created": file_meta.created,
        "folder_id": file_meta.folder_id,
        "group_id": file_meta.group_id,
        "version": file_meta.version,
    }


@router.get("/drive/files")
def list_files_endpoint(request: Request, folder_id: Optional[str] = None, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    files = list_files(payload.sub, folder_id)
    folders = list_folders(payload.sub, folder_id)
    return {
        "account_id": payload.sub,
        "files": [
            {
                "file_id": f.file_id,
                "filename": f.filename,
                "content_type": f.content_type,
                "size": f.size,
                "created": f.created,
                "folder_id": f.folder_id,
                "group_id": f.group_id,
                "version": f.version,
                "shared_with_count": getattr(f, "shared_with_count", 0),
            }
            for f in files
        ],
        "folders": [
            {"folder_id": f.folder_id, "name": f.name, "parent_id": f.parent_id, "created": f.created}
            for f in folders
        ],
    }


@router.get("/drive/files/{file_id}/versions")
def list_versions_endpoint(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    file_meta = get_file(file_id)
    if not file_meta:
        raise HTTPException(404, "File not found")
    if file_meta.owner != payload.sub:
        # Check if shared
        from server.database import get_db
        from server.models import Share
        with get_db() as db:
            if not db.query(Share).filter(Share.file_id == file_id, Share.shared_with == payload.sub).first():
                raise HTTPException(403, "Not your file")

    versions = list_versions(file_meta.group_id)
    return {"group_id": file_meta.group_id, "versions": [
        {"file_id": v.file_id, "filename": v.filename, "size": v.size, "created": v.created, "version": v.version}
        for v in versions
    ]}


@router.delete("/drive/files/{file_id}")
def delete_file_endpoint(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        delete_file(file_id, payload.sub, ip)
    except ValueError as e:
        raise HTTPException(404 if "not found" in str(e).lower() else 403, str(e))
    return {"status": "deleted", "file_id": file_id}


@router.get("/accounts/{account_id}/kem-key")
def get_kem_key(account_id: str, request: Request, authorization: str = Header(None)):
    require_token(request, authorization, "drive:read")
    key = get_kem_public_key(account_id)
    if not key:
        with get_db() as db:
            account_exists = db.query(Account.account_id).filter(Account.account_id == account_id).first() is not None
        if account_exists:
            raise HTTPException(409, "Recipient account exists but has no ML-KEM public key")
        raise HTTPException(404, "Recipient account not found")
    return {
        "account_id": account_id,
        "kem_alg": KEM_ALG,
        "kem_public_key_b64": base64.urlsafe_b64encode(key).decode(),
    }


@router.get("/drive/files/{file_id}/key")
def get_file_key_endpoint(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    grant = get_file_key(file_id, payload.sub)
    if not grant:
        raise HTTPException(404, "No key grant for this account")
    return {
        "file_id": file_id,
        "kem_ciphertext_b64": base64.urlsafe_b64encode(bytes(grant.kem_ciphertext)).decode(),
        "wrapped_key_b64": base64.urlsafe_b64encode(bytes(grant.wrapped_key)).decode(),
    }


@router.get("/drive/shared")
def list_shared_endpoint(request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    files = list_shared_with_me(payload.sub)
    return {"account_id": payload.sub, "files": [
        {
            "file_id": f.file_id,
            "owner": f.owner,
            "filename": f.filename,
            "content_type": f.content_type,
            "size": f.size,
            "created": f.created,
            "shared_at": getattr(f, "shared_at", None),
        }
        for f in files
    ]}


# Sharing endpoints
@router.post("/drive/files/{file_id}/share")
def share_file_endpoint(file_id: str, req: ShareRequest, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        kem_ct = decode_kem_ciphertext(req.kem_ciphertext_b64)
        wrapped = decode_wrapped_key(req.wrapped_key_b64)
    except ValidationError as e:
        raise HTTPException(400, str(e))

    try:
        share_file(file_id, payload.sub, req.account_id, kem_ct, wrapped, ip)
    except ValueError as e:
        raise HTTPException(403 if "only the owner" in str(e) else 404, str(e))

    return {"status": "shared", "file_id": file_id, "shared_with": req.account_id}


@router.get("/drive/files/{file_id}/shares")
def list_shares_endpoint(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    try:
        shares = list_shares(file_id, payload.sub)
    except ValueError as e:
        raise HTTPException(404 if "not found" in str(e).lower() else 403, str(e))
    return {"file_id": file_id, "shares": [
        {"shared_with": s.shared_with, "shared_by": s.shared_by, "created": s.created}
        for s in shares
    ]}


@router.delete("/drive/files/{file_id}/share/{shared_with}")
def revoke_share_endpoint(file_id: str, shared_with: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:write")
    ip = get_client_ip(request)

    try:
        revoke_share(file_id, payload.sub, shared_with, ip)
    except ValueError as e:
        raise HTTPException(404 if "no such share" in str(e).lower() else 403, str(e))
    return {"status": "revoked", "file_id": file_id, "shared_with": shared_with}


# Download
@router.get("/drive/files/{file_id}")
def download_file_endpoint(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")

    try:
        plaintext = download_file(file_id, payload.sub)
    except ValueError as e:
        raise HTTPException(404 if "not found" in str(e).lower() else 403, str(e))

    file_meta = get_file(file_id)
    return Response(
        content=plaintext,
        media_type=file_meta.content_type,
        headers={"Content-Disposition": f'attachment; filename="{file_meta.filename}"'},
    )
