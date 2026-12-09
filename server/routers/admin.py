from typing import Optional, List, Any
from fastapi import APIRouter, Header, HTTPException, Request, Query
from pydantic import BaseModel

from server.config import settings
from server.deps import require_admin, get_client_ip
from server.services.admin import (
    list_accounts, get_account, set_admin_status, lock_account, unlock_account,
    revoke_user_sessions, delete_account, global_stats,
    storage_usage_over_time, uploads_over_time, active_users_over_time, shares_over_time,
    top_users_by_storage, top_users_by_shares,
    list_all_files, admin_delete_file, get_file_share_tree,
    query_audit_logs, get_audit_stats,
    SystemSettings,
)
from server.security import log_security_event

router = APIRouter(prefix="/admin", tags=["admin"])


# Account management
@router.get("/accounts")
def admin_list_accounts(request: Request, authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"accounts": list_accounts()}


@router.get("/accounts/{account_id}")
def admin_get_account(account_id: str, request: Request, authorization: str = Header(None)):
    require_admin(request, authorization)
    acc = get_account(account_id)
    if not acc:
        raise HTTPException(404, "Account not found")
    return {
        "account_id": acc.account_id,
        "enrolled_at": acc.enrolled_at,
        "is_admin": acc.is_admin,
        "failed_attempts": acc.failed_attempts,
        "locked_until": acc.locked_until,
    }


class AdminToggleRequest(BaseModel):
    is_admin: bool


@router.post("/accounts/{account_id}/admin")
def admin_toggle_admin(account_id: str, req: AdminToggleRequest, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    if not set_admin_status(account_id, req.is_admin, payload.sub, ip):
        raise HTTPException(404, "Account not found")
    return {"status": "updated", "account_id": account_id, "is_admin": req.is_admin}


@router.post("/accounts/{account_id}/lock")
def admin_lock_account(account_id: str, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    if not lock_account(account_id, payload.sub, ip):
        raise HTTPException(404, "Account not found")
    return {"status": "locked", "account_id": account_id}


@router.post("/accounts/{account_id}/unlock")
def admin_unlock_account(account_id: str, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    if not unlock_account(account_id, payload.sub, ip):
        raise HTTPException(404, "Account not found")
    return {"status": "unlocked", "account_id": account_id}


@router.post("/accounts/{account_id}/revoke-sessions")
def admin_revoke_sessions(account_id: str, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    count = revoke_user_sessions(account_id, payload.sub, ip)
    return {"revoked": count, "account_id": account_id}


@router.delete("/accounts/{account_id}")
def admin_delete_account(account_id: str, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    if not delete_account(account_id, payload.sub, ip):
        raise HTTPException(404, "Account not found")
    return {"status": "deleted", "account_id": account_id}


# Statistics & Analytics
@router.get("/stats")
def admin_stats(request: Request, authorization: str = Header(None)):
    require_admin(request, authorization)
    return global_stats()


@router.get("/analytics/storage")
def admin_storage_analytics(request: Request, days: int = Query(30, ge=1, le=365), authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"data": storage_usage_over_time(days)}


@router.get("/analytics/uploads")
def admin_uploads_analytics(request: Request, days: int = Query(30, ge=1, le=365), authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"data": uploads_over_time(days)}


@router.get("/analytics/active-users")
def admin_active_users_analytics(request: Request, days: int = Query(30, ge=1, le=365), authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"data": active_users_over_time(days)}


@router.get("/analytics/shares")
def admin_shares_analytics(request: Request, days: int = Query(30, ge=1, le=365), authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"data": shares_over_time(days)}


@router.get("/analytics/top-users/storage")
def admin_top_storage(request: Request, limit: int = Query(10, ge=1, le=100), authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"data": top_users_by_storage(limit)}


@router.get("/analytics/top-users/shares")
def admin_top_shares(request: Request, limit: int = Query(10, ge=1, le=100), authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"data": top_users_by_shares(limit)}


# File oversight
@router.get("/files")
def admin_list_files(request: Request, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), authorization: str = Header(None)):
    require_admin(request, authorization)
    files = list_all_files(limit, offset)
    return {"files": [
        {
            "file_id": f.file_id,
            "owner": f.owner,
            "filename": f.filename,
            "content_type": f.content_type,
            "size": f.size,
            "created": f.created,
            "folder_id": f.folder_id,
            "version": f.version,
        }
        for f in files
    ]}


@router.get("/files/{file_id}/shares")
def admin_file_shares(file_id: str, request: Request, authorization: str = Header(None)):
    require_admin(request, authorization)
    return get_file_share_tree(file_id)


@router.delete("/files/{file_id}")
def admin_delete_file_endpoint(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    if not admin_delete_file(file_id, payload.sub, ip):
        raise HTTPException(404, "File not found")
    return {"status": "deleted", "file_id": file_id}


# Audit logs
@router.get("/audit")
def admin_audit_logs(
    request: Request,
    event: Optional[str] = None,
    account_id: Optional[str] = None,
    ip: Optional[str] = None,
    severity: Optional[str] = None,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    authorization: str = Header(None),
):
    require_admin(request, authorization)
    logs = query_audit_logs(event, account_id, ip, severity, start_time, end_time, limit, offset)
    return {"logs": [
        {
            "id": l.id,
            "timestamp": l.timestamp,
            "event": l.event,
            "account_id": l.account_id,
            "ip_address": l.ip_address,
            "details": l.details,
            "severity": l.severity,
        }
        for l in logs
    ]}


@router.get("/audit/stats")
def admin_audit_stats(request: Request, days: int = Query(7, ge=1, le=90), authorization: str = Header(None)):
    require_admin(request, authorization)
    return get_audit_stats(days)


# System settings
@router.get("/settings")
def admin_get_settings(request: Request, authorization: str = Header(None)):
    require_admin(request, authorization)
    return {"settings": SystemSettings.all()}


class SettingUpdateRequest(BaseModel):
    value: Any


@router.post("/settings/{key}")
def admin_update_setting(key: str, req: SettingUpdateRequest, request: Request, authorization: str = Header(None)):
    payload = require_admin(request, authorization)
    ip = get_client_ip(request)
    if key not in SystemSettings.all():
        raise HTTPException(404, "Setting not found")
    try:
        SystemSettings.set(key, req.value, payload.sub, ip)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"status": "updated", "key": key, "value": req.value}
