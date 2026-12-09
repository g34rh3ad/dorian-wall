import json
import time
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta

from server.database import get_db
from server.models import Account, Session, File, Share, AuditLog, Folder, SystemSetting as SystemSettingRecord
from server.services.auth import log_audit
from sqlalchemy import func, desc, and_, or_
from server.config import settings


def list_accounts() -> List[Dict[str, Any]]:
    with get_db() as db:
        rows = db.query(
            Account.account_id,
            Account.enrolled_at,
            Account.is_admin,
            Account.failed_attempts,
            Account.locked_until,
            func.count(File.file_id).label("file_count"),
            func.coalesce(func.sum(File.size), 0).label("total_bytes"),
        ).outerjoin(File, File.owner == Account.account_id).group_by(
            Account.account_id
        ).order_by(Account.enrolled_at.desc()).all()

        return [
            {
                "account_id": r.account_id,
                "enrolled_at": r.enrolled_at,
                "is_admin": r.is_admin,
                "failed_attempts": r.failed_attempts,
                "locked_until": r.locked_until,
                "file_count": r.file_count,
                "total_bytes": r.total_bytes,
            }
            for r in rows
        ]


def get_account(account_id: str) -> Optional[Account]:
    with get_db() as db:
        return db.query(Account).filter(Account.account_id == account_id).first()


def set_admin_status(account_id: str, is_admin: bool, actor_id: str, ip: str) -> bool:
    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == account_id).first()
        if not account:
            return False
        old_status = account.is_admin
        account.is_admin = is_admin
        log_audit("admin_toggled", account_id=actor_id, ip=ip,
                  details={"target": account_id, "old": old_status, "new": is_admin}, severity="warning")
        return True


def lock_account(account_id: str, actor_id: str, ip: str) -> bool:
    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == account_id).first()
        if not account:
            return False
        account.locked_until = int(time.time()) + 86400 * 365  # 1 year
        log_audit("account_locked", account_id=actor_id, ip=ip,
                  details={"target": account_id}, severity="warning")
        return True


def unlock_account(account_id: str, actor_id: str, ip: str) -> bool:
    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == account_id).first()
        if not account:
            return False
        account.locked_until = 0
        account.failed_attempts = 0
        log_audit("account_unlocked", account_id=actor_id, ip=ip,
                  details={"target": account_id}, severity="info")
        return True


def revoke_user_sessions(account_id: str, actor_id: str, ip: str) -> int:
    with get_db() as db:
        count = db.query(Session).filter(
            Session.account_id == account_id,
            Session.revoked == False
        ).update({"revoked": True})
        log_audit("admin_sessions_revoked", account_id=actor_id, ip=ip,
                  details={"target": account_id, "count": count}, severity="warning")
        return count


def delete_account(account_id: str, actor_id: str, ip: str) -> bool:
    """Delete account and all associated data. Admin only."""
    with get_db() as db:
        account = db.query(Account).filter(Account.account_id == account_id).first()
        if not account:
            return False
        # Cascade deletes handled by relationships
        db.delete(account)
        log_audit("account_deleted", account_id=actor_id, ip=ip,
                  details={"target": account_id}, severity="critical")
        return True


def global_stats() -> Dict[str, Any]:
    with get_db() as db:
        now = int(time.time())
        return {
            "accounts": db.query(func.count(Account.account_id)).scalar() or 0,
            "admins": db.query(func.count(Account.account_id)).filter(Account.is_admin.is_(True)).scalar() or 0,
            "files": db.query(func.count(File.file_id)).scalar() or 0,
            "total_bytes": db.query(func.coalesce(func.sum(File.size), 0)).scalar() or 0,
            "shares": db.query(func.count(Share.file_id)).scalar() or 0,
            "active_sessions": db.query(func.count(Session.token_hash)).filter(
                Session.revoked.is_(False), Session.expires_at >= now
            ).scalar() or 0,
        }


def storage_usage_over_time(days: int = 30) -> List[Dict[str, Any]]:
    """Daily storage usage for the last N days."""
    with get_db() as db:
        cutoff = int(time.time()) - days * 86400
        rows = db.query(
            func.date(func.datetime(File.created, 'unixepoch')).label("day"),
            func.count(File.file_id).label("count"),
            func.coalesce(func.sum(File.size), 0).label("bytes"),
        ).filter(File.created >= cutoff).group_by("day").order_by("day").all()

        return [
            {"date": str(r.day), "files": r.count, "bytes": r.bytes}
            for r in rows
        ]


def uploads_over_time(days: int = 30) -> List[Dict[str, Any]]:
    """Daily upload count for the last N days."""
    with get_db() as db:
        cutoff = int(time.time()) - days * 86400
        rows = db.query(
            func.date(func.datetime(File.created, 'unixepoch')).label("day"),
            func.count(File.file_id).label("count"),
        ).filter(File.created >= cutoff).group_by("day").order_by("day").all()

        return [{"date": str(r.day), "uploads": r.count} for r in rows]


def active_users_over_time(days: int = 30) -> List[Dict[str, Any]]:
    """Daily active users (accounts with uploads) for the last N days."""
    with get_db() as db:
        cutoff = int(time.time()) - days * 86400
        rows = db.query(
            func.date(func.datetime(File.created, 'unixepoch')).label("day"),
            func.count(func.distinct(File.owner)).label("active_users"),
        ).filter(File.created >= cutoff).group_by("day").order_by("day").all()

        return [{"date": str(r.day), "active_users": r.active_users} for r in rows]


def shares_over_time(days: int = 30) -> List[Dict[str, Any]]:
    """Daily share count for the last N days."""
    with get_db() as db:
        cutoff = int(time.time()) - days * 86400
        rows = db.query(
            func.date(func.datetime(Share.created, 'unixepoch')).label("day"),
            func.count(Share.file_id).label("count"),
        ).filter(Share.created >= cutoff).group_by("day").order_by("day").all()

        return [{"date": str(r.day), "shares": r.count} for r in rows]


def top_users_by_storage(limit: int = 10) -> List[Dict[str, Any]]:
    with get_db() as db:
        rows = db.query(
            Account.account_id,
            func.count(File.file_id).label("file_count"),
            func.coalesce(func.sum(File.size), 0).label("total_bytes"),
        ).outerjoin(File, File.owner == Account.account_id).group_by(
            Account.account_id
        ).order_by(desc("total_bytes")).limit(limit).all()

        return [
            {"account_id": r.account_id, "file_count": r.file_count, "total_bytes": r.total_bytes}
            for r in rows
        ]


def top_users_by_shares(limit: int = 10) -> List[Dict[str, Any]]:
    with get_db() as db:
        rows = db.query(
            Account.account_id,
            func.count(Share.file_id).label("shares_given"),
        ).outerjoin(Share, Share.shared_by == Account.account_id).group_by(
            Account.account_id
        ).order_by(desc("shares_given")).limit(limit).all()

        return [
            {"account_id": r.account_id, "shares_given": r.shares_given}
            for r in rows
        ]


def list_all_files(limit: int = 100, offset: int = 0) -> List[File]:
    with get_db() as db:
        return db.query(File).order_by(desc(File.created)).limit(limit).offset(offset).all()


def admin_delete_file(file_id: str, actor_id: str, ip: str) -> bool:
    from server.services.storage import purge_file_blob
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            return False
        purge_file_blob(file_id, file_meta.owner)
        db.delete(file_meta)
        log_audit("admin_file_deleted", account_id=actor_id, ip=ip,
                  details={"file_id": file_id, "owner": file_meta.owner}, severity="warning")
        return True


def get_file_share_tree(file_id: str) -> Dict[str, Any]:
    """Get complete share tree for a file."""
    with get_db() as db:
        file_meta = db.query(File).filter(File.file_id == file_id).first()
        if not file_meta:
            return {}

        shares = db.query(Share).filter(Share.file_id == file_id).all()
        return {
            "file_id": file_id,
            "filename": file_meta.filename,
            "owner": file_meta.owner,
            "shares": [
                {
                    "shared_with": s.shared_with,
                    "shared_by": s.shared_by,
                    "created": s.created,
                }
                for s in shares
            ],
        }


def query_audit_logs(
    event: Optional[str] = None,
    account_id: Optional[str] = None,
    ip: Optional[str] = None,
    severity: Optional[str] = None,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
    limit: int = 100,
    offset: int = 0,
) -> List[AuditLog]:
    with get_db() as db:
        q = db.query(AuditLog)
        if event:
            q = q.filter(AuditLog.event == event)
        if account_id:
            q = q.filter(AuditLog.account_id == account_id)
        if ip:
            q = q.filter(AuditLog.ip_address == ip)
        if severity:
            q = q.filter(AuditLog.severity == severity)
        if start_time:
            q = q.filter(AuditLog.timestamp >= start_time)
        if end_time:
            q = q.filter(AuditLog.timestamp <= end_time)

        return q.order_by(desc(AuditLog.timestamp)).limit(limit).offset(offset).all()


def get_audit_stats(days: int = 7) -> Dict[str, Any]:
    """Summary stats for audit dashboard."""
    with get_db() as db:
        cutoff = int(time.time()) - days * 86400
        total = db.query(func.count(AuditLog.id)).filter(AuditLog.timestamp >= cutoff).scalar()

        by_severity = db.query(
            AuditLog.severity,
            func.count(AuditLog.id)
        ).filter(AuditLog.timestamp >= cutoff).group_by(AuditLog.severity).all()

        by_event = db.query(
            AuditLog.event,
            func.count(AuditLog.id)
        ).filter(AuditLog.timestamp >= cutoff).group_by(AuditLog.event).order_by(desc(func.count(AuditLog.id))).limit(20).all()

        return {
            "total_events": total or 0,
            "by_severity": {s: c for s, c in by_severity},
            "top_events": [{"event": e, "count": c} for e, c in by_event],
        }


# System settings
class SystemSettings:
    """System settings stored in the primary database."""
    _defaults = {
        "max_upload_mb": settings.max_upload_mb,
        "token_ttl_seconds": settings.token_ttl_seconds,
        "handshake_ttl_seconds": settings.handshake_ttl_seconds,
        "rate_limit_init_per_min": settings.rate_limit_init_per_min,
        "rate_limit_register_per_min": settings.rate_limit_register_per_min,
        "rate_limit_login_per_min": settings.rate_limit_login_per_min,
        "maintenance_mode": False,
        "registration_enabled": True,
    }

    @classmethod
    def initialize(cls):
        """Persist defaults and migrate the latest pre-persistence setting values."""
        with get_db() as db:
            records = db.query(SystemSettingRecord).all()
            present = {record.key for record in records}
            missing = set(cls._defaults) - present

            if missing:
                history = db.query(AuditLog).filter(
                    AuditLog.event == "setting_changed"
                ).order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).all()
                for event in history:
                    try:
                        details = json.loads(event.details or "{}")
                    except (TypeError, json.JSONDecodeError):
                        continue
                    key = details.get("setting")
                    if key not in missing or "new" not in details:
                        continue
                    value = details["new"]
                    if key in {"maintenance_mode", "registration_enabled"} and type(value) is not bool:
                        continue
                    db.add(SystemSettingRecord(
                        key=key,
                        value=json.dumps(value),
                        updated_at=event.timestamp,
                        updated_by=event.account_id,
                    ))
                    missing.remove(key)

            for key in missing:
                db.add(SystemSettingRecord(
                    key=key,
                    value=json.dumps(cls._defaults[key]),
                    updated_at=int(time.time()),
                ))

    @classmethod
    def get(cls, key: str, default=None):
        if key not in cls._defaults:
            return default
        with get_db() as db:
            record = db.query(SystemSettingRecord).filter(SystemSettingRecord.key == key).first()
            if not record:
                return cls._defaults.get(key, default)
            try:
                return json.loads(record.value)
            except (TypeError, json.JSONDecodeError):
                return cls._defaults.get(key, default)

    @classmethod
    def set(cls, key: str, value, actor_id: str, ip: str):
        if key not in cls._defaults:
            raise ValueError("Setting not found")
        if key in {"maintenance_mode", "registration_enabled"} and type(value) is not bool:
            raise ValueError(f"{key} must be a boolean")
        with get_db() as db:
            record = db.query(SystemSettingRecord).filter(SystemSettingRecord.key == key).first()
            if record:
                try:
                    old = json.loads(record.value)
                except (TypeError, json.JSONDecodeError):
                    old = cls._defaults.get(key)
                record.value = json.dumps(value)
                record.updated_at = int(time.time())
                record.updated_by = actor_id
            else:
                old = cls._defaults.get(key)
                db.add(SystemSettingRecord(
                    key=key,
                    value=json.dumps(value),
                    updated_at=int(time.time()),
                    updated_by=actor_id,
                ))
            log_audit("setting_changed", account_id=actor_id, ip=ip,
                      details={"setting": key, "old": old, "new": value}, severity="warning", db=db)

    @classmethod
    def all(cls) -> Dict[str, Any]:
        values = dict(cls._defaults)
        with get_db() as db:
            for record in db.query(SystemSettingRecord).all():
                if record.key not in values:
                    continue
                try:
                    values[record.key] = json.loads(record.value)
                except (TypeError, json.JSONDecodeError):
                    pass
        return values
