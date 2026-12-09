import time
from datetime import datetime
from typing import Optional
from sqlalchemy import (
    Column, String, LargeBinary, BigInteger, Boolean, Integer,
    ForeignKey, Index, Text, UniqueConstraint, func
)
from sqlalchemy.orm import relationship

from server.database import Base


class Account(Base):
    __tablename__ = "accounts"

    account_id = Column(String(64), primary_key=True)
    password_hash = Column(String(255), nullable=False)
    sig_public_key = Column(LargeBinary(1952), nullable=False)
    sig_alg = Column(String(32), nullable=False, default="ML-DSA-65")
    kem_public_key = Column(LargeBinary(1184), nullable=True)
    enrolled_at = Column(BigInteger, nullable=False, default=lambda: int(time.time()))
    is_admin = Column(Boolean, nullable=False, default=False)
    failed_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(BigInteger, nullable=False, default=0)
    password_changed_at = Column(BigInteger, nullable=True)

    # Relationships
    folders = relationship("Folder", back_populates="owner_rel", cascade="all, delete-orphan")
    files = relationship("File", back_populates="owner_rel", cascade="all, delete-orphan")
    shares_received = relationship("Share", foreign_keys="Share.shared_with", back_populates="recipient")
    shares_given = relationship("Share", foreign_keys="Share.shared_by", back_populates="sender")
    file_keys = relationship("FileKey", back_populates="account", cascade="all, delete-orphan")
    sessions = relationship("Session", back_populates="account", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="account")


class Session(Base):
    __tablename__ = "sessions"

    token_hash = Column(String(64), primary_key=True)
    account_id = Column(String(64), ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False, index=True)
    scope = Column(Text, nullable=False)
    issued_at = Column(BigInteger, nullable=False)
    expires_at = Column(BigInteger, nullable=False, index=True)
    revoked = Column(Boolean, nullable=False, default=False)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(512), nullable=True)

    account = relationship("Account", back_populates="sessions")


class Folder(Base):
    __tablename__ = "folders"

    folder_id = Column(String(36), primary_key=True)
    owner = Column(String(64), ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    parent_id = Column(String(36), ForeignKey("folders.folder_id", ondelete="CASCADE"), nullable=True, index=True)
    created = Column(BigInteger, nullable=False, default=lambda: int(time.time()))

    owner_rel = relationship("Account", back_populates="folders")
    children = relationship("Folder", backref="parent", remote_side=[folder_id])
    files = relationship("File", back_populates="folder")


class File(Base):
    __tablename__ = "files"

    file_id = Column(String(36), primary_key=True)
    owner = Column(String(64), ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(200), nullable=False)
    content_type = Column(String(128), nullable=False, default="application/octet-stream")
    size = Column(BigInteger, nullable=False)
    created = Column(BigInteger, nullable=False, default=lambda: int(time.time()))
    folder_id = Column(String(36), ForeignKey("folders.folder_id", ondelete="SET NULL"), nullable=True, index=True)
    group_id = Column(String(36), nullable=False, index=True)
    version = Column(Integer, nullable=False, default=1)

    owner_rel = relationship("Account", back_populates="files")
    folder = relationship("Folder", back_populates="files")
    shares = relationship("Share", back_populates="file", cascade="all, delete-orphan")
    file_keys = relationship("FileKey", back_populates="file", cascade="all, delete-orphan")
    # Versions are handled via group_id in service layer, not as a relationship


class Share(Base):
    __tablename__ = "shares"

    file_id = Column(String(36), ForeignKey("files.file_id", ondelete="CASCADE"), primary_key=True)
    shared_with = Column(String(64), ForeignKey("accounts.account_id", ondelete="CASCADE"), primary_key=True)
    shared_by = Column(String(64), ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False)
    created = Column(BigInteger, nullable=False, default=lambda: int(time.time()))

    file = relationship("File", back_populates="shares")
    recipient = relationship("Account", foreign_keys=[shared_with], back_populates="shares_received")
    sender = relationship("Account", foreign_keys=[shared_by], back_populates="shares_given")

    __table_args__ = (Index("idx_shares_shared_with", "shared_with"),)


class FileKey(Base):
    __tablename__ = "file_keys"

    file_id = Column(String(36), ForeignKey("files.file_id", ondelete="CASCADE"), primary_key=True)
    account_id = Column(String(64), ForeignKey("accounts.account_id", ondelete="CASCADE"), primary_key=True)
    kem_ciphertext = Column(LargeBinary(1088), nullable=False)
    wrapped_key = Column(LargeBinary(60), nullable=False)
    created = Column(BigInteger, nullable=False, default=lambda: int(time.time()))

    file = relationship("File", back_populates="file_keys")
    account = relationship("Account", back_populates="file_keys")


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(128), primary_key=True)
    value = Column(Text, nullable=False)
    updated_at = Column(BigInteger, nullable=False, default=lambda: int(time.time()))
    updated_by = Column(String(64), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(BigInteger, nullable=False, default=lambda: int(time.time()), index=True)
    event = Column(String(64), nullable=False, index=True)
    account_id = Column(String(64), ForeignKey("accounts.account_id", ondelete="SET NULL"), nullable=True, index=True)
    ip_address = Column(String(45), nullable=True)
    details = Column(Text, nullable=True)  # JSON
    severity = Column(String(16), nullable=False, default="info")  # info, warning, critical

    account = relationship("Account", back_populates="audit_logs")

    __table_args__ = (
        Index("idx_audit_event_time", "event", "timestamp"),
        {"sqlite_autoincrement": True},
    )
