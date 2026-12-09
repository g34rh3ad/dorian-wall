from contextlib import asynccontextmanager, contextmanager
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session
from sqlalchemy.pool import QueuePool, StaticPool
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker

from server.config import settings


class Base(DeclarativeBase):
    pass


def create_sync_engine():
    """Create synchronous engine based on database URL."""
    url = settings.database_url
    if url.startswith("sqlite"):
        # SQLite with WAL mode
        engine = create_engine(
            url.replace("sqlite+aiosqlite://", "sqlite://"),
            poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            echo=settings.log_level == "DEBUG",
        )
    else:
        # PostgreSQL
        engine = create_engine(
            url,
            poolclass=QueuePool,
            pool_size=10,
            max_overflow=20,
            pool_pre_ping=True,
            pool_recycle=3600,
        )
    return engine


def create_async_engine_():
    """Create asynchronous engine."""
    url = settings.database_url
    if url.startswith("sqlite"):
        return create_async_engine(
            url,
            poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            echo=settings.log_level == "DEBUG",
        )
    else:
        return create_async_engine(
            url,
            poolclass=QueuePool,
            pool_size=10,
            max_overflow=20,
            pool_pre_ping=True,
            pool_recycle=3600,
        )


engine = create_sync_engine()
async_engine = create_async_engine_()

# Enable WAL mode for SQLite
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    if "sqlite" in str(engine.url):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
AsyncSessionLocal = async_sessionmaker(bind=async_engine, class_=AsyncSession, expire_on_commit=False)


@contextmanager
def get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


@asynccontextmanager
async def get_async_db() -> AsyncSession:
    async with AsyncSessionLocal() as db:
        try:
            yield db
            await db.commit()
        except Exception:
            await db.rollback()
            raise


def init_db():
    """Create all tables. For production, use Alembic migrations instead."""
    from server.models import Account, Session as SessionModel, Folder, File, Share, FileKey, SystemSetting, AuditLog  # noqa
    Base.metadata.create_all(bind=engine)


def purge_expired_sessions():
    """Remove expired sessions from database."""
    import time
    from server.models import Session as SessionModel
    with get_db() as db:
        now = int(time.time())
        db.query(SessionModel).filter(SessionModel.expires_at < now).delete()
