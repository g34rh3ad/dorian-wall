"""Pytest configuration and fixtures."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Initialize test database."""
    from server.database import init_db
    init_db()
    yield
    # Cleanup if needed


@pytest.fixture(autouse=True)
def clean_db():
    """Clean database before each test."""
    from server.database import get_db
    from server.models import Account, File, Share, FileKey, Session, AuditLog, Folder
    with get_db() as db:
        db.query(FileKey).delete()
        db.query(Share).delete()
        db.query(File).delete()
        db.query(Folder).delete()
        db.query(Session).delete()
        db.query(AuditLog).delete()
        db.query(Account).delete()
    yield