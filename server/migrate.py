#!/usr/bin/env python3
"""
Database migration script using Alembic.
Run: python -m server.migrate
"""
import os
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from alembic.config import Config
from alembic import command
from server.config import settings


def run_migrations():
    """Run Alembic migrations to head."""
    alembic_cfg = Config(str(Path(__file__).parent / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.database_url)
    command.upgrade(alembic_cfg, "head")
    print("Migrations applied successfully")


def create_migration(message: str):
    """Create a new migration revision."""
    alembic_cfg = Config(str(Path(__file__).parent / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.database_url)
    command.revision(alembic_cfg, message=message, autogenerate=True)
    print(f"Created migration: {message}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "create":
        msg = " ".join(sys.argv[2:]) if len(sys.argv) > 2 else "auto migration"
        create_migration(msg)
    else:
        run_migrations()