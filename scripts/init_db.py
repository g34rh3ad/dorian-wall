#!/usr/bin/env python3
"""Create the local SQLite database and required runtime directories.

Usage:
    python -m scripts.init_db

For production deployments, prefer the PostgreSQL setup and migrations
described in the README.
"""

from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from server.config import settings  # noqa: E402
from server.database import init_db  # noqa: E402


def main() -> None:
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    init_db()
    print(f"Database initialized: {settings.database_url}")
    print(f"Storage directory ready: {settings.storage_dir}")


if __name__ == "__main__":
    main()
