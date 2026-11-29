"""Database configuration and schema for Sentinel."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path

DATABASE_SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
        timestamp TEXT,
        ip_address TEXT,
        username TEXT,
        status TEXT,
        source TEXT,
        UNIQUE(timestamp, ip_address, username, status, source)
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        payload TEXT,
        status TEXT DEFAULT 'New',
        notes TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS rules (
        name TEXT PRIMARY KEY,
        threshold INTEGER,
        minutes INTEGER,
        severity TEXT,
        enabled INTEGER
    );

    CREATE TABLE IF NOT EXISTS audit (
        timestamp TEXT,
        action TEXT,
        detail TEXT
    );

    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY
    );
"""

@contextmanager
def connect(path: str | Path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row

    try:
        with db:
            yield db
    finally:
        db.close()