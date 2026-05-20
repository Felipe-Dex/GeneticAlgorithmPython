"""
User model and schema for multi-user authentication.

Table: users
    - user_id         INTEGER PRIMARY KEY
    - username        TEXT UNIQUE NOT NULL
    - email           TEXT UNIQUE NOT NULL
    - name            TEXT NOT NULL
    - password_hash   TEXT NOT NULL  (bcrypt, for streamlit-authenticator)
    - encryption_key  TEXT NOT NULL  (per-user Fernet key, encrypted with master)
    - created_at      TEXT NOT NULL  (ISO-8601 UTC)
    - is_active       INTEGER NOT NULL DEFAULT 1
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


USERS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    encryption_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);
"""

CREATE_USERNAME_INDEX = """
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
"""

CREATE_EMAIL_INDEX = """
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
"""


@dataclass
class UserRecord:
    """In-memory representation of a users row."""

    user_id: int
    username: str
    email: str
    name: str
    password_hash: str
    encryption_key: str
    created_at: str
    is_active: bool = True

    @classmethod
    def from_row(cls, row: tuple[Any, ...]) -> "UserRecord":
        return cls(
            user_id=int(row[0]),
            username=str(row[1]),
            email=str(row[2]),
            name=str(row[3]),
            password_hash=str(row[4]),
            encryption_key=str(row[5]),
            created_at=str(row[6]),
            is_active=bool(row[7]),
        )

    def to_credentials_entry(self) -> dict[str, str]:
        """Format for streamlit-authenticator credentials dict."""
        return {
            "email": self.email,
            "name": self.name,
            "password": self.password_hash,
        }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
