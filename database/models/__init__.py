"""SQLAlchemy-style table definitions (SQLite DDL)."""

from database.models.users import USERS_TABLE_SQL, UserRecord

__all__ = ["USERS_TABLE_SQL", "UserRecord"]
