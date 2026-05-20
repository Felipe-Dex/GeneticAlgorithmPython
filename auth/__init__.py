"""Authentication: streamlit-authenticator UI + SQLite persistence."""

from auth.auth_handler import AuthHandler, build_credentials_from_db

__all__ = ["AuthHandler", "build_credentials_from_db"]
