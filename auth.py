"""
Backward-compatible entry point for authentication.

Prefer importing from auth.auth_handler or utils.auth_utils in new code.
"""

from auth.auth_handler import AuthHandler, build_credentials_from_db, hash_password
from utils.auth_utils import (
    get_current_user,
    get_current_user_id,
    get_current_user_fernet,
    get_current_username,
    is_logged_in,
    login_required,
    require_login,
)

__all__ = [
    "AuthHandler",
    "build_credentials_from_db",
    "hash_password",
    "get_current_user_id",
    "get_current_username",
    "get_current_user",
    "get_current_user_fernet",
    "is_logged_in",
    "require_login",
    "login_required",
]
