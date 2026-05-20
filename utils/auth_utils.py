"""
Streamlit session helpers for authenticated users.

Use require_login() at the top of protected pages; use get_current_user_id()
when you need the active user for encryption or per-user DB access.
"""

from __future__ import annotations

from typing import Callable, TypeVar

import streamlit as st

from auth.auth_handler import AuthHandler
from database import db_manager
from database.models.users import UserRecord
from utils.encryption import get_user_fernet

F = TypeVar("F", bound=Callable[..., object])


def get_current_user_id() -> int | None:
    """Return the logged-in user's id from session state, or None."""
    raw = st.session_state.get("user_id")
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def get_current_username() -> str | None:
    return st.session_state.get("username")


def get_current_user() -> UserRecord | None:
    """Load the full user row for the current session."""
    user_id = get_current_user_id()
    if user_id is not None:
        return db_manager.get_user_by_id(user_id)
    username = get_current_username()
    if username:
        return db_manager.get_user_by_username(username)
    return None


def is_logged_in() -> bool:
    return st.session_state.get("authentication_status") is True


def require_login(
    *,
    show_login: bool = True,
    location: str = "main",
) -> UserRecord:
    """
    Ensure the user is authenticated; render login and stop otherwise.

    Returns the current UserRecord when authenticated.
    """
    if is_logged_in():
        user = get_current_user()
        if user:
            return user

    if show_login:
        auth = AuthHandler()
        auth.render_login(location=location)
    st.warning("Please log in to continue.")
    st.stop()
    raise RuntimeError("unreachable")  # for type checkers


def get_current_user_fernet():
    """
    Return a Fernet instance for the logged-in user's per-user encryption key.

    Raises RuntimeError if not logged in or user has no key.
    """
    user = get_current_user()
    if not user:
        raise RuntimeError("No authenticated user.")
    return get_user_fernet(user.encryption_key)


def login_required(func: F) -> F:
    """
    Decorator for Streamlit page functions that require authentication.

    Example::

        @login_required
        def my_page():
            st.write("Secret content")
    """

    def wrapper(*args: object, **kwargs: object) -> object:
        require_login()
        return func(*args, **kwargs)

    return wrapper  # type: ignore[return-value]
