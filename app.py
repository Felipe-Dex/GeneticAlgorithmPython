"""
Example Streamlit entry point demonstrating multi-user auth.

Run: streamlit run app.py
"""

from __future__ import annotations

import streamlit as st

from auth.auth_handler import AuthHandler
from utils.auth_utils import get_current_user, get_current_user_fernet, require_login

st.set_page_config(page_title="App", page_icon="🔐", layout="centered")

auth = AuthHandler()

tab_login, tab_register = st.tabs(["Login", "Register"])

with tab_login:
    name, status, username = auth.render_login()
    if status:
        st.success(f"Welcome, {name}!")
        user = get_current_user()
        if user:
            st.write(f"User ID: {user.user_id} | Email: {user.email}")
        if st.button("Logout"):
            auth.render_logout()

with tab_register:
    if auth.render_register(pre_authorized=None):
        st.success("Account created. Please log in.")
        st.rerun()

st.divider()

if auth.is_authenticated():
    user = require_login(show_login=False)
    st.subheader("Protected area")
    st.write(f"Hello **{user.name}** — your data is encrypted with your per-user key.")
    try:
        fernet = get_current_user_fernet()
        token = fernet.encrypt(b"demo").decode()
        st.code(f"Sample encrypt OK (token prefix): {token[:20]}...")
    except Exception as exc:
        st.error(f"Encryption check failed: {exc}")
else:
    st.info("Log in to access protected content.")
