"""Authentication helpers: registration, login validation, session guards."""

import functools
from typing import Optional

from flask import redirect, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import database as db


# ── Password utilities ────────────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    return generate_password_hash(plain, method="pbkdf2:sha256", salt_length=16)


def verify_password(plain: str, hashed: str) -> bool:
    return check_password_hash(hashed, plain)


# ── Registration ──────────────────────────────────────────────────────────────

def register_user(username: str, email: str, password: str) -> tuple[bool, str]:
    """
    Validate and create a new user.
    Returns (success: bool, message: str).
    First registered user becomes admin automatically.
    """
    username = username.strip()
    email    = email.strip().lower()
    password = password.strip()

    if len(username) < 3 or len(username) > 32:
        return False, "Username must be between 3 and 32 characters."
    if not username.isalnum() and not all(c.isalnum() or c in "_-" for c in username):
        return False, "Username may only contain letters, numbers, underscores, and hyphens."
    if "@" not in email or "." not in email.split("@")[-1]:
        return False, "Please enter a valid email address."
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."

    if db.get_user_by_username(username):
        return False, "That username is already taken. Please choose another."

    # First user ever → admin
    role = "admin" if db.count_users() == 0 else "user"
    pw_hash = hash_password(password)

    try:
        db.create_user(username, email, pw_hash, role)
        return True, f"Account created! {'You are the administrator.' if role == 'admin' else 'Please log in.'}"
    except Exception as exc:
        return False, f"Registration failed: {exc}"


# ── Login ─────────────────────────────────────────────────────────────────────

def login_user(username: str, password: str) -> tuple[bool, str]:
    """Validate credentials and store user info in the Flask session."""
    user = db.get_user_by_username(username.strip())
    if not user:
        return False, "Invalid username or password."
    if not verify_password(password, user["password_hash"]):
        return False, "Invalid username or password."

    session.clear()
    session["user_id"]  = user["id"]
    session["username"] = user["username"]
    session["role"]     = user["role"]
    session.permanent   = True
    return True, "Login successful."


def logout_user() -> None:
    session.clear()


# ── Session helpers ───────────────────────────────────────────────────────────

def current_user_id() -> Optional[int]:
    return session.get("user_id")


def is_logged_in() -> bool:
    return "user_id" in session


def is_admin() -> bool:
    return session.get("role") == "admin"


# ── Decorators ────────────────────────────────────────────────────────────────

def login_required(f):
    """Redirect to /login if the user is not in session."""
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not is_logged_in():
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    """Return 403 if the logged-in user is not an admin."""
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not is_logged_in():
            return redirect(url_for("login_page"))
        if not is_admin():
            return redirect(url_for("home")), 403
        return f(*args, **kwargs)
    return wrapper
