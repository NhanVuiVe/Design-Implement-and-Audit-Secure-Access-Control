"""Authentication, Argon2id password hashing, session management, RBAC, and validation."""

from datetime import datetime, timedelta, timezone
from functools import wraps
import hashlib
import re
import secrets
import sqlite3
from typing import Iterable

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from flask import abort, current_app, g, jsonify, redirect, request, url_for

from audit import log_audit_event

# Modern Argon2id password hasher (OWASP recommended parameters)
_ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=1)
_DUMMY_HASH = _ph.hash("urs-dummy-password-for-timing-mitigation")

# Canonical role names
ROLE_STUDENT = "Student"
ROLE_LECTURER = "Lecturer"
ROLE_REGISTRAR = "Registrar"
ROLE_AUDITOR = "Security Auditor"
ROLE_ADMIN = "System Administrator"

ALL_ROLES = (
    ROLE_STUDENT,
    ROLE_LECTURER,
    ROLE_REGISTRAR,
    ROLE_AUDITOR,
    ROLE_ADMIN,
)

# Access-control policy metadata (read-only view for Security Auditor)
ACCESS_CONTROL_POLICY = [
    {
        "role": ROLE_STUDENT,
        "permitted": "View own profile, enrollment, and grades; update own contact info",
        "scope": "Own record only (student_profiles.user_id == acting_user.id)",
        "prohibited": "Access other students' records; modify grades, enrollments, or roles",
    },
    {
        "role": ROLE_LECTURER,
        "permitted": "View students enrolled in assigned courses; create/update grades for assigned courses",
        "scope": "Assigned courses only (courses.lecturer_user_id == acting_user.id)",
        "prohibited": "View or modify grades in unassigned courses; manage enrollments or user roles",
    },
    {
        "role": ROLE_REGISTRAR,
        "permitted": "Create/update student records; manage course enrollments; view grades",
        "scope": "All student records and enrollments (read-only on grades)",
        "prohibited": "Create or modify grades; manage user accounts or roles; alter audit logs",
    },
    {
        "role": ROLE_AUDITOR,
        "permitted": "Read security audit logs and access-control configuration; verify log chain",
        "scope": "Read-only across audit and policy metadata",
        "prohibited": "Modify any academic data, grades, enrollments, users, or audit logs",
    },
    {
        "role": ROLE_ADMIN,
        "permitted": "Create/disable/enable user accounts; assign and remove roles",
        "scope": "Identity and role administration only",
        "prohibited": "View or modify grades/academic records unless explicitly granted another role",
    },
]

# Input validation patterns
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
PHONE_RE = re.compile(r"^[0-9+\-\s()]{7,20}$")
STUDENT_CODE_RE = re.compile(r"^[A-Z0-9]{4,16}$")


def hash_password(plaintext: str) -> str:
    """Hash a plaintext password with Argon2id."""
    return _ph.hash(plaintext)


def verify_password(password_hash: str | None, plaintext: str) -> bool:
    """Verify a password against an Argon2id hash with constant-time fallback."""
    if not password_hash:
        try:
            _ph.verify(_DUMMY_HASH, plaintext)
        except (VerifyMismatchError, InvalidHashError):
            pass
        return False
    try:
        return _ph.verify(password_hash, plaintext)
    except (VerifyMismatchError, InvalidHashError):
        return False


def hash_session_token(raw_token: str) -> str:
    """Store only SHA-256 hash of session tokens in the database."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session(db: sqlite3.Connection, user_id: int, ttl_seconds: int) -> str:
    """Create a cryptographically random server-side session and return raw token."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=ttl_seconds)
    db.execute(
        """
        INSERT INTO sessions (token_hash, user_id, created_at, expires_at, revoked_at)
        VALUES (?, ?, ?, ?, NULL)
        """,
        (
            token_hash,
            user_id,
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )
    db.commit()
    return raw_token


def revoke_session(db: sqlite3.Connection, raw_token: str) -> None:
    """Immediately invalidate a session token on the server side."""
    if not raw_token:
        return
    token_hash = hash_session_token(raw_token)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute(
        "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
        (now, token_hash),
    )
    db.commit()


def revoke_all_user_sessions(db: sqlite3.Connection, user_id: int) -> None:
    """Revoke all active sessions for a disabled user."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
        (now, user_id),
    )
    db.commit()


def get_user_roles(db: sqlite3.Connection, user_id: int) -> set[str]:
    """Fetch all roles assigned to a user."""
    rows = db.execute(
        """
        SELECT r.name
        FROM roles r
        JOIN user_roles ur ON ur.role_id = r.id
        WHERE ur.user_id = ?
        """,
        (user_id,),
    ).fetchall()
    return {row["name"] for row in rows}


def load_authenticated_user(db: sqlite3.Connection) -> dict | None:
    """Validate session cookie against server-side sessions table and user active status."""
    raw_token = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    if not raw_token:
        return None
    token_hash = hash_session_token(raw_token)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    row = db.execute(
        """
        SELECT u.id, u.username, u.full_name, u.is_active, s.expires_at, s.revoked_at
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()

    if row is None:
        return None
    if row["revoked_at"] is not None:
        return None
    if row["expires_at"] <= now:
        return None
    if row["is_active"] != 1:
        return None

    roles = get_user_roles(db, row["id"])
    return {
        "id": row["id"],
        "username": row["username"],
        "full_name": row["full_name"],
        "is_active": bool(row["is_active"]),
        "roles": roles,
    }


def wants_json() -> bool:
    """Determine if the client expects a JSON response."""
    if request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def deny_access(
    db: sqlite3.Connection,
    event_type: str,
    target_resource: str,
    details: str,
    status_code: int = 403,
):
    """Log an unauthorized access attempt and abort with appropriate HTTP status."""
    user = getattr(g, "user", None)
    log_audit_event(
        db=db,
        acting_user_id=user["id"] if user else None,
        acting_username=user["username"] if user else "anonymous",
        event_type=event_type,
        target_resource=target_resource,
        result="DENIED",
        details=details,
    )
    if wants_json():
        return jsonify({"error": "Access denied."}), status_code
    abort(status_code)


def login_required(fn):
    """Default-deny decorator requiring a valid, non-revoked server-side session."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if getattr(g, "user", None) is None:
            if wants_json():
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def roles_required(allowed_roles: Iterable[str], event_type: str = "UNAUTHORIZED_RECORD_ACCESS"):
    """Server-side RBAC enforcement decorator (default-deny unless role explicitly matches)."""
    allowed = set(allowed_roles)

    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            user_roles = g.user["roles"]
            if not (user_roles & allowed):
                from db import get_db

                return deny_access(
                    db=get_db(),
                    event_type=event_type,
                    target_resource=request.path,
                    details=f"Required roles={sorted(allowed)}, user roles={sorted(user_roles)}",
                    status_code=403,
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def compute_letter_grade(score: float) -> str:
    """Convert numeric score (0-100) to standard letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def validate_score(raw_score) -> tuple[bool, float | str]:
    """Validate grade score strictly on the server side."""
    try:
        val = float(raw_score)
    except (TypeError, ValueError):
        return False, "Score must be a valid number between 0 and 100."
    if not (0.0 <= val <= 100.0):
        return False, "Score must be between 0 and 100."
    return True, round(val, 2)


def validate_contact_info(email: str, phone: str, address: str) -> tuple[bool, str]:
    """Validate student contact info fields on the server side."""
    if not email or not EMAIL_RE.match(email.strip()):
        return False, "Invalid email address format."
    if phone and not PHONE_RE.match(phone.strip()):
        return False, "Invalid phone number format."
    if len(address or "") > 200:
        return False, "Address must not exceed 200 characters."
    return True, ""
