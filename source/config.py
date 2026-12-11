"""Application configuration loaded from environment variables."""

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent


class Config:
    """Secure default configuration. Secrets must come from environment variables."""

    SECRET_KEY = os.environ.get("URS_SECRET_KEY") or secrets.token_hex(32)
    DATABASE_PATH = os.environ.get(
        "URS_DATABASE_PATH",
        str(BASE_DIR / "urs.db"),
    )
    SESSION_COOKIE_NAME = "urs_session"
    SESSION_LIFETIME_SECONDS = int(os.environ.get("URS_SESSION_TTL", "3600"))
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("URS_HTTPS", "0") == "1"
    DEBUG = False
    TESTING = False
