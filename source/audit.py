"""Append-only, hash-chained security audit logging."""

from datetime import datetime, timezone
import hashlib
import re
import sqlite3

SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|cookie|session_id|db_pass|authorization)",
    re.IGNORECASE,
)


def sanitize_details(details: str) -> str:
    """Ensure no credentials or session tokens leak into audit log details."""
    if not details:
        return ""
    cleaned = str(details).replace("\r", " ").replace("\n", " ").strip()
    if SENSITIVE_KEY_PATTERN.search(cleaned):
        cleaned = re.sub(
            r"(?i)(password|passwd|secret|token|cookie|session_id|db_pass|authorization)\s*[:=]\s*\S+",
            r"\1=[REDACTED]",
            cleaned,
        )
    return cleaned[:500]


def _compute_entry_hash(
    timestamp: str,
    acting_user_id: int | None,
    acting_username: str,
    event_type: str,
    target_resource: str,
    result: str,
    details: str,
    prev_hash: str,
) -> str:
    payload = "|".join(
        [
            timestamp,
            str(acting_user_id if acting_user_id is not None else "ANONYMOUS"),
            acting_username,
            event_type,
            target_resource,
            result,
            details,
            prev_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit_event(
    db: sqlite3.Connection,
    acting_user_id: int | None,
    acting_username: str,
    event_type: str,
    target_resource: str,
    result: str,
    details: str = "",
) -> int:
    """Append a tamper-evident audit entry to audit_logs."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_details = sanitize_details(details)
    safe_username = (acting_username or "anonymous")[:64]

    row = db.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = row["entry_hash"] if row else "GENESIS"

    entry_hash = _compute_entry_hash(
        timestamp=timestamp,
        acting_user_id=acting_user_id,
        acting_username=safe_username,
        event_type=event_type,
        target_resource=target_resource,
        result=result,
        details=safe_details,
        prev_hash=prev_hash,
    )

    cursor = db.execute(
        """
        INSERT INTO audit_logs (
            timestamp, acting_user_id, acting_username,
            event_type, target_resource, result, details,
            prev_hash, entry_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp,
            acting_user_id,
            safe_username,
            event_type,
            target_resource,
            result,
            safe_details,
            prev_hash,
            entry_hash,
        ),
    )
    db.commit()
    return int(cursor.lastrowid)


def verify_audit_chain(db: sqlite3.Connection) -> tuple[bool, int]:
    """Verify hash-chain integrity across all audit_logs entries."""
    rows = db.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    expected_prev = "GENESIS"
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return False, row["id"]
        recomputed = _compute_entry_hash(
            timestamp=row["timestamp"],
            acting_user_id=row["acting_user_id"],
            acting_username=row["acting_username"],
            event_type=row["event_type"],
            target_resource=row["target_resource"],
            result=row["result"],
            details=row["details"],
            prev_hash=row["prev_hash"],
        )
        if row["entry_hash"] != recomputed:
            return False, row["id"]
        expected_prev = row["entry_hash"]
    return True, len(rows)
