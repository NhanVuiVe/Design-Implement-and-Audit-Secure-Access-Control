"""Automated Security Test Suite (T01-T26) for the University Records System.

Covers all 20 mandatory tests (T01-T20) plus 6 original security tests (T21-T26).
Run with: pytest -v tests/test_security.py
"""

from pathlib import Path
import sqlite3
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = PROJECT_ROOT / "source"
sys.path.insert(0, str(SOURCE_DIR))

from app import create_app
from audit import verify_audit_chain
from db import init_db


@pytest.fixture()
def app_ctx(tmp_path):
    """Create an isolated SQLite database and Flask test client per test."""
    db_file = tmp_path / "test_urs.db"
    schema_path = PROJECT_ROOT / "database" / "schema.sql"
    seed_path = PROJECT_ROOT / "database" / "seed-data.sql"
    init_db(str(db_file), str(schema_path), str(seed_path))

    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_file),
            "SECRET_KEY": "test-secret-key-not-for-prod",
        }
    )
    client = app.test_client()
    return app, client, db_file


def login_as(client, username: str, password: str):
    return client.post(
        "/login",
        json={"username": username, "password": password},
        headers={"Accept": "application/json"},
    )


def get_conn(db_file: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    return conn


# ==============================================================================
# AUTHENTICATION TESTS (T01 - T05)
# ==============================================================================
def test_T01_valid_login_succeeds(app_ctx):
    _, client, db_file = app_ctx
    resp = login_as(client, "student1", "Student@123!")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "authenticated"
    assert "urs_session=" in resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in resp.headers.get("Set-Cookie", "")

    conn = get_conn(db_file)
    log = conn.execute(
        "SELECT * FROM audit_logs WHERE event_type = 'LOGIN_SUCCESS' AND acting_username = 'student1'"
    ).fetchone()
    conn.close()
    assert log is not None
    assert log["result"] == "SUCCESS"


def test_T02_incorrect_password_generic_error(app_ctx):
    _, client, _ = app_ctx
    r_bad_pw = login_as(client, "student1", "WrongPassword!")
    r_bad_user = login_as(client, "nonexistent_user", "WrongPassword!")

    assert r_bad_pw.status_code == 401
    assert r_bad_user.status_code == 401
    assert r_bad_pw.get_json()["error"] == r_bad_user.get_json()["error"]
    assert r_bad_pw.get_json()["error"] == "Invalid username or password."


def test_T03_disabled_account_rejected(app_ctx):
    _, client, db_file = app_ctx
    resp = login_as(client, "disabled1", "Disabled@123!")
    assert resp.status_code == 403
    assert resp.get_json()["error"] == "Invalid username or password."

    conn = get_conn(db_file)
    log = conn.execute(
        "SELECT * FROM audit_logs WHERE acting_username = 'disabled1' AND event_type = 'LOGIN_FAILED'"
    ).fetchone()
    conn.close()
    assert log is not None
    assert log["result"] == "DENIED"


def test_T04_reuse_session_after_logout_rejected(app_ctx):
    _, client, _ = app_ctx
    resp = login_as(client, "student1", "Student@123!")
    assert resp.status_code == 200

    raw_cookie = resp.headers.get("Set-Cookie", "").split(";")[0].split("=", 1)[1]

    out = client.post("/logout", headers={"Accept": "application/json"})
    assert out.status_code == 200

    client.set_cookie("urs_session", raw_cookie)
    replay = client.get("/students/1", headers={"Accept": "application/json"})
    assert replay.status_code == 401


def test_T05_inspect_user_table_no_plaintext_passwords(app_ctx):
    _, _, db_file = app_ctx
    conn = get_conn(db_file)
    rows = conn.execute("SELECT username, password_hash FROM users").fetchall()
    conn.close()

    assert len(rows) >= 8
    for row in rows:
        pw_hash = row["password_hash"]
        assert pw_hash.startswith("$argon2id$"), f"Non-Argon2id hash for {row['username']}"
        assert "Student@123!" not in pw_hash
        assert "Admin@123!" not in pw_hash


# ==============================================================================
# AUTHORIZATION TESTS (T06 - T17)
# ==============================================================================
def test_T06_student_views_own_grade(app_ctx):
    _, client, _ = app_ctx
    assert login_as(client, "student1", "Student@123!").status_code == 200
    resp = client.get("/students/1", headers={"Accept": "application/json"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["profile"]["student_code"] == "SV001"
    assert len(data["enrollments"]) == 2
    assert data["enrollments"][0]["score"] == 88.5


def test_T07_student_idor_other_student_rejected(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "student1", "Student@123!").status_code == 200
    resp = client.get("/students/2", headers={"Accept": "application/json"})
    assert resp.status_code == 403

    conn = get_conn(db_file)
    log = conn.execute(
        "SELECT * FROM audit_logs WHERE event_type = 'UNAUTHORIZED_RECORD_ACCESS' AND acting_username = 'student1'"
    ).fetchone()
    conn.close()
    assert log is not None
    assert log["target_resource"] == "/students/2"


def test_T08_student_direct_grade_modification_rejected(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "student1", "Student@123!").status_code == 200
    resp = client.post(
        "/enrollments/1/grade",
        json={"score": 100.0},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 403

    conn = get_conn(db_file)
    grade = conn.execute("SELECT score FROM grades WHERE enrollment_id = 1").fetchone()
    conn.close()
    assert grade["score"] == 88.5


def test_T09_lecturer_views_assigned_course_roster(app_ctx):
    _, client, _ = app_ctx
    assert login_as(client, "lecturer1", "Lecturer@123!").status_code == 200
    resp = client.get("/courses/1/roster", headers={"Accept": "application/json"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["course"]["course_code"] == "CS101"
    assert len(data["roster"]) == 2


def test_T10_lecturer_modifies_grade_in_assigned_course(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "lecturer1", "Lecturer@123!").status_code == 200
    resp = client.post(
        "/enrollments/1/grade",
        json={"score": 95.0},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 200
    assert resp.get_json()["letter_grade"] == "A"

    conn = get_conn(db_file)
    grade = conn.execute("SELECT score, letter_grade FROM grades WHERE enrollment_id = 1").fetchone()
    log = conn.execute(
        "SELECT * FROM audit_logs WHERE event_type = 'GRADE_MODIFIED' AND acting_username = 'lecturer1'"
    ).fetchone()
    conn.close()
    assert grade["score"] == 95.0
    assert grade["letter_grade"] == "A"
    assert log is not None and log["result"] == "SUCCESS"


def test_T11_lecturer_modifies_grade_in_unassigned_course_rejected(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "lecturer1", "Lecturer@123!").status_code == 200
    resp = client.post(
        "/enrollments/2/grade",
        json={"score": 50.0},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 403

    conn = get_conn(db_file)
    grade = conn.execute("SELECT score FROM grades WHERE enrollment_id = 2").fetchone()
    log = conn.execute(
        "SELECT * FROM audit_logs WHERE event_type = 'GRADE_MODIFICATION_REJECTED' AND acting_username = 'lecturer1'"
    ).fetchone()
    conn.close()
    assert grade["score"] == 92.0
    assert log is not None and log["result"] == "DENIED"


def test_T12_registrar_creates_enrollment(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "registrar1", "Registrar@123!").status_code == 200
    resp = client.post(
        "/registrar/enrollments",
        json={"student_id": 2, "course_id": 2},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 201

    conn = get_conn(db_file)
    row = conn.execute(
        "SELECT * FROM enrollments WHERE student_id = 2 AND course_id = 2"
    ).fetchone()
    conn.close()
    assert row is not None


def test_T13_registrar_modifies_grade_rejected(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "registrar1", "Registrar@123!").status_code == 200
    assert client.get("/grades", headers={"Accept": "application/json"}).status_code == 200
    resp = client.post(
        "/enrollments/1/grade",
        json={"score": 99.0},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 403

    conn = get_conn(db_file)
    grade = conn.execute("SELECT score FROM grades WHERE enrollment_id = 1").fetchone()
    conn.close()
    assert grade["score"] == 88.5


def test_T14_auditor_reads_logs(app_ctx):
    _, client, _ = app_ctx
    assert login_as(client, "auditor1", "Auditor@123!").status_code == 200
    resp = client.get("/audit-logs", headers={"Accept": "application/json"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["chain_valid"] is True
    assert len(data["logs"]) >= 1
    assert len(data["access_control_policy"]) == 5


def test_T15_auditor_modifies_student_record_rejected(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "auditor1", "Auditor@123!").status_code == 200
    resp = client.post(
        "/registrar/students/1",
        json={"email": "modified@example.edu", "phone": "0900000000", "address": "X", "major": "CS"},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 403

    conn = get_conn(db_file)
    email = conn.execute("SELECT email FROM student_profiles WHERE id = 1").fetchone()["email"]
    conn.close()
    assert email == "an.nguyen@university.edu.vn"


def test_T16_admin_assigns_role_logged(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "admin1", "Admin@123!").status_code == 200
    resp = client.post(
        "/admin/users/3/roles",
        json={"role": "Registrar", "action": "assign"},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 200

    conn = get_conn(db_file)
    assigned = conn.execute(
        """
        SELECT r.name FROM roles r
        JOIN user_roles ur ON ur.role_id = r.id
        WHERE ur.user_id = 3 AND r.name = 'Registrar'
        """
    ).fetchone()
    log = conn.execute(
        "SELECT * FROM audit_logs WHERE event_type = 'ROLE_ASSIGNED' AND acting_username = 'admin1'"
    ).fetchone()
    conn.close()
    assert assigned is not None
    assert log is not None and log["result"] == "SUCCESS"


def test_T17_admin_views_grades_without_other_role_rejected(app_ctx):
    _, client, _ = app_ctx
    assert login_as(client, "admin1", "Admin@123!").status_code == 200
    assert client.get("/grades", headers={"Accept": "application/json"}).status_code == 403
    assert client.get("/students/1", headers={"Accept": "application/json"}).status_code == 403


# ==============================================================================
# INJECTION & INPUT VALIDATION TESTS (T18 - T19)
# ==============================================================================
def test_T18_parameterized_queries_block_sql_metacharacters(app_ctx):
    _, client, _ = app_ctx
    tautology_input = "admin1' OR '1'='1"
    sqli_login = login_as(client, tautology_input, "anything")
    assert sqli_login.status_code == 401
    assert "sqlite" not in sqli_login.get_data(as_text=True).lower()

    assert login_as(client, "registrar1", "Registrar@123!").status_code == 200
    sqli_search = client.get(
        "/registrar",
        query_string={"q": tautology_input},
        headers={"Accept": "application/json"},
    )
    assert sqli_search.status_code == 200
    assert sqli_search.get_json()["students"] == []


def test_T19_html_output_encoding_prevents_script_execution(app_ctx):
    _, client, _ = app_ctx
    assert login_as(client, "student1", "Student@123!").status_code == 200
    sample_markup = "<script>window.testMarker=1</script>"
    upd = client.post(
        "/students/1/contact",
        data={
            "email": "an.nguyen@university.edu.vn",
            "phone": "0901234567",
            "address": sample_markup,
        },
        follow_redirects=True,
    )
    assert upd.status_code == 200
    html = upd.get_data(as_text=True)
    assert sample_markup not in html
    assert "&lt;script&gt;window.testMarker=1&lt;/script&gt;" in html
    assert "script-src 'none'" in upd.headers.get("Content-Security-Policy", "")


# ==============================================================================
# AUDIT LOG TESTS (T20)
# ==============================================================================
def test_T20_rejected_privileged_action_appears_in_audit_log(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "student1", "Student@123!").status_code == 200
    resp = client.post(
        "/admin/users",
        json={"username": "unauth_user", "password": "Password@123", "full_name": "Test User"},
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 403

    conn = get_conn(db_file)
    log = conn.execute(
        """
        SELECT * FROM audit_logs
        WHERE acting_username = 'student1'
          AND target_resource = '/admin/users'
          AND result = 'DENIED'
        """
    ).fetchone()
    conn.close()
    assert log is not None
    assert log["timestamp"]
    assert log["event_type"] == "UNAUTHORIZED_RECORD_ACCESS"


# ==============================================================================
# ORIGINAL SECURITY TESTS (T21 - T26)
# ==============================================================================
def test_T21_audit_log_append_only_db_triggers(app_ctx):
    _, client, db_file = app_ctx
    login_as(client, "student1", "Student@123!")

    conn = get_conn(db_file)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_logs SET result = 'SUCCESS' WHERE id = 1")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_logs WHERE id = 1")
    conn.close()


def test_T22_audit_logs_never_contain_secrets_or_passwords(app_ctx):
    _, client, db_file = app_ctx
    login_as(client, "admin1", "Admin@123!")
    login_as(client, "admin1", "WrongPass999!")
    client.post(
        "/admin/users",
        json={"username": "newuser99", "password": "TestPassword!99", "full_name": "New User"},
        headers={"Accept": "application/json"},
    )

    conn = get_conn(db_file)
    rows = conn.execute("SELECT details, target_resource, acting_username FROM audit_logs").fetchall()
    conn.close()
    joined = " ".join(f"{r['details']} {r['target_resource']} {r['acting_username']}" for r in rows)
    assert "Admin@123!" not in joined
    assert "WrongPass999!" not in joined
    assert "TestPassword!99" not in joined


def test_T23_multi_role_union_respects_course_scope(app_ctx):
    _, client, _ = app_ctx
    assert login_as(client, "dualuser", "DualRole@123!").status_code == 200
    assert client.get("/admin", headers={"Accept": "application/json"}).status_code == 200
    assert client.get("/courses/3/roster", headers={"Accept": "application/json"}).status_code == 200
    assert client.get("/courses/1/roster", headers={"Accept": "application/json"}).status_code == 403
    assert client.get("/grades", headers={"Accept": "application/json"}).status_code == 403


def test_T24_server_side_grade_range_validation(app_ctx):
    _, client, db_file = app_ctx
    assert login_as(client, "lecturer1", "Lecturer@123!").status_code == 200
    for bad_score in (150, -5, "not-a-number", None):
        resp = client.post(
            "/enrollments/1/grade",
            json={"score": bad_score},
            headers={"Accept": "application/json"},
        )
        assert resp.status_code == 400

    conn = get_conn(db_file)
    score = conn.execute("SELECT score FROM grades WHERE enrollment_id = 1").fetchone()["score"]
    conn.close()
    assert score == 88.5


def test_T25_disabling_account_immediately_revokes_active_sessions(app_ctx):
    app, student_client, _ = app_ctx
    admin_client = app.test_client()

    assert login_as(student_client, "student1", "Student@123!").status_code == 200
    assert student_client.get("/students/1", headers={"Accept": "application/json"}).status_code == 200

    assert login_as(admin_client, "admin1", "Admin@123!").status_code == 200
    disable = admin_client.post(
        "/admin/users/1/status",
        json={"is_active": False},
        headers={"Accept": "application/json"},
    )
    assert disable.status_code == 200

    after = student_client.get("/students/1", headers={"Accept": "application/json"})
    assert after.status_code == 401


def test_T26_audit_log_hash_chain_integrity(app_ctx):
    _, client, db_file = app_ctx
    login_as(client, "student1", "Student@123!")
    client.get("/students/2", headers={"Accept": "application/json"})
    client.post("/logout", headers={"Accept": "application/json"})

    conn = get_conn(db_file)
    ok, count = verify_audit_chain(conn)
    conn.close()
    assert ok is True
    assert count >= 3
