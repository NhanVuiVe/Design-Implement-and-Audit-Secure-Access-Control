"""Database initialization and Argon2id seed-data generator."""

import os
from pathlib import Path
import sys

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
sys.path.insert(0, str(BASE_DIR))

from db import init_db
from security import hash_password

DEMO_USERS = [
    # (username, password, full_name, is_active, roles)
    ("student1", "Student@123!", "Nguyen Van An", 1, ["Student"]),
    ("student2", "Student@123!", "Tran Thi Binh", 1, ["Student"]),
    ("lecturer1", "Lecturer@123!", "Dr. Le Minh Cuong", 1, ["Lecturer"]),
    ("lecturer2", "Lecturer@123!", "Dr. Pham Thu Dung", 1, ["Lecturer"]),
    ("registrar1", "Registrar@123!", "Vo Hoang Em", 1, ["Registrar"]),
    ("auditor1", "Auditor@123!", "Dang Quang Phuc", 1, ["Security Auditor"]),
    ("admin1", "Admin@123!", "Hoang Gia Huy", 1, ["System Administrator"]),
    ("disabled1", "Disabled@123!", "Inactive Student Account", 0, ["Student"]),
    ("dualuser", "DualRole@123!", "Dr. Ngo Thanh Khoa", 1, ["System Administrator", "Lecturer"]),
]


def generate_seed_sql(seed_sql_path: Path) -> None:
    """Generate database/seed-data.sql containing only Argon2id password hashes."""
    lines = [
        "-- University Records System - Seed Data (Argon2id Hashed Passwords)",
        "-- Plaintext passwords are NEVER stored in this file or in the database.",
        "PRAGMA foreign_keys = ON;",
        "",
        "INSERT OR IGNORE INTO roles (id, name, description) VALUES",
        "  (1, 'Student', 'View own profile, enrollment, and grades; update own contact info'),",
        "  (2, 'Lecturer', 'View students enrolled in assigned courses; create/update grades for assigned courses'),",
        "  (3, 'Registrar', 'Create/update student records; manage enrollment; view grades (read-only)'),",
        "  (4, 'Security Auditor', 'Read audit logs and access-control configuration (strictly read-only)'),",
        "  (5, 'System Administrator', 'Manage user accounts and role assignments; no automatic academic record access');",
        "",
    ]

    role_id_map = {
        "Student": 1,
        "Lecturer": 2,
        "Registrar": 3,
        "Security Auditor": 4,
        "System Administrator": 5,
    }

    role_assignments = []
    for idx, (username, pw, full_name, is_active, roles) in enumerate(DEMO_USERS, start=1):
        pw_hash = hash_password(pw).replace("'", "''")
        safe_name = full_name.replace("'", "''")
        lines.append(
            f"INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) "
            f"VALUES ({idx}, '{username}', '{pw_hash}', '{safe_name}', {is_active});"
        )
        for role in roles:
            role_assignments.append(
                f"INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) "
                f"VALUES ({idx}, {role_id_map[role]}, 7);"
            )

    lines.append("")
    lines.append("-- Role assignments (inserted after all users exist)")
    lines.extend(role_assignments)

    lines.extend(
        [
            "",
            "-- Student profiles",
            "INSERT OR IGNORE INTO student_profiles (id, user_id, student_code, email, phone, address, major) VALUES",
            "  (1, 1, 'SV001', 'an.nguyen@university.edu.vn', '0901234567', 'District 7, Ho Chi Minh City', 'Information Security'),",
            "  (2, 2, 'SV002', 'binh.tran@university.edu.vn', '0907654321', 'District 1, Ho Chi Minh City', 'Computer Science'),",
            "  (3, 8, 'SV003', 'inactive@university.edu.vn', '0900000000', 'District 3, Ho Chi Minh City', 'Software Engineering');",
            "",
            "-- Courses (lecturer1 -> id 3, lecturer2 -> id 4, dualuser -> id 9)",
            "INSERT OR IGNORE INTO courses (id, course_code, title, credits, semester, lecturer_user_id) VALUES",
            "  (1, 'CS101', 'Information Security Fundamentals', 3, '2026-2027 S1', 3),",
            "  (2, 'CS102', 'Database Systems Security', 3, '2026-2027 S1', 4),",
            "  (3, 'CS103', 'Secure Software Engineering', 3, '2026-2027 S1', 9);",
            "",
            "-- Enrollments",
            "INSERT OR IGNORE INTO enrollments (id, student_id, course_id) VALUES",
            "  (1, 1, 1),",
            "  (2, 1, 2),",
            "  (3, 2, 1);",
            "",
            "-- Initial Grades",
            "INSERT OR IGNORE INTO grades (id, enrollment_id, score, letter_grade, updated_by) VALUES",
            "  (1, 1, 88.5, 'B+', 3),",
            "  (2, 2, 92.0, 'A', 4),",
            "  (3, 3, 76.0, 'B', 3);",
            "",
        ]
    )

    seed_sql_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    schema_path = PROJECT_ROOT / "database" / "schema.sql"
    seed_path = PROJECT_ROOT / "database" / "seed-data.sql"
    db_path = Path(os.environ.get("URS_DATABASE_PATH", str(BASE_DIR / "urs.db")))

    if not seed_path.exists() or "--regenerate-seed" in sys.argv:
        generate_seed_sql(seed_path)
        print(f"Generated Argon2id seed SQL at {seed_path}")

    if db_path.exists():
        db_path.unlink()

    init_db(str(db_path), str(schema_path), str(seed_path))
    print(f"Initialized database at {db_path}")


if __name__ == "__main__":
    main()
