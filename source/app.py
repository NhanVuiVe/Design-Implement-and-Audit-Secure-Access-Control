"""University Records System - Secure Flask Application."""

import os
import sqlite3
from pathlib import Path

from flask import (
    Flask,
    abort,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from audit import log_audit_event, verify_audit_chain
from config import Config
from db import close_db, get_db
from security import (
    ACCESS_CONTROL_POLICY,
    ALL_ROLES,
    ROLE_ADMIN,
    ROLE_AUDITOR,
    ROLE_LECTURER,
    ROLE_REGISTRAR,
    ROLE_STUDENT,
    STUDENT_CODE_RE,
    USERNAME_RE,
    compute_letter_grade,
    create_session,
    deny_access,
    hash_password,
    load_authenticated_user,
    login_required,
    revoke_all_user_sessions,
    revoke_session,
    roles_required,
    validate_contact_info,
    validate_score,
    verify_password,
    wants_json,
)


def _get_payload() -> dict:
    """Extract JSON body or form data uniformly."""
    if request.is_json:
        return request.get_json(silent=True) or {}
    return request.form.to_dict()


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates")
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    # Ensure Jinja2 autoescaping is strictly enabled for HTML templates
    app.jinja_options = {"autoescape": True}
    app.teardown_appcontext(close_db)

    @app.before_request
    def load_user():
        g.user = load_authenticated_user(get_db())

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none'; base-uri 'self'"
        )
        return response

    # ------------------------------------------------------------------
    # Error Handlers (Never expose stack traces, SQL, or DB config)
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    def handle_400(err):
        if wants_json():
            return jsonify({"error": "Bad request."}), 400
        return render_template("error.html", code=400, message="Invalid request."), 400

    @app.errorhandler(401)
    def handle_401(err):
        if wants_json():
            return jsonify({"error": "Authentication required."}), 401
        return render_template("error.html", code=401, message="Authentication required."), 401

    @app.errorhandler(403)
    def handle_403(err):
        if wants_json():
            return jsonify({"error": "Access denied."}), 403
        return render_template("error.html", code=403, message="Access denied."), 403

    @app.errorhandler(404)
    def handle_404(err):
        if wants_json():
            return jsonify({"error": "Resource not found."}), 404
        return render_template("error.html", code=404, message="Resource not found."), 404

    @app.errorhandler(500)
    def handle_500(err):
        if wants_json():
            return jsonify({"error": "An internal error occurred."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                message="An unexpected error occurred. Please try again later.",
            ),
            500,
        )

    # ------------------------------------------------------------------
    # Authentication Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html", error=None)

        data = _get_payload()
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        db = get_db()

        generic_error = "Invalid username or password."

        if not username or not password:
            log_audit_event(
                db, None, username or "anonymous", "LOGIN_FAILED", "/login", "FAILURE",
                "Missing username or password",
            )
            if wants_json():
                return jsonify({"error": generic_error}), 401
            return render_template("login.html", error=generic_error), 401

        user_row = db.execute(
            "SELECT id, username, password_hash, full_name, is_active FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        password_ok = verify_password(
            user_row["password_hash"] if user_row else None, password
        )

        if not user_row or not password_ok:
            log_audit_event(
                db,
                user_row["id"] if user_row else None,
                username,
                "LOGIN_FAILED",
                "/login",
                "FAILURE",
                "Authentication failed",
            )
            if wants_json():
                return jsonify({"error": generic_error}), 401
            return render_template("login.html", error=generic_error), 401

        if user_row["is_active"] != 1:
            log_audit_event(
                db,
                user_row["id"],
                user_row["username"],
                "LOGIN_FAILED",
                "/login",
                "DENIED",
                "Account is disabled",
            )
            if wants_json():
                return jsonify({"error": generic_error}), 403
            return render_template("login.html", error=generic_error), 403

        raw_token = create_session(
            db, user_row["id"], app.config["SESSION_LIFETIME_SECONDS"]
        )
        log_audit_event(
            db,
            user_row["id"],
            user_row["username"],
            "LOGIN_SUCCESS",
            "/login",
            "SUCCESS",
            "User authenticated successfully",
        )

        if wants_json():
            resp = make_response(
                jsonify({"status": "authenticated", "username": user_row["username"]}),
                200,
            )
        else:
            resp = make_response(redirect(url_for("dashboard")))

        resp.set_cookie(
            app.config["SESSION_COOKIE_NAME"],
            raw_token,
            httponly=app.config["SESSION_COOKIE_HTTPONLY"],
            samesite=app.config["SESSION_COOKIE_SAMESITE"],
            secure=app.config["SESSION_COOKIE_SECURE"],
            max_age=app.config["SESSION_LIFETIME_SECONDS"],
        )
        return resp

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        db = get_db()
        raw_token = request.cookies.get(app.config["SESSION_COOKIE_NAME"])
        revoke_session(db, raw_token)
        log_audit_event(
            db,
            g.user["id"],
            g.user["username"],
            "LOGOUT",
            "/logout",
            "SUCCESS",
            "Session revoked on server",
        )
        if wants_json():
            resp = make_response(jsonify({"status": "logged_out"}), 200)
        else:
            resp = make_response(redirect(url_for("login")))
        resp.delete_cookie(app.config["SESSION_COOKIE_NAME"])
        return resp

    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        own_student = None
        assigned_courses = []
        if ROLE_STUDENT in g.user["roles"]:
            own_student = db.execute(
                "SELECT id, student_code FROM student_profiles WHERE user_id = ?",
                (g.user["id"],),
            ).fetchone()
        if ROLE_LECTURER in g.user["roles"]:
            assigned_courses = db.execute(
                "SELECT id, course_code, title, semester FROM courses WHERE lecturer_user_id = ?",
                (g.user["id"],),
            ).fetchall()
        if wants_json():
            return jsonify(
                {
                    "user": g.user["username"],
                    "roles": sorted(g.user["roles"]),
                    "student_id": own_student["id"] if own_student else None,
                    "assigned_courses": [dict(c) for c in assigned_courses],
                }
            )
        return render_template(
            "dashboard.html",
            user=g.user,
            own_student=own_student,
            assigned_courses=assigned_courses,
        )

    # ------------------------------------------------------------------
    # Student Records & Record-Level Authorization
    # ------------------------------------------------------------------
    @app.route("/students/<int:student_id>", methods=["GET"])
    @login_required
    def view_student_record(student_id: int):
        db = get_db()
        profile = db.execute(
            """
            SELECT sp.*, u.username, u.full_name
            FROM student_profiles sp
            JOIN users u ON u.id = sp.user_id
            WHERE sp.id = ?
            """,
            (student_id,),
        ).fetchone()

        if not profile:
            abort(404)

        user_roles = g.user["roles"]
        is_owner = ROLE_STUDENT in user_roles and profile["user_id"] == g.user["id"]
        is_registrar = ROLE_REGISTRAR in user_roles

        # Explicit default-deny: Admins, Auditors, other Students, and Lecturers
        # cannot view full student records via this endpoint.
        if not (is_owner or is_registrar):
            return deny_access(
                db=db,
                event_type="UNAUTHORIZED_RECORD_ACCESS",
                target_resource=f"/students/{student_id}",
                details=f"User with roles={sorted(user_roles)} attempted to read student_id={student_id}",
            )

        enrollments = db.execute(
            """
            SELECT e.id AS enrollment_id, c.course_code, c.title, c.credits, c.semester,
                   g.score, g.letter_grade, g.updated_at
            FROM enrollments e
            JOIN courses c ON c.id = e.course_id
            LEFT JOIN grades g ON g.enrollment_id = e.id
            WHERE e.student_id = ?
            ORDER BY c.course_code ASC
            """,
            (student_id,),
        ).fetchall()

        if wants_json():
            return jsonify(
                {
                    "profile": dict(profile),
                    "enrollments": [dict(r) for r in enrollments],
                }
            )
        return render_template(
            "student_profile.html",
            user=g.user,
            profile=profile,
            enrollments=enrollments,
            can_edit_contact=is_owner,
            message=request.args.get("msg"),
            error=request.args.get("err"),
        )

    @app.route("/students/<int:student_id>/contact", methods=["POST"])
    @login_required
    def update_student_contact(student_id: int):
        db = get_db()
        profile = db.execute(
            "SELECT id, user_id FROM student_profiles WHERE id = ?",
            (student_id,),
        ).fetchone()
        if not profile:
            abort(404)

        is_owner = ROLE_STUDENT in g.user["roles"] and profile["user_id"] == g.user["id"]
        if not is_owner:
            return deny_access(
                db=db,
                event_type="UNAUTHORIZED_RECORD_ACCESS",
                target_resource=f"/students/{student_id}/contact",
                details=f"Unauthorized contact update attempt on student_id={student_id}",
            )

        data = _get_payload()
        email = str(data.get("email", "")).strip()
        phone = str(data.get("phone", "")).strip()
        address = str(data.get("address", "")).strip()

        ok, err = validate_contact_info(email, phone, address)
        if not ok:
            if wants_json():
                return jsonify({"error": err}), 400
            return redirect(url_for("view_student_record", student_id=student_id, err=err))

        db.execute(
            """
            UPDATE student_profiles
            SET email = ?, phone = ?, address = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
            WHERE id = ?
            """,
            (email, phone, address, student_id),
        )
        db.commit()

        if wants_json():
            return jsonify({"status": "updated", "student_id": student_id}), 200
        return redirect(
            url_for("view_student_record", student_id=student_id, msg="Contact information updated.")
        )

    # ------------------------------------------------------------------
    # Lecturer Routes (Course Roster & Grade Management)
    # ------------------------------------------------------------------
    @app.route("/courses/<int:course_id>/roster", methods=["GET"])
    @login_required
    def course_roster(course_id: int):
        db = get_db()
        course = db.execute(
            """
            SELECT c.*, u.full_name AS lecturer_name
            FROM courses c
            LEFT JOIN users u ON u.id = c.lecturer_user_id
            WHERE c.id = ?
            """,
            (course_id,),
        ).fetchone()
        if not course:
            abort(404)

        user_roles = g.user["roles"]
        is_assigned_lecturer = (
            ROLE_LECTURER in user_roles and course["lecturer_user_id"] == g.user["id"]
        )
        is_registrar = ROLE_REGISTRAR in user_roles

        if not (is_assigned_lecturer or is_registrar):
            return deny_access(
                db=db,
                event_type="UNAUTHORIZED_RECORD_ACCESS",
                target_resource=f"/courses/{course_id}/roster",
                details=f"User attempted to view roster for unassigned course_id={course_id}",
            )

        roster = db.execute(
            """
            SELECT e.id AS enrollment_id, sp.id AS student_id, sp.student_code,
                   u.full_name, sp.email, g.score, g.letter_grade
            FROM enrollments e
            JOIN student_profiles sp ON sp.id = e.student_id
            JOIN users u ON u.id = sp.user_id
            LEFT JOIN grades g ON g.enrollment_id = e.id
            WHERE e.course_id = ?
            ORDER BY sp.student_code ASC
            """,
            (course_id,),
        ).fetchall()

        if wants_json():
            return jsonify({"course": dict(course), "roster": [dict(r) for r in roster]})
        return render_template(
            "course_roster.html",
            user=g.user,
            course=course,
            roster=roster,
            can_modify_grades=is_assigned_lecturer,
            message=request.args.get("msg"),
            error=request.args.get("err"),
        )

    @app.route("/enrollments/<int:enrollment_id>/grade", methods=["POST"])
    @login_required
    def upsert_grade(enrollment_id: int):
        db = get_db()
        enrollment = db.execute(
            """
            SELECT e.id, e.course_id, e.student_id, c.course_code, c.lecturer_user_id
            FROM enrollments e
            JOIN courses c ON c.id = e.course_id
            WHERE e.id = ?
            """,
            (enrollment_id,),
        ).fetchone()

        if not enrollment:
            abort(404)

        # Only a Lecturer explicitly assigned to this course may create or modify grades
        is_assigned_lecturer = (
            ROLE_LECTURER in g.user["roles"]
            and enrollment["lecturer_user_id"] == g.user["id"]
        )
        if not is_assigned_lecturer:
            return deny_access(
                db=db,
                event_type="GRADE_MODIFICATION_REJECTED",
                target_resource=f"/enrollments/{enrollment_id}/grade",
                details=(
                    f"Rejected grade modification for course={enrollment['course_code']} "
                    f"(user roles={sorted(g.user['roles'])})"
                ),
            )

        data = _get_payload()
        ok, score_or_err = validate_score(data.get("score"))
        if not ok:
            if wants_json():
                return jsonify({"error": score_or_err}), 400
            return redirect(
                url_for("course_roster", course_id=enrollment["course_id"], err=score_or_err)
            )

        score = float(score_or_err)
        letter = compute_letter_grade(score)

        existing = db.execute(
            "SELECT id, score FROM grades WHERE enrollment_id = ?", (enrollment_id,)
        ).fetchone()

        if existing:
            old_score = existing["score"]
            db.execute(
                """
                UPDATE grades
                SET score = ?, letter_grade = ?, updated_by = ?,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                WHERE enrollment_id = ?
                """,
                (score, letter, g.user["id"], enrollment_id),
            )
            event_type = "GRADE_MODIFIED"
            details = f"Course={enrollment['course_code']} enrollment={enrollment_id} score {old_score} -> {score} ({letter})"
        else:
            db.execute(
                """
                INSERT INTO grades (enrollment_id, score, letter_grade, updated_by)
                VALUES (?, ?, ?, ?)
                """,
                (enrollment_id, score, letter, g.user["id"]),
            )
            event_type = "GRADE_CREATED"
            details = f"Course={enrollment['course_code']} enrollment={enrollment_id} score={score} ({letter})"

        db.commit()
        log_audit_event(
            db,
            g.user["id"],
            g.user["username"],
            event_type,
            f"enrollment:{enrollment_id}",
            "SUCCESS",
            details,
        )

        if wants_json():
            return (
                jsonify(
                    {
                        "status": "saved",
                        "enrollment_id": enrollment_id,
                        "score": score,
                        "letter_grade": letter,
                    }
                ),
                200,
            )
        return redirect(
            url_for(
                "course_roster",
                course_id=enrollment["course_id"],
                msg=f"Grade saved ({score} / {letter}).",
            )
        )

    @app.route("/grades", methods=["GET"])
    @login_required
    def list_grades():
        """Grades overview: strictly restricted to Registrar (read-only)."""
        db = get_db()
        if ROLE_REGISTRAR not in g.user["roles"]:
            return deny_access(
                db=db,
                event_type="UNAUTHORIZED_RECORD_ACCESS",
                target_resource="/grades",
                details=f"Role(s) {sorted(g.user['roles'])} cannot view all grades",
            )

        rows = db.execute(
            """
            SELECT g.id, sp.student_code, u.full_name, c.course_code, c.title,
                   g.score, g.letter_grade, g.updated_at
            FROM grades g
            JOIN enrollments e ON e.id = g.enrollment_id
            JOIN student_profiles sp ON sp.id = e.student_id
            JOIN users u ON u.id = sp.user_id
            JOIN courses c ON c.id = e.course_id
            ORDER BY c.course_code, sp.student_code
            """
        ).fetchall()

        if wants_json():
            return jsonify({"grades": [dict(r) for r in rows]})
        return render_template("grades.html", user=g.user, grades=rows)

    # ------------------------------------------------------------------
    # Registrar Routes (Student Records & Enrollment Management)
    # ------------------------------------------------------------------
    @app.route("/registrar", methods=["GET"])
    @roles_required([ROLE_REGISTRAR])
    def registrar_panel():
        db = get_db()
        q = request.args.get("q", "").strip()
        if q:
            pattern = f"%{q}%"
            students = db.execute(
                """
                SELECT sp.id, sp.student_code, u.username, u.full_name, sp.email, sp.phone, sp.major
                FROM student_profiles sp
                JOIN users u ON u.id = sp.user_id
                WHERE sp.student_code LIKE ? OR u.full_name LIKE ? OR u.username LIKE ?
                ORDER BY sp.student_code ASC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        else:
            students = db.execute(
                """
                SELECT sp.id, sp.student_code, u.username, u.full_name, sp.email, sp.phone, sp.major
                FROM student_profiles sp
                JOIN users u ON u.id = sp.user_id
                ORDER BY sp.student_code ASC
                """
            ).fetchall()

        courses = db.execute(
            "SELECT id, course_code, title, semester FROM courses ORDER BY course_code ASC"
        ).fetchall()
        enrollments = db.execute(
            """
            SELECT e.id, sp.student_code, u.full_name, c.course_code, c.title, g.score, g.letter_grade
            FROM enrollments e
            JOIN student_profiles sp ON sp.id = e.student_id
            JOIN users u ON u.id = sp.user_id
            JOIN courses c ON c.id = e.course_id
            LEFT JOIN grades g ON g.enrollment_id = e.id
            ORDER BY e.id DESC
            """
        ).fetchall()

        if wants_json():
            return jsonify(
                {
                    "students": [dict(s) for s in students],
                    "courses": [dict(c) for c in courses],
                    "enrollments": [dict(e) for e in enrollments],
                }
            )
        return render_template(
            "registrar.html",
            user=g.user,
            students=students,
            courses=courses,
            enrollments=enrollments,
            query=q,
            message=request.args.get("msg"),
            error=request.args.get("err"),
        )

    @app.route("/registrar/students/<int:student_id>", methods=["POST"])
    @roles_required([ROLE_REGISTRAR])
    def registrar_update_student(student_id: int):
        db = get_db()
        existing = db.execute(
            "SELECT id FROM student_profiles WHERE id = ?", (student_id,)
        ).fetchone()
        if not existing:
            abort(404)

        data = _get_payload()
        email = str(data.get("email", "")).strip()
        phone = str(data.get("phone", "")).strip()
        address = str(data.get("address", "")).strip()
        major = str(data.get("major", "")).strip()[:80]

        ok, err = validate_contact_info(email, phone, address)
        if not ok or not major:
            msg = err if not ok else "Major is required."
            if wants_json():
                return jsonify({"error": msg}), 400
            return redirect(url_for("registrar_panel", err=msg))

        db.execute(
            """
            UPDATE student_profiles
            SET email = ?, phone = ?, address = ?, major = ?,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
            WHERE id = ?
            """,
            (email, phone, address, major, student_id),
        )
        db.commit()

        if wants_json():
            return jsonify({"status": "updated", "student_id": student_id}), 200
        return redirect(url_for("registrar_panel", msg="Student profile updated."))

    @app.route("/registrar/enrollments", methods=["POST"])
    @roles_required([ROLE_REGISTRAR])
    def registrar_create_enrollment():
        db = get_db()
        data = _get_payload()
        try:
            student_id = int(data.get("student_id"))
            course_id = int(data.get("course_id"))
        except (TypeError, ValueError):
            if wants_json():
                return jsonify({"error": "Invalid student_id or course_id."}), 400
            return redirect(url_for("registrar_panel", err="Invalid student or course ID."))

        try:
            cursor = db.execute(
                "INSERT INTO enrollments (student_id, course_id) VALUES (?, ?)",
                (student_id, course_id),
            )
            db.commit()
            enrollment_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            if wants_json():
                return jsonify({"error": "Enrollment already exists or invalid reference."}), 409
            return redirect(
                url_for("registrar_panel", err="Student is already enrolled or invalid selection.")
            )

        if wants_json():
            return jsonify({"status": "enrolled", "enrollment_id": enrollment_id}), 201
        return redirect(url_for("registrar_panel", msg="Enrollment created successfully."))

    # ------------------------------------------------------------------
    # Security Auditor Routes (Strictly Read-Only)
    # ------------------------------------------------------------------
    @app.route("/audit-logs", methods=["GET"])
    @roles_required([ROLE_AUDITOR])
    def view_audit_logs():
        db = get_db()
        logs = db.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200"
        ).fetchall()
        chain_ok, total_entries = verify_audit_chain(db)

        if wants_json():
            return jsonify(
                {
                    "chain_valid": chain_ok,
                    "total_entries": total_entries,
                    "logs": [dict(l) for l in logs],
                    "access_control_policy": ACCESS_CONTROL_POLICY,
                }
            )
        return render_template(
            "audit_logs.html",
            user=g.user,
            logs=logs,
            chain_ok=chain_ok,
            total_entries=total_entries,
            policy=ACCESS_CONTROL_POLICY,
        )

    # ------------------------------------------------------------------
    # System Administrator Routes (Accounts & Roles Only - No Grades)
    # ------------------------------------------------------------------
    @app.route("/admin", methods=["GET"])
    @roles_required([ROLE_ADMIN])
    def admin_panel():
        db = get_db()
        users = db.execute(
            "SELECT id, username, full_name, is_active, created_at FROM users ORDER BY id ASC"
        ).fetchall()
        roles = db.execute("SELECT id, name, description FROM roles ORDER BY id ASC").fetchall()

        user_list = []
        for u in users:
            r_rows = db.execute(
                """
                SELECT r.name
                FROM roles r
                JOIN user_roles ur ON ur.role_id = r.id
                WHERE ur.user_id = ?
                ORDER BY r.name ASC
                """,
                (u["id"],),
            ).fetchall()
            user_list.append(
                {
                    "id": u["id"],
                    "username": u["username"],
                    "full_name": u["full_name"],
                    "is_active": bool(u["is_active"]),
                    "created_at": u["created_at"],
                    "roles": [r["name"] for r in r_rows],
                }
            )

        if wants_json():
            return jsonify({"users": user_list, "roles": [dict(r) for r in roles]})
        return render_template(
            "admin.html",
            user=g.user,
            users=user_list,
            roles=roles,
            message=request.args.get("msg"),
            error=request.args.get("err"),
        )

    @app.route("/admin/users", methods=["POST"])
    @roles_required([ROLE_ADMIN])
    def admin_create_user():
        db = get_db()
        data = _get_payload()
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        full_name = str(data.get("full_name", "")).strip()

        if not USERNAME_RE.match(username):
            err = "Username must be 3-32 characters (letters, digits, _, ., -)."
            if wants_json():
                return jsonify({"error": err}), 400
            return redirect(url_for("admin_panel", err=err))
        if len(password) < 8:
            err = "Password must be at least 8 characters long."
            if wants_json():
                return jsonify({"error": err}), 400
            return redirect(url_for("admin_panel", err=err))
        if not full_name or len(full_name) > 100:
            err = "Full name is required (max 100 characters)."
            if wants_json():
                return jsonify({"error": err}), 400
            return redirect(url_for("admin_panel", err=err))

        pw_hash = hash_password(password)
        try:
            cursor = db.execute(
                "INSERT INTO users (username, password_hash, full_name, is_active) VALUES (?, ?, ?, 1)",
                (username, pw_hash, full_name),
            )
            db.commit()
            new_user_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            err = "Username already exists."
            if wants_json():
                return jsonify({"error": err}), 409
            return redirect(url_for("admin_panel", err=err))

        log_audit_event(
            db,
            g.user["id"],
            g.user["username"],
            "USER_CREATED",
            f"user:{new_user_id}",
            "SUCCESS",
            f"Created user account '{username}'",
        )

        if wants_json():
            return jsonify({"status": "created", "user_id": new_user_id, "username": username}), 201
        return redirect(url_for("admin_panel", msg=f"User '{username}' created."))

    @app.route("/admin/users/<int:user_id>/status", methods=["POST"])
    @roles_required([ROLE_ADMIN])
    def admin_set_user_status(user_id: int):
        db = get_db()
        target = db.execute(
            "SELECT id, username, is_active FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if not target:
            abort(404)

        data = _get_payload()
        raw_active = str(data.get("is_active", "")).lower()
        if raw_active in ("1", "true", "yes"):
            new_status = 1
            event_type = "USER_ENABLED"
        elif raw_active in ("0", "false", "no"):
            new_status = 0
            event_type = "USER_DISABLED"
        else:
            if wants_json():
                return jsonify({"error": "Invalid is_active flag."}), 400
            return redirect(url_for("admin_panel", err="Invalid status flag."))

        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_status, user_id))
        db.commit()
        if new_status == 0:
            revoke_all_user_sessions(db, user_id)

        log_audit_event(
            db,
            g.user["id"],
            g.user["username"],
            event_type,
            f"user:{user_id}",
            "SUCCESS",
            f"Set is_active={new_status} for '{target['username']}'",
        )

        if wants_json():
            return jsonify({"status": "updated", "user_id": user_id, "is_active": bool(new_status)}), 200
        return redirect(url_for("admin_panel", msg=f"Updated status for '{target['username']}'."))

    @app.route("/admin/users/<int:user_id>/roles", methods=["POST"])
    @roles_required([ROLE_ADMIN])
    def admin_manage_role(user_id: int):
        db = get_db()
        target = db.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            abort(404)

        data = _get_payload()
        role_name = str(data.get("role", "")).strip()
        action = str(data.get("action", "assign")).strip().lower()

        if role_name not in ALL_ROLES or action not in ("assign", "remove"):
            err = "Invalid role name or action."
            if wants_json():
                return jsonify({"error": err}), 400
            return redirect(url_for("admin_panel", err=err))

        role_row = db.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
        if not role_row:
            abort(400)

        if action == "assign":
            db.execute(
                """
                INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by)
                VALUES (?, ?, ?)
                """,
                (user_id, role_row["id"], g.user["id"]),
            )
            event_type = "ROLE_ASSIGNED"
            details = f"Assigned role '{role_name}' to '{target['username']}'"
        else:
            db.execute(
                "DELETE FROM user_roles WHERE user_id = ? AND role_id = ?",
                (user_id, role_row["id"]),
            )
            event_type = "ROLE_REMOVED"
            details = f"Removed role '{role_name}' from '{target['username']}'"

        db.commit()
        log_audit_event(
            db,
            g.user["id"],
            g.user["username"],
            event_type,
            f"user:{user_id}",
            "SUCCESS",
            details,
        )

        if wants_json():
            return jsonify({"status": action, "user_id": user_id, "role": role_name}), 200
        return redirect(url_for("admin_panel", msg=details))

    return app


if __name__ == "__main__":
    app = create_app()
    host = os.environ.get("URS_HOST", "127.0.0.1")
    port = int(os.environ.get("URS_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
