-- PostgreSQL Least-Privilege Database Account Setup
-- Demonstrates database-level separation of privileges for production deployment.
-- Run as a database superuser during provisioning; the web application connects
-- strictly as `urs_app_user` (never as superuser or schema owner).

-- 1. Create dedicated non-superuser application role (password injected via env/secret manager)
-- CREATE ROLE urs_app_user LOGIN PASSWORD '<STRONG_SECRET_FROM_VAULT>' NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- 2. Revoke default public privileges
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO urs_app_user;

-- 3. Grant only required DML privileges on operational tables
GRANT SELECT, INSERT, UPDATE ON TABLE users, user_roles, sessions, student_profiles, enrollments, grades TO urs_app_user;
GRANT SELECT ON TABLE roles, courses TO urs_app_user;
GRANT DELETE ON TABLE user_roles TO urs_app_user;

-- 4. Enforce append-only audit_logs at the DBMS permission layer (NO UPDATE, NO DELETE, NO TRUNCATE)
GRANT SELECT, INSERT ON TABLE audit_logs TO urs_app_user;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM urs_app_user;

-- 5. Allow sequence usage for AUTOINCREMENT/SERIAL primary keys
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO urs_app_user;

-- 6. Optional dedicated read-only auditor DB account for external SIEM/audit inspection
-- CREATE ROLE urs_auditor_ro LOGIN PASSWORD '<STRONG_AUDITOR_SECRET>' NOSUPERUSER NOCREATEDB NOCREATEROLE;
-- GRANT USAGE ON SCHEMA public TO urs_auditor_ro;
-- GRANT SELECT ON TABLE audit_logs, roles, user_roles TO urs_auditor_ro;
