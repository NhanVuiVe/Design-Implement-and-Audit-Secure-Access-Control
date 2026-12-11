# University Records System — Secure Access Control Implementation

**Faculty of Information Technology — Ton Duc Thang University**  
**Academic Year:** 2026–2027  
**Group Information:** `23K50301` — `N06` (Nguyễn Minh Quân — `523K0050`, Nguyễn Minh Nhân — `523K0046`, Huỳnh Trung Kiên — `523V0009`)

## Overview
A secure Flask + SQLite web application implementing Role-Based Access Control (RBAC), record-level authorization, Argon2id password hashing, server-side session revocation, parameterized queries, output encoding, and append-only hash-chained security audit logging.

## Directory Structure
```
23K50301_N06_523K0046/
├── README.md
├── report.pdf
├── source/
│   ├── app.py
│   ├── audit.py
│   ├── config.py
│   ├── db.py
│   ├── init_db.py
│   ├── security.py
│   ├── requirements.txt
│   ├── .env.example
│   └── templates/
├── database/
│   ├── schema.sql
│   ├── seed-data.sql
│   └── postgres_least_privilege.sql
├── tests/
│   └── test_security.py
├── evidence/
│   ├── 01_users_and_roles.png
│   ├── 02_authorized_operations.png
│   ├── 03_rejected_unauthorized_operations.png
│   ├── 04_hashed_password_records.png
│   ├── 05_audit_log_entries.png
│   ├── 06_security_test_results.png
│   └── pytest_results.txt
├── contribution/
│   ├── member-a.pdf
│   ├── member-b.pdf
│   └── member-c.pdf
└── demo-video-link.txt
```

## Setup & Run Instructions

### 1. Install Dependencies
```bash
python3 -m venv .venv
source .venv/bin/activate   # On Windows: .venv\Scripts\activate
pip install -r source/requirements.txt
```

### 2. Configure Environment Variables
Copy `source/.env.example` to `.env` (never commit `.env` to Git) and set a strong `URS_SECRET_KEY`:
```bash
export URS_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

### 3. Initialize the Database
```bash
python3 source/init_db.py
```
This executes `database/schema.sql` and `database/seed-data.sql` (containing Argon2id password hashes only) to create `source/urs.db`.

### 4. Run the Application
```bash
python3 source/app.py
```
Open `http://127.0.0.1:5000` in your browser.

### 5. Run the Automated Security Test Suite (26 Tests: T01–T26)
```bash
pytest -v tests/test_security.py
```

## Demo Accounts (Seeded with Argon2id Hashes)
| Username | Password | Role(s) | Status |
| :--- | :--- | :--- | :--- |
| `student1` | `Student@123!` | Student (SV001) | Active |
| `student2` | `Student@123!` | Student (SV002) | Active |
| `lecturer1` | `Lecturer@123!` | Lecturer (CS101) | Active |
| `lecturer2` | `Lecturer@123!` | Lecturer (CS102) | Active |
| `registrar1` | `Registrar@123!` | Registrar | Active |
| `auditor1` | `Auditor@123!` | Security Auditor | Active |
| `admin1` | `Admin@123!` | System Administrator | Active |
| `disabled1` | `Disabled@123!` | Student (SV003) | Disabled |
| `dualuser` | `DualRole@123!` | System Administrator, Lecturer (CS103) | Active |
