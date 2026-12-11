-- University Records System - Seed Data (Argon2id Hashed Passwords)
-- Plaintext passwords are NEVER stored in this file or in the database.
PRAGMA foreign_keys = ON;

INSERT OR IGNORE INTO roles (id, name, description) VALUES
  (1, 'Student', 'View own profile, enrollment, and grades; update own contact info'),
  (2, 'Lecturer', 'View students enrolled in assigned courses; create/update grades for assigned courses'),
  (3, 'Registrar', 'Create/update student records; manage enrollment; view grades (read-only)'),
  (4, 'Security Auditor', 'Read audit logs and access-control configuration (strictly read-only)'),
  (5, 'System Administrator', 'Manage user accounts and role assignments; no automatic academic record access');

INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (1, 'student1', '$argon2id$v=19$m=65536,t=2,p=1$WRiNQCoVw3zUES1gSf/yKw$g8iIBzPJq96HJs0BzQhLKgHOTZ9/F4Qv+Lohsl/T13o', 'Nguyen Van An', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (2, 'student2', '$argon2id$v=19$m=65536,t=2,p=1$hjYbZw3/q0GYmQLnNRdcaw$KOauNrEM3m/DMbvPlkw0CywfXGnEjHxRAguXCMP5Q9s', 'Tran Thi Binh', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (3, 'lecturer1', '$argon2id$v=19$m=65536,t=2,p=1$WDY9bZlnStqfXHCJOen/Dg$ikW/BEx77BbumZEMZFdKiIhn/0h7de67a3+9Qsc61zc', 'Dr. Le Minh Cuong', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (4, 'lecturer2', '$argon2id$v=19$m=65536,t=2,p=1$9vI5qe1Gwftw46zOY94hCw$c8Sk5ldAmcruYfYnrRg10Iq52Ey3niRPYD38AnBmlUg', 'Dr. Pham Thu Dung', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (5, 'registrar1', '$argon2id$v=19$m=65536,t=2,p=1$CgSGGp7SHOc5H55xMgikrQ$/vOUGmo6gI7Damos1D900giGKsQ9YMxHeKTklH3pwQA', 'Vo Hoang Em', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (6, 'auditor1', '$argon2id$v=19$m=65536,t=2,p=1$xNBuMiwYyctI9yQ/T4wSHA$vIHaSaR2CKuj9aiJg6rBtxbd8fzVQ7bnm5+SrQMViIg', 'Dang Quang Phuc', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (7, 'admin1', '$argon2id$v=19$m=65536,t=2,p=1$FAXNIG1zKWLccSezfrVq/A$vgExTJ9psIvJnDj9v3A6LXILoY6T5LImk8POz0wrUrA', 'Hoang Gia Huy', 1);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (8, 'disabled1', '$argon2id$v=19$m=65536,t=2,p=1$0Pj1vuedxvNWVFoxUBYZqw$IjoQnIdNtw+rdIGXeZ/9HitNuzd4dXiPi5KblWv23+o', 'Inactive Student Account', 0);
INSERT OR IGNORE INTO users (id, username, password_hash, full_name, is_active) VALUES (9, 'dualuser', '$argon2id$v=19$m=65536,t=2,p=1$jThohCt552a5gQa80Q3EIA$Al+mdYZd4tHGOJN/erOuPayW6LeA7Tl2iyMXCkHWl9k', 'Dr. Ngo Thanh Khoa', 1);

-- Role assignments (inserted after all users exist)
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (1, 1, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (2, 1, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (3, 2, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (4, 2, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (5, 3, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (6, 4, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (7, 5, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (8, 1, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (9, 5, 7);
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (9, 2, 7);

-- Student profiles
INSERT OR IGNORE INTO student_profiles (id, user_id, student_code, email, phone, address, major) VALUES
  (1, 1, 'SV001', 'an.nguyen@university.edu.vn', '0901234567', 'District 7, Ho Chi Minh City', 'Information Security'),
  (2, 2, 'SV002', 'binh.tran@university.edu.vn', '0907654321', 'District 1, Ho Chi Minh City', 'Computer Science'),
  (3, 8, 'SV003', 'inactive@university.edu.vn', '0900000000', 'District 3, Ho Chi Minh City', 'Software Engineering');

-- Courses (lecturer1 -> id 3, lecturer2 -> id 4, dualuser -> id 9)
INSERT OR IGNORE INTO courses (id, course_code, title, credits, semester, lecturer_user_id) VALUES
  (1, 'CS101', 'Information Security Fundamentals', 3, '2026-2027 S1', 3),
  (2, 'CS102', 'Database Systems Security', 3, '2026-2027 S1', 4),
  (3, 'CS103', 'Secure Software Engineering', 3, '2026-2027 S1', 9);

-- Enrollments
INSERT OR IGNORE INTO enrollments (id, student_id, course_id) VALUES
  (1, 1, 1),
  (2, 1, 2),
  (3, 2, 1);

-- Initial Grades
INSERT OR IGNORE INTO grades (id, enrollment_id, score, letter_grade, updated_by) VALUES
  (1, 1, 88.5, 'B+', 3),
  (2, 2, 92.0, 'A', 4),
  (3, 3, 76.0, 'B', 3);
