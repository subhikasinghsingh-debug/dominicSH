import contextlib
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app
from demo_data import connect, migrate_database, reset_demo, seed_demo
from app import (
    backup_files,
    ensure_database,
    startup,
    validate_database_backup,
    verify_database,
    verify_password,
)


class DemoDataTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "school.sqlite3"
        self.db = connect(self.database)
        self.credentials = seed_demo(self.db)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def count(self, table, where="is_demo=1"):
        return self.db.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}").fetchone()[0]

    def test_seed_meets_demo_minimums_and_links_records(self):
        self.assertEqual(self.count("students"), 240)
        self.assertEqual(self.count("employees", "is_demo=1 AND category='teacher'"), 30)
        self.assertEqual(self.count("employees", "is_demo=1 AND category='staff'"), 18)
        self.assertEqual(self.count("class_sections"), 30)
        self.assertEqual(self.count("attendance"), 240 * 30)
        self.assertEqual(self.count("fees"), 240)
        self.assertEqual(self.count("buses"), 8)
        self.assertEqual(self.count("smart_boards"), 65)
        self.assertGreaterEqual(self.count("technical_issues"), 10)
        self.assertGreaterEqual(self.count("announcements"), 10)
        self.assertGreater(self.count("examinations"), 1000)
        self.assertTrue(
            {"Paid", "Partially Paid", "Pending", "Overdue"}.issubset({
                row[0] for row in self.db.execute(
                    "SELECT DISTINCT payment_status FROM fees WHERE is_demo=1"
                )
            })
        )
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(len(self.credentials), 6)

    def test_seed_is_idempotent_and_payment_totals_reconcile(self):
        counts = (self.count("students"), self.count("attendance"), self.count("fees"))
        self.assertEqual(seed_demo(self.db), [])
        self.assertEqual(counts, (self.count("students"), self.count("attendance"), self.count("fees")))
        self.assertEqual(
            self.db.execute(
                "SELECT SUM(paid_amount) FROM fees WHERE is_demo=1"
            ).fetchone()[0],
            self.db.execute(
                "SELECT SUM(amount) FROM fee_payments WHERE is_demo=1"
            ).fetchone()[0],
        )

    def test_startup_preserves_existing_account_details_and_sessions(self):
        user_id = "demo-user-director"
        self.db.execute(
            "UPDATE demo_users SET role=?,student_id=?,employee_id=?,"
            "password_salt=?,password_hash=?,password_iterations=? WHERE user_id=?",
            (
                "Registrar",
                "demo-student-0001",
                "demo-staff-001",
                "retained-salt",
                "retained-hash",
                12345,
                user_id,
            ),
        )
        self.db.execute(
            "UPDATE demo_users SET student_id='demo-student-0002' "
            "WHERE user_id='demo-user-parent'"
        )
        self.db.execute(
            "DELETE FROM parent_children WHERE user_id='demo-user-parent'"
        )
        self.db.execute(
            "INSERT INTO app_sessions VALUES (?,?,?,?)",
            ("retained-session", user_id, "retained-csrf", "2099-01-01T00:00:00+00:00"),
        )
        self.db.commit()

        ensure_database(self.database)

        account = self.db.execute(
            "SELECT role,student_id,employee_id,password_salt,password_hash,"
            "password_iterations FROM demo_users WHERE user_id=?",
            (user_id,),
        ).fetchone()
        self.assertEqual(
            tuple(account),
            (
                "Registrar",
                "demo-student-0001",
                "demo-staff-001",
                "retained-salt",
                "retained-hash",
                12345,
            ),
        )
        session = self.db.execute(
            "SELECT user_id,csrf_token,expires_at FROM app_sessions "
            "WHERE session_hash='retained-session'"
        ).fetchone()
        self.assertEqual(
            tuple(session),
            (user_id, "retained-csrf", "2099-01-01T00:00:00+00:00"),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT student_id FROM demo_users WHERE user_id='demo-user-parent'"
            ).fetchone()[0],
            "demo-student-0002",
        )
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM parent_children "
                "WHERE user_id='demo-user-parent'"
            ).fetchone()[0],
            0,
        )

    def test_startup_rejects_demo_employee_id_collision_without_mutating_real_record(self):
        collision_database = Path(self.temp_dir.name) / "collision.sqlite3"
        collision_db = connect(collision_database)
        try:
            migrate_database(collision_db)
            real_employee = (
                "demo-teacher-001", "teacher", "Real Teacher", "Teacher", "Science",
                "teacher@real.example", "+91-99999-00001", "2020-06-01", "Active",
                "Science", "", 0,
            )
            collision_db.execute(
                "INSERT INTO employees "
                "(employee_id,category,name,designation,department,email,phone,"
                "joining_date,status,subjects,assigned_classes,is_demo) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                real_employee,
            )
            collision_db.commit()

            with self.assertRaisesRegex(
                sqlite3.IntegrityError, "UNIQUE constraint failed: employees.employee_id"
            ):
                ensure_database(collision_database)

            self.assertEqual(
                tuple(collision_db.execute(
                    "SELECT * FROM employees WHERE employee_id='demo-teacher-001'"
                ).fetchone()),
                real_employee,
            )
            self.assertEqual(
                collision_db.execute(
                    "SELECT COUNT(*) FROM employees WHERE is_demo=1"
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                collision_db.execute(
                    "SELECT COUNT(*) FROM demo_users"
                ).fetchone()[0],
                0,
            )
        finally:
            collision_db.close()

    def test_existing_database_records_survive_startup(self):
        student_id = "demo-student-0001"
        employee_id = "demo-teacher-001"
        fee_id = self.db.execute(
            "SELECT fee_id FROM fees WHERE student_id=?", (student_id,)
        ).fetchone()[0]
        attendance_id = self.db.execute(
            "SELECT attendance_id FROM attendance WHERE student_id=? "
            "ORDER BY attendance_date LIMIT 1",
            (student_id,),
        ).fetchone()[0]
        self.db.execute(
            "UPDATE students SET full_name='Persistent Demo Student' WHERE student_id=?",
            (student_id,),
        )
        self.db.execute(
            "UPDATE employees SET name='Persistent Demo Staff' WHERE employee_id=?",
            (employee_id,),
        )
        self.db.execute(
            "UPDATE fees SET fee_category='Persistent fee category' WHERE fee_id=?",
            (fee_id,),
        )
        self.db.execute(
            "UPDATE attendance SET status='Leave' WHERE attendance_id=?",
            (attendance_id,),
        )
        self.db.commit()

        ensure_database(self.database)
        ensure_database(self.database)

        self.assertEqual(
            self.db.execute(
                "SELECT full_name FROM students WHERE student_id=?", (student_id,)
            ).fetchone()[0],
            "Persistent Demo Student",
        )
        self.assertEqual(
            self.db.execute(
                "SELECT name FROM employees WHERE employee_id=?", (employee_id,)
            ).fetchone()[0],
            "Persistent Demo Staff",
        )
        self.assertEqual(
            self.db.execute(
                "SELECT fee_category FROM fees WHERE fee_id=?", (fee_id,)
            ).fetchone()[0],
            "Persistent fee category",
        )
        self.assertEqual(
            self.db.execute(
                "SELECT status FROM attendance WHERE attendance_id=?",
                (attendance_id,),
            ).fetchone()[0],
            "Leave",
        )

    def test_production_initialization_uses_secret_file_without_logging_it(self):
        database = Path(self.temp_dir.name) / "production.sqlite3"
        secret_file = Path(self.temp_dir.name) / "demo-password"
        password = "production-demo-password-2026"
        secret_file.write_text(password + "\n", encoding="utf-8")
        secret_file.chmod(0o600)
        output = io.StringIO()
        with (
            patch.dict(
                os.environ,
                {
                    "SCHOOL_COMMAND_ENV": "production",
                    "SCHOOL_COMMAND_DEMO_PASSWORD_FILE": str(secret_file),
                },
                clear=True,
            ),
            contextlib.redirect_stdout(output),
        ):
            startup(database)

        self.assertNotIn(password, output.getvalue())
        self.assertIn("configured demo password", output.getvalue())
        db = connect(database)
        try:
            users = db.execute(
                "SELECT password_salt,password_hash,password_iterations "
                "FROM demo_users WHERE is_demo=1"
            ).fetchall()
            self.assertEqual(len(users), 6)
            self.assertTrue(all(verify_password(password, user) for user in users))
        finally:
            db.close()

    def test_production_initialization_requires_a_configured_password(self):
        database = Path(self.temp_dir.name) / "unconfigured-production.sqlite3"
        with patch.dict(os.environ, {"SCHOOL_COMMAND_ENV": "production"}, clear=True):
            with self.assertRaisesRegex(ValueError, "before first production setup"):
                ensure_database(database)
        db = connect(database)
        try:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM demo_users").fetchone()[0], 0,
            )
        finally:
            db.close()

    def test_password_rotation_uses_secret_and_creates_backup_without_logging_it(self):
        password = "rotated-demo-password-2026"
        output = io.StringIO()
        with (
            patch.dict(
                os.environ, {"SCHOOL_COMMAND_DEMO_PASSWORD": password}, clear=True,
            ),
            patch.object(
                sys, "argv",
                ["app.py", "set-demo-password", "--database", str(self.database)],
            ),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(app.main(), 0)

        self.assertNotIn(password, output.getvalue())
        self.assertIn("Validated rollback backup", output.getvalue())
        users = self.db.execute(
            "SELECT password_salt,password_hash,password_iterations "
            "FROM demo_users WHERE is_demo=1"
        ).fetchall()
        self.assertEqual(len(users), 6)
        self.assertTrue(all(verify_password(password, user) for user in users))
        self.assertEqual(len(backup_files(self.database)), 1)

    def test_demo_records_have_unique_identifiers_and_full_fee_coverage(self):
        for table, field in (
            ("students", "student_id"), ("students", "admission_number"),
            ("employees", "employee_id"), ("smart_boards", "board_id"),
        ):
            duplicate = self.db.execute(
                f"SELECT {field} FROM {table} WHERE is_demo=1 "
                f"GROUP BY {field} HAVING COUNT(*) > 1"
            ).fetchone()
            self.assertIsNone(duplicate, f"duplicate {table}.{field}")
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM students s LEFT JOIN fees f "
                "ON f.student_id=s.student_id AND f.is_demo=1 "
                "WHERE s.is_demo=1 AND f.fee_id IS NULL"
            ).fetchone()[0],
            0,
        )

    def test_reset_preserves_real_records_and_demo_logins(self):
        self.db.execute(
            "INSERT INTO employees VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("real-employee-1", "teacher", "Real Teacher", "Teacher", "Science",
             "teacher@real.example", "+91-99999-00001", "2020-06-01", "Active", "Science", "", 0),
        )
        self.db.execute(
            "INSERT INTO class_sections VALUES (?,?,?,?,?,?)",
            ("real-section-1", "Class I", "A", "2026-27", "real-employee-1", 0),
        )
        self.db.execute(
            "INSERT INTO students VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("real-student-1", "REAL-001", "Actual Student", "2019-01-01", "Female",
             "real-section-1", 1, "2026-27", "Actual Guardian", "+91-99999-00002",
             "guardian@real.example", "Actual address", "2026-04-01", None, "Active", 0),
        )
        self.db.execute(
            "INSERT INTO app_sessions VALUES (?,?,?,?)",
            ("test-session", "demo-user-director", "test-csrf", "2099-01-01T00:00:00+00:00"),
        )
        self.db.execute(
            "INSERT INTO buses VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("real-bus-1", "BUS-01", "RJ14-DEMO-0001", "Actual Driver",
             "+91-99999-00003", "Real Route", 40, 26.9, 75.8, "SIMULATED", "Active", 0),
        )
        self.db.execute(
            "INSERT INTO classrooms VALUES (?,?,?)", ("real-room-1", "101", 0)
        )
        login_hashes = self.db.execute(
            "SELECT user_id,password_hash FROM demo_users ORDER BY user_id"
        ).fetchall()

        reset_demo(self.db)
        reset_demo(self.db)

        self.assertEqual(self.count("students", "is_demo=0"), 1)
        self.assertEqual(self.count("employees", "is_demo=0"), 1)
        self.assertEqual(self.count("students"), 240)
        self.assertEqual(self.count("buses", "is_demo=0"), 1)
        self.assertEqual(self.count("classrooms", "is_demo=0"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM app_sessions WHERE session_hash='test-session'"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            [tuple(row) for row in self.db.execute(
                "SELECT user_id,password_hash FROM demo_users ORDER BY user_id"
            )],
            [tuple(row) for row in login_hashes],
        )
        self.assertEqual(
            self.db.execute(
                "SELECT student_id FROM demo_users WHERE user_id='demo-user-parent'"
            ).fetchone()[0],
            "demo-student-0001",
        )
        self.assertEqual(
            tuple(self.db.execute(
                "SELECT student_id,is_demo FROM parent_children "
                "WHERE user_id='demo-user-parent'"
            ).fetchone()),
            ("demo-student-0001", 1),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT employee_id FROM demo_users WHERE user_id='demo-user-teacher'"
            ).fetchone()[0],
            "demo-teacher-001",
        )
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_verifier_accepts_seed_and_detects_missing_attendance(self):
        self.assertEqual(verify_database(self.database), [])
        self.db.execute("DELETE FROM attendance WHERE student_id='demo-student-0240'")
        self.db.commit()
        self.assertTrue(any("students" in error for error in verify_database(self.database)))

    def test_existing_database_is_backed_up_before_schema_upgrade(self):
        self.db.execute(
            "INSERT INTO employees VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("migration-real-employee", "staff", "Migration Record", "Clerk",
             "Office", "migration@example.test", "+91-90000-00001",
             "2020-01-01", "Active", "", "", 0),
        )
        self.db.execute("PRAGMA user_version = 0")
        self.db.commit()

        ensure_database(self.database)

        backups = backup_files(self.database)
        self.assertEqual(len(backups), 1)
        validate_database_backup(backups[0])
        self.assertEqual(
            self.db.execute(
                "SELECT name FROM employees WHERE employee_id='migration-real-employee'"
            ).fetchone()[0],
            "Migration Record",
        )
        backup = connect(backups[0])
        try:
            self.assertEqual(
                backup.execute(
                    "SELECT name FROM employees "
                    "WHERE employee_id='migration-real-employee'"
                ).fetchone()[0],
                "Migration Record",
            )
        finally:
            backup.close()
        self.assertEqual(
            self.db.execute("PRAGMA user_version").fetchone()[0], 3,
        )

    def test_direct_seed_backs_up_before_schema_upgrade(self):
        self.db.execute(
            "INSERT INTO employees VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("direct-migration-employee", "staff", "Preserved Record", "Clerk",
             "Office", "direct@example.test", "+91-90000-00002",
             "2020-01-01", "Active", "", "", 0),
        )
        self.db.execute("PRAGMA user_version = 0")
        self.db.commit()

        seed_demo(self.db)

        backups = backup_files(self.database)
        self.assertEqual(len(backups), 1)
        validate_database_backup(backups[0])
        backup = connect(backups[0])
        try:
            self.assertEqual(
                backup.execute(
                    "SELECT name FROM employees "
                    "WHERE employee_id='direct-migration-employee'"
                ).fetchone()[0],
                "Preserved Record",
            )
        finally:
            backup.close()
        self.assertEqual(
            self.db.execute("PRAGMA user_version").fetchone()[0], 3,
        )


if __name__ == "__main__":
    unittest.main()
