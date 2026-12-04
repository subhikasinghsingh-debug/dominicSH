import contextlib
import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import email_enrollment
from demo_data import connect, migrate_database, seed_demo
from email_enrollment import (
    EnrollmentError,
    request_director_email_enrollment,
    verify_director_email_enrollment,
)


DIRECTOR_EMAIL = "piyushgk02@gmail.com"
ENROLLMENT_KEY = "test-enrollment-key-which-is-at-least-32-bytes"


class DirectorEmailEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "school.sqlite3"
        self.db = connect(self.database)
        seed_demo(self.db)
        self.original_director = self.db.execute(
            "SELECT user_id,email,role,password_salt,password_hash,"
            "password_iterations FROM demo_users WHERE role='Director'"
        ).fetchone()
        self.db.execute(
            "INSERT INTO app_sessions VALUES (?,?,?,?)",
            ("director-session-hash", self.original_director["user_id"], "csrf-token",
             "2099-01-01T00:00:00+00:00"),
        )
        self.db.commit()
        self.environment = patch.dict(
            os.environ,
            {"SCHOOL_COMMAND_ENROLLMENT_HMAC_KEY": ENROLLMENT_KEY},
            clear=True,
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def test_request_and_verify_preserve_login_password_role_and_session(self):
        sent = []
        with (
            patch.object(
                email_enrollment, "migrate_database",
                side_effect=sqlite3.OperationalError("database is locked"),
                create=True,
            ) as migrate,
            patch.object(
                email_enrollment, "send_enrollment_email",
                side_effect=lambda address, otp: sent.append((address, otp)),
            ),
        ):
            request_director_email_enrollment(self.database, DIRECTOR_EMAIL)

        migrate.assert_not_called()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], DIRECTOR_EMAIL)
        otp = sent[0][1]
        self.assertRegex(otp, r"^\d{6}$")
        director = self.db.execute(
            "SELECT user_id,email,role,password_salt,password_hash,"
            "password_iterations,registered_email,registered_email_verified_at "
            "FROM demo_users WHERE role='Director'"
        ).fetchone()
        self.assertEqual(tuple(director[:6]), tuple(self.original_director))
        self.assertEqual(director["registered_email"], DIRECTOR_EMAIL)
        self.assertIsNone(director["registered_email_verified_at"])
        challenge = self.db.execute(
            "SELECT otp_digest FROM director_email_enrollment_challenges "
            "WHERE user_id=?",
            (director["user_id"],),
        ).fetchone()
        self.assertIsNotNone(challenge)
        self.assertNotEqual(challenge["otp_digest"], otp)

        with patch.object(
            email_enrollment, "migrate_database",
            side_effect=sqlite3.OperationalError("database is locked"),
            create=True,
        ) as migrate:
            verify_director_email_enrollment(self.database, otp)
        migrate.assert_not_called()

        verified = self.db.execute(
            "SELECT registered_email,registered_email_verified_at "
            "FROM demo_users WHERE user_id=?",
            (director["user_id"],),
        ).fetchone()
        self.assertEqual(verified["registered_email"], DIRECTOR_EMAIL)
        self.assertIsNotNone(verified["registered_email_verified_at"])
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM director_email_enrollment_challenges"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM app_sessions "
                "WHERE session_hash='director-session-hash'"
            ).fetchone()[0],
            1,
        )
        other_accounts = self.db.execute(
            "SELECT COUNT(*) FROM demo_users WHERE user_id<>? "
            "AND registered_email=?",
            (director["user_id"], DIRECTOR_EMAIL),
        ).fetchone()[0]
        self.assertEqual(other_accounts, 0)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "UPDATE demo_users SET email=? WHERE role='Principal'",
                (DIRECTOR_EMAIL,),
            )
        with self.assertRaisesRegex(EnrollmentError, "cannot be replaced"):
            request_director_email_enrollment(
                self.database, "replacement@example.com"
            )

    def test_address_used_by_another_account_is_rejected(self):
        principal_email = self.db.execute(
            "SELECT email FROM demo_users WHERE role='Principal'"
        ).fetchone()["email"]
        with patch.object(email_enrollment, "send_enrollment_email") as send:
            with self.assertRaisesRegex(
                EnrollmentError, "already associated with another account"
            ):
                request_director_email_enrollment(self.database, principal_email)
        send.assert_not_called()
        director = self.db.execute(
            "SELECT registered_email FROM demo_users WHERE role='Director'"
        ).fetchone()
        self.assertIsNone(director["registered_email"])

    def test_wrong_code_does_not_verify_and_attempt_limit_invalidates_challenge(self):
        sent = []
        with patch.object(
            email_enrollment, "send_enrollment_email",
            side_effect=lambda address, otp: sent.append((address, otp)),
        ):
            request_director_email_enrollment(self.database, DIRECTOR_EMAIL)

        for _ in range(email_enrollment.OTP_MAX_ATTEMPTS):
            with self.assertRaisesRegex(EnrollmentError, "not accepted"):
                wrong_otp = "999999" if sent[0][1] != "999999" else "888888"
                verify_director_email_enrollment(self.database, wrong_otp)

        self.assertIsNone(self.db.execute(
            "SELECT registered_email_verified_at FROM demo_users "
            "WHERE role='Director'"
        ).fetchone()[0])
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM director_email_enrollment_challenges"
            ).fetchone()[0],
            0,
        )
        with self.assertRaisesRegex(EnrollmentError, "No pending"):
            verify_director_email_enrollment(self.database, sent[0][1])

    def test_delivery_failure_leaves_email_unverified_and_removes_code(self):
        output = io.StringIO()
        with (
            patch.object(
                email_enrollment, "send_enrollment_email",
                side_effect=EnrollmentError("delivery failed"),
            ),
            contextlib.redirect_stdout(output),
            self.assertRaisesRegex(EnrollmentError, "delivery failed"),
        ):
            request_director_email_enrollment(self.database, DIRECTOR_EMAIL)

        self.assertEqual(output.getvalue(), "")
        director = self.db.execute(
            "SELECT registered_email,registered_email_verified_at "
            "FROM demo_users WHERE role='Director'"
        ).fetchone()
        self.assertEqual(director["registered_email"], DIRECTOR_EMAIL)
        self.assertIsNone(director["registered_email_verified_at"])
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM director_email_enrollment_challenges"
            ).fetchone()[0],
            0,
        )

    def test_expired_code_is_removed_without_verifying_the_address(self):
        with patch.object(email_enrollment, "send_enrollment_email"):
            request_director_email_enrollment(self.database, DIRECTOR_EMAIL)
        self.db.execute(
            "UPDATE director_email_enrollment_challenges "
            "SET expires_at='2000-01-01T00:00:00+00:00'"
        )
        self.db.commit()

        with self.assertRaisesRegex(EnrollmentError, "expired"):
            verify_director_email_enrollment(self.database, "123456")

        self.assertIsNone(self.db.execute(
            "SELECT registered_email_verified_at FROM demo_users "
            "WHERE role='Director'"
        ).fetchone()[0])
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM director_email_enrollment_challenges"
            ).fetchone()[0],
            0,
        )

    def test_additive_migration_preserves_existing_account_and_session_records(self):
        legacy = Path(self.temp_dir.name) / "legacy.sqlite3"
        db = connect(legacy)
        db.executescript(
            "CREATE TABLE demo_users ("
            "user_id TEXT PRIMARY KEY,email TEXT NOT NULL UNIQUE,role TEXT NOT NULL,"
            "password_salt TEXT NOT NULL,password_hash TEXT NOT NULL,"
            "password_iterations INTEGER NOT NULL,student_id TEXT,employee_id TEXT,"
            "is_demo INTEGER NOT NULL DEFAULT 1);"
            "CREATE TABLE app_sessions ("
            "session_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,csrf_token TEXT NOT NULL,"
            "expires_at TEXT NOT NULL);"
        )
        account = (
            "existing-director-account", "existing-login-name", "Director",
            "unchanged-salt", "unchanged-hash", 123456, None, None, 1,
        )
        db.execute(
            "INSERT INTO demo_users VALUES (?,?,?,?,?,?,?,?,?)", account
        )
        db.execute(
            "INSERT INTO app_sessions VALUES (?,?,?,?)",
            ("existing-session", account[0], "existing-csrf", "2099-01-01"),
        )
        db.execute("PRAGMA user_version = 1")
        db.commit()

        migrate_database(db)

        migrated = db.execute(
            "SELECT user_id,email,role,password_salt,password_hash,"
            "password_iterations,registered_email,registered_email_verified_at "
            "FROM demo_users WHERE role='Director'"
        ).fetchone()
        self.assertEqual(tuple(migrated[:6]), account[:6])
        self.assertIsNone(migrated["registered_email"])
        self.assertIsNone(migrated["registered_email_verified_at"])
        self.assertEqual(
            db.execute(
                "SELECT session_hash,user_id,csrf_token FROM app_sessions"
            ).fetchone()[:],
            ("existing-session", account[0], "existing-csrf"),
        )
        self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)
        migrated_tables = {
            row["name"] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertTrue({
            "google_oauth_states",
            "password_reset_otps",
            "password_reset_tokens",
            "password_reset_rate_limits",
        }.issubset(migrated_tables))
        migrated_indexes = {
            row["name"] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
        }
        self.assertIn("idx_demo_users_email_lower", migrated_indexes)
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
        db.close()
        self.assertEqual(len(list((legacy.parent / "backups").glob("*.sqlite3"))), 1)


if __name__ == "__main__":
    unittest.main()
