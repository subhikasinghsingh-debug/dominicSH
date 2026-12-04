import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import password_reset
from app import verify_password
from demo_data import connect, seed_demo
from password_reset import (
    OTP_MAX_ATTEMPTS,
    PasswordResetError,
    complete_password_reset,
    password_strength_error,
    request_password_reset,
    reset_token_is_valid,
    verify_password_reset_otp,
)


RESET_EMAIL = "director.demo@schoolcommand.local"
RESET_KEY = "test-password-reset-hmac-key-with-32-bytes-minimum"
CLIENT_ADDRESS = "192.0.2.10"


class PasswordResetTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "school.sqlite3"
        self.db = connect(self.database)
        self.credentials = seed_demo(self.db)
        self.environment = patch.dict(
            os.environ,
            {"SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY": RESET_KEY},
            clear=True,
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def request_code(self):
        sent = []
        with patch.object(
            password_reset,
            "send_password_reset_email",
            side_effect=lambda email, otp: sent.append((email, otp)),
        ):
            result = request_password_reset(
                self.database, RESET_EMAIL, CLIENT_ADDRESS
            )
        self.assertTrue(result)
        self.assertEqual(len(sent), 1)
        return sent[0][1]

    def test_request_sends_only_six_digit_otp_and_stores_keyed_digest(self):
        otp = self.request_code()
        self.assertRegex(otp, r"^[0-9]{6}$")
        challenge = self.db.execute(
            "SELECT otp_digest,expires_at FROM password_reset_otps "
            "WHERE user_id='demo-user-director'"
        ).fetchone()
        self.assertNotEqual(challenge["otp_digest"], otp)
        self.assertRegex(challenge["otp_digest"], r"^[a-f0-9]{64}$")
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM password_reset_otps WHERE otp_digest=?",
                (otp,),
            ).fetchone()[0],
            0,
        )

    def test_unknown_account_is_not_sent_a_code(self):
        with patch.object(password_reset, "send_password_reset_email") as send:
            result = request_password_reset(
                self.database, "unknown@example.test", CLIENT_ADDRESS
            )
        self.assertFalse(result)
        send.assert_not_called()
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM password_reset_otps").fetchone()[0],
            0,
        )

    def test_reset_uses_the_verified_registered_email(self):
        registered_email = "director.contact@example.test"
        self.db.execute(
            "UPDATE demo_users SET registered_email=?,"
            "registered_email_verified_at=? WHERE user_id='demo-user-director'",
            (registered_email, "2026-01-01T00:00:00+00:00"),
        )
        self.db.commit()
        sent = []
        with patch.object(
            password_reset,
            "send_password_reset_email",
            side_effect=lambda email, otp: sent.append((email, otp)),
        ):
            result = request_password_reset(
                self.database, registered_email, CLIENT_ADDRESS
            )
        self.assertTrue(result)
        self.assertEqual(sent[0][0], registered_email)

    def test_expired_and_invalid_codes_are_rejected(self):
        otp = self.request_code()
        wrong_otp = "999999" if otp != "999999" else "888888"
        self.assertIsNone(
            verify_password_reset_otp(
                self.database, RESET_EMAIL, wrong_otp, CLIENT_ADDRESS
            )
        )
        self.assertEqual(
            self.db.execute(
                "SELECT attempts FROM password_reset_otps "
                "WHERE user_id='demo-user-director'"
            ).fetchone()[0],
            1,
        )
        self.db.execute(
            "UPDATE password_reset_otps SET expires_at=?",
            ("2000-01-01T00:00:00+00:00",),
        )
        self.db.commit()
        self.assertIsNone(
            verify_password_reset_otp(
                self.database, RESET_EMAIL, otp, CLIENT_ADDRESS
            )
        )

    def test_attempt_limit_rejects_correct_code_after_five_failures(self):
        otp = self.request_code()
        for attempt in range(OTP_MAX_ATTEMPTS):
            self.assertIsNone(
                verify_password_reset_otp(
                    self.database,
                    RESET_EMAIL,
                    f"{(int(otp) + attempt + 1) % 1_000_000:06d}",
                    CLIENT_ADDRESS,
                )
            )
        self.assertEqual(
            self.db.execute(
                "SELECT attempts FROM password_reset_otps "
                "WHERE user_id='demo-user-director'"
            ).fetchone()[0],
            OTP_MAX_ATTEMPTS,
        )
        self.assertIsNone(
            verify_password_reset_otp(
                self.database, RESET_EMAIL, otp, CLIENT_ADDRESS
            )
        )

    def test_resend_cooldown_and_email_rate_limit_prevent_more_delivery(self):
        sent = []
        with patch.object(
            password_reset,
            "send_password_reset_email",
            side_effect=lambda email, otp: sent.append((email, otp)),
        ):
            self.assertTrue(
                request_password_reset(
                    self.database, RESET_EMAIL, CLIENT_ADDRESS
                )
            )
            self.assertFalse(
                request_password_reset(
                    self.database, RESET_EMAIL, CLIENT_ADDRESS
                )
            )
            self.assertFalse(
                request_password_reset(
                    self.database, "unknown@example.test", CLIENT_ADDRESS
                )
            )
            self.assertFalse(
                request_password_reset(
                    self.database, RESET_EMAIL, CLIENT_ADDRESS
                )
            )
            self.assertFalse(
                request_password_reset(
                    self.database, RESET_EMAIL, CLIENT_ADDRESS
                )
            )
        self.assertEqual(len(sent), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT attempts FROM password_reset_rate_limits "
                "WHERE scope='email-request' AND key_hash=?",
                (
                    password_reset._keyed_digest(
                        RESET_KEY.encode(), "email", RESET_EMAIL
                    ),
                ),
            ).fetchone()[0],
            4,
        )

    def test_successful_reset_changes_hash_and_invalidates_sessions(self):
        otp = self.request_code()
        self.db.execute(
            "INSERT INTO app_sessions VALUES (?,?,?,?)",
            (
                "existing-session-hash",
                "demo-user-director",
                "existing-csrf",
                "2099-01-01T00:00:00+00:00",
            ),
        )
        self.db.commit()
        reset_token = verify_password_reset_otp(
            self.database, RESET_EMAIL, otp, CLIENT_ADDRESS
        )
        self.assertIsNotNone(reset_token)
        self.assertTrue(reset_token_is_valid(self.database, reset_token or ""))
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM password_reset_tokens "
                "WHERE token_hash=?",
                (reset_token,),
            ).fetchone()[0],
            0,
        )

        old_user = self.db.execute(
            "SELECT * FROM demo_users WHERE user_id='demo-user-director'"
        ).fetchone()
        new_password = "Fresh-Strong-Password-2026!"
        self.assertTrue(
            complete_password_reset(
                self.database, reset_token or "", new_password
            )
        )
        updated_user = self.db.execute(
            "SELECT * FROM demo_users WHERE user_id='demo-user-director'"
        ).fetchone()
        self.assertFalse(verify_password(self.credentials[0]["password"], updated_user))
        self.assertTrue(verify_password(new_password, updated_user))
        self.assertNotEqual(old_user["password_hash"], updated_user["password_hash"])
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM app_sessions "
                "WHERE user_id='demo-user-director'"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(reset_token_is_valid(self.database, reset_token or ""))

    def test_password_strength_is_enforced(self):
        self.assertIsNotNone(password_strength_error("passwordpassword"))
        self.assertIsNotNone(password_strength_error("Short1!"))
        self.assertIsNone(password_strength_error("Good-Password-2026!"))
        with self.assertRaisesRegex(PasswordResetError, "at least three"):
            complete_password_reset(
                self.database, "not-a-token", "passwordpassword"
            )
        with patch.object(password_reset, "_password_record") as hash_password:
            self.assertFalse(
                complete_password_reset(
                    self.database, "not-a-token", "Good-Password-2026!"
                )
            )
        hash_password.assert_not_called()

    def test_request_and_verification_rate_limits_are_persisted_without_plain_email(self):
        with patch.object(password_reset, "send_password_reset_email"):
            request_password_reset(self.database, RESET_EMAIL, CLIENT_ADDRESS)
        limits = self.db.execute(
            "SELECT scope,key_hash FROM password_reset_rate_limits"
        ).fetchall()
        self.assertEqual({row["scope"] for row in limits}, {"email-request", "ip-request"})
        self.assertTrue(all(re.fullmatch(r"[a-f0-9]{64}", row["key_hash"]) for row in limits))
        self.assertNotIn(
            RESET_EMAIL,
            " ".join(row["key_hash"] for row in limits),
        )


if __name__ == "__main__":
    unittest.main()
