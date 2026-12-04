import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from demo_data import connect, seed_demo
from google_signin import (
    GoogleSignInError,
    consume_oauth_state,
    exchange_authorization_code,
    existing_account_for_identity,
    store_oauth_state,
    verify_google_id_token,
)


GOOGLE_ENV = {
    "GOOGLE_CLIENT_ID": "test-client-id",
    "GOOGLE_CLIENT_SECRET": "not-a-real-secret",
    "GOOGLE_REDIRECT_URI": "https://school.example/auth/google/callback",
}


def fake_google_auth_modules(verifier):
    google = types.ModuleType("google")
    google.__path__ = []
    auth = types.ModuleType("google.auth")
    auth.__path__ = []
    transport = types.ModuleType("google.auth.transport")
    transport.__path__ = []
    requests = types.ModuleType("google.auth.transport.requests")
    requests.Request = Mock
    oauth2 = types.ModuleType("google.oauth2")
    oauth2.__path__ = []
    id_token = types.ModuleType("google.oauth2.id_token")
    id_token.verify_oauth2_token = verifier
    google.auth = auth
    auth.transport = transport
    transport.requests = requests
    google.oauth2 = oauth2
    oauth2.id_token = id_token
    return {
        "google": google,
        "google.auth": auth,
        "google.auth.transport": transport,
        "google.auth.transport.requests": requests,
        "google.oauth2": oauth2,
        "google.oauth2.id_token": id_token,
    }


def fake_google_oauthlib_modules(flow_class):
    oauthlib = types.ModuleType("google_auth_oauthlib")
    oauthlib.__path__ = []
    flow_module = types.ModuleType("google_auth_oauthlib.flow")
    flow_module.Flow = flow_class
    oauthlib.flow = flow_module
    return {
        "google_auth_oauthlib": oauthlib,
        "google_auth_oauthlib.flow": flow_module,
    }


class GoogleSignInTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "school.sqlite3"
        self.db = connect(self.database)
        self.credentials = seed_demo(self.db)
        self.environment = patch.dict(os.environ, GOOGLE_ENV, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def tearDown(self):
        self.db.close()
        self.temp_dir.cleanup()

    def test_oauth_state_is_bound_to_browser_expires_and_is_single_use(self):
        now = datetime.now(timezone.utc)
        state = "random-state-for-test"
        store_oauth_state(self.db, state, now)
        self.db.commit()

        self.assertFalse(consume_oauth_state(self.db, state, "attacker-state", now))
        self.assertTrue(consume_oauth_state(self.db, state, state, now))
        self.assertFalse(consume_oauth_state(self.db, state, state, now))

        expired = "expired-state-for-test"
        store_oauth_state(self.db, expired, now - timedelta(minutes=11))
        self.db.commit()
        self.assertFalse(consume_oauth_state(self.db, expired, expired, now))

    def test_invalid_google_signature_or_token_is_rejected(self):
        verifier = Mock(side_effect=ValueError(
            "ID_TOKEN_SECRET ACCESS_TOKEN_SECRET CLIENT_SECRET AUTH_CODE_SECRET"
        ))
        with (
            patch.dict(sys.modules, fake_google_auth_modules(verifier)),
            self.assertLogs("google_signin", level="ERROR") as diagnostic,
            self.assertRaises(GoogleSignInError),
        ):
            verify_google_id_token("ID_TOKEN_SECRET")
        verifier.assert_called_once()
        self.assertEqual(verifier.call_args.kwargs["audience"], "test-client-id")
        logged = "\n".join(diagnostic.output)
        self.assertIn("id_token_verification", logged)
        self.assertIn("exception_type=ValueError", logged)
        for secret in (
            "ID_TOKEN_SECRET",
            "ACCESS_TOKEN_SECRET",
            "CLIENT_SECRET",
            "AUTH_CODE_SECRET",
        ):
            self.assertNotIn(secret, logged)

    def test_token_exchange_diagnostic_omits_oauth_secrets_and_raw_error(self):
        flow = Mock()
        token_error = ValueError(
            "ID_TOKEN_SECRET ACCESS_TOKEN_SECRET CLIENT_SECRET AUTH_CODE_SECRET"
        )
        token_error.response = types.SimpleNamespace(status_code=400)
        token_error.error = "invalid_grant"
        flow.fetch_token.side_effect = token_error
        flow_class = Mock()
        flow_class.from_client_config.return_value = flow

        with (
            patch.dict(sys.modules, fake_google_oauthlib_modules(flow_class)),
            self.assertLogs("google_signin", level="ERROR") as diagnostic,
            self.assertRaises(GoogleSignInError),
        ):
            exchange_authorization_code("AUTH_CODE_SECRET", "state")

        logged = "\n".join(diagnostic.output)
        self.assertIn("token_exchange", logged)
        self.assertIn("exception_type=ValueError", logged)
        self.assertIn("http_status=400", logged)
        self.assertIn("oauth_error=invalid_grant", logged)
        for secret in (
            "ID_TOKEN_SECRET",
            "ACCESS_TOKEN_SECRET",
            "CLIENT_SECRET",
            "AUTH_CODE_SECRET",
        ):
            self.assertNotIn(secret, logged)

    def test_unverified_google_email_is_rejected(self):
        verifier = Mock(return_value={
            "iss": "https://accounts.google.com",
            "aud": "test-client-id",
            "sub": "google-user-1",
            "email": "director.demo@schoolcommand.local",
            "email_verified": False,
        })
        with patch.dict(sys.modules, fake_google_auth_modules(verifier)):
            with self.assertRaisesRegex(GoogleSignInError, "not accepted"):
                verify_google_id_token("signed-token-with-unverified-email")

    def test_wrong_issuer_and_audience_are_rejected(self):
        for claim_updates in (
            {"iss": "https://attacker.example"},
            {"aud": "another-client-id"},
        ):
            claims = {
                "iss": "https://accounts.google.com",
                "aud": "test-client-id",
                "sub": "google-user-1",
                "email": "director.demo@schoolcommand.local",
                "email_verified": True,
                **claim_updates,
            }
            with self.subTest(claim_updates=claim_updates):
                verifier = Mock(return_value=claims)
                with patch.dict(sys.modules, fake_google_auth_modules(verifier)):
                    with self.assertRaises(GoogleSignInError):
                        verify_google_id_token("signed-token")

    def test_unknown_verified_email_does_not_create_an_account(self):
        before = self.db.execute(
            "SELECT COUNT(*) FROM demo_users"
        ).fetchone()[0]
        with self.assertRaisesRegex(GoogleSignInError, "not linked"):
            existing_account_for_identity(
                self.db,
                {
                    "email": "unknown@example.test",
                    "email_verified": True,
                    "sub": "google-user-2",
                },
            )
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM demo_users").fetchone()[0],
            before,
        )

    def test_verified_matching_email_uses_existing_account_and_role(self):
        existing = existing_account_for_identity(
            self.db,
            {
                "email": "DIRECTOR.DEMO@SCHOOLCOMMAND.LOCAL",
                "email_verified": True,
                "sub": "google-user-3",
            },
        )
        self.assertEqual(existing["user_id"], "demo-user-director")
        self.assertEqual(existing["role"], "Director")
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM demo_users").fetchone()[0],
            len(self.credentials),
        )

    def test_verified_registered_email_resolves_to_existing_account(self):
        self.db.execute(
            "UPDATE demo_users SET registered_email=?,"
            "registered_email_verified_at=? WHERE user_id='demo-user-director'",
            (
                "director.contact@example.test",
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.db.commit()
        existing = existing_account_for_identity(
            self.db,
            {
                "email": "director.contact@example.test",
                "email_verified": True,
                "sub": "google-user-4",
            },
        )
        self.assertEqual(existing["user_id"], "demo-user-director")
        self.assertEqual(existing["role"], "Director")


if __name__ == "__main__":
    unittest.main()
