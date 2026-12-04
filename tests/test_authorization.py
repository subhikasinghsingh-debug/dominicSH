import csv
import io
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import unittest
from http.cookiejar import CookieJar
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import (
    HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener,
)

import app
from app import NAV_ITEMS, SchoolHandler
from demo_data import connect, seed_demo


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class AuthorizationTests(unittest.TestCase):
    def test_server_host_defaults_for_codespaces_and_local_development(self):
        for codespaces, expected_host in (
            ("true", "0.0.0.0"),
            ("false", "127.0.0.1"),
        ):
            with self.subTest(codespaces=codespaces):
                with (
                    patch.dict(os.environ, {"CODESPACES": codespaces}),
                    patch("app.startup"),
                    patch("app.ThreadingHTTPServer") as server_class,
                    patch.object(SchoolHandler, "database", self.database),
                    patch("sys.argv", ["app.py"]),
                ):
                    server = server_class.return_value
                    server.server_address = (expected_host, 8000)
                    server.serve_forever.side_effect = KeyboardInterrupt

                    app.main()

                server_class.assert_called_once_with(
                    (expected_host, 8000), SchoolHandler
                )

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.database = Path(cls.temp_dir.name) / "school.sqlite3"
        db = connect(cls.database)
        credentials = seed_demo(db)
        db.close()
        cls.credentials = {item["role"]: item for item in credentials}
        SchoolHandler.database = cls.database
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SchoolHandler)
        cls.server.daemon_threads = True
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.clients = {}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=5)
        cls.temp_dir.cleanup()

    def client(self, role):
        if role not in self.clients:
            credential = self.credentials[role]
            opener = build_opener(
                ProxyHandler({}), HTTPCookieProcessor(CookieJar())
            )
            login_page = opener.open(
                self.base_url + "/login", timeout=10,
            ).read().decode()
            login_csrf = re.search(
                r'name="login_csrf" value="([^"]+)"', login_page,
            ).group(1)
            login = urlencode({
                "email": credential["email"],
                "password": credential["password"],
                "login_csrf": login_csrf,
            }).encode()
            opener.open(Request(self.base_url + "/login", data=login), timeout=10)
            response = opener.open(self.base_url + "/", timeout=10)
            page = response.read().decode()
            csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
            self.clients[role] = (opener, csrf)
        return self.clients[role]

    def request(self, role, path, values=None):
        opener, csrf = self.client(role)
        data = None
        headers = {}
        if values is not None:
            values = {**values, "csrf": csrf}
            data = urlencode(values).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            response = opener.open(
                Request(self.base_url + path, data=data, headers=headers), timeout=15
            )
            return response.status, response.read().decode()
        except HTTPError as error:
            return error.code, error.read().decode()

    def begin_google_oauth(self):
        opener = build_opener(
            ProxyHandler({}), HTTPCookieProcessor(CookieJar()), NoRedirect()
        )
        with patch(
            "app.google_authorization_url",
            return_value="https://accounts.google.test/",
        ):
            with self.assertRaises(HTTPError) as start:
                opener.open(self.base_url + "/auth/google", timeout=10)
        self.assertEqual(start.exception.code, 303)
        callback_state = re.search(
            r"school_google_state=([^;]+)",
            "\n".join(start.exception.headers.get_all("Set-Cookie", [])),
        ).group(1)
        return opener, callback_state

    def google_callback(self, opener, state, values):
        callback_url = (
            self.base_url + "/auth/google/callback?" +
            urlencode({"state": state, **values})
        )
        with self.assertRaises(HTTPError) as callback:
            opener.open(callback_url, timeout=10)
        self.assertEqual(callback.exception.code, 303)
        return callback.exception

    def test_health_endpoint_reports_database_connection_without_login(self):
        response = build_opener(ProxyHandler({})).open(
            self.base_url + "/health", timeout=10,
        )
        self.assertEqual(response.status, 200)
        payload = json.loads(response.read())
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["database"], "connected")

    def db_value(self, query, parameters=()):
        db = connect(self.database)
        try:
            row = db.execute(query, parameters).fetchone()
            return row[0] if row else None
        finally:
            db.close()

    def test_login_page_has_school_branding_accessible_fields_and_generic_error(self):
        anonymous = build_opener(
            ProxyHandler({}), HTTPCookieProcessor(CookieJar())
        )
        page = anonymous.open(self.base_url + "/login", timeout=10).read().decode()
        login_csrf = re.search(
            r'name="login_csrf" value="([^"]+)"', page,
        ).group(1)
        self.assertIn('<main class="login-page"', page)
        self.assertIn(
            'background-image:url("/static/images/school-logo.jpg")', page
        )
        self.assertIn('inset:0;pointer-events:none;background-image:url("/static/images/school-logo.jpg")', page)
        self.assertIn("background-position:center 56%", page)
        self.assertIn("background-size:min(100vw,700px) auto", page)
        self.assertIn(
            "background-size:min(100vw,700px) auto;opacity:.2;filter:saturate(.72)",
            page,
        )
        self.assertIn(
            '<h1 id="login-school-name">St Dominic Savio\'s High School</h1>', page
        )
        self.assertIn('<p class="login-motto"><span>Thorough</span></p>', page)
        self.assertIn("<h2 id=\"login-heading\">Welcome Back</h2>", page)
        self.assertIn("Sign in to access your dashboard", page)
        self.assertIn("--glass-blur:blur(28px) saturate(180%)", page)
        self.assertIn(
            ".login-card{padding:clamp(24px,5vw,36px);background:rgba(255,255,255,.4);border:1px solid rgba(255,255,255,.78)",
            page,
        )
        self.assertIn(
            ".login-input-wrap input:focus{border-color:rgba(48,104,69,.65)",
            page,
        )
        self.assertIn(
            'id="email" name="email" type="email" required autocomplete="username"',
            page,
        )
        self.assertIn(
            'id="password" name="password" type="password" required autocomplete="current-password"',
            page,
        )
        self.assertIn('id="password-toggle" type="button" aria-label="Show password"', page)
        self.assertIn('id="login-spinner" aria-hidden="true" hidden', page)
        self.assertIn('identifier.type = identifierValue.includes("@") ? "email" : "text";', page)
        self.assertIn("Use your email address or configured username.", page)
        self.assertIn("Secure School Access", page)
        self.assertIn('href="/forgot-password">Forgot Password?</a>', page)
        self.assertIn('href="/auth/google" aria-label="Continue with Google"', page)
        self.assertIn("Continue with Google", page)
        self.assertNotIn("School Management Portal", page)

        invalid_login = urlencode({
            "email": "not-an-account@example.test",
            "password": "invalid-password",
            "login_csrf": login_csrf,
        }).encode()
        with self.assertRaises(HTTPError) as response:
            anonymous.open(
                Request(self.base_url + "/login", data=invalid_login), timeout=10
            )
        self.assertEqual(response.exception.code, 401)
        error_page = response.exception.read().decode()
        self.assertIn("The email address or password was not accepted.", error_page)
        self.assertIn("Welcome Back", error_page)
        self.assertNotIn("Sign in failed", error_page)

    def test_successful_login_redirects_to_existing_dashboard_route(self):
        credential = self.credentials["Director"]
        opener = build_opener(
            ProxyHandler({}), HTTPCookieProcessor(CookieJar())
        )
        login_page = opener.open(
            self.base_url + "/login", timeout=10,
        ).read().decode()
        login_csrf = re.search(
            r'name="login_csrf" value="([^"]+)"', login_page,
        ).group(1)
        login = urlencode({
            "email": credential["email"],
            "password": credential["password"],
            "login_csrf": login_csrf,
        }).encode()
        response = opener.open(
            Request(self.base_url + "/login", data=login), timeout=10
        )

        self.assertEqual(response.status, 200)
        self.assertEqual(response.geturl(), self.base_url + "/")
        self.assertIn("<h1>School overview</h1>", response.read().decode())

    def test_password_reset_request_is_generic_for_known_and_unknown_emails(self):
        reset_key = "password-reset-test-secret-key-at-least-32-bytes"
        responses = []
        with (
            patch.dict(
                os.environ,
                {"SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY": reset_key},
                clear=True,
            ),
            patch(
                "password_reset.send_password_reset_email",
                side_effect=lambda email, otp: None,
            ) as send_email,
        ):
            for email in (
                self.credentials["Director"]["email"],
                "not-an-account@example.test",
            ):
                opener = build_opener(
                    ProxyHandler({}), HTTPCookieProcessor(CookieJar())
                )
                page = opener.open(self.base_url + "/forgot-password", timeout=10).read().decode()
                csrf = re.search(
                    r'name="recovery_csrf" value="([^"]+)"', page
                ).group(1)
                response = opener.open(
                    Request(
                        self.base_url + "/forgot-password",
                        data=urlencode({
                            "email": email,
                            "recovery_csrf": csrf,
                        }).encode(),
                    ),
                    timeout=10,
                )
                self.assertEqual(response.status, 200)
                responses.append(response.read().decode())

        message = "If this address is associated with an account, a code has been sent."
        self.assertIn(message, responses[0])
        self.assertIn(message, responses[1])
        self.assertEqual(send_email.call_count, 1)

    def test_google_callback_creates_session_for_matching_existing_account(self):
        opener, callback_state = self.begin_google_oauth()
        with (
            patch("app.exchange_authorization_code", return_value="verified-id-token"),
            patch(
                "app.verify_google_id_token",
                return_value={
                    "email": self.credentials["Director"]["email"],
                    "email_verified": True,
                    "sub": "google-user-for-director",
                },
            ),
        ):
            callback = self.google_callback(
                opener, callback_state, {"code": "authorization-code"}
            )
            self.assertIn("HttpOnly", "\n".join(
                callback.headers.get_all("Set-Cookie", [])
            ))
            dashboard = opener.open(self.base_url + "/", timeout=10).read().decode()
            self.assertIn("<h1>School overview</h1>", dashboard)
            self.assertIn("Director", dashboard)

    def test_google_callback_handles_unexpected_oauth_setup_failure_safely(self):
        opener, callback_state = self.begin_google_oauth()
        raw_error = (
            "OAuth setup failed CLIENT_SECRET ACCESS_TOKEN_SECRET "
            "ID_TOKEN_SECRET AUTH_CODE_SECRET STATE_SECRET"
        )
        with (
            patch("google_signin._flow", side_effect=RuntimeError(raw_error)),
            patch.object(SchoolHandler, "log_error", autospec=True) as diagnostic,
            patch.object(SchoolHandler, "log_message", autospec=True) as access_log,
            self.assertLogs("google_signin", level="ERROR") as oauth_diagnostic,
        ):
            callback = self.google_callback(
                opener,
                callback_state,
                {"code": "AUTH_CODE_SECRET"},
            )

        self.assertEqual(callback.headers["Location"], "/login?google_error=1")
        login_page = opener.open(
            self.base_url + "/login?google_error=1", timeout=10,
        ).read().decode()
        self.assertIn(
            "Google sign-in could not be completed. Try again or use your password.",
            login_page,
        )
        logged = (
            repr(diagnostic.call_args_list)
            + repr(access_log.call_args_list)
            + "\n".join(oauth_diagnostic.output)
        )
        self.assertIn("token_exchange_setup", logged)
        self.assertIn("exception_type=RuntimeError", logged)
        for secret in (
            "CLIENT_SECRET",
            "ACCESS_TOKEN_SECRET",
            "ID_TOKEN_SECRET",
            "AUTH_CODE_SECRET",
            "STATE_SECRET",
            "OAuth setup failed",
            callback_state,
        ):
            self.assertNotIn(secret, logged)

    def test_google_callback_logs_safe_state_and_provider_failure_reasons(self):
        opener, callback_state = self.begin_google_oauth()
        cookie_less_client = build_opener(ProxyHandler({}), NoRedirect())
        with (
            patch.object(SchoolHandler, "log_error", autospec=True) as diagnostic,
            patch.object(SchoolHandler, "log_message", autospec=True) as access_log,
        ):
            self.google_callback(
                cookie_less_client,
                callback_state,
                {"code": "AUTH_CODE_SECRET"},
            )
            diagnostic_calls = [
                (call.args[1], call.args[2:])
                for call in diagnostic.call_args_list
            ]
            self.assertIn(
                (
                    "Google OAuth callback rejected "
                    "(stage=state_validation, reason=%s)",
                    ("missing_state_cookie",),
                ),
                diagnostic_calls,
            )
            logged = repr(diagnostic.call_args_list) + repr(access_log.call_args_list)
            self.assertNotIn("AUTH_CODE_SECRET", logged)
            self.assertNotIn(callback_state, logged)

            self.google_callback(
                opener,
                callback_state,
                {
                    "error": "access_denied",
                    "error_description": "PROVIDER_DETAILS_SECRET",
                },
            )
            self.assertIn(
                (
                    "Google OAuth callback rejected "
                    "(stage=provider_response, reason=%s)",
                    ("access_denied",),
                ),
                [
                    (call.args[1], call.args[2:])
                    for call in diagnostic.call_args_list
                ],
            )
            logged = repr(diagnostic.call_args_list) + repr(access_log.call_args_list)
            self.assertNotIn("PROVIDER_DETAILS_SECRET", logged)
            self.assertNotIn(callback_state, logged)

    def test_google_callback_logs_safe_account_match_failure(self):
        opener, callback_state = self.begin_google_oauth()
        with (
            patch("app.exchange_authorization_code", return_value="ID_TOKEN_SECRET"),
            patch(
                "app.verify_google_id_token",
                return_value={
                    "email": "EMAIL_SECRET@example.test",
                    "email_verified": True,
                    "sub": "google-user-unknown",
                },
            ),
            patch(
                "app.existing_account_for_identity",
                side_effect=app.GoogleSignInError(
                    "This verified Google email is not linked to an existing "
                    "SCHOOL COMMAND account."
                ),
            ),
            patch.object(SchoolHandler, "log_error", autospec=True) as diagnostic,
        ):
            self.google_callback(
                opener,
                callback_state,
                {"code": "AUTH_CODE_SECRET"},
            )

        diagnostic_calls = [
            (call.args[1], call.args[2:])
            for call in diagnostic.call_args_list
        ]
        logged = repr(diagnostic.call_args_list)
        self.assertIn(
            (
                "Google OAuth callback rejected "
                "(stage=account_match, reason=%s)",
                ("no_matching_existing_account",),
            ),
            diagnostic_calls,
        )
        for secret in (
            "ID_TOKEN_SECRET",
            "EMAIL_SECRET",
            "AUTH_CODE_SECRET",
            callback_state,
        ):
            self.assertNotIn(secret, logged)

    def test_google_callback_logs_database_error_type_without_message(self):
        callback_client, callback_state = self.begin_google_oauth()
        with (
            patch(
                "app.consume_oauth_state",
                side_effect=sqlite3.OperationalError("DATABASE_PATH_SECRET"),
            ),
            patch.object(SchoolHandler, "log_error", autospec=True) as diagnostic,
        ):
            self.google_callback(
                callback_client,
                callback_state,
                {"code": "AUTH_CODE_SECRET"},
            )

        database_failure = next(
            call.args
            for call in diagnostic.call_args_list
            if call.args[1].startswith(
                "Google OAuth callback database failure"
            )
        )
        logged = repr(diagnostic.call_args_list)
        self.assertEqual(
            database_failure[1],
            "Google OAuth callback database failure "
            "(stage=state_validation, exception_type=%s, "
            "sqlite_errorcode=%s, sqlite_errorname=%s)",
        )
        self.assertEqual(database_failure[2], "OperationalError")
        self.assertNotIn("DATABASE_PATH_SECRET", logged)
        self.assertNotIn("AUTH_CODE_SECRET", logged)
        self.assertNotIn(callback_state, logged)

    def test_login_requires_csrf_token_and_throttles_repeated_failures(self):
        anonymous = build_opener(
            ProxyHandler({}), HTTPCookieProcessor(CookieJar()),
        )
        login_page = anonymous.open(
            self.base_url + "/login", timeout=10,
        ).read().decode()
        missing_token = urlencode({
            "email": "csrf-check@example.test",
            "password": "not-a-valid-password",
        }).encode()
        with self.assertRaises(HTTPError) as rejected:
            anonymous.open(
                Request(self.base_url + "/login", data=missing_token), timeout=10,
            )
        self.assertEqual(rejected.exception.code, 403)

        throttle_client = build_opener(
            ProxyHandler({}), HTTPCookieProcessor(CookieJar()),
        )
        throttle_user = "throttle-" + secrets.token_hex(6) + "@example.test"
        throttle_page = throttle_client.open(
            self.base_url + "/login", timeout=10,
        ).read().decode()
        token = re.search(
            r'name="login_csrf" value="([^"]+)"', throttle_page,
        ).group(1)
        for _ in range(app.LOGIN_ATTEMPT_LIMIT):
            payload = urlencode({
                "email": throttle_user,
                "password": "invalid",
                "login_csrf": token,
            }).encode()
            with self.assertRaises(HTTPError) as failure:
                throttle_client.open(
                    Request(self.base_url + "/login", data=payload), timeout=10,
                )
            self.assertEqual(failure.exception.code, 401)
            throttle_page = failure.exception.read().decode()
            token = re.search(
                r'name="login_csrf" value="([^"]+)"', throttle_page,
            ).group(1)

        payload = urlencode({
            "email": throttle_user,
            "password": "invalid",
            "login_csrf": token,
        }).encode()
        with self.assertRaises(HTTPError) as limited:
            throttle_client.open(
                Request(self.base_url + "/login", data=payload), timeout=10,
            )
        self.assertEqual(limited.exception.code, 429)
        self.assertGreater(int(limited.exception.headers["Retry-After"]), 0)

    def test_authenticated_root_url_defaults_to_dashboard(self):
        status, page = self.request("Director", "/")

        self.assertEqual(status, 200)
        self.assertIn("<h1>School overview</h1>", page)

    def test_unauthenticated_dashboard_access_redirects_to_login(self):
        for path in ("/", "/?page=dashboard"):
            with self.subTest(path=path):
                anonymous = build_opener(ProxyHandler({}))
                response = anonymous.open(self.base_url + path, timeout=10)

                self.assertEqual(response.status, 200)
                self.assertEqual(response.geturl(), self.base_url + "/login")
                page = response.read().decode()
                self.assertIn("Sign in to access your dashboard", page)
                self.assertNotIn("<h1>School overview</h1>", page)

    def test_shared_glass_system_is_used_across_application_modules(self):
        for path, module in (
            ("/", "dashboard"),
            ("/?page=students", "students"),
            ("/?page=fees", "fees"),
            ("/?page=issues", "issues"),
        ):
            with self.subTest(module=module):
                status, page = self.request("Director", path)
                self.assertEqual(status, 200)
                self.assertIn(".top{position:relative;margin:16px", page)
                self.assertIn(
                    ".card,.panel{position:relative;overflow:hidden;background:rgba(255,255,255,.39)",
                    page,
                )
                self.assertIn(
                    ".table-wrap{max-width:100%;overflow:auto;background:rgba(255,255,255,.27)",
                    page,
                )
                self.assertIn(
                    "dialog::backdrop{background:rgba(31,47,37,.32)",
                    page,
                )
                self.assertIn(
                    "nav{flex-direction:row;overflow-x:auto;overscroll-behavior-x:contain",
                    page,
                )
                self.assertIn(
                    "input[type=text],input[type=email],input[type=password],input[type=number],input[type=date],select,textarea{width:100%;max-width:100%",
                    page,
                )
                self.assertIn(
                    "button,.button{background:linear-gradient(135deg,#467c5e,#245541)",
                    page,
                )
                self.assertIn(
                    ".grid{grid-template-columns:minmax(0,1fr);gap:12px}", page
                )

    def test_static_school_logo_is_served_as_image_bytes(self):
        response = build_opener().open(
            self.base_url + "/static/images/school-logo.jpg", timeout=10
        )

        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers.get_content_type(), "image/jpeg")
        self.assertEqual(
            response.read(),
            (app.ROOT / "static" / "images" / "school-logo.jpg").read_bytes(),
        )

    def test_static_files_cannot_escape_the_static_directory(self):
        with self.assertRaises(HTTPError) as response:
            build_opener().open(
                self.base_url + "/static/images/%2e%2e/%2e%2e/app.py",
                timeout=10,
            )

        self.assertEqual(response.exception.code, 404)

    def test_only_administrators_can_manage_hashed_account_credentials(self):
        status, page = self.request("Director", "/credentials")
        self.assertEqual(status, 200)
        for role in (
            "Director", "Principal", "Class Teacher", "Subject Teacher",
            "Parent", "Technical Team",
        ):
            self.assertIn(role, page)

        status, _ = self.request("Parent", "/credentials")
        self.assertEqual(status, 403)
        original = self.credentials["Director"]
        new_username = "director.custom"
        new_password = "custom-password-123"
        values = {
            f"username_{user_id}": self.db_value(
                "SELECT email FROM demo_users WHERE user_id=?", (user_id,)
            )
            for user_id in app.DEMO_ACCOUNT_IDS
        }
        status, _ = self.request("Parent", "/credentials/update", values)
        self.assertEqual(status, 403)

        values["username_demo-user-subject"] = values["username_demo-user-director"].upper()
        status, _ = self.request("Director", "/credentials/update", values)
        self.assertEqual(status, 400)
        values["username_demo-user-subject"] = self.db_value(
            "SELECT email FROM demo_users WHERE user_id='demo-user-subject'"
        )

        values["username_demo-user-director"] = new_username
        values["password_demo-user-director"] = "short"
        status, _ = self.request("Director", "/credentials/update", values)
        self.assertEqual(status, 400)
        self.assertEqual(
            self.db_value("SELECT email FROM demo_users WHERE user_id='demo-user-director'"),
            original["email"],
        )

        values["password_demo-user-director"] = new_password
        status, _ = self.request("Director", "/credentials/update", values)
        self.assertEqual(status, 200)
        db = connect(self.database)
        try:
            updated = db.execute(
                "SELECT * FROM demo_users WHERE user_id='demo-user-director'"
            ).fetchone()
            self.assertEqual(updated["email"], new_username)
            self.assertNotEqual(updated["password_hash"], new_password)
            self.assertNotIn(
                new_password,
                " ".join(str(value) for value in tuple(updated)),
            )
            self.assertTrue(app.verify_password(new_password, updated))
        finally:
            db.close()

        fresh_client = build_opener(HTTPCookieProcessor(CookieJar()))
        login_page = fresh_client.open(
            self.base_url + "/login", timeout=10,
        ).read().decode()
        login_csrf = re.search(
            r'name="login_csrf" value="([^"]+)"', login_page,
        ).group(1)
        login = urlencode({
            "username": new_username,
            "password": new_password,
            "login_csrf": login_csrf,
        }).encode()
        fresh_client.open(
            Request(self.base_url + "/login", data=login), timeout=10
        )
        self.assertIn("Director", fresh_client.open(self.base_url + "/", timeout=10).read().decode())

        restore_values = {
            **values,
            "username_demo-user-director": original["email"],
            "password_demo-user-director": original["password"],
        }
        status, _ = self.request("Director", "/credentials/update", restore_values)
        self.assertEqual(status, 200)

    def test_director_and_principal_can_open_every_module(self):
        for role in ("Director", "Principal"):
            for page, _ in NAV_ITEMS:
                status, module = self.request(role, f"/?page={page}")
                self.assertEqual(status, 200, f"{role} denied {page}")
                if page != "dashboard":
                    self.assertIn('href="/"', module, f"{role} page lacks dashboard navigation: {page}")
            self.assertEqual(self.request(role, "/?page=examinations")[0], 200)
            self.assertEqual(
                self.request(role, "/?page=student&id=demo-student-0009")[0], 200
            )

    def test_dashboard_cards_and_module_links_open_and_refresh(self):
        status, dashboard = self.request("Director", "/")
        self.assertEqual(status, 200)
        hrefs = re.findall(r'<a class="card card-link[^"]*" href="([^"]+)"', dashboard)
        self.assertGreaterEqual(len(hrefs), 20)
        for href in hrefs:
            target = href.replace("&amp;", "&")
            with self.subTest(target=target):
                self.assertEqual(self.request("Director", target)[0], 200)
                self.assertEqual(self.request("Director", target)[0], 200)
        for page, _ in NAV_ITEMS:
            self.assertIn(f'href="/?page={page}"', dashboard)

    def test_page_navigation_includes_accessible_transition_support(self):
        status, page = self.request("Director", "/")
        self.assertEqual(status, 200)
        self.assertIn('id="page-transition-indicator" role="progressbar"', page)
        self.assertIn("@view-transition{navigation:auto}", page)
        self.assertIn("view-transition-name:app-sidebar", page)
        self.assertIn("prefers-reduced-motion:reduce", page)
        self.assertIn("document.startViewTransition", page)
        self.assertIn('addEventListener("popstate"', page)

    def test_class_teacher_is_limited_to_homeroom_and_nonfinancial_modules(self):
        status, _ = self.request("Class Teacher", "/?page=student&id=demo-student-0001")
        self.assertEqual(status, 200)
        status, _ = self.request("Class Teacher", "/?page=student&id=demo-student-0009")
        self.assertEqual(status, 403)
        for page in ("fees", "payments", "staff", "buses", "reports", "boards", "issues"):
            self.assertEqual(
                self.request("Class Teacher", f"/?page={page}")[0], 403, page
            )
        status, dashboard = self.request("Class Teacher", "/")
        self.assertEqual(status, 200)
        self.assertIn("Assigned students", dashboard)
        self.assertNotIn("Fees collected", dashboard)
        self.assertNotIn('href="/?page=fees"', dashboard)
        self.assertEqual(self.request("Class Teacher", "/?page=classes")[0], 200)
        self.assertEqual(self.request("Class Teacher", "/?page=examinations")[0], 200)

    def test_subject_teacher_is_limited_to_assigned_classes_and_subjects(self):
        self.assertEqual(
            self.request("Subject Teacher", "/?page=student&id=demo-student-0009")[0], 200
        )
        self.assertEqual(
            self.request("Subject Teacher", "/?page=student&id=demo-student-0001")[0], 403
        )
        status, html = self.request("Subject Teacher", "/?page=academics")
        self.assertEqual(status, 200)
        self.assertNotIn(">Mathematics<", html)
        self.assertEqual(self.request("Subject Teacher", "/?page=classes")[0], 200)
        for page in ("attendance", "fees", "payments", "staff", "reports"):
            self.assertEqual(
                self.request("Subject Teacher", f"/?page={page}")[0], 403, page
            )
        db = connect(self.database)
        allowed_exam = db.execute(
            "SELECT e.exam_id,e.marks_obtained,e.grade,e.maximum_marks FROM examinations e "
            "JOIN teacher_assignments ta ON ta.section_id=e.section_id "
            "AND ta.subject=e.subject WHERE ta.employee_id='demo-teacher-002' LIMIT 1"
        ).fetchone()
        denied_exam = db.execute(
            "SELECT e.exam_id,e.marks_obtained FROM examinations e "
            "JOIN teacher_assignments ta ON ta.section_id=e.section_id "
            "WHERE ta.employee_id='demo-teacher-002' AND ta.subject<>e.subject LIMIT 1"
        ).fetchone()
        db.close()
        self.assertIsNotNone(denied_exam)
        updated_mark = allowed_exam["marks_obtained"] + 1
        self.assertEqual(
            self.request(
                "Subject Teacher", "/academics/update",
                {"exam_id": allowed_exam["exam_id"], "marks": str(updated_mark)},
            )[0],
            200,
        )
        status, _ = self.request(
            "Subject Teacher", "/academics/update",
            {"exam_id": denied_exam["exam_id"], "marks": "1"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(
            self.db_value(
                "SELECT marks_obtained FROM examinations WHERE exam_id=?",
                (denied_exam["exam_id"],),
            ),
            denied_exam["marks_obtained"],
        )
        db = connect(self.database)
        db.execute(
            "UPDATE examinations SET marks_obtained=?,grade=? WHERE exam_id=?",
            (allowed_exam["marks_obtained"], allowed_exam["grade"], allowed_exam["exam_id"]),
        )
        db.commit()
        db.close()

    def test_parent_can_only_open_linked_child_and_sees_scoped_data(self):
        status, own_profile = self.request("Parent", "/?page=student&id=demo-student-0001")
        self.assertEqual(status, 200)
        self.assertIn("Aarav Sharma", own_profile)
        self.assertEqual(
            self.request("Parent", "/?page=student&id=demo-student-0002")[0], 403
        )
        status, fees = self.request("Parent", "/?page=fees")
        self.assertEqual(status, 200)
        self.assertIn("Aarav Sharma", fees)
        self.assertNotIn("Aditi Patel", fees)
        status, payments = self.request("Parent", "/?page=payments")
        self.assertEqual(status, 200)
        self.assertIn("Aarav Sharma", payments)
        self.assertNotIn("Aditi Patel", payments)
        status, buses = self.request("Parent", "/?page=buses")
        self.assertEqual(status, 200)
        self.assertIn("BUS-02", buses)
        self.assertIn("Aarav Sharma", buses)
        self.assertNotIn("BUS-01", buses)
        db = connect(self.database)
        other_bus_student = db.execute(
            "SELECT full_name FROM students WHERE bus_id='demo-bus-02' "
            "AND student_id<>'demo-student-0001' LIMIT 1"
        ).fetchone()
        db.close()
        if other_bus_student:
            self.assertNotIn(other_bus_student["full_name"], buses)
        status, classes = self.request("Parent", "/?page=classes")
        self.assertEqual(status, 200)
        self.assertIn("Nursery", classes)
        self.assertNotIn("LKG", classes)
        for page in ("staff", "reports", "boards", "issues"):
            self.assertEqual(self.request("Parent", f"/?page={page}")[0], 403, page)
        status, dashboard = self.request("Parent", "/")
        self.assertEqual(status, 200)
        self.assertNotIn("Fees collected", dashboard)
        self.assertNotIn("Non-teaching staff", dashboard)

    def test_student_profile_edit_payment_and_adjustment_workflows(self):
        db = connect(self.database)
        student = db.execute(
            "SELECT s.*,c.section_id,c.class_name,c.section_name "
            "FROM students s JOIN class_sections c ON c.section_id=s.section_id "
            "WHERE s.student_id='demo-student-0001'"
        ).fetchone()
        fee = db.execute(
            "SELECT f.fee_id,f.student_id,f.pending_amount,f.paid_amount,f.annual_total "
            "FROM fees f WHERE f.pending_amount>0 ORDER BY f.student_id LIMIT 1"
        ).fetchone()
        db.close()

        status, profile = self.request(
            "Director", "/?page=student&id=demo-student-0001"
        )
        self.assertEqual(status, 200)
        self.assertIn("Aarav Sharma", profile)
        self.assertIn("Basic information", profile)
        self.assertIn("Parent / guardian information", profile)
        self.assertIn("Record payment", profile)
        self.assertIn("Adjust fee due", profile)

        status, _ = self.request("Director", "/students/update", {
            "student_id": student["student_id"],
            "full_name": student["full_name"],
            "admission_number": student["admission_number"],
            "section_id": student["section_id"],
            "roll_number": str(student["roll_number"]),
            "date_of_birth": student["date_of_birth"],
            "gender": student["gender"],
            "guardian_name": "Updated Guardian",
            "guardian_phone": student["guardian_phone"],
            "guardian_email": student["guardian_email"],
            "address": "Updated address",
            "father_name": "Updated Father",
            "mother_name": "Updated Mother",
            "emergency_contact": "+91-99999-00001",
            "admission_date": student["admission_date"],
            "bus_id": student["bus_id"] or "",
            "status": "Active",
        })
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT guardian_name FROM students WHERE student_id=?",
                (student["student_id"],),
            ),
            "Updated Guardian",
        )

        payment_amount = min(1, fee["pending_amount"])
        status, _ = self.request("Director", "/students/payments/add", {
            "student_id": fee["student_id"],
            "fee_id": fee["fee_id"],
            "amount": str(payment_amount),
            "payment_date": "2026-11-21",
            "method": "Cash",
            "receipt_number": "PROFILE-TEST-001",
            "remarks": "Profile payment test",
        })
        self.assertEqual(status, 200)
        db = connect(self.database)
        try:
            updated_fee = db.execute(
                "SELECT paid_amount,pending_amount FROM fees WHERE fee_id=?",
                (fee["fee_id"],),
            ).fetchone()
            payment_count = db.execute(
                "SELECT COUNT(*) FROM fee_payments p "
                "JOIN fee_payment_remarks r ON r.payment_id=p.payment_id "
                "WHERE p.receipt_number='PROFILE-TEST-001'"
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(updated_fee["paid_amount"], fee["paid_amount"] + payment_amount)
        self.assertEqual(updated_fee["pending_amount"], fee["pending_amount"] - payment_amount)
        self.assertEqual(payment_count, 1)

        status, _ = self.request("Director", "/students/fees/adjust", {
            "student_id": fee["student_id"],
            "fee_id": fee["fee_id"],
            "amount": "-1",
            "adjustment_date": "2026-11-21",
            "reason": "Approved fee correction",
        })
        self.assertEqual(status, 200)
        db = connect(self.database)
        try:
            adjustment_count = db.execute(
                "SELECT COUNT(*) FROM fee_adjustments WHERE fee_id=?",
                (fee["fee_id"],),
            ).fetchone()[0]
            adjusted_fee = db.execute(
                "SELECT annual_total,pending_amount FROM fees WHERE fee_id=?",
                (fee["fee_id"],),
            ).fetchone()
            preserved_payment = db.execute(
                "SELECT COUNT(*) FROM fee_payments WHERE receipt_number='PROFILE-TEST-001'"
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(adjustment_count, 1)
        self.assertEqual(adjusted_fee["annual_total"], fee["annual_total"] - 1)
        self.assertEqual(preserved_payment, 1)

    def test_technical_team_only_sees_technical_modules(self):
        for page in ("boards", "issues"):
            self.assertEqual(self.request("Technical Team", f"/?page={page}")[0], 200)
        for page in ("students", "staff", "classes", "attendance", "fees", "academics", "examinations", "reports"):
            self.assertEqual(
                self.request("Technical Team", f"/?page={page}")[0], 403, page
            )
        self.assertEqual(
            self.request("Technical Team", "/?page=student&id=demo-student-0001")[0], 403
        )
        status, dashboard = self.request("Technical Team", "/")
        self.assertEqual(status, 200)
        self.assertIn("Pending repairs", dashboard)
        self.assertNotIn("Fees collected", dashboard)
        self.assertNotIn("Assigned students", dashboard)
        self.assertNotIn('href="/?page=students"', dashboard)

    def test_unauthorized_attendance_and_exam_writes_are_rejected(self):
        db = connect(self.database)
        attendance = db.execute(
            "SELECT attendance_date,status FROM attendance WHERE student_id='demo-student-0009' "
            "ORDER BY attendance_date LIMIT 1"
        ).fetchone()
        exam_id = db.execute(
            "SELECT exam_id FROM examinations WHERE student_id='demo-student-0001' LIMIT 1"
        ).fetchone()[0]
        original_mark = db.execute(
            "SELECT marks_obtained FROM examinations WHERE exam_id=?", (exam_id,)
        ).fetchone()[0]
        db.close()
        status, _ = self.request(
            "Class Teacher", "/attendance/update",
            {"student_id": "demo-student-0009", "attendance_date": attendance["attendance_date"],
             "status": "Absent"},
        )
        self.assertEqual(status, 403)
        status, _ = self.request(
            "Subject Teacher", "/academics/update",
            {"exam_id": exam_id, "marks": "1"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(
            self.db_value(
                "SELECT status FROM attendance WHERE student_id='demo-student-0009' "
                "AND attendance_date=?", (attendance["attendance_date"],)
            ),
            attendance["status"],
        )
        self.assertEqual(
            self.db_value("SELECT marks_obtained FROM examinations WHERE exam_id=?", (exam_id,)),
            original_mark,
        )

    def test_authorized_class_teacher_update_is_scoped(self):
        db = connect(self.database)
        record = db.execute(
            "SELECT attendance_date,status FROM attendance WHERE student_id='demo-student-0001' "
            "ORDER BY attendance_date LIMIT 1"
        ).fetchone()
        db.close()
        new_status = "Absent" if record["status"] != "Absent" else "Present"
        status, _ = self.request(
            "Class Teacher", "/attendance/update",
            {"student_id": "demo-student-0001", "attendance_date": record["attendance_date"],
             "status": new_status},
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT status FROM attendance WHERE student_id='demo-student-0001' "
                "AND attendance_date=?", (record["attendance_date"],)
            ),
            new_status,
        )
        db = connect(self.database)
        db.execute(
            "UPDATE attendance SET status=? WHERE student_id='demo-student-0001' "
            "AND attendance_date=?",
            (record["status"], record["attendance_date"]),
        )
        db.commit()
        db.close()

    def test_attendance_register_marks_all_statuses_and_updates_without_duplicates(self):
        db = connect(self.database)
        section = db.execute(
            "SELECT section_id,class_name,section_name FROM class_sections "
            "WHERE class_name='Nursery' ORDER BY section_name LIMIT 1"
        ).fetchone()
        roster = db.execute(
            "SELECT student_id FROM students WHERE section_id=? AND status='Active' "
            "ORDER BY roll_number",
            (section["section_id"],),
        ).fetchall()
        db.close()
        self.assertGreaterEqual(len(roster), 3)

        attendance_date = "2099-01-15"
        values = {
            "section_id": section["section_id"],
            "attendance_date": attendance_date,
        }
        for index, row in enumerate(roster):
            values["status_" + row["student_id"]] = (
                "Present", "Absent", "Late"
            )[index % 3]
        status, response = self.request("Principal", "/attendance/mark", values)
        self.assertEqual(status, 200)
        self.assertIn("Attendance saved successfully", response)

        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM attendance WHERE student_id IN "
                "(SELECT student_id FROM students WHERE section_id=?) "
                "AND attendance_date=?",
                (section["section_id"], attendance_date),
            ),
            len(roster),
        )
        db = connect(self.database)
        status_counts = {
            row[0]: row[1] for row in db.execute(
                "SELECT status,COUNT(*) FROM attendance "
                "WHERE attendance_date=? GROUP BY status",
                (attendance_date,),
            )
        }
        db.close()
        self.assertEqual(
            status_counts,
            {"Present": len(roster[::3]), "Absent": len(roster[1::3]), "Late": len(roster[2::3])},
        )

        values["status_" + roster[0]["student_id"]] = "Late"
        self.assertEqual(self.request("Director", "/attendance/mark", values)[0], 200)
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM attendance WHERE student_id=? AND attendance_date=?",
                (roster[0]["student_id"], attendance_date),
            ),
            1,
        )
        self.assertEqual(
            self.db_value(
                "SELECT status FROM attendance WHERE student_id=? AND attendance_date=?",
                (roster[0]["student_id"], attendance_date),
            ),
            "Late",
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM attendance WHERE attendance_date=? "
                "AND student_id IN (SELECT student_id FROM students WHERE section_id=?)",
                (attendance_date, section["section_id"]),
            ),
            len(roster),
        )
        db = connect(self.database)
        integrity_errors = db.execute("PRAGMA foreign_key_check").fetchall()
        daily = db.execute(
            "SELECT SUM(status IN ('Present','Late')),COUNT(*) FROM attendance "
            "WHERE attendance_date=? AND student_id IN "
            "(SELECT student_id FROM students WHERE section_id=?)",
            (attendance_date, section["section_id"]),
        ).fetchone()
        history_totals = db.execute(
            "SELECT COUNT(*),SUM(status IN ('Present','Late')) "
            "FROM attendance WHERE student_id=?",
            (roster[0]["student_id"],),
        ).fetchone()
        db.close()
        self.assertEqual(integrity_errors, [])

        page_path = (
            "/?page=attendance&attendance_date=" + attendance_date +
            "&class_name=" + section["class_name"] +
            "&section_id=" + section["section_id"]
        )
        page_status, page = self.request("Director", page_path)
        self.assertEqual(page_status, 200)
        self.assertIn("Total students", page)
        self.assertIn("Mark all present", page)
        self.assertIn("Date-wise attendance overview", page)
        self.assertIn("Absent students", page)
        self.assertIn(f"{daily[0] * 100 / daily[1]:.1f}%", page)

        absent_status, absent_page = self.request(
            "Director",
            "/?page=attendance&absent_date=" + attendance_date +
            "&absent_class=" + section["class_name"] +
            "&absent_section_id=" + section["section_id"],
        )
        self.assertEqual(absent_status, 200)
        self.assertIn("Admission no.", absent_page)
        self.assertIn("Absent", absent_page)

        history_status, history_page = self.request(
            "Director",
            "/?page=attendance&history_student_id=" + roster[0]["student_id"] +
            "&history_from=" + attendance_date + "&history_to=" + attendance_date,
        )
        self.assertEqual(history_status, 200)
        self.assertIn("Overall attendance", history_page)
        self.assertIn(attendance_date, history_page)
        self.assertIn(
            f"{history_totals[1] * 100 / history_totals[0]:.1f}%",
            history_page,
        )

    def test_attendance_requires_valid_date_and_an_authorized_class_section(self):
        db = connect(self.database)
        section = db.execute(
            "SELECT section_id FROM class_sections "
            "WHERE homeroom_teacher_id <> (SELECT employee_id FROM demo_users "
            "WHERE role='Class Teacher') LIMIT 1"
        ).fetchone()
        student = db.execute(
            "SELECT student_id FROM students WHERE section_id=? AND status='Active' LIMIT 1",
            (section["section_id"],),
        ).fetchone()
        db.close()
        values = {
            "section_id": section["section_id"],
            "attendance_date": "2099-01-16",
            "status_" + student["student_id"]: "Present",
        }
        self.assertEqual(
            self.request("Class Teacher", "/attendance/mark", values)[0], 403
        )
        self.assertEqual(
            self.request("Subject Teacher", "/attendance/mark", values)[0], 403
        )
        self.assertEqual(
            self.request("Parent", "/attendance/mark", values)[0], 403
        )
        db = connect(self.database)
        assigned_section = db.execute(
            "SELECT section_id FROM class_sections WHERE homeroom_teacher_id=? LIMIT 1",
            (
                db.execute(
                    "SELECT employee_id FROM demo_users WHERE role='Class Teacher'"
                ).fetchone()[0],
            ),
        ).fetchone()
        assigned_roster = db.execute(
            "SELECT student_id FROM students WHERE section_id=? AND status='Active'",
            (assigned_section["section_id"],),
        ).fetchall()
        db.close()
        teacher_values = {
            "section_id": assigned_section["section_id"],
            "attendance_date": "2099-01-17",
            **{
                "status_" + row["student_id"]: "Present"
                for row in assigned_roster
            },
        }
        self.assertEqual(
            self.request("Class Teacher", "/attendance/mark", teacher_values)[0],
            200,
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM attendance WHERE attendance_date='2099-01-17' "
                "AND student_id IN (SELECT student_id FROM students WHERE section_id=?)",
                (assigned_section["section_id"],),
            ),
            len(assigned_roster),
        )
        self.assertEqual(
            self.request(
                "Director", "/attendance/mark",
                {**values, "attendance_date": "2099-02-30"},
            )[0],
            400,
        )
        self.assertEqual(
            self.request(
                "Director", "/attendance/mark",
                {**values, "attendance_date": "20990116"},
            )[0],
            400,
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM attendance WHERE attendance_date='2099-01-16'"
            ),
            0,
        )

    def test_attendance_page_scopes_history_and_handles_empty_sections(self):
        db = connect(self.database)
        db.execute(
            "INSERT INTO class_sections "
            "(section_id,class_name,section_name,academic_session,homeroom_teacher_id) "
            "VALUES (?,?,?,?,?)",
            ("empty-attendance-section", "Empty Class", "A", "2026-27", "demo-teacher-001"),
        )
        db.commit()
        unrelated_student = db.execute(
            "SELECT student_id FROM students WHERE student_id<>'demo-student-0001' LIMIT 1"
        ).fetchone()[0]
        db.close()
        try:
            empty_status, empty_page = self.request(
                "Director",
                "/?page=attendance&section_id=empty-attendance-section",
            )
            self.assertEqual(empty_status, 200)
            self.assertIn("No active students in this section", empty_page)

            parent_status, parent_page = self.request(
                "Parent",
                "/?page=attendance&history_student_id=" + unrelated_student,
            )
            self.assertEqual(parent_status, 200)
            self.assertIn("not available to your account", parent_page)
            self.assertNotIn(
                "Student attendance history</h2><div class=\"profile-summary\">",
                parent_page,
            )

            invalid_history_status, invalid_history = self.request(
                "Director",
                "/?page=attendance&history_student_id=demo-student-0001"
                "&history_from=2099-02-30",
            )
            self.assertEqual(invalid_history_status, 200)
            self.assertIn("Enter valid start and end dates", invalid_history)
        finally:
            db = connect(self.database)
            db.execute(
                "DELETE FROM class_sections WHERE section_id='empty-attendance-section'"
            )
            db.commit()
            db.close()

    def test_student_crud_duplicate_prevention_and_persistence(self):
        status, add_page = self.request("Director", "/?page=students&action=add")
        self.assertEqual(status, 200)
        self.assertIn("Add student", add_page)

        values = {
            "admission_number": "SC-PHASE1-001",
            "full_name": "Phase One Student",
            "section_id": "demo-section-04-A",
            "roll_number": "77",
            "date_of_birth": "2017-05-10",
            "gender": "Female",
            "guardian_name": "Test Guardian",
            "guardian_phone": "+91-90000-11111",
            "guardian_email": "guardian.phase1@example.test",
            "address": "Phase One Test Address",
            "bus_id": "demo-bus-02",
        }
        invalid_values = {**values, "guardian_email": "not-an-email"}
        self.assertEqual(
            self.request("Director", "/students/add", invalid_values)[0], 400
        )
        self.assertEqual(
            self.request(
                "Director", "/students/add",
                {**values, "date_of_birth": "2999-01-01"},
            )[0],
            400,
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM students WHERE admission_number='SC-PHASE1-001'"
            ),
            0,
        )
        status, _ = self.request("Director", "/students/add", values)
        self.assertEqual(status, 200)
        db = connect(self.database)
        try:
            student = db.execute(
                "SELECT * FROM students WHERE admission_number=?",
                ("SC-PHASE1-001",),
            ).fetchone()
            self.assertIsNotNone(student)
            student_id = student["student_id"]
            self.assertEqual(student["is_demo"], 0)
            status, attendance_page = self.request("Director", "/?page=attendance")
            self.assertEqual(status, 200)
            self.assertIn(f'value="{student_id}"', attendance_page)
            db.execute(
                "INSERT INTO attendance VALUES (?,?,?,?,0)",
                ("phase1-attendance-1", student_id, "2026-11-19", "Present"),
            )
            db.commit()
        finally:
            db.close()

        edit_values = {**values, "student_id": student_id, "full_name": "Phase One Edited"}
        status, _ = self.request("Director", "/students/update", edit_values)
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT full_name FROM students WHERE student_id=?",
                (student_id,),
            ),
            "Phase One Edited",
        )
        status, filtered_students = self.request(
            "Director",
            "/?page=students&q=Phase+One&class_name=Class+I&status=Active",
        )
        self.assertEqual(status, 200)
        self.assertIn("Phase One Edited", filtered_students)
        self.assertIn(
            "Phase One Edited",
            self.request("Director", "/?page=students&q=Phase+One")[1],
        )
        status, by_admission_number = self.request(
            "Director", "/?page=students&q=SC-PHASE1-001"
        )
        self.assertEqual(status, 200)
        self.assertIn("Phase One Edited", by_admission_number)
        status, by_class_and_section = self.request(
            "Director",
            "/?page=students&class_name=Class+I&section_name=A&status=Active",
        )
        self.assertEqual(status, 200)
        self.assertIn("Phase One Edited", by_class_and_section)
        status, demo_student = self.request("Director", "/?page=students&q=Aarav")
        self.assertEqual(status, 200)
        self.assertIn('class="badge demo">DEMO</span>', demo_student)

        inactive_values = {
            **values,
            "admission_number": "SC-PHASE1-INACTIVE",
            "full_name": "Inactive Phase One Student",
            "roll_number": "78",
            "status": "Inactive",
        }
        status, _ = self.request("Director", "/students/add", inactive_values)
        self.assertEqual(status, 200)
        inactive_student_id = self.db_value(
            "SELECT student_id FROM students WHERE admission_number=?",
            ("SC-PHASE1-INACTIVE",),
        )
        self.assertEqual(
            self.db_value(
                "SELECT status FROM students WHERE student_id=?",
                (inactive_student_id,),
            ),
            "Inactive",
        )
        status, attendance_page = self.request("Director", "/?page=attendance")
        self.assertEqual(status, 200)
        self.assertNotIn(f'value="{inactive_student_id}"', attendance_page)

        duplicate_values = {
            **values,
            "admission_number": "sc-phase1-001",
            "full_name": "Duplicate Student",
            "roll_number": "78",
        }
        status, _ = self.request("Director", "/students/add", duplicate_values)
        self.assertEqual(status, 400)

        status, profile = self.request(
            "Director", "/?page=student&id=" + student_id
        )
        self.assertEqual(status, 200)
        self.assertIn("Phase One Edited", profile)
        self.assertIn("Attendance history", profile)
        self.assertIn("Academic information", profile)
        self.assertIn("Fee information", profile)

        app.ensure_database(self.database)
        self.assertEqual(
            self.db_value(
                "SELECT full_name FROM students WHERE student_id=?",
                (student_id,),
            ),
            "Phase One Edited",
        )
        self.assertEqual(
            self.request("Parent", f"/?page=student&id={student_id}")[0], 403
        )
        status, parent_students = self.request(
            "Parent", "/?page=students&q=Phase+One"
        )
        self.assertEqual(status, 200)
        self.assertNotIn("Phase One Edited", parent_students)

        status, _ = self.request(
            "Director", "/students/deactivate",
            {"student_id": student_id, "confirm": "DEACTIVATE"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value("SELECT status FROM students WHERE student_id=?", (student_id,),
                          ),
            "Inactive",
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM attendance WHERE attendance_id='phase1-attendance-1'"
            ),
            1,
        )

        status, _ = self.request(
            "Parent", "/students/add",
            values,
        )
        self.assertEqual(status, 403)
        status, _ = self.request(
            "Parent", "/students/update",
            edit_values,
        )
        self.assertEqual(status, 403)

    def test_student_profile_attendance_is_limited_to_authorized_roles(self):
        db = connect(self.database)
        try:
            subject_attendance = db.execute(
                "SELECT attendance_date FROM attendance "
                "WHERE student_id='demo-student-0009' "
                "ORDER BY attendance_date DESC"
            ).fetchall()
            parent_attendance = db.execute(
                "SELECT attendance_date FROM attendance "
                "WHERE student_id='demo-student-0001' "
                "ORDER BY attendance_date DESC LIMIT 1"
            ).fetchone()
        finally:
            db.close()

        self.assertGreater(len(subject_attendance), 0)
        self.assertIsNotNone(parent_attendance)
        parent_date = parent_attendance["attendance_date"]

        status, subject_profile = self.request(
            "Subject Teacher", "/?page=student&id=demo-student-0009"
        )
        self.assertEqual(status, 200)
        self.assertIn("Academic information", subject_profile)
        for restricted_content in (
            "Attendance summary:",
            "Attendance history",
            "Attendance rate",
            "days recorded",
        ):
            self.assertNotIn(restricted_content, subject_profile)
        for record in subject_attendance:
            self.assertNotIn(record["attendance_date"], subject_profile)

        status, denied_profile = self.request(
            "Subject Teacher", "/?page=student&id=demo-student-0001"
        )
        self.assertEqual(status, 403)
        self.assertNotIn(parent_date, denied_profile)

        for role in ("Class Teacher", "Parent", "Director", "Principal"):
            with self.subTest(role=role):
                status, profile = self.request(
                    role, "/?page=student&id=demo-student-0001"
                )
                self.assertEqual(status, 200)
                self.assertIn("Attendance summary:", profile)
                self.assertIn("Attendance history", profile)
                self.assertIn("Attendance rate", profile)
                self.assertIn(parent_date, profile)

    def test_inactive_students_are_not_available_for_attendance(self):
        db = connect(self.database)
        db.execute(
            "UPDATE students SET status='Inactive' WHERE student_id='demo-student-0001'"
        )
        db.commit()
        db.close()
        try:
            status, attendance_page = self.request("Director", "/?page=attendance")
            self.assertEqual(status, 200)
            self.assertNotIn('value="demo-student-0001"', attendance_page)
            status, _ = self.request(
                "Director",
                "/attendance/update",
                {
                    "student_id": "demo-student-0001",
                    "attendance_date": "2099-01-01",
                    "status": "Present",
                },
            )
            self.assertEqual(status, 403)
        finally:
            db = connect(self.database)
            db.execute(
                "UPDATE students SET status='Active' WHERE student_id='demo-student-0001'"
            )
            db.commit()
            db.close()

    def test_existing_student_profile_edits_fees_transport_and_payment_history(self):
        db = connect(self.database)
        student = db.execute(
            "SELECT * FROM students WHERE student_id='demo-student-0001'"
        ).fetchone()
        fee = db.execute(
            "SELECT * FROM fees WHERE student_id=?",
            (student["student_id"],),
        ).fetchone()
        payments_before = [
            tuple(row) for row in db.execute(
                "SELECT payment_id,fee_id,payment_date,amount,method,receipt_number,is_demo "
                "FROM fee_payments WHERE fee_id=? ORDER BY payment_id",
                (fee["fee_id"],),
            )
        ]
        db.close()

        edit_url = f"/?page=students&action=edit&id={student['student_id']}"
        status, edit_page = self.request("Director", edit_url)
        self.assertEqual(status, 200)
        self.assertIn('value="Aarav Sharma"', edit_page)
        self.assertIn('name="status"', edit_page)

        edit_values = {
            "student_id": student["student_id"],
            "full_name": "Aarav Sharma Updated",
            "admission_number": "SC-EDIT-0001",
            "section_id": "demo-section-02-A",
            "roll_number": "99",
            "date_of_birth": student["date_of_birth"],
            "gender": student["gender"],
            "guardian_name": "Updated Guardian",
            "guardian_phone": student["guardian_phone"],
            "guardian_email": student["guardian_email"],
            "address": "Updated address",
            "status": "Inactive",
            "bus_id": student["bus_id"],
        }
        status, _ = self.request("Director", "/students/update", edit_values)
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT full_name FROM students WHERE student_id=?",
                (student["student_id"],),
            ),
            "Aarav Sharma Updated",
        )
        self.assertEqual(
            self.db_value(
                "SELECT section_id FROM students WHERE student_id=?",
                (student["student_id"],),
            ),
            "demo-section-02-A",
        )
        self.assertEqual(
            self.db_value(
                "SELECT status FROM students WHERE student_id=?",
                (student["student_id"],),
            ),
            "Inactive",
        )
        status, profile = self.request(
            "Director", f"/?page=student&id={student['student_id']}"
        )
        self.assertEqual(status, 200)
        self.assertIn("Aarav Sharma Updated", profile)

        original_student_values = {
            "student_id": student["student_id"],
            "full_name": student["full_name"],
            "admission_number": student["admission_number"],
            "section_id": student["section_id"],
            "roll_number": student["roll_number"],
            "date_of_birth": student["date_of_birth"],
            "gender": student["gender"],
            "guardian_name": student["guardian_name"],
            "guardian_phone": student["guardian_phone"],
            "guardian_email": student["guardian_email"],
            "address": student["address"],
            "status": student["status"],
            "bus_id": student["bus_id"] or "",
        }
        status, _ = self.request(
            "Director", "/students/update",
            {**edit_values, "status": "Suspended"},
        )
        self.assertEqual(status, 400)
        status, _ = self.request(
            "Director", "/students/update", original_student_values
        )
        self.assertEqual(status, 200)

        new_total = fee["annual_total"] + 1000
        fee_values = {
            "student_id": student["student_id"],
            "fee_id": fee["fee_id"],
            "fee_category": "Adjusted tuition",
            "annual_total": str(new_total),
            "due_date": "2099-12-31",
        }
        status, updated_profile = self.request(
            "Director", "/students/fees/update", fee_values
        )
        self.assertEqual(status, 200)
        self.assertIn("Fee information saved", updated_profile)
        self.assertEqual(
            self.db_value("SELECT paid_amount FROM fees WHERE fee_id=?", (fee["fee_id"],)),
            fee["paid_amount"],
        )
        self.assertEqual(
            self.db_value("SELECT pending_amount FROM fees WHERE fee_id=?", (fee["fee_id"],)),
            new_total - fee["paid_amount"],
        )
        self.assertEqual(
            self.db_value("SELECT payment_status FROM fees WHERE fee_id=?", (fee["fee_id"],)),
            "Partially Paid",
        )
        db = connect(self.database)
        try:
            payments_after = [
                tuple(row) for row in db.execute(
                "SELECT payment_id,fee_id,payment_date,amount,method,receipt_number,is_demo "
                "FROM fee_payments WHERE fee_id=? ORDER BY payment_id",
                (fee["fee_id"],),
                )
            ]
        finally:
            db.close()
        self.assertEqual(payments_after, payments_before)
        status, _ = self.request(
            "Director", "/students/fees/update",
            {**fee_values, "annual_total": str(fee["paid_amount"] - 1)},
        )
        self.assertEqual(status, 400)
        status, _ = self.request(
            "Director", "/students/fees/update",
            {
                **fee_values,
                "fee_category": fee["fee_category"],
                "annual_total": str(fee["annual_total"]),
                "due_date": fee["due_date"],
            },
        )
        self.assertEqual(status, 200)

        transport_values = {
            "student_id": student["student_id"],
            "bus_id": "demo-bus-01",
        }
        status, transport_profile = self.request(
            "Director", "/students/transport", transport_values
        )
        self.assertEqual(status, 200)
        self.assertIn("Transport assignment updated", transport_profile)
        self.assertEqual(
            self.db_value(
                "SELECT bus_id FROM students WHERE student_id=?",
                (student["student_id"],),
            ),
            "demo-bus-01",
        )
        self.assertIn(
            "BUS-01",
            self.request("Director", f"/?page=student&id={student['student_id']}")[1],
        )
        self.assertIn(
            "Aarav Sharma",
            self.request("Director", "/?page=buses")[1],
        )
        self.assertEqual(
            self.request(
                "Director", "/students/transport",
                {**transport_values, "bus_id": "not-a-bus"},
            )[0],
            400,
        )
        self.assertEqual(
            self.request(
                "Director", "/students/transport",
                {**transport_values, "bus_id": ""},
            )[0],
            200,
        )
        self.assertIsNone(
            self.db_value(
                "SELECT bus_id FROM students WHERE student_id=?",
                (student["student_id"],),
            )
        )
        self.request(
            "Director", "/students/transport",
            {**transport_values, "bus_id": student["bus_id"]},
        )

        for endpoint, values in (
            ("/students/fees/update", fee_values),
            ("/students/transport", transport_values),
        ):
            self.assertEqual(self.request("Parent", endpoint, values)[0], 403)
            self.assertEqual(self.request("Class Teacher", endpoint, values)[0], 403)

    def test_search_and_combined_filters_use_database_records(self):
        status, students = self.request(
            "Director",
            "/?page=students&q=Aarav&class_name=Nursery&status=Active",
        )
        self.assertEqual(status, 200)
        self.assertIn("Aarav", students)

        status, no_match = self.request(
            "Director",
            "/?page=students&q=NoSuchStudent&class_name=Nursery",
        )
        self.assertEqual(status, 200)
        self.assertIn("No records available", no_match)

        status, attendance = self.request(
            "Director",
            "/?page=attendance&attendance_date=2026-11-18&class_name=Nursery",
        )
        self.assertEqual(status, 200)
        self.assertIn("Nursery", attendance)

        status, issues = self.request(
            "Technical Team",
            "/?page=issues&room=1&status=Reported&priority=High",
        )
        self.assertEqual(status, 200)
        self.assertIn("Reported", issues)
        self.assertIn("High", issues)

        db = connect(self.database)
        try:
            staff = db.execute(
                "SELECT name,employee_id,designation FROM employees "
                "WHERE is_demo=1 ORDER BY employee_id LIMIT 1"
            ).fetchone()
            exam = db.execute(
                "SELECT e.examination_name,e.subject,c.class_name "
                "FROM examinations e JOIN class_sections c ON c.section_id=e.section_id "
                "WHERE e.is_demo=1 ORDER BY e.exam_id LIMIT 1"
            ).fetchone()
            fee = db.execute(
                "SELECT s.full_name,c.class_name,f.payment_status "
                "FROM fees f JOIN students s ON s.student_id=f.student_id "
                "JOIN class_sections c ON c.section_id=s.section_id "
                "WHERE f.is_demo=1 ORDER BY f.fee_id LIMIT 1"
            ).fetchone()
            assigned_student = db.execute(
                "SELECT s.full_name,b.bus_number,b.route FROM students s "
                "JOIN buses b ON b.bus_id=s.bus_id WHERE s.is_demo=1 "
                "ORDER BY s.student_id LIMIT 1"
            ).fetchone()
            announcement = db.execute(
                "SELECT title,audience,substr(published_at,1,10) AS published_date "
                "FROM announcements WHERE is_demo=1 ORDER BY announcement_id LIMIT 1"
            ).fetchone()
        finally:
            db.close()

        status, staff_results = self.request(
            "Director",
            "/?page=staff&q=" + staff["employee_id"][:5] +
            "&designation=" + staff["designation"].replace(" ", "+"),
        )
        self.assertEqual(status, 200)
        self.assertIn(staff["name"], staff_results)

        status, academic_results = self.request(
            "Director",
            "/?page=academics&class_name=" + exam["class_name"].replace(" ", "+") +
            "&subject=" + exam["subject"][:4] +
            "&examination=" + exam["examination_name"][:5].replace(" ", "+"),
        )
        self.assertEqual(status, 200)
        self.assertIn(exam["subject"], academic_results)

        status, fee_results = self.request(
            "Director",
            "/?page=fees&q=" + fee["full_name"].split()[0] +
            "&class_name=" + fee["class_name"].replace(" ", "+") +
            "&payment_status=" + fee["payment_status"].replace(" ", "+"),
        )
        self.assertEqual(status, 200)
        self.assertIn(fee["full_name"], fee_results)

        status, transport_results = self.request(
            "Director",
            "/?page=buses&q=" + assigned_student["bus_number"] +
            "&route=" + assigned_student["route"].replace(" ", "+") +
            "&student=" + assigned_student["full_name"].split()[0],
        )
        self.assertEqual(status, 200)
        self.assertIn(assigned_student["bus_number"], transport_results)

        status, announcement_results = self.request(
            "Director",
            "/?page=announcements&q=" + announcement["title"][:5].replace(" ", "+") +
            "&category=" + announcement["audience"].replace(" ", "+") +
            "&date=" + announcement["published_date"],
        )
        self.assertEqual(status, 200)
        self.assertIn(announcement["title"], announcement_results)

    def test_payment_board_and_announcement_actions_persist(self):
        db = connect(self.database)
        fee = db.execute(
            "SELECT fee_id,paid_amount,pending_amount FROM fees "
            "WHERE pending_amount>0 ORDER BY fee_id LIMIT 1"
        ).fetchone()
        board = db.execute(
            "SELECT board_id,status FROM smart_boards WHERE is_demo=1 LIMIT 1"
        ).fetchone()
        db.close()

        status, _ = self.request(
            "Director", "/payments/add",
            {
                "fee_id": fee["fee_id"],
                "receipt_number": "SC-PHASE2-001",
                "payment_date": "2026-11-21",
                "amount": "1",
                "method": "Cash",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value("SELECT paid_amount FROM fees WHERE fee_id=?", (fee["fee_id"],)),
            fee["paid_amount"] + 1,
        )
        self.assertEqual(
            self.db_value("SELECT pending_amount FROM fees WHERE fee_id=?", (fee["fee_id"],)),
            fee["pending_amount"] - 1,
        )
        status, _ = self.request(
            "Director", "/payments/add",
            {
                "fee_id": fee["fee_id"],
                "receipt_number": "sc-phase2-001",
                "payment_date": "2026-11-21",
                "amount": "1",
                "method": "Cash",
            },
        )
        self.assertEqual(status, 400)

        status, _ = self.request(
            "Technical Team", "/boards/update",
            {"board_id": board["board_id"], "status": "Under Maintenance"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value("SELECT status FROM smart_boards WHERE board_id=?", (board["board_id"],)),
            "Under Maintenance",
        )
        db = connect(self.database)
        db.execute(
            "UPDATE smart_boards SET status=?,last_update=? WHERE board_id=?",
            (board["status"], "2026-11-21T00:00:00+00:00", board["board_id"]),
        )
        db.commit()
        db.close()

        status, _ = self.request(
            "Director", "/announcements/create",
            {
                "title": "Phase 2 announcement",
                "description": "Created by the Phase 2 test.",
                "audience": "All School",
                "priority": "Important",
            },
        )
        self.assertEqual(status, 200)
        announcement_id = self.db_value(
            "SELECT announcement_id FROM announcements "
            "WHERE title='Phase 2 announcement'"
        )
        status, _ = self.request(
            "Technical Team", "/announcements/read",
            {"announcement_id": announcement_id},
        )
        self.assertEqual(status, 403)

    def test_attendance_can_insert_and_export_routes_are_authorized(self):
        values = {
            "admission_number": "SC-PHASE2-STUDENT",
            "full_name": "Phase Two Student",
            "section_id": "demo-section-04-A",
            "roll_number": "88",
            "date_of_birth": "2017-05-10",
            "gender": "Female",
            "guardian_name": "Phase Two Guardian",
            "guardian_phone": "+91-90000-22222",
            "guardian_email": "phase2@example.test",
            "address": "Phase Two Address",
            "bus_id": "demo-bus-02",
        }
        status, _ = self.request("Director", "/students/add", values)
        self.assertEqual(status, 200)
        student_id = self.db_value(
            "SELECT student_id FROM students WHERE admission_number=?",
            ("SC-PHASE2-STUDENT",),
        )
        status, _ = self.request(
            "Director", "/attendance/update",
            {
                "student_id": student_id,
                "attendance_date": "2026-11-21",
                "status": "Present",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT status FROM attendance WHERE student_id=? AND attendance_date=?",
                (student_id, "2026-11-21"),
            ),
            "Present",
        )
        status, csv_page = self.request("Director", "/export/payments")
        self.assertEqual(status, 200)
        self.assertIn("Receipt", csv_page)
        status, _ = self.request("Technical Team", "/export/payments")
        self.assertEqual(status, 403)

    def test_technical_workflow_and_cross_module_write_denials(self):
        db = connect(self.database)
        issue_id = db.execute(
            "SELECT issue_id FROM technical_issues WHERE is_demo=1 LIMIT 1"
        ).fetchone()[0]
        count_before = db.execute(
            "SELECT COUNT(*) FROM technical_issues WHERE is_demo=1"
        ).fetchone()[0]
        db.close()
        status, _ = self.request(
            "Technical Team", "/issues/update",
            {"issue_id": issue_id, "status": "In Progress", "repair_notes": "Diagnostic check"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value("SELECT status FROM technical_issues WHERE issue_id=?", (issue_id,)),
            "In Progress",
        )
        self.assertGreater(
            self.db_value("SELECT COUNT(*) FROM board_maintenance WHERE is_demo=1"), 65
        )
        status, _ = self.request(
            "Technical Team", "/issues/report",
            {"board_id": "demo-board-001", "category": "Connectivity",
             "description": "Reported by authorization test", "priority": "Low"},
        )
        self.assertEqual(status, 200)
        self.assertGreaterEqual(
            self.db_value("SELECT COUNT(*) FROM technical_issues"),
            count_before + 1,
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM technical_issues "
                "WHERE category='Connectivity' AND is_demo=0"
            ),
            1,
        )
        status, _ = self.request(
            "Parent", "/issues/update",
            {"issue_id": issue_id, "status": "Resolved", "repair_notes": "Unauthorized"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(
            self.db_value("SELECT status FROM technical_issues WHERE issue_id=?", (issue_id,)),
            "In Progress",
        )
        self.assertEqual(
            self.request("Technical Team", "/attendance/update",
                         {"student_id": "demo-student-0001",
                          "attendance_date": "2026-11-18", "status": "Absent"})[0],
            403,
        )

    def test_staff_management_persists_profiles_assignments_and_status(self):
        employee_id = "sprint2-" + secrets.token_hex(5)
        name = "Sprint Two Teacher"
        values = {
            "employee_id": employee_id,
            "category": "teacher",
            "name": name,
            "designation": "Class Teacher",
            "department": "Primary",
            "email": f"{employee_id}@example.test",
            "phone": "+91-90000-12345",
            "joining_date": "2024-06-01",
            "status": "Active",
        }
        status, _ = self.request("Director", "/staff/add", values)
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT category || ':' || name FROM employees WHERE employee_id=?",
                (employee_id,),
            ),
            "teacher:" + name,
        )
        self.assertEqual(
            self.request("Director", "/staff/add", values)[0], 409
        )

        assignment_values = {
            "employee_id": employee_id,
            "section_id": "demo-section-01-A",
            "subject": "Sprint Two Subject",
        }
        self.assertEqual(
            self.request("Director", "/staff/assignments/add", assignment_values)[0],
            200,
        )
        self.assertEqual(
            self.db_value(
                "SELECT COUNT(*) FROM teacher_assignments "
                "WHERE employee_id=? AND section_id=? AND subject=? AND is_demo=0",
                (employee_id, "demo-section-01-A", "Sprint Two Subject"),
            ),
            1,
        )
        status, profile = self.request(
            "Director", f"/?page=staff&action=profile&id={employee_id}"
        )
        self.assertEqual(status, 200)
        self.assertIn(name, profile)
        self.assertIn("Sprint Two Subject", profile)

        edited = {**values, "name": "Sprint Two Edited", "department": "Languages"}
        self.assertEqual(
            self.request("Director", "/staff/update", edited)[0], 200
        )
        self.assertEqual(
            self.db_value(
                "SELECT name || ':' || department FROM employees WHERE employee_id=?",
                (employee_id,),
            ),
            "Sprint Two Edited:Languages",
        )
        for staff_status in ("Inactive", "Active"):
            self.assertEqual(
                self.request(
                    "Director", "/staff/status",
                    {"employee_id": employee_id, "status": staff_status},
                )[0],
                200,
            )
            self.assertEqual(
                self.db_value(
                    "SELECT status FROM employees WHERE employee_id=?",
                    (employee_id,),
                ),
                staff_status,
            )

        non_teacher_id = "sprint2-" + secrets.token_hex(5)
        non_teacher = {
            **values,
            "employee_id": non_teacher_id,
            "category": "staff",
            "name": "Sprint Two Office Staff",
            "designation": "Office Administrator",
            "department": "Administration",
            "email": f"{non_teacher_id}@example.test",
        }
        self.assertEqual(
            self.request("Director", "/staff/add", non_teacher)[0], 200
        )
        status, filtered_staff = self.request(
            "Director",
            f"/?page=staff&q={non_teacher_id}&category=staff&status=Active",
        )
        self.assertEqual(status, 200)
        self.assertIn("Sprint Two Office Staff", filtered_staff)
        self.assertNotIn("demo-teacher-001", filtered_staff)

    def test_class_section_creation_editing_assignment_and_live_counts(self):
        class_name = "Sprint Two " + secrets.token_hex(4)
        session = "2099-2100"
        teacher_id = "demo-teacher-001"
        values = {
            "class_name": class_name,
            "section_name": "A",
            "academic_session": session,
            "homeroom_teacher_id": teacher_id,
        }
        self.assertEqual(self.request("Director", "/classes/add", values)[0], 200)
        section_id = self.db_value(
            "SELECT section_id FROM class_sections "
            "WHERE class_name=? AND section_name='A' AND academic_session=?",
            (class_name, session),
        )
        self.assertEqual(
            self.db_value(
                "SELECT homeroom_teacher_id FROM class_sections WHERE section_id=?",
                (section_id,),
            ),
            teacher_id,
        )

        second_section = {**values, "section_name": "B", "homeroom_teacher_id": "demo-teacher-002"}
        self.assertEqual(
            self.request("Director", "/classes/add", second_section)[0], 200
        )
        duplicate = {
            **values,
            "class_name": class_name.lower(),
            "section_name": "a",
        }
        self.assertEqual(self.request("Director", "/classes/add", duplicate)[0], 409)

        edited_name = class_name + " Revised"
        edited = {
            **values,
            "section_id": section_id,
            "class_name": edited_name,
            "homeroom_teacher_id": "demo-teacher-002",
        }
        self.assertEqual(self.request("Director", "/classes/update", edited)[0], 200)
        self.assertEqual(
            self.db_value(
                "SELECT homeroom_teacher_id FROM class_sections WHERE section_id=?",
                (section_id,),
            ),
            "demo-teacher-002",
        )

        db = connect(self.database)
        db.execute(
            "INSERT INTO students VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
            (
                "sprint2-student-" + secrets.token_hex(4),
                "SC-SPRINT2-" + secrets.token_hex(4),
                "Sprint Two Count Student",
                "2015-01-01",
                "Other",
                section_id,
                1,
                session,
                "Guardian",
                "+91-90000-00000",
                "guardian@example.test",
                "Test address",
                "2099-01-01",
                None,
                "Active",
            ),
        )
        db.commit()
        db.close()
        status, class_page = self.request(
            "Director",
            f"/?page=classes&class_name={edited_name.replace(' ', '+')}&section_name=A",
        )
        self.assertEqual(status, 200)
        self.assertIn("<td>1</td>", class_page)
        db = connect(self.database)
        db.execute(
            "UPDATE students SET status='Inactive' WHERE section_id=?",
            (section_id,),
        )
        db.commit()
        db.close()
        status, class_page = self.request(
            "Director",
            f"/?page=classes&class_name={edited_name.replace(' ', '+')}&section_name=A",
        )
        self.assertEqual(status, 200)
        self.assertIn("<td>0</td>", class_page)

    def test_staff_and_class_administration_is_role_restricted(self):
        for role in ("Director", "Principal"):
            with self.subTest(role=role):
                self.assertEqual(self.request(role, "/?page=staff")[0], 200)
                self.assertEqual(self.request(role, "/?page=classes")[0], 200)
                employee_id = "sprint2-" + secrets.token_hex(5)
                staff_values = {
                    "employee_id": employee_id,
                    "category": "staff",
                    "name": "Authorized " + role,
                    "designation": "Office Administrator",
                    "department": "Administration",
                    "email": f"{employee_id}@example.test",
                    "phone": "+91-90000-12345",
                    "joining_date": "2024-06-01",
                    "status": "Active",
                }
                self.assertEqual(
                    self.request(role, "/staff/add", staff_values)[0], 200
                )

        for role in ("Class Teacher", "Subject Teacher", "Parent", "Technical Team"):
            with self.subTest(role=role):
                self.assertEqual(self.request(role, "/?page=staff")[0], 403)
                self.assertEqual(
                    self.request(role, "/staff/add", {})[0], 403
                )
                self.assertEqual(
                    self.request(role, "/classes/add", {})[0], 403
                )
                if role != "Technical Team":
                    status, classes_page = self.request(role, "/?page=classes")
                    self.assertEqual(status, 200)
                    self.assertNotIn("Create class section", classes_page)
                    self.assertNotIn("Class and section administration", classes_page)

    def test_operational_add_and_update_workflows_persist(self):
        status, bus_page = self.request("Director", "/?page=buses")
        self.assertEqual(status, 200)
        self.assertIn("Register bus", bus_page)

        bus_number = "BUS-SPRINT4-" + secrets.token_hex(3)
        registration = "RJ14-SPRINT4-" + secrets.token_hex(3)
        status, _ = self.request("Director", "/buses/add", {
            "bus_number": bus_number,
            "registration_number": registration,
            "driver_name": "Sprint Four Driver",
            "driver_phone": "+91-90000-44444",
            "route": "Sprint Four Route",
            "capacity": "35",
            "latitude": "26.9124",
            "longitude": "75.7873",
            "status": "Active",
        })
        self.assertEqual(status, 200)
        bus_id = self.db_value(
            "SELECT bus_id FROM buses WHERE bus_number=?", (bus_number.upper(),)
        )
        self.assertIsNotNone(bus_id)
        self.assertEqual(
            self.db_value(
                "SELECT is_demo FROM buses WHERE bus_id=?", (bus_id,)
            ),
            0,
        )
        status, _ = self.request("Director", "/buses/update", {
            "bus_id": bus_id,
            "bus_number": bus_number,
            "registration_number": registration,
            "driver_name": "Sprint Four Driver Updated",
            "driver_phone": "+91-90000-44445",
            "route": "Sprint Four Route Updated",
            "capacity": "40",
            "latitude": "27.125",
            "longitude": "76.25",
            "status": "Maintenance",
        })
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT route || ':' || status FROM buses WHERE bus_id=?", (bus_id,)
            ),
            "Sprint Four Route Updated:Maintenance",
        )
        self.assertEqual(
            self.db_value(
                "SELECT latitude || ':' || longitude FROM buses WHERE bus_id=?",
                (bus_id,),
            ),
            "27.125:76.25",
        )
        db = connect(self.database)
        original_bus_id = db.execute(
            "SELECT bus_id FROM students WHERE student_id='demo-student-0001'"
        ).fetchone()[0]
        db.execute(
            "UPDATE students SET bus_id=? WHERE student_id='demo-student-0001'",
            (bus_id,),
        )
        db.commit()
        db.close()
        try:
            status, student_profile = self.request(
                "Parent", "/?page=student&id=demo-student-0001",
            )
            self.assertEqual(status, 200)
            self.assertIn("Sprint Four Route Updated", student_profile)
            self.assertIn("Bus status:</strong> Maintenance", student_profile)
            status, _ = self.request("Director", "/buses/update", {
                "bus_id": bus_id,
                "bus_number": bus_number,
                "registration_number": registration,
                "driver_name": "Sprint Four Driver Updated",
                "driver_phone": "+91-90000-44445",
                "route": "Sprint Four Route Updated",
                "capacity": "40",
                "status": "Inactive",
            })
            self.assertEqual(status, 409)
            self.assertEqual(
                self.db_value(
                    "SELECT status FROM buses WHERE bus_id=?", (bus_id,),
                ),
                "Maintenance",
            )
        finally:
            db = connect(self.database)
            db.execute(
                "UPDATE students SET bus_id=? WHERE student_id='demo-student-0001'",
                (original_bus_id,),
            )
            db.commit()
            db.close()

        status, academics_page = self.request("Director", "/?page=academics")
        self.assertEqual(status, 200)
        self.assertIn("Enter examination mark", academics_page)
        status, _ = self.request("Director", "/academics/add", {
            "student_id": "demo-student-0001",
            "examination_name": "Sprint 4 Test",
            "subject": "Mathematics",
            "marks": "82",
            "maximum_marks": "100",
        })
        self.assertEqual(status, 200)
        exam = self.db_value(
            "SELECT marks_obtained || ':' || grade FROM examinations "
            "WHERE examination_name='Sprint 4 Test'"
        )
        self.assertEqual(exam, "82:B")
        status, _ = self.request("Director", "/academics/add", {
            "student_id": "demo-student-0001",
            "examination_name": "Sprint 4 Test",
            "subject": "Mathematics",
            "marks": "83",
            "maximum_marks": "100",
        })
        self.assertEqual(status, 409)
        exam_id = self.db_value(
            "SELECT exam_id FROM examinations WHERE examination_name='Sprint 4 Test'"
        )
        status, _ = self.request("Director", "/academics/update", {
            "exam_id": exam_id,
            "examination_name": "Sprint 4 Updated",
            "subject": "Mathematics",
            "marks": "89",
            "maximum_marks": "100",
        })
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT examination_name || ':' || marks_obtained || ':' || grade "
                "FROM examinations WHERE exam_id=?",
                (exam_id,),
            ),
            "Sprint 4 Updated:89:B",
        )
        self.assertEqual(
            self.request("Parent", "/academics/delete", {"exam_id": exam_id})[0],
            403,
        )
        self.assertEqual(
            self.request("Director", "/academics/delete", {"exam_id": exam_id})[0],
            200,
        )
        self.assertIsNone(
            self.db_value(
                "SELECT exam_id FROM examinations WHERE exam_id=?", (exam_id,),
            )
        )

        status, attendance_page = self.request("Director", "/?page=attendance")
        self.assertEqual(status, 200)
        self.assertIn("Leave", attendance_page)
        status, _ = self.request("Director", "/attendance/update", {
            "student_id": "demo-student-0001",
            "attendance_date": "2099-12-01",
            "status": "Leave",
        })
        self.assertEqual(status, 200)
        self.assertEqual(
            self.db_value(
                "SELECT status FROM attendance "
                "WHERE student_id='demo-student-0001' AND attendance_date='2099-12-01'"
            ),
            "Leave",
        )

        status, _ = self.request("Technical Team", "/issues/report", {
            "board_id": "demo-board-001",
            "category": "Sprint 4 issue",
            "description": "Regression test issue",
            "priority": "Medium",
        })
        self.assertEqual(status, 200)
        issue = self.db_value(
            "SELECT is_demo FROM technical_issues "
            "WHERE category='Sprint 4 issue'"
        )
        self.assertEqual(issue, 0)

    def test_pagination_covers_large_tables_and_preserves_filters(self):
        for page in ("students", "staff", "attendance", "payments"):
            with self.subTest(page=page):
                status, content = self.request(
                    "Director",
                    f"/?page={page}&p=2&page_size=25"
                    + ("&status=Active" if page == "students" else ""),
                )
                self.assertEqual(status, 200)
                self.assertIn("Page 2 of", content)
                self.assertIn("Rows per page", content)
                self.assertIn("of ", content)
                if page == "students":
                    self.assertIn("status=Active", content)

    def test_report_cards_weight_marks_by_maximum_and_keep_session_scope(self):
        student_id = "demo-student-0001"
        section_id = self.db_value(
            "SELECT section_id FROM students WHERE student_id=?", (student_id,),
        )
        db = connect(self.database)
        db.executemany(
            "INSERT INTO examinations "
            "(exam_id,examination_name,subject,section_id,student_id,marks_obtained,"
            "maximum_marks,grade,academic_session,is_demo) "
            "VALUES (?,?,?,?,?,?,?,?,?,0)",
            [
                ("weighted-result-1", "Weighted Result", "Mathematics",
                 section_id, student_id, 1, 10, "D", "2099-2100"),
                ("weighted-result-2", "Weighted Result", "Science",
                 section_id, student_id, 900, 1000, "A", "2099-2100"),
            ],
        )
        db.commit()
        db.close()
        try:
            status, report_page = self.request(
                "Director",
                "/?page=reports&q=Aarav",
            )
            self.assertEqual(status, 200)
            self.assertIn("89.2", report_page)
            self.assertIn("2099-2100", report_page)
            status, report_csv = self.request("Director", "/export/reports")
            self.assertEqual(status, 200)
            rows = list(csv.reader(io.StringIO(report_csv.lstrip("\ufeff"))))
            weighted = next(
                row for row in rows
                if row[0] == "Aarav Sharma" and row[4] == "2099-2100"
            )
            self.assertEqual(weighted[5:8], ["2", "89.2", "B"])
        finally:
            db = connect(self.database)
            db.execute(
                "DELETE FROM examinations WHERE exam_id IN "
                "('weighted-result-1','weighted-result-2')"
            )
            db.commit()
            db.close()

    def test_student_and_academics_displays_derive_legacy_grade_from_marks(self):
        db = connect(self.database)
        original = db.execute(
            "SELECT exam_id,marks_obtained,maximum_marks,grade FROM examinations "
            "WHERE student_id='demo-student-0001' LIMIT 1"
        ).fetchone()
        db.execute(
            "UPDATE examinations SET marks_obtained=80,maximum_marks=100,grade='A' "
            "WHERE exam_id=?",
            (original["exam_id"],),
        )
        db.commit()
        db.close()
        try:
            expected_cells = "<td>80</td><td>100</td><td>B</td>"
            status, profile = self.request(
                "Director", "/?page=student&id=demo-student-0001",
            )
            self.assertEqual(status, 200)
            self.assertIn(expected_cells, profile)

            status, academics = self.request("Director", "/?page=academics")
            self.assertEqual(status, 200)
            self.assertIn(expected_cells, academics)
        finally:
            db = connect(self.database)
            db.execute(
                "UPDATE examinations SET marks_obtained=?,maximum_marks=?,grade=? "
                "WHERE exam_id=?",
                (
                    original["marks_obtained"], original["maximum_marks"],
                    original["grade"], original["exam_id"],
                ),
            )
            db.commit()
            db.close()

    def test_audit_history_and_validated_backups_are_admin_only(self):
        for path in (
            "/audit",
            "/backups",
            "/backups/download?name=school-command-20260101T000000Z-00000000.sqlite3",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.request("Parent", path)[0], 403)

        before = self.db_value("SELECT COUNT(*) FROM students")
        status, _ = self.request("Director", "/backups/create", {})
        self.assertEqual(status, 200)
        backups = app.backup_files(self.database)
        self.assertEqual(len(backups), 1)
        app.validate_database_backup(backups[0])
        self.assertEqual(self.db_value("SELECT COUNT(*) FROM students"), before)

        audit_page_status, audit_page = self.request("Director", "/audit")
        self.assertEqual(audit_page_status, 200)
        self.assertIn("database_backup", audit_page)
        self.assertIn("created", audit_page)
        self.assertNotIn(self.credentials["Director"]["password"], audit_page)


if __name__ == "__main__":
    unittest.main()
