"""Google OAuth authorization-code flow helpers for existing accounts."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

OAUTH_STATE_LIFETIME = timedelta(minutes=10)
GOOGLE_SCOPES = ("openid", "email")
_LOGGER = logging.getLogger(__name__)
_SAFE_OAUTH_ERROR_CODES = {
    "access_denied",
    "invalid_client",
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
    "unauthorized_client",
    "unsupported_grant_type",
}
EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)


class GoogleSignInError(Exception):
    """A safe, user-presentable Google sign-in error."""


def _log_oauth_exception(stage: str, error: Exception) -> None:
    details = [f"exception_type={type(error).__name__}"]
    response = getattr(error, "response", None)
    status_code = getattr(response, "status_code", None)
    if type(status_code) is int and 100 <= status_code <= 599:
        details.append(f"http_status={status_code}")
    error_code = getattr(error, "error", None)
    if isinstance(error_code, str) and error_code in _SAFE_OAUTH_ERROR_CODES:
        details.append(f"oauth_error={error_code}")
    _LOGGER.error("Google OAuth %s failed (%s)", stage, ", ".join(details))


def _configuration() -> tuple[str, str, str]:
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI", "").strip()
    if not client_id or not client_secret or not redirect_uri:
        raise GoogleSignInError(
            "Google sign-in is not configured. Set GOOGLE_CLIENT_ID, "
            "GOOGLE_CLIENT_SECRET, and GOOGLE_REDIRECT_URI."
        )
    try:
        parsed_uri = urlparse(redirect_uri)
        hostname = parsed_uri.hostname
        parsed_uri.port
    except ValueError as error:
        raise GoogleSignInError("GOOGLE_REDIRECT_URI is invalid.") from error
    if parsed_uri.scheme != "https" and not (
        parsed_uri.scheme == "http" and hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        raise GoogleSignInError(
            "GOOGLE_REDIRECT_URI must use HTTPS except for localhost development."
        )
    if (
        not parsed_uri.netloc
        or parsed_uri.username
        or parsed_uri.password
        or not hostname
        or parsed_uri.path != "/auth/google/callback"
        or parsed_uri.query
        or parsed_uri.fragment
    ):
        raise GoogleSignInError("GOOGLE_REDIRECT_URI is invalid.")
    return client_id, client_secret, redirect_uri


def _flow(state: str):
    try:
        from google_auth_oauthlib.flow import Flow
    except ImportError as error:
        raise GoogleSignInError(
            "Google sign-in dependencies are unavailable; install requirements.txt."
        ) from error

    client_id, client_secret, redirect_uri = _configuration()
    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": client_id,
                "client_secret": client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": [redirect_uri],
            }
        },
        scopes=GOOGLE_SCOPES,
        state=state,
    )
    flow.redirect_uri = redirect_uri
    return flow


def authorization_url(state: str) -> str:
    flow = _flow(state)
    url, _ = flow.authorization_url(
        access_type="online",
        include_granted_scopes="true",
        prompt="select_account",
    )
    return url


def exchange_authorization_code(code: str, state: str) -> str:
    if not code or len(code) > 4096:
        _LOGGER.warning(
            "Google OAuth token exchange rejected (reason=invalid_authorization_code)"
        )
        raise GoogleSignInError("The Google authorization response was invalid.")
    try:
        flow = _flow(state)
    except Exception as error:
        _log_oauth_exception("token_exchange_setup", error)
        if isinstance(error, GoogleSignInError):
            raise
        raise GoogleSignInError(
            "Google sign-in could not be completed. Please try again."
        ) from error
    try:
        flow.fetch_token(code=code)
    except Exception as error:
        _log_oauth_exception("token_exchange", error)
        raise GoogleSignInError(
            "Google sign-in could not be completed. Please try again."
        ) from error
    id_token = flow.credentials.id_token
    if not isinstance(id_token, str) or not id_token:
        _LOGGER.warning(
            "Google OAuth token exchange rejected (reason=missing_identity_token)"
        )
        raise GoogleSignInError("Google did not return a valid identity token.")
    return id_token


def verify_google_id_token(id_token: str) -> dict[str, object]:
    client_id, _, _ = _configuration()
    try:
        from google.auth.transport.requests import Request
        from google.oauth2 import id_token as google_id_token
    except ImportError as error:
        _log_oauth_exception("id_token_verification_dependencies", error)
        raise GoogleSignInError(
            "Google sign-in dependencies are unavailable; install requirements.txt."
        ) from error

    try:
        claims = google_id_token.verify_oauth2_token(
            id_token, Request(), audience=client_id
        )
    except Exception as error:
        _log_oauth_exception("id_token_verification", error)
        raise GoogleSignInError("The Google identity token was not accepted.") from error

    issuer = claims.get("iss")
    audience = claims.get("aud")
    email_verified = claims.get("email_verified")
    email = claims.get("email")
    subject = claims.get("sub")
    if not isinstance(issuer, str) or issuer not in {
        "accounts.google.com",
        "https://accounts.google.com",
    }:
        _LOGGER.warning(
            "Google OAuth ID-token verification rejected (reason=invalid_issuer)"
        )
        raise GoogleSignInError("The Google identity token was not accepted.")
    if audience != client_id:
        _LOGGER.warning(
            "Google OAuth ID-token verification rejected (reason=audience_mismatch)"
        )
        raise GoogleSignInError("The Google identity token was not accepted.")
    if not (email_verified is True or email_verified == "true"):
        _LOGGER.warning(
            "Google OAuth ID-token verification rejected (reason=email_not_verified)"
        )
        raise GoogleSignInError("The Google identity token was not accepted.")
    if not isinstance(email, str) or not EMAIL_PATTERN.fullmatch(email):
        _LOGGER.warning(
            "Google OAuth ID-token verification rejected (reason=invalid_email_claim)"
        )
        raise GoogleSignInError("The Google identity token was not accepted.")
    if not isinstance(subject, str) or not subject:
        _LOGGER.warning(
            "Google OAuth ID-token verification rejected (reason=missing_subject)"
        )
        raise GoogleSignInError("The Google identity token was not accepted.")
    return claims


def state_digest(state: str) -> str:
    return hashlib.sha256(state.encode("utf-8")).hexdigest()


def store_oauth_state(
    db: sqlite3.Connection, state: str, now: datetime | None = None
) -> None:
    current = now or datetime.now(timezone.utc)
    expires_at = (current + OAUTH_STATE_LIFETIME).isoformat()
    db.execute(
        "INSERT INTO google_oauth_states (state_hash,expires_at,created_at) "
        "VALUES (?,?,?)",
        (state_digest(state), expires_at, current.isoformat()),
    )
    db.execute(
        "DELETE FROM google_oauth_states WHERE expires_at<=?",
        (current.isoformat(),),
    )


def consume_oauth_state(
    db: sqlite3.Connection,
    cookie_state: str,
    returned_state: str,
    now: datetime | None = None,
) -> bool:
    if (
        not cookie_state
        or not returned_state
        or not hmac.compare_digest(cookie_state, returned_state)
    ):
        return False
    current = now or datetime.now(timezone.utc)
    digest = state_digest(cookie_state)
    db.execute("BEGIN IMMEDIATE")
    state = db.execute(
        "SELECT expires_at FROM google_oauth_states WHERE state_hash=?",
        (digest,),
    ).fetchone()
    if not state or datetime.fromisoformat(state["expires_at"]) <= current:
        db.execute(
            "DELETE FROM google_oauth_states WHERE state_hash=?",
            (digest,),
        )
        db.commit()
        return False
    db.execute(
        "DELETE FROM google_oauth_states WHERE state_hash=?",
        (digest,),
    )
    db.commit()
    return True


def existing_account_for_identity(
    db: sqlite3.Connection, claims: dict[str, object]
) -> sqlite3.Row:
    email = claims.get("email")
    if (
        not (
            claims.get("email_verified") is True
            or claims.get("email_verified") == "true"
        )
        or not isinstance(email, str)
        or not EMAIL_PATTERN.fullmatch(email)
    ):
        raise GoogleSignInError("The Google account must have a verified email.")
    user = db.execute(
        "SELECT * FROM demo_users WHERE is_demo=1 AND (lower(email)=? OR "
        "(registered_email_verified_at IS NOT NULL AND "
        "lower(registered_email)=?))",
        (email.strip().lower(), email.strip().lower()),
    ).fetchone()
    if not user:
        raise GoogleSignInError(
            "This verified Google email is not linked to an existing SCHOOL COMMAND account."
        )
    return user
