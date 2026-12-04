"""Rate-limited, email-verified password reset for existing accounts."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from demo_data import _password_record, connect
from email_enrollment import EnrollmentError, send_password_reset_email

OTP_LIFETIME = timedelta(minutes=10)
OTP_MAX_ATTEMPTS = 5
RESEND_COOLDOWN = timedelta(seconds=60)
RATE_LIMIT_WINDOW = timedelta(minutes=15)
EMAIL_REQUEST_LIMIT = 3
IP_REQUEST_LIMIT = 10
IP_VERIFY_LIMIT = 20
RESET_TOKEN_LIFETIME = timedelta(minutes=10)
EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)


class PasswordResetError(Exception):
    """A safe, user-presentable password-reset error."""


def _secret() -> bytes:
    secret_file = os.environ.get("SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY_FILE")
    if secret_file:
        try:
            value = Path(secret_file).read_text(encoding="utf-8").rstrip("\r\n")
        except OSError:
            raise PasswordResetError(
                "The configured password-reset HMAC key file is unavailable."
            ) from None
    else:
        value = os.environ.get("SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY", "")
    encoded = value.encode("utf-8")
    if len(encoded) < 32:
        raise PasswordResetError(
            "Configure a password-reset HMAC key containing at least 32 characters."
        )
    return encoded


def _keyed_digest(key: bytes, purpose: str, value: str) -> str:
    message = f"{purpose}\0{value}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _normalize_email(email: str) -> str | None:
    normalized = email.strip().lower()
    if len(normalized) > 254 or not EMAIL_PATTERN.fullmatch(normalized):
        return None
    return normalized


def _increment_rate_limit(
    db: sqlite3.Connection,
    scope: str,
    key_hash: str,
    maximum: int,
    now: datetime,
) -> bool:
    current_time = now.isoformat()
    row = db.execute(
        "SELECT window_started_at,attempts FROM password_reset_rate_limits "
        "WHERE scope=? AND key_hash=?",
        (scope, key_hash),
    ).fetchone()
    if (
        not row
        or now - datetime.fromisoformat(row["window_started_at"]) >= RATE_LIMIT_WINDOW
    ):
        db.execute(
            "INSERT INTO password_reset_rate_limits "
            "(scope,key_hash,window_started_at,attempts) VALUES (?,?,?,1) "
            "ON CONFLICT(scope,key_hash) DO UPDATE SET "
            "window_started_at=excluded.window_started_at,attempts=1",
            (scope, key_hash, current_time),
        )
        return True
    attempts = row["attempts"] + 1
    db.execute(
        "UPDATE password_reset_rate_limits SET attempts=? "
        "WHERE scope=? AND key_hash=?",
        (attempts, scope, key_hash),
    )
    return attempts <= maximum


def request_password_reset(
    database: Path, email: str, client_address: str
) -> bool:
    """Send an OTP when eligible; return false for unknown, limited, or cooling accounts."""
    key = _secret()
    normalized_email = _normalize_email(email)
    rate_email = normalized_email or email.strip().casefold()[:254]
    now = datetime.now(timezone.utc)
    otp = f"{secrets.randbelow(1_000_000):06d}"
    digest: str | None = None
    delivery_email: str | None = None
    user_id: str | None = None

    db = connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "DELETE FROM password_reset_rate_limits WHERE window_started_at<?",
            ((now - RATE_LIMIT_WINDOW).isoformat(),),
        )
        email_allowed = _increment_rate_limit(
            db, "email-request", _keyed_digest(key, "email", rate_email),
            EMAIL_REQUEST_LIMIT, now,
        )
        address_allowed = _increment_rate_limit(
            db, "ip-request", _keyed_digest(key, "ip", client_address),
            IP_REQUEST_LIMIT, now,
        )
        if email_allowed and address_allowed and normalized_email:
            user = db.execute(
                "SELECT user_id,email,registered_email,"
                "registered_email_verified_at FROM demo_users WHERE is_demo=1 "
                "AND (lower(email)=? OR (registered_email_verified_at IS NOT NULL "
                "AND lower(registered_email)=?))",
                (normalized_email, normalized_email),
            ).fetchone()
            if user:
                previous = db.execute(
                    "SELECT attempts,attempt_window_started_at,last_sent_at "
                    "FROM password_reset_otps WHERE user_id=?",
                    (user["user_id"],),
                ).fetchone()
                attempts = previous["attempts"] if previous else 0
                window_started_at = (
                    previous["attempt_window_started_at"] if previous else now.isoformat()
                )
                if previous and (
                    now - datetime.fromisoformat(window_started_at) >= RATE_LIMIT_WINDOW
                ):
                    attempts = 0
                    window_started_at = now.isoformat()
                cooldown_active = bool(
                    previous
                    and now - datetime.fromisoformat(previous["last_sent_at"])
                    < RESEND_COOLDOWN
                )
                if attempts < OTP_MAX_ATTEMPTS and not cooldown_active:
                    digest = _keyed_digest(
                        key, "otp", f"{user['user_id']}\0{normalized_email}\0{otp}"
                    )
                    delivery_email = (
                        user["registered_email"]
                        if user["registered_email_verified_at"]
                        else user["email"]
                    )
                    user_id = user["user_id"]
                    db.execute(
                        "INSERT INTO password_reset_otps "
                        "(user_id,otp_digest,expires_at,attempts,"
                        "attempt_window_started_at,last_sent_at,created_at) "
                        "VALUES (?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET "
                        "otp_digest=excluded.otp_digest,expires_at=excluded.expires_at,"
                        "attempts=excluded.attempts,"
                        "attempt_window_started_at=excluded.attempt_window_started_at,"
                        "last_sent_at=excluded.last_sent_at,created_at=excluded.created_at",
                        (
                            user_id, digest, (now + OTP_LIFETIME).isoformat(),
                            attempts, window_started_at, now.isoformat(), now.isoformat(),
                        ),
                    )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

    if not delivery_email or not user_id or not digest:
        return False
    try:
        send_password_reset_email(delivery_email, otp)
    except EnrollmentError:
        db = connect(database)
        try:
            with db:
                db.execute(
                    "DELETE FROM password_reset_otps "
                    "WHERE user_id=? AND otp_digest=?",
                    (user_id, digest),
                )
        finally:
            db.close()
        raise
    return True


def verify_password_reset_otp(
    database: Path, email: str, otp: str, client_address: str
) -> str | None:
    key = _secret()
    normalized_email = _normalize_email(email)
    now = datetime.now(timezone.utc)
    db = connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "DELETE FROM password_reset_rate_limits WHERE window_started_at<?",
            ((now - RATE_LIMIT_WINDOW).isoformat(),),
        )
        address_allowed = _increment_rate_limit(
            db, "ip-verify", _keyed_digest(key, "ip", client_address),
            IP_VERIFY_LIMIT, now,
        )
        if not address_allowed or not normalized_email:
            db.commit()
            return None
        user = db.execute(
            "SELECT user_id,email FROM demo_users WHERE is_demo=1 AND "
            "(lower(email)=? OR (registered_email_verified_at IS NOT NULL "
            "AND lower(registered_email)=?))",
            (normalized_email, normalized_email),
        ).fetchone()
        if not user:
            db.commit()
            return None
        challenge = db.execute(
            "SELECT otp_digest,expires_at,attempts,attempt_window_started_at "
            "FROM password_reset_otps WHERE user_id=?",
            (user["user_id"],),
        ).fetchone()
        if not challenge or datetime.fromisoformat(challenge["expires_at"]) <= now:
            db.commit()
            return None

        attempts = challenge["attempts"]
        window_started_at = datetime.fromisoformat(
            challenge["attempt_window_started_at"]
        )
        if now - window_started_at >= RATE_LIMIT_WINDOW:
            attempts = 0
            window_started_at = now
        if attempts >= OTP_MAX_ATTEMPTS:
            db.commit()
            return None

        supplied = otp.strip()
        expected = _keyed_digest(
            key, "otp", f"{user['user_id']}\0{normalized_email}\0{supplied}"
        )
        if (
            len(supplied) != 6
            or not supplied.isascii()
            or not supplied.isdigit()
            or not hmac.compare_digest(expected, challenge["otp_digest"])
        ):
            db.execute(
                "UPDATE password_reset_otps SET attempts=?,"
                "attempt_window_started_at=? WHERE user_id=?",
                (attempts + 1, window_started_at.isoformat(), user["user_id"]),
            )
            db.commit()
            return None

        reset_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(reset_token.encode("utf-8")).hexdigest()
        db.execute(
            "DELETE FROM password_reset_tokens WHERE user_id=?",
            (user["user_id"],),
        )
        db.execute(
            "INSERT INTO password_reset_tokens "
            "(token_hash,user_id,expires_at,created_at) VALUES (?,?,?,?)",
            (
                token_hash, user["user_id"],
                (now + RESET_TOKEN_LIFETIME).isoformat(), now.isoformat(),
            ),
        )
        db.execute(
            "DELETE FROM password_reset_otps WHERE user_id=?",
            (user["user_id"],),
        )
        db.commit()
        return reset_token
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def password_strength_error(password: str) -> str | None:
    if not 12 <= len(password) <= 128:
        return "Passwords must be between 12 and 128 characters."
    categories = (
        any(character.islower() for character in password),
        any(character.isupper() for character in password),
        any(character.isdigit() for character in password),
        any(not character.isalnum() for character in password),
    )
    if sum(categories) < 3:
        return (
            "Use at least three of these: lowercase letters, uppercase letters, "
            "numbers, and symbols."
        )
    return None


def complete_password_reset(
    database: Path, reset_token: str, new_password: str
) -> bool:
    error = password_strength_error(new_password)
    if error:
        raise PasswordResetError(error)
    if not reset_token or len(reset_token) > 256:
        return False
    token_hash = hashlib.sha256(reset_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    db = connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        token = db.execute(
            "SELECT user_id FROM password_reset_tokens "
            "WHERE token_hash=? AND expires_at>?",
            (token_hash, now.isoformat()),
        ).fetchone()
        if not token:
            db.commit()
            return False
        user_id = token["user_id"]
        salt, password_hash, iterations = _password_record(new_password)
        db.execute(
            "UPDATE demo_users SET password_salt=?,password_hash=?,"
            "password_iterations=? WHERE user_id=? AND is_demo=1",
            (salt, password_hash, iterations, user_id),
        )
        db.execute("DELETE FROM app_sessions WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM password_reset_tokens WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM password_reset_otps WHERE user_id=?", (user_id,))
        db.commit()
        return True
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def reset_token_is_valid(database: Path, reset_token: str) -> bool:
    if not reset_token or len(reset_token) > 256:
        return False
    token_hash = hashlib.sha256(reset_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    db = connect(database)
    try:
        return db.execute(
            "SELECT 1 FROM password_reset_tokens WHERE token_hash=? AND expires_at>?",
            (token_hash, now),
        ).fetchone() is not None
    finally:
        db.close()
