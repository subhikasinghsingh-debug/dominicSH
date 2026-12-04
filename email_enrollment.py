"""Verified registered-email enrollment for the existing Director account."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
from pathlib import Path

from demo_data import connect

OTP_LIFETIME = timedelta(minutes=10)
OTP_MAX_ATTEMPTS = 5
EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)


class EnrollmentError(Exception):
    """A safe, user-presentable email-enrollment error."""


def _secret(environment_name: str, file_environment_name: str) -> str | None:
    secret_file = os.environ.get(file_environment_name)
    if secret_file:
        try:
            return Path(secret_file).read_text(encoding="utf-8").rstrip("\r\n")
        except OSError:
            raise EnrollmentError(
                f"The configured {file_environment_name} secret file is unavailable."
            ) from None
    return os.environ.get(environment_name) or None


def _enrollment_key() -> bytes:
    value = _secret(
        "SCHOOL_COMMAND_ENROLLMENT_HMAC_KEY",
        "SCHOOL_COMMAND_ENROLLMENT_HMAC_KEY_FILE",
    )
    if value is None or len(value.encode("utf-8")) < 32:
        raise EnrollmentError(
            "Configure a SCHOOL_COMMAND_ENROLLMENT_HMAC_KEY_FILE containing "
            "at least 32 characters."
        )
    return value.encode("utf-8")


def _normalize_email(email: str) -> str:
    normalized = email.strip().lower()
    if len(normalized) > 254 or not EMAIL_PATTERN.fullmatch(normalized):
        raise EnrollmentError("Enter a valid registered email address.")
    return normalized


def _director(db: sqlite3.Connection) -> sqlite3.Row:
    directors = db.execute(
        "SELECT user_id,role,registered_email,registered_email_verified_at "
        "FROM demo_users WHERE role='Director' AND is_demo=1"
    ).fetchall()
    if len(directors) != 1:
        raise EnrollmentError(
            "Enrollment requires exactly one existing account whose role is Director."
        )
    return directors[0]


def _otp_digest(key: bytes, user_id: str, email: str, otp: str) -> str:
    message = f"{user_id}\0{email}\0{otp}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _smtp_password() -> str | None:
    return _secret(
        "SCHOOL_COMMAND_SMTP_PASSWORD",
        "SCHOOL_COMMAND_SMTP_PASSWORD_FILE",
    )


def _send_email(email: str, subject: str, body: str, purpose: str) -> None:
    host = os.environ.get("SCHOOL_COMMAND_SMTP_HOST", "").strip()
    sender_config = os.environ.get("SCHOOL_COMMAND_SMTP_FROM", "").strip()
    if not host or not sender_config:
        raise EnrollmentError(
            "Configure SCHOOL_COMMAND_SMTP_HOST and SCHOOL_COMMAND_SMTP_FROM "
            f"before sending {purpose} email."
        )
    sender = _normalize_email(sender_config)
    try:
        port = int(os.environ.get("SCHOOL_COMMAND_SMTP_PORT", "587"))
    except ValueError:
        raise EnrollmentError("SCHOOL_COMMAND_SMTP_PORT must be an integer.") from None
    if not 1 <= port <= 65535:
        raise EnrollmentError("SCHOOL_COMMAND_SMTP_PORT is outside the valid range.")

    username = os.environ.get("SCHOOL_COMMAND_SMTP_USERNAME", "").strip()
    password = _smtp_password()
    if username and not password:
        raise EnrollmentError(
            "Configure SCHOOL_COMMAND_SMTP_PASSWORD_FILE for SMTP authentication."
        )
    if password and not username:
        raise EnrollmentError(
            "SCHOOL_COMMAND_SMTP_USERNAME is required when SMTP password is configured."
        )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = email
    message.set_content(body)

    smtp: smtplib.SMTP | None = None
    try:
        smtp = smtplib.SMTP(host, port, timeout=15)
        smtp.ehlo()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        if username:
            smtp.login(username, password or "")
        smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        raise EnrollmentError(
            f"The {purpose} email could not be sent; check the SMTP configuration."
        ) from None
    finally:
        if smtp is not None:
            smtp.close()


def send_enrollment_email(email: str, otp: str) -> None:
    _send_email(
        email,
        "SCHOOL COMMAND registered-email verification",
        "Your SCHOOL COMMAND Director-account verification code is "
        f"{otp}.\n\nIt expires in 10 minutes. If you did not request this "
        "code, you can ignore this message.",
        "verification",
    )


def send_password_reset_email(email: str, otp: str) -> None:
    _send_email(
        email,
        "SCHOOL COMMAND password-reset code",
        "Your SCHOOL COMMAND password-reset code is "
        f"{otp}.\n\nIt expires in 10 minutes. If you did not request this "
        "code, you can ignore this message.",
        "password-reset",
    )


def request_director_email_enrollment(database: Path, email: str) -> None:
    normalized = _normalize_email(email)
    key = _enrollment_key()
    otp = f"{secrets.randbelow(1_000_000):06d}"
    now = datetime.now(timezone.utc)
    expires_at = (now + OTP_LIFETIME).isoformat()
    created_at = now.isoformat()

    db = connect(database)
    try:
        try:
            with db:
                director = _director(db)
                if director["registered_email_verified_at"]:
                    if director["registered_email"] == normalized:
                        raise EnrollmentError(
                            "The Director registered email is already verified."
                        )
                    raise EnrollmentError(
                        "A verified Director email cannot be replaced in this enrollment stage."
                    )

                collision = db.execute(
                    "SELECT 1 FROM demo_users WHERE user_id<>? AND "
                    "(lower(email)=? OR lower(registered_email)=?) LIMIT 1",
                    (director["user_id"], normalized, normalized),
                ).fetchone()
                if collision:
                    raise EnrollmentError(
                        "That address is already associated with another account."
                    )

                digest = _otp_digest(key, director["user_id"], normalized, otp)
                db.execute(
                    "UPDATE demo_users SET registered_email=?,"
                    "registered_email_verified_at=NULL WHERE user_id=?",
                    (normalized, director["user_id"]),
                )
                db.execute(
                    "INSERT INTO director_email_enrollment_challenges "
                    "(user_id,otp_digest,expires_at,attempts,created_at) "
                    "VALUES (?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET "
                    "otp_digest=excluded.otp_digest,expires_at=excluded.expires_at,"
                    "attempts=0,created_at=excluded.created_at",
                    (director["user_id"], digest, expires_at, 0, created_at),
                )
        except sqlite3.IntegrityError:
            raise EnrollmentError(
                "That address is already associated with another account."
            ) from None
    finally:
        db.close()

    try:
        send_enrollment_email(normalized, otp)
    except EnrollmentError:
        db = connect(database)
        try:
            with db:
                db.execute(
                    "DELETE FROM director_email_enrollment_challenges "
                    "WHERE user_id=? AND otp_digest=?",
                    (director["user_id"], digest),
                )
        finally:
            db.close()
        raise


def verify_director_email_enrollment(database: Path, otp: str) -> None:
    key = _enrollment_key()
    db = connect(database)
    try:
        error: EnrollmentError | None = None
        with db:
            director = _director(db)
            challenge = db.execute(
                "SELECT otp_digest,expires_at,attempts "
                "FROM director_email_enrollment_challenges WHERE user_id=?",
                (director["user_id"],),
            ).fetchone()
            if not challenge or not director["registered_email"]:
                raise EnrollmentError("No pending Director email verification exists.")
            if challenge["attempts"] >= OTP_MAX_ATTEMPTS:
                db.execute(
                    "DELETE FROM director_email_enrollment_challenges WHERE user_id=?",
                    (director["user_id"],),
                )
                error = EnrollmentError(
                    "The verification code expired or its attempt limit was reached."
                )
            elif datetime.fromisoformat(challenge["expires_at"]) <= datetime.now(timezone.utc):
                db.execute(
                    "DELETE FROM director_email_enrollment_challenges WHERE user_id=?",
                    (director["user_id"],),
                )
                error = EnrollmentError("The verification code expired.")
            else:
                supplied = otp.strip()
                expected = _otp_digest(
                    key, director["user_id"], director["registered_email"], supplied
                )
                if (
                    len(supplied) != 6
                    or not supplied.isascii()
                    or not supplied.isdigit()
                    or not hmac.compare_digest(expected, challenge["otp_digest"])
                ):
                    attempts = challenge["attempts"] + 1
                    if attempts >= OTP_MAX_ATTEMPTS:
                        db.execute(
                            "DELETE FROM director_email_enrollment_challenges "
                            "WHERE user_id=?",
                            (director["user_id"],),
                        )
                    else:
                        db.execute(
                            "UPDATE director_email_enrollment_challenges "
                            "SET attempts=? WHERE user_id=?",
                            (attempts, director["user_id"]),
                        )
                    error = EnrollmentError("The verification code was not accepted.")
                else:
                    verified_at = datetime.now(timezone.utc).isoformat()
                    db.execute(
                        "UPDATE demo_users SET registered_email_verified_at=? "
                        "WHERE user_id=? AND role='Director' AND is_demo=1",
                        (verified_at, director["user_id"]),
                    )
                    db.execute(
                        "DELETE FROM director_email_enrollment_challenges "
                        "WHERE user_id=?",
                        (director["user_id"],),
                    )
        if error:
            raise error
    finally:
        db.close()
