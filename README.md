# SCHOOL COMMAND demo

A local-first school administration demonstration using Python, SQLite, and the
official Google authentication libraries for optional Google sign-in. No real
school data is required.

## Setup and run

Requires Python 3.10 or later.

```sh
python -m pip install -r requirements.txt
python app.py setup
python app.py
```

In GitHub Codespaces, run `python app.py` in the terminal. The server binds to
`0.0.0.0` there so Codespaces can forward port 8000; outside Codespaces it stays
bound to `127.0.0.1` for local development. In the **Ports** tab, make sure port
`8000` is forwarded, then click its **Open in Browser** button. If port 8000 is
not listed, use **Forward a Port** and enter `8000`.

The setup step creates `data/school_command.sqlite3`, seeds the fictional records,
and provisions six demo logins. On the first setup in the development environment,
randomly generated passwords are printed once in the terminal. Save them; password
hashes are stored in the database, and the passwords are not shown on later runs.
There are no built-in or production passwords. To start over from scratch, explicitly
remove the local demo database after stopping the server and run setup again.

To choose your own credentials, sign in with the Director or Principal account and
select **Configure account credentials** on the dashboard. Set a username for each
role and enter a new password wherever you want to change it; leave a password blank
to keep it as-is. Usernames must be 3–64 letters, numbers, dots, underscores, `@`,
`+`, or hyphens. New passwords must be 12–128 characters. Passwords are stored as
salted PBKDF2 hashes, never as plain text. This page is available only to Directors
and Principals and requires a valid signed-in session and CSRF token.

### Google sign-in

Google sign-in is optional and uses the Google OAuth 2.0 authorization-code flow,
the official `google-auth` and `google-auth-oauthlib` packages, server-validated
OAuth state, and Google's signed ID-token verification. It only signs in an
existing SCHOOL COMMAND account when the token's email is verified and matches that
account's login email or separately verified registered email. It never creates an
account or changes its role.
Existing email/username and password sign-in remains available.

Create a **Web application** OAuth client in Google Cloud Console and register the
exact callback URL as an authorized redirect URI:

```text
https://your-school.example/auth/google/callback
```

Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI` in the
deployment environment. For local development, use a localhost redirect URI and
the exact same URI in Google Cloud Console. `.env.example` lists the required
configuration names; keep actual client secrets out of the repository and logs.

### Password reset

The login page's **Forgot Password?** link sends a randomly generated six-digit OTP
to the email address of an existing account through the configured SMTP service.
Only a keyed HMAC digest is stored in SQLite. Codes expire after 10 minutes, allow
at most five verification attempts, and can be resent no more than once per minute.
Requests are also limited per email and client address. Responses do not disclose
whether an account exists. A successful reset requires a 12–128 character password
using at least three of lowercase letters, uppercase letters, numbers, and symbols;
the existing PBKDF2 password-hashing method is used and all of that account's
sessions are invalidated.

Configure `SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY_FILE` with a protected secret
file containing a random key of at least 32 characters, or set
`SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY` through the deployment secret manager.
Password reset uses the existing `SCHOOL_COMMAND_SMTP_*` settings documented below.
No password is sent by email.

### Verified Director email enrollment

The additive schema migration adds `registered_email` and its verification timestamp
without changing the login identifier, password hash, role, or sessions. An operator
can request an OTP for the existing account selected by its `Director` role:

```sh
python app.py enroll-director-email \
  --email director@example.com \
  --database /path/to/school_command.sqlite3
python app.py verify-director-email \
  --database /path/to/school_command.sqlite3
```

The enrollment command saves the address as pending and sends a 6-digit OTP. It never
marks the address verified from configuration or command input alone. Enter the OTP
only at the hidden prompt from the second command; codes expire after 10 minutes and
are limited to five attempts. A unique database index and an account-collision check
prevent associating the address with another account. This enrollment process does
not change login credentials or grant sign-in access on its own.

Configure these deployment variables before requesting the OTP:

- `SCHOOL_COMMAND_ENROLLMENT_HMAC_KEY_FILE`: secret-file path containing a random
  key of at least 32 characters (or `SCHOOL_COMMAND_ENROLLMENT_HMAC_KEY` supplied by
  the deployment secret manager). The OTP digest is keyed with this value.
- `SCHOOL_COMMAND_SMTP_HOST` and `SCHOOL_COMMAND_SMTP_FROM`.
- `SCHOOL_COMMAND_SMTP_PORT`: optional SMTP port, default `587`. STARTTLS is required.
- `SCHOOL_COMMAND_SMTP_USERNAME` and, when authenticating,
  `SCHOOL_COMMAND_SMTP_PASSWORD_FILE` (or `SCHOOL_COMMAND_SMTP_PASSWORD` supplied by
  the deployment secret manager).

Keep key and SMTP password values in the deployment secret manager or protected
secret files; never put them in source, logs, command-line arguments, or Git. The
enrollment process does not log the OTP. A failed SMTP send leaves the email
unverified and removes that attempt's challenge so the operator can retry.

Outside Codespaces, open <http://127.0.0.1:8000>. In Codespaces, use the forwarded
port URL shown in the **Ports** tab. Sign in using the configured username and
password for any Director, Principal, Class Teacher, Subject Teacher, Parent, or
Technical Team account. `SCHOOL_COMMAND_ENV=production` suppresses
credential display. Set `SCHOOL_COMMAND_DEMO_PASSWORD` to a unique password of at
least 12 characters before first production startup. This standalone demo does not
implement production identity management and should not be used as a system of record
for real student or payment data.

The server also initializes and seeds the database on first startup if the database
is empty. It does not reseed on ordinary restarts. The dashboard and module pages
query SQLite records rather than hardcoding statistics. All pages show a DEMO MODE
banner, demo rows are marked as demo, and bus coordinates are labeled simulated.

## Container deployment

The application is designed to run in an OCI-compatible container. Its web server
and database use the Python standard library; Google sign-in uses the declared
Google authentication dependencies. It binds to `0.0.0.0`, reads `PORT` (default `8000`), and serves
`GET /health` for platform health checks.

```sh
docker compose up --build -d
curl http://127.0.0.1:8000/health
```

Use Docker Compose 2.26 or later for its environment-backed secret support. Supply
`SCHOOL_COMMAND_DEMO_PASSWORD` to the Compose process through your deployment secret
manager (do not put it in a command-line argument or commit it to a file). Compose
mounts it as `/run/secrets/demo_password`; the application also accepts
`SCHOOL_COMMAND_DEMO_PASSWORD_FILE` for other secret-file mounts, or
`SCHOOL_COMMAND_DEMO_PASSWORD` directly when a platform has no secret-file support.
The password must be 12–128 characters. On a fresh production database the app
refuses to create accounts without a valid configured password. It never writes the
password to production logs.

For an interactive deployment shell, enter the secret without echoing it and keep it
only in the current shell environment:

```sh
read -rsp 'Demo password: ' SCHOOL_COMMAND_DEMO_PASSWORD
export SCHOOL_COMMAND_DEMO_PASSWORD
docker compose up --build -d
unset SCHOOL_COMMAND_DEMO_PASSWORD
```

Set these other environment variables on the platform:

- `SCHOOL_COMMAND_ENV=production`
- `SCHOOL_COMMAND_DATABASE=/data/school_command.sqlite3`
- `PORT=<the platform-assigned port>`
- `COOKIE_SECURE=true` when TLS terminates at a reverse proxy

Mount a persistent volume at `/data`. The included Docker Compose volume demonstrates
the required persistence. Do not mount an ephemeral filesystem or `/tmp` for the SQLite
database. The six demo account usernames are `director.demo@schoolcommand.local`,
`principal.demo@schoolcommand.local`, `teacher.demo@schoolcommand.local`,
`subject.demo@schoolcommand.local`, `parent.demo@schoolcommand.local`, and
`technical.demo@schoolcommand.local`; a fresh production database uses the configured
demo password for these accounts. Passwords are stored only as salted hashes and
cannot be retrieved from the database. Once signed in, a Director or Principal can
set per-account credentials from **Configure account credentials**. To recover access
when no demo password is known, set a new deployment secret and run:

```sh
docker compose run --rm --no-deps school-command python app.py set-demo-password
```

This explicitly updates all demo accounts and creates a validated rollback backup
first; it does not reseed or reset student data. Providers with persistent volumes may
use the Dockerfile directly and mount their secret at a protected file path.

### Migrating an existing SQLite database

The Compose service never deletes or replaces the database. Its named volume persists
through container recreation and `docker compose down` (do not use `down -v` when you
need to keep the volume). Before migrating, create and validate a backup, then stop
the old app:

```sh
python app.py backup --database ./data/school_command.sqlite3
BACKUP_FILE='REPLACE_WITH_GENERATED_FILENAME.sqlite3'
python app.py validate-backup --database "./data/backups/$BACKUP_FILE"
docker compose down
```

With the source database server stopped and the deployment secret available to Compose,
copy the chosen validated backup into the still-empty Compose volume. The command
checks that the destination file does not exist, so it will not overwrite a database:

```sh
BACKUP_FILE='REPLACE_WITH_GENERATED_FILENAME.sqlite3'
docker compose run --rm --no-deps \
  -v "$PWD/data/backups:/migration:ro" \
  -e BACKUP_FILE="$BACKUP_FILE" \
  --entrypoint sh school-command -c \
  'set -eu; test -f "/migration/$BACKUP_FILE"; test ! -e /data/school_command.sqlite3; cp "/migration/$BACKUP_FILE" /data/school_command.sqlite3; chmod 600 /data/school_command.sqlite3'
docker compose up --build -d
curl --fail http://127.0.0.1:8000/health
```

Replace `REPLACE_WITH_GENERATED_FILENAME.sqlite3` with the validated backup’s filename.
If the destination already exists, stop and inspect it rather than deleting or replacing it. The startup
migration makes its own validated pre-upgrade backup. Verify preserved student, staff,
fee, and attendance records in the application before retiring the source copy.

### Backup and restore

Create a consistent SQLite online backup in the persistent volume and validate it:

```sh
docker compose exec school-command \
  python app.py backup --database /data/school_command.sqlite3
docker compose exec school-command \
  python app.py validate-backup --database /data/backups/<backup-file>.sqlite3
```

To restore, stop the container, download/export the selected backup outside the running
database, and retain an additional copy of the active database. Validate the selected
backup with `python app.py validate-backup`. Copy it to a new candidate filename in
`/data`, validate that candidate, then only after operator confirmation move the active
database aside and move the candidate into place. For a backup already in the persistent
volume, the following performs those steps while the app is stopped and checks that
neither the candidate nor the prior-database filename already exists:

```sh
BACKUP_FILE='REPLACE_WITH_GENERATED_FILENAME.sqlite3'
docker compose stop school-command
docker compose run --rm --no-deps \
  -e BACKUP_FILE="$BACKUP_FILE" \
  --entrypoint sh school-command -c \
  'set -eu
   test -f "/data/backups/$BACKUP_FILE"
   test ! -e /data/school_command.sqlite3.candidate
   python app.py backup --database /data/school_command.sqlite3
   cp "/data/backups/$BACKUP_FILE" /data/school_command.sqlite3.candidate
   python app.py validate-backup --database /data/school_command.sqlite3.candidate
   PREVIOUS="/data/school_command.sqlite3.previous-$(date -u +%Y%m%dT%H%M%SZ)"
   test ! -e "$PREVIOUS"
   mv /data/school_command.sqlite3 "$PREVIOUS"
   mv /data/school_command.sqlite3.candidate /data/school_command.sqlite3'
docker compose up -d
curl --fail http://127.0.0.1:8000/health
```

Replace the placeholder with the selected backup filename. Review and retain the new
`*.previous-*` file and generated rollback backup until `/health` and student, staff,
fee, and attendance records are verified. Never restore over a running SQLite database
or use `docker compose down -v` as a database reset.

## Demo coverage

The idempotent generator creates 240 students in Nursery through Class XII, 30
teachers, 18 non-teaching staff, 30 class sections, 30 school days of attendance,
student fee accounts and payment history, 8 buses, 65 BenQ smart boards and
maintenance entries, 14 technical issues, 12 announcements with per-user read
states, and examination records/report-card summaries. Demo records have
`is_demo=1`; stable demo IDs and unique constraints keep relationships consistent.

Available views include the dashboard, student and staff directories, classes and
section rosters, attendance, fee accounts and payment history, transport, smart
boards and maintenance history, technical issues, announcements, examination
records, and report-card summaries. The Examinations dashboard shortcut opens the
existing academic-records and mark-management view rather than duplicating it.
Dashboard statistics and module shortcuts open their corresponding views, with
filters applied where relevant. Module pages include navigation back to the
dashboard and role-scoped side navigation.
The directories and relevant operational views include database-backed searches and
combined filters with a clear action. Directors and Principals can add, view, edit,
and deactivate student records. Deactivation retains the student row and related
history; newly added student records are stored as non-demo rows and are never
deleted by a demo-data reset.
From a student profile, administrators can edit personal, class, contact, and status
details; adjust fee category, total, and due date; and assign, change, or remove a
bus assignment. Fee edits preserve recorded payments and recalculate the balance.
Administrators can edit bus details and simulated coordinates, and cannot deactivate
a bus while an active student remains assigned to it. Transport assignments and bus
status remain visible in student profiles. Examination records support mark and
detail edits, validated maximum marks, duplicate prevention, and administrator-only
deletion when no related records prevent it. Report-card summaries are weighted by
total marks over total possible marks and separated by academic session.

Student, staff, attendance, and payment tables use server-side pagination with
25/50/100-row page sizes. Page links retain the active search and filters and show
the current page and total matching records.

Directors and Principals can open **Audit history** and **Database backups** from
the dashboard. Audit history records the actor, action, record type/reference, and
UTC timestamp for student, staff, fee, payment, attendance, bus, examination, and
technical-issue changes. It excludes field values, passwords, session tokens, and
other credentials. Backups use SQLite's online backup API, receive unique names,
and are validated for database integrity and foreign-key violations before they
become downloadable. Backup files and their directory are restricted to the local
account where supported by the operating system.

Sprint 3 attendance management includes:

- class- and section-based daily attendance registers for authorized principals,
  directors, and class teachers, with mark-all-present and individual corrections;
- duplicate-safe attendance edits, date-wise summaries, absent-student filters, and
  student history with date ranges and overall attendance percentages;
- attendance writes restricted server-side to administrators and class teachers'
  assigned homeroom sections; parents can view only linked students, and subject
  teachers retain the existing absence of attendance-module permission;

Sprint 3B attendance reporting includes:

- student-, class-, section-, and date-wise summaries based on recorded attendance;
- monthly summaries and low-attendance alerts with configurable thresholds;
- filtered CSV exports restricted to administrators and class teachers' assigned
  sections; parent reports remain limited to linked children.

Other Phase 2 operational features include:

- recording fee payments and recalculating fee balances;
- updating smart-board status and technical issue workflows;
- creating announcements and marking visible announcements as read;
- database-backed payment and report-card filters;
- CSV exports for payment history and report cards.

## Role-based access

The Director and Principal can access every module. Class Teachers are limited to
their homeroom sections; Subject Teachers are limited to their assigned sections
and subjects. Parents are limited to students explicitly linked to their account.
Technical Team accounts can access only smart boards and technical issues. The
server checks module access and record scope on every page and write request; hidden
navigation links are not the authorization boundary. Unknown roles receive no
module access. Sessions use opaque, hashed tokens, expire after 12 hours, and
require CSRF tokens for sign-in and other state-changing requests. Signing out
invalidates the server-side session. Failed sign-ins are limited to five attempts
per account-and-client-address pair in a rolling five-minute window; this throttle
is held in process memory and resets when the server restarts.

## Reset and verification

Director and Principal accounts can reset demo data from the dashboard. The action
requires typing `RESET DEMO DATA`; it deletes and rebuilds only rows marked
`is_demo=1`, retains the provisioned demo accounts and active login, and leaves
non-demo rows untouched. Foreign-key constraints also prevent removal if another
record depends on a demo record. For example, a newly added student may reference a
demo class section or bus; in that case reset is rejected and rolled back rather
than deleting the referenced data.

```sh
python app.py verify
python -m unittest discover -s tests -v
```

Verification checks minimum record counts, the 30-school-day attendance coverage,
student fee coverage, duplicate identifiers, and SQLite foreign keys. The tests
also exercise attendance marking, editing, date and history views, duplicate
prevention, role-specific access, record-level authorization, student edits, fee
balance and payment-history preservation, transport assignment, restricted
dashboards, and technical issue workflows. A separate database can be selected
with `--database /path/to/school.sqlite3` for setup, run, and verification commands.

The generated database is local runtime data and is intentionally excluded from
version control.

## Database backups and restoration

Administrators can create and download backups in the application, or use these
commands with the selected active database:

```sh
python app.py backup --database /path/to/school_command.sqlite3
python app.py validate-backup --database /path/to/backups/school-command-....sqlite3
```

Backups are written to a sibling `backups/` directory with a fresh name; an
existing backup or the active database is never overwritten. Startup also creates
a validated backup before upgrading a database whose schema version predates the
current version.

To restore, stop the server first. Validate the selected backup, create a separate
rollback backup of the current active database, then copy the chosen backup to a
new candidate path and validate that candidate. Only after explicit operator
confirmation should the candidate replace the active database file. The application
does not provide an automatic restore/overwrite action. A backup is a complete
SQLite snapshot, so restoring it preserves its real and demo records together;
restoring an older snapshot also rolls back changes made after that snapshot.

## Deploying on Render

1. Create a Render **Web Service** from this repository and select **Docker** so
   Render builds the existing `Dockerfile` at the repository root.
2. Set the service's health check path to `/health`.
3. Add a persistent disk mounted at `/data`. The SQLite database is stored at
   `/data/school_command.sqlite3`; do not deploy without persistent storage.
4. Configure these environment variables in the Render service settings:
   - `SCHOOL_COMMAND_ENV=production`
   - `SCHOOL_COMMAND_DATABASE=/data/school_command.sqlite3`
   - `COOKIE_SECURE=true`
   - `SCHOOL_COMMAND_DEMO_PASSWORD` to a unique secret of 12–128 characters,
     entered using Render's secret environment-variable field.
   - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI` from
     the registered Google OAuth web client.
   - `SCHOOL_COMMAND_PASSWORD_RESET_HMAC_KEY` with a random value of at least
     32 characters, stored as a secret.
   - `SCHOOL_COMMAND_SMTP_HOST`, `SCHOOL_COMMAND_SMTP_FROM`, and optionally
     `SCHOOL_COMMAND_SMTP_PORT`, `SCHOOL_COMMAND_SMTP_USERNAME`, and
     `SCHOOL_COMMAND_SMTP_PASSWORD` for password-reset and enrollment messages.
   The Docker image sets `HOST=0.0.0.0`; Render supplies `PORT`, which the app
   reads at startup. Do not hard-code a port.
5. Deploy and wait for `/health` to pass. Use the HTTPS service URL to open the
   app and sign in with the demo usernames and the configured demo password.

The app initializes and seeds the database only when it is empty; it does not
reset an existing database on deploy or restart. Keep the disk attached when
replacing or redeploying the service. To update demo credentials later, use the
documented `set-demo-password` command; it creates and validates a backup first.
The deployment supports both existing username/password and configured Google
sign-in, plus user password reset by verified email. The documented
`set-demo-password` command remains the operator recovery path for demo accounts.
Demo credentials are not printed in production logs.

## Installing the PWA

SCHOOL COMMAND can be installed from its HTTPS Render URL on supported Android
and desktop browsers. In Chrome on Android, use the browser menu and choose
**Install app** or **Add to Home screen**. In desktop Chrome or Edge, use the
install icon in the address bar or the browser's **Install SCHOOL COMMAND** menu
action. The installed app opens in standalone display mode.

The service worker caches only the offline notice and public static branding
assets. It does not cache pages, account data, or authenticated API responses.
When an update is available, the app offers a reload action. The offline page
explains that internet access is required: the Python backend and school modules
do not work offline.
