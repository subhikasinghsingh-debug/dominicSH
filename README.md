# SCHOOL COMMAND demo

A self-contained, local-first school administration demonstration. It uses Python's
standard library and SQLite; no cloud account, dependency installation, or real
school data is required.

## Setup and run

Requires Python 3.10 or later.

```sh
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

Outside Codespaces, open <http://127.0.0.1:8000>. In Codespaces, use the forwarded
port URL shown in the **Ports** tab. Sign in using the configured username and
password for any Director, Principal, Class Teacher, Subject Teacher, Parent, or
Technical Team account. `SCHOOL_COMMAND_ENV=production` suppresses
credential display; this standalone demo is intended for local development and does
not implement production identity management or internet-facing deployment.

The server also initializes and seeds the database on first startup if the database
is empty. It does not reseed on ordinary restarts. The dashboard and module pages
query SQLite records rather than hardcoding statistics. All pages show a DEMO MODE
banner, demo rows are marked as demo, and bus coordinates are labeled simulated.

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
