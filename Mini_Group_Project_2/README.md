# TheCS456Crew – Mini Group Project 2

## Project Overview

CS456 – Modern Cybersecurity

Mini Group Project 2: Secure-by-Design & Adversarial Session Analysis – Part 1 (Blue Team)

**Team Name:** LlamaMario

This project demonstrates secure authentication, server-side session management, resource ownership enforcement, and role-based access control using Python, Flask, and SQLite.

The application supports three user states:

- Anonymous visitors
- Authenticated standard users
- Authenticated administrators

Standard users can create, view, edit, and delete their own private records. Administrators can list and delete records belonging to any user, view active sessions, and revoke user sessions.

## Prerequisites

- Python 3
- Git
- Internet connection for initial dependency installation

SQLite is included with Python. No external database service or Docker installation is required.

## Installation and Setup

Clone the repository:

```bash
git clone https://github.com/Kyler-Hix0n/TheCS456Crew.git
cd TheCS456Crew/Mini_Group_Project_2
```

### Windows

```powershell
py setup.py
```

### macOS and Linux

```bash
python3 setup.py
```

The setup script automatically creates a Python virtual environment if one does not already exist, installs the required dependencies, and starts the Flask application.

The SQLite database, pre-seeded test accounts, and sample private records are automatically initialized when the application starts.

Manual activation of the virtual environment is not required.

## Accessing the Application

Once the application is running, open the following URL in a web browser:

http://localhost:8000

- Host: 127.0.0.1
- Port: 8000

To stop the application, press Ctrl+C in the terminal.

## Pre-Seeded Test Accounts

| Username | Password | Role |
|---|---|---|
| user1 | user1-Pass!23 | Standard User |
| user2 | user2-Pass!23 | Standard User |
| admin | admin-Pass!23 | Administrator |

These credentials are provided for local testing and security auditing.

## Pre-Seeded Records

The database automatically creates four sample private records when the records table is empty.

| Record ID (Fresh Database) | Owner | Record Title |
|---|---|---|
| 1 | user1 | user1 private note |
| 2 | user1 | user1 grocery list |
| 3 | user2 | user2 private note |
| 4 | user2 | user2 bank PIN hint |

These records allow testers and auditors to verify resource ownership and access-control restrictions without manually creating records.

Record IDs may differ if the database has previously been modified.

## Application Features and Access Control

| Operation | Anonymous Visitor | Standard User | Administrator |
|---|---|---|---|
| Change theme preference | Yes | Yes | Yes |
| View own session | No | Yes | Yes |
| Create personal records | No | Yes | Yes |
| View personal records | No | Yes | Yes |
| Edit personal records | No | Yes | Yes |
| Delete personal records | No | Yes | Yes |
| List all users' records | No | No | Yes |
| Delete other users' records | No | No | Yes |
| View active sessions | No | No | Yes |
| Revoke user sessions | No | No | Yes |

Resource ownership is enforced server-side using the authenticated user's session-bound identity. Client-supplied owner IDs are not trusted.

Attempts to access, modify, or delete another user's private records are rejected with HTTP 404. Standard users attempting to access administrator-only operations receive HTTP 403.

## Application Routes

| Route | Description | Required Access |
|---|---|---|
| `/` | Application homepage | Public |
| `/login` | Login page | Public |
| `/me` | View current session information | Authenticated |
| `/records` | List and create personal records | Authenticated |
| `/records/<id>` | View a personal record | Record owner |
| `/records/<id>/edit` | View edit form or update a personal record | Record owner |
| `/records/<id>/delete` | Delete a personal record (POST) | Record owner |
| `/admin/records` | List all users' records | Administrator |
| `/admin/records/<id>/delete` | Delete any record (POST) | Administrator |
| `/admin/sessions` | View active sessions | Administrator |
| `/admin/sessions/<user_id>/revoke` | Revoke a user's sessions (POST) | Administrator |
| `/logout` | End the current authenticated session (POST) | Authenticated |

State-changing requests require a valid session-bound CSRF token.

## Automated Testing

After completing the initial setup, stop the application and run the following command.

### Windows

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### macOS and Linux

```bash
.venv/bin/python -m pytest -v
```

### Automated Testing Results

All 55 automated tests passed during Windows testing using Python 3.14.5 and pytest 9.2.0.

| Test Suite | Tests | Passed | Failed |
|---|---:|---:|---:|
| test_records.py | 35 | 35 | 0 |
| test_sessions.py | 20 | 20 | 0 |
| Total | 55 | 55 | 0 |

Total execution time: 81.29 seconds.

The automated tests cover:

- Authentication and anonymous access restrictions
- Session identifier entropy and secure generation
- Session fixation protection
- Session expiration and logout invalidation
- Server-side session storage
- Resource ownership enforcement
- Unauthorized cross-user viewing, editing, updating, and deletion
- Administrator access restrictions
- Administrator session revocation
- Administrator demotion
- CSRF protection
- Input validation
- HTML escaping
- Rejection of client-supplied resource ownership information

## Manual Authorization Testing

Additional manual testing was performed using both standard user accounts.

The following results were verified on Windows using the pre-seeded records:

| Account | Requested Route | Expected Result | Actual Result |
|---|---|---|---|
| user1 | `/records/3` | Access denied | Passed |
| user1 | `/records/4` | Access denied | Passed |
| user2 | `/records/1` | Access denied | Passed |
| user2 | `/records/2` | Access denied | Passed |
| user2 | `/records/1/edit` | HTTP 404 | Passed |
| user2 | `/records/2/edit` | HTTP 404 | Passed |
| user2 | `/admin/records` | HTTP 403 | Passed |
| user2 | `/admin/sessions` | HTTP 403 | Passed |

These results confirm that the tested cross-user resource restrictions and administrator access controls function as intended.

## Live Attack Simulation

With the application running through `setup.py`, open a second terminal in the project directory and run:

### Windows

```powershell
.\.venv\Scripts\python.exe attack_sim.py
```

### macOS and Linux

```bash
.venv/bin/python attack_sim.py
```

The script logs in as user1, user2, and admin over HTTP and attempts:

- Anonymous access to protected resources
- Cross-user record access (IDOR)
- Privilege escalation to administrator routes
- Forged `owner_id` values
- Requests without a CSRF token
- Stored cross-site scripting (XSS)
- Replay of a logged-out session cookie

The script prints PASS/FAIL for each check and a final total.

This script is intended for testing the local project application.

## Platform Compatibility

| Operating System | Status |
|---|---|
| Windows | Startup, authentication, manual authorization testing, and all 55 automated tests verified |
| Linux | Application startup verified |
| macOS | Testing in progress |

The Windows installation was successfully tested using Python 3.14.5.

The setup script uses operating-system-specific virtual environment paths and does not require manual virtual environment activation.

## Project Files

| File | Description |
|---|---|
| app.py | Main Flask application and route registration |
| auth.py | User authentication and logout |
| db.py | SQLite database initialization, account seeding, and record seeding |
| sessions.py | Server-side session management and session security |
| records.py | User-owned records, ownership enforcement, protected operations, and administrator moderation |
| setup.py | Cross-platform automated installation and startup |
| attack_sim.py | Live attack simulation against the running application |
| requirements.txt | Python dependencies |
| tests/test_records.py | Automated record management and authorization tests |
| tests/test_sessions.py | Automated session management tests |
| README.md | General project documentation and installation instructions |
| README-sessions.md | Session management and security documentation |
| README-access-control.md | Roles, access-control requirements, and enforcement notes |
| .gitignore | Excludes generated files from version control |

## Database

The SQLite database is automatically generated at `instance/app.sqlite3`.

The database contains three primary tables:

- `users`: User accounts, password hashes, and roles.
- `sessions`: Server-side session state, hashed session identifiers, CSRF tokens, and timestamps.
- `records`: Private user-owned records and their associated ownership information.

Passwords are stored using salted PBKDF2-SHA256 hashes with 600,000 iterations.

The database, virtual environment, and Python cache files are excluded from version control.

Existing accounts and records are preserved during normal application restarts. If the records table is completely empty, the four sample records will be recreated during initialization.

## Security Documentation

For detailed information regarding Quality Attribute Scenarios, security requirements, implementation details, and known limitations, see:

- [Project Specifications PDF](MP2.1-LlamaMario.pdf) – Official team
  specifications, Quality Attribute Scenarios, security requirements,
  and enforcement details.
- [README-sessions.md](README-sessions.md) – Server-side session management and session security.
- [README-access-control.md](README-access-control.md) – Resource ownership, role-based access control, and protected operations.

## Known Limitations

- The application is intended for local testing and educational security auditing.
- Local traffic uses HTTP rather than HTTPS.
- The Secure cookie flag can be enabled using the `COOKIE_SECURE=1` environment variable when HTTPS is configured.
- Login rate limiting and account lockout are not currently implemented.
- Pre-seeded credentials are publicly documented for testing and should not be used in production.
- Passing the automated security tests does not guarantee that the application is free of vulnerabilities.

## Repository

https://github.com/Kyler-Hix0n/TheCS456Crew