# TheCS456Crew – Mini Group Project 2

## Project Overview

CS456 – Modern Cybersecurity

Mini Group Project 2: Secure-by-Design & Adversarial Session Analysis – Part 1 (Blue Team)

This project demonstrates secure authentication, server-side session management, and role-based access control using Python, Flask, and SQLite.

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

The setup script automatically creates a Python virtual environment, installs the required dependencies, and starts the Flask application.

The SQLite database and pre-seeded test accounts are automatically created when the application starts.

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

During initial Windows testing, all 20 automated security tests passed.

## Live Attack Simulation

With the application running (`setup.py`), open a second terminal in this folder and run:

### Windows

```powershell
.\.venv\Scripts\python.exe attack_sim.py
```

### macOS and Linux

```bash
.venv/bin/python attack_sim.py
```

The script logs in as user1, user2, and admin over HTTP and attempts anonymous access, cross-user record access (IDOR), privilege escalation to admin routes, forged `owner_id`, requests without a CSRF token, stored XSS, and replay of a logged-out session cookie. It prints PASS/FAIL for each check and a final total.

## Platform Compatibility

| Operating System | Status |
|---|---|
| Windows | Startup, authentication, and automated tests verified |
| Linux | Application startup verified |
| macOS | Testing in progress |

The Windows installation was successfully tested using Python 3.14.5.

## Project Files

| File | Description |
|---|---|
| app.py | Main Flask application |
| auth.py | User authentication and logout |
| db.py | SQLite database initialization and account seeding |
| sessions.py | Server-side session management |
| records.py | User-owned records, protected operations, and admin moderation |
| setup.py | Cross-platform automated installation and startup |
| attack_sim.py | Live attack simulation against the running application |
| requirements.txt | Python dependencies |
| tests/ | Automated security tests |
| README-sessions.md | Session management and security documentation |
| README-access-control.md | Roles, access-control requirements (A1-A5), and enforcement notes |
| .gitignore | Excludes generated files from version control |

## Database

The SQLite database is automatically generated at `instance/app.sqlite3`.

The database, virtual environment, and Python cache files are excluded from version control.

## Security Documentation

For detailed information regarding session management, Quality Attribute Scenarios, security requirements, implementation details, and known limitations, see [README-sessions.md](README-sessions.md).

## Repository

https://github.com/Kyler-Hix0n/TheCS456Crew
