"""SQLite access, schema, and seed data.

The database file lives in Flask's instance folder and is addressed with
pathlib, so the same code runs on Windows, macOS, and Linux.
"""
import sqlite3
import time

from flask import current_app, g
from werkzeug.security import generate_password_hash

# PBKDF2 is in every Python build's hashlib (scrypt is not), so it is the
# portable choice. 600,000 iterations follows current OWASP guidance.
PASSWORD_METHOD = "pbkdf2:sha256:600000"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('user', 'admin'))
);

-- Server-side session state. The raw session identifier is never stored:
-- only its SHA-256 hash, so a leaked database cannot be replayed as cookies.
-- user_id IS NULL means an anonymous (pre-login) session.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    data         TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- User-owned resources for the protected operations. owner_id is always
-- taken from the server-side session, never from client input.
CREATE TABLE IF NOT EXISTS records (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_owner ON records(owner_id);

"""
# Pre-seeded test accounts required by the assignment (README must list them).
SEED_USERS = [
    ("user1", "user1-Pass!23", "user"),
    ("user2", "user2-Pass!23", "user"),
    ("admin", "admin-Pass!23", "admin"),
]

# Pre-seeded records so testers/auditors have cross-user targets.
# Format: (owner username, title, body).
SEED_RECORDS = [
    ("user1", "user1 private note", "Only user1 should ever see this."),
    ("user1", "user1 grocery list", "Eggs, milk, coffee. Private to user1."),
    ("user2", "user2 private note", "Only user2 should ever see this."),
    ("user2", "user2 bank PIN hint", "Fake secret: belongs to user2 only."),
]


def get_db():
    """Return this request's SQLite connection, opening it on first use."""
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    """Create tables and seed the test accounts if they do not exist yet."""
    db = get_db()
    db.executescript(SCHEMA)
    for username, password, role in SEED_USERS:
        exists = db.execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not exists:
            db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password, method=PASSWORD_METHOD), role),
            )
    _seed_records(db)
    db.commit()


def _seed_records(db):
    """Insert SEED_RECORDS if the records table is empty.

    - If SELECT COUNT(*) FROM records > 0: return (don't re-seed on restart).
    - For each (username, title, body): look up the user's id by username,
      INSERT INTO records (owner_id, title, body, created_at, updated_at)
      using int(time.time()) for both timestamps.
    - Caller (init_db) commits.
    """
    if db.execute("SELECT COUNT(*) FROM records").fetchone()[0] > 0:
        return
    now = int(time.time())
    for username, title, body in SEED_RECORDS:
        owner = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if owner is None:
            continue
        db.execute(
            "INSERT INTO records (owner_id, title, body, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (owner["id"], title, body, now, now),
        )


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
