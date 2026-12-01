"""Server-side session management.

This module is the bridge between authentication (auth.py) and authorization
(the decorators at the bottom, used by every protected route).

Flask's built-in `session` object is deliberately NOT used: it stores state
in a signed client-side cookie, and the assignment requires server-side
state. Here the cookie carries only an opaque random identifier.

What each request goes through (see `_load_session`):
  1. Read the identifier from the cookie (never from the URL or body).
  2. Hash it and look it up in the `sessions` table.
  3. Reject it if unknown, idle too long, or past its absolute lifetime.
  4. With no valid session, issue a NEW anonymous one. A client-supplied
     identifier is never adopted, which blocks session fixation.
  5. Set g.session and g.user for the rest of the request.
  6. For state-changing methods, require the session's CSRF token.

Public API for teammates:
  g.user                      sqlite3.Row (id, username, role) or None
  g.session                   Session object (get/set per-session data)
  login_user(user_id)         rotate the identifier and bind it to the user
  logout_user()               destroy the session server-side
  destroy_user_sessions(id)   revoke every session of one user
  @login_required             route needs an authenticated user
  @role_required("admin")     route needs a specific role
  csrf_token()                available in templates as {{ csrf_token() }}
"""
import functools
import hashlib
import hmac
import json
import secrets
import time

from flask import abort, current_app, g, redirect, request, url_for

from db import get_db

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

DEFAULTS = {
    "SID_COOKIE_NAME": "sid",
    # Off by default because the graded setup is plain http://localhost.
    # Set COOKIE_SECURE=1 whenever the app is served over HTTPS.
    "SID_COOKIE_SECURE": False,
    "SID_COOKIE_SAMESITE": "Lax",
    "SESSION_IDLE_TIMEOUT": 15 * 60,          # seconds without a request
    "SESSION_ABSOLUTE_TIMEOUT": 8 * 60 * 60,  # seconds since creation
    "SESSION_TOKEN_BYTES": 32,                # 32 bytes = 256 bits of entropy
}


def _now():
    return int(time.time())


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Session:
    """One row of the server-side session store."""

    def __init__(self, row):
        self.token_hash = row["token_hash"]
        self.user_id = row["user_id"]
        self.csrf_token = row["csrf_token"]
        self.data = json.loads(row["data"])
        self.created_at = row["created_at"]
        self.last_seen_at = row["last_seen_at"]

    @property
    def is_authenticated(self):
        return self.user_id is not None

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        """Store a small JSON-serializable value in server-side session state."""
        self.data[key] = value
        db = get_db()
        db.execute(
            "UPDATE sessions SET data = ? WHERE token_hash = ?",
            (json.dumps(self.data), self.token_hash),
        )
        db.commit()


# --------------------------------------------------------------------------
# Store operations
# --------------------------------------------------------------------------

def _create(user_id=None, data=None):
    """Create a session row and queue its cookie for the response."""
    token = secrets.token_urlsafe(current_app.config["SESSION_TOKEN_BYTES"])
    now = _now()
    db = get_db()
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf_token, data, created_at, last_seen_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (_hash(token), user_id, secrets.token_urlsafe(32), json.dumps(data or {}), now, now),
    )
    db.commit()
    g._sid_to_set = token  # written to the cookie in _save_cookie
    row = db.execute(
        "SELECT * FROM sessions WHERE token_hash = ?", (_hash(token),)
    ).fetchone()
    return Session(row)


def _delete(token_hash):
    db = get_db()
    db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    db.commit()


def _lookup(token):
    """Return the live Session for a presented identifier, or None."""
    if not token or len(token) > 256:
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM sessions WHERE token_hash = ?", (_hash(token),)
    ).fetchone()
    if row is None:
        return None
    now = _now()
    idle = now - row["last_seen_at"] > current_app.config["SESSION_IDLE_TIMEOUT"]
    too_old = now - row["created_at"] > current_app.config["SESSION_ABSOLUTE_TIMEOUT"]
    if idle or too_old:
        _delete(row["token_hash"])
        return None
    db.execute(
        "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
        (now, row["token_hash"]),
    )
    db.commit()
    return Session(row)


def purge_expired():
    """Delete every expired row. Expired rows are already rejected on lookup;
    this only keeps the table from growing."""
    now = _now()
    db = get_db()
    db.execute(
        "DELETE FROM sessions WHERE last_seen_at < ? OR created_at < ?",
        (
            now - current_app.config["SESSION_IDLE_TIMEOUT"],
            now - current_app.config["SESSION_ABSOLUTE_TIMEOUT"],
        ),
    )
    db.commit()


# --------------------------------------------------------------------------
# Lifecycle API used by auth.py
# --------------------------------------------------------------------------

def login_user(user_id):
    """Bind the visitor to `user_id` under a brand-new identifier.

    The pre-login session is destroyed, so an identifier an attacker planted
    or observed before login is worthless afterwards. Anonymous preferences
    (e.g. theme) are carried over; the CSRF token is regenerated.
    """
    old = g.session
    _delete(old.token_hash)
    g.session = _create(user_id=user_id, data=old.data)
    g.user = _load_user(user_id)


def logout_user():
    """Destroy the session server-side and fall back to a fresh anonymous one."""
    _delete(g.session.token_hash)
    g.session = _create()
    g.user = None


def destroy_user_sessions(user_id):
    """Revoke every session of a user (admin action, password change, ...)."""
    db = get_db()
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    db.commit()


def csrf_token():
    return g.session.csrf_token


# --------------------------------------------------------------------------
# Request hooks
# --------------------------------------------------------------------------

def _load_user(user_id):
    # Looked up on every request, so a deleted user or a changed role takes
    # effect immediately rather than living on inside the session.
    return get_db().execute(
        "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def _load_session():
    g.user = None
    g.session = None
    g._sid_to_set = None
    if request.endpoint == "static":
        return None

    session = _lookup(request.cookies.get(current_app.config["SID_COOKIE_NAME"]))
    if session is not None and session.is_authenticated:
        g.user = _load_user(session.user_id)
        if g.user is None:  # account no longer exists
            _delete(session.token_hash)
            session = None
    if session is None:
        session = _create()
    g.session = session

    if request.method not in SAFE_METHODS:
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        if not hmac.compare_digest(sent.encode(), session.csrf_token.encode()):
            abort(403, description="Missing or invalid CSRF token.")
    return None


def _save_cookie(response):
    token = g.get("_sid_to_set")
    if token:
        response.set_cookie(
            current_app.config["SID_COOKIE_NAME"],
            token,
            max_age=current_app.config["SESSION_ABSOLUTE_TIMEOUT"],
            httponly=True,
            secure=current_app.config["SID_COOKIE_SECURE"],
            samesite=current_app.config["SID_COOKIE_SAMESITE"],
            path="/",
        )
    if g.get("user") is not None:
        # Keep private pages out of browser and proxy caches (back button
        # after logout, shared computers).
        response.headers["Cache-Control"] = "no-store"
    return response


def init_app(app):
    for key, value in DEFAULTS.items():
        app.config.setdefault(key, value)
    app.before_request(_load_session)
    app.after_request(_save_cookie)
    app.jinja_env.globals["csrf_token"] = csrf_token
    with app.app_context():
        purge_expired()


# --------------------------------------------------------------------------
# Authorization decorators (session-linked access control)
# --------------------------------------------------------------------------

def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login"))
            if g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
