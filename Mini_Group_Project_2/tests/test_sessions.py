"""Tests for the session requirements. Run from the project root:  pytest"""
import hashlib
import re
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import sessions  # noqa: E402
from app import create_app  # noqa: E402

PASSWORDS = {"user1": "user1-Pass!23", "user2": "user2-Pass!23", "admin": "admin-Pass!23"}


@pytest.fixture()
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "test.sqlite3")})


@pytest.fixture()
def client(app):
    return app.test_client()


def rows(app, sql, args=()):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def sid(client):
    cookie = client.get_cookie("sid")
    return cookie.value if cookie else None


def csrf(client, path="/"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username):
    return client.post(
        "/login",
        data={"username": username, "password": PASSWORDS[username],
              "csrf_token": csrf(client, "/login")},
    )


def logout(client):
    return client.post("/logout", data={"csrf_token": csrf(client)})


# ---- identifier generation and storage -----------------------------------

def test_anonymous_visitor_gets_hardened_cookie(client):
    resp = client.get("/")
    header = resp.headers["Set-Cookie"]
    assert header.startswith("sid=")
    assert "HttpOnly" in header
    assert "SameSite=Lax" in header
    assert "Path=/" in header


def test_identifier_has_256_bits_and_is_unique(app):
    seen = set()
    for _ in range(200):
        c = app.test_client()
        c.get("/")
        token = sid(c)
        assert len(token) >= 43  # 32 random bytes, base64url without padding
        seen.add(token)
    assert len(seen) == 200


def test_only_hash_of_identifier_is_stored(app, client):
    client.get("/")
    token = sid(client)
    stored = [r[0] for r in rows(app, "SELECT token_hash FROM sessions")]
    assert token not in stored
    assert hashlib.sha256(token.encode()).hexdigest() in stored


def test_secure_flag_when_enabled(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "s.sqlite3"),
                      "SID_COOKIE_SECURE": True})
    assert "Secure" in app.test_client().get("/").headers["Set-Cookie"]


# ---- validation ----------------------------------------------------------

def test_unknown_identifier_is_not_adopted(app, client):
    client.set_cookie("sid", "attacker-chosen-value")
    client.get("/")
    assert sid(client) != "attacker-chosen-value"
    forged = hashlib.sha256(b"attacker-chosen-value").hexdigest()
    assert rows(app, "SELECT 1 FROM sessions WHERE token_hash = ?", (forged,)) == []


def test_valid_identifier_is_reused(client):
    client.get("/")
    first = sid(client)
    resp = client.get("/")
    assert "Set-Cookie" not in resp.headers
    assert sid(client) == first


def test_identifier_in_url_is_ignored(app, client):
    login(client, "user1")
    token = sid(client)
    other = app.test_client()
    assert other.get(f"/me?sid={token}").status_code == 302


# ---- lifecycle -----------------------------------------------------------

def test_identifier_rotates_on_login_and_old_one_dies(app, client):
    client.get("/")
    before = sid(client)
    assert login(client, "user1").status_code == 302
    after = sid(client)
    assert after != before

    # Fixation: someone who knew the pre-login identifier gets nothing.
    attacker = app.test_client()
    attacker.set_cookie("sid", before)
    assert attacker.get("/me").status_code == 302


def test_failed_login_does_not_authenticate(client):
    resp = client.post("/login", data={"username": "user1", "password": "wrong",
                                       "csrf_token": csrf(client, "/login")})
    assert resp.status_code == 401
    assert client.get("/me").status_code == 302


def test_logout_destroys_session_server_side(app, client):
    login(client, "user1")
    stolen = sid(client)
    assert client.get("/me").status_code == 200
    logout(client)

    assert rows(app, "SELECT 1 FROM sessions WHERE token_hash = ?",
                (hashlib.sha256(stolen.encode()).hexdigest(),)) == []
    attacker = app.test_client()
    attacker.set_cookie("sid", stolen)
    assert attacker.get("/me").status_code == 302


def test_idle_timeout(client, monkeypatch):
    login(client, "user1")
    real = sessions._now()
    monkeypatch.setattr(sessions, "_now", lambda: real + 14 * 60)
    assert client.get("/me").status_code == 200
    monkeypatch.setattr(sessions, "_now", lambda: real + 14 * 60 + 15 * 60 + 1)
    assert client.get("/me").status_code == 302


def test_absolute_timeout_even_when_active(client, monkeypatch):
    login(client, "user1")
    real = sessions._now()
    for minutes in range(10, 8 * 60, 10):  # a request every 10 minutes
        monkeypatch.setattr(sessions, "_now", lambda m=minutes: real + m * 60)
        assert client.get("/me").status_code == 200
    monkeypatch.setattr(sessions, "_now", lambda: real + 8 * 3600 + 1)
    assert client.get("/me").status_code == 302


# ---- anonymous state -----------------------------------------------------

def test_anonymous_state_persists_and_survives_login(client):
    client.post("/preferences/theme", data={"theme": "dark", "csrf_token": csrf(client)})
    assert "Theme: dark" in client.get("/").get_data(as_text=True)
    login(client, "user1")
    assert "Theme: dark" in client.get("/").get_data(as_text=True)


def test_state_is_per_session(app, client):
    client.post("/preferences/theme", data={"theme": "dark", "csrf_token": csrf(client)})
    assert "Theme: light" in app.test_client().get("/").get_data(as_text=True)


# ---- CSRF ----------------------------------------------------------------

def test_post_without_csrf_token_is_rejected(client):
    client.get("/")
    assert client.post("/preferences/theme", data={"theme": "dark"}).status_code == 403


def test_csrf_token_of_another_session_is_rejected(app, client):
    other_token = csrf(app.test_client())
    client.get("/")
    resp = client.post("/preferences/theme", data={"theme": "dark", "csrf_token": other_token})
    assert resp.status_code == 403


def test_logout_requires_post_and_csrf(client):
    login(client, "user1")
    assert client.get("/logout").status_code == 405
    assert client.post("/logout").status_code == 403
    assert client.get("/me").status_code == 200


# ---- session-linked authorization ----------------------------------------

def test_roles(app):
    anon, user, admin = app.test_client(), app.test_client(), app.test_client()
    login(user, "user1")
    login(admin, "admin")
    assert anon.get("/admin/sessions").status_code == 302
    assert user.get("/admin/sessions").status_code == 403
    assert admin.get("/admin/sessions").status_code == 200


def test_admin_revocation_ends_user_sessions(app):
    user, admin = app.test_client(), app.test_client()
    login(user, "user1")
    login(admin, "admin")
    uid = rows(app, "SELECT id FROM users WHERE username = 'user1'")[0][0]
    token = csrf(admin, "/admin/sessions")
    assert admin.post(f"/admin/sessions/{uid}/revoke",
                      data={"csrf_token": token}).status_code == 302
    assert user.get("/me").status_code == 302
    assert admin.get("/me").status_code == 200


def test_authenticated_pages_are_not_cacheable(client):
    login(client, "user1")
    assert client.get("/me").headers["Cache-Control"] == "no-store"
