"""Tests for the access-control requirements (A1-A5). Run from the project root:  pytest"""
import re
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402

PASSWORDS = {"user1": "user1-Pass!23", "user2": "user2-Pass!23", "admin": "admin-Pass!23"}


@pytest.fixture()
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "test.sqlite3")})


def rows(app, sql, args=()):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def record_ids(app, username):
    return [r[0] for r in rows(
        app,
        "SELECT r.id FROM records r JOIN users u ON u.id = r.owner_id"
        " WHERE u.username = ? ORDER BY r.id",
        (username,),
    )]


def csrf(client, path="/"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def logged_in(app, username):
    c = app.test_client()
    c.post("/login", data={"username": username, "password": PASSWORDS[username],
                           "csrf_token": csrf(c, "/login")})
    return c


# ---- seed data -------------------------------------------------------------

def test_records_are_seeded_for_both_users_once(app):
    assert len(record_ids(app, "user1")) >= 2
    assert len(record_ids(app, "user2")) >= 2
    before = rows(app, "SELECT COUNT(*) FROM records")[0][0]
    create_app({"TESTING": True, "DATABASE": app.config["DATABASE"]})  # restart
    assert rows(app, "SELECT COUNT(*) FROM records")[0][0] == before


# ---- A1: anonymous visitors get nothing -----------------------------------

@pytest.mark.parametrize("path", ["/records", "/records/1", "/records/1/edit", "/admin/records"])
def test_anonymous_get_redirects_to_login(app, path):
    resp = app.test_client().get(path)
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/login")


@pytest.mark.parametrize("path", ["/records", "/records/1/edit", "/records/1/delete",
                                  "/admin/records/1/delete"])
def test_anonymous_post_changes_nothing(app, path):
    c = app.test_client()
    before = rows(app, "SELECT id, title, body FROM records ORDER BY id")
    resp = c.post(path, data={"title": "x", "body": "y", "csrf_token": csrf(c)})
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/login")
    assert rows(app, "SELECT id, title, body FROM records ORDER BY id") == before


# ---- A2: a standard user sees and changes only their own records ---------

def test_user_lists_only_own_records(app):
    html = logged_in(app, "user1").get("/records").get_data(as_text=True)
    assert "user1 private note" in html
    assert "user2" not in html.replace("Signed in as <b>user1</b>", "")


def test_user_can_view_own_record(app):
    rid = record_ids(app, "user1")[0]
    resp = logged_in(app, "user1").get(f"/records/{rid}")
    assert resp.status_code == 200
    assert "Only user1 should ever see this." in resp.get_data(as_text=True)


def test_user_cannot_view_or_edit_other_users_record(app):
    c = logged_in(app, "user1")
    rid = record_ids(app, "user2")[0]
    for path in (f"/records/{rid}", f"/records/{rid}/edit"):
        resp = c.get(path)
        assert resp.status_code == 404
        assert "user2" not in resp.get_data(as_text=True)


def test_other_users_record_and_missing_record_look_identical(app):
    c = logged_in(app, "user1")
    other = c.get(f"/records/{record_ids(app, 'user2')[0]}")
    missing = c.get("/records/999999")
    assert other.status_code == missing.status_code == 404
    assert other.get_data() == missing.get_data()


def test_user_cannot_update_other_users_record(app):
    c = logged_in(app, "user1")
    rid = record_ids(app, "user2")[0]
    before = rows(app, "SELECT title, body FROM records WHERE id = ?", (rid,))
    resp = c.post(f"/records/{rid}/edit",
                  data={"title": "pwned", "body": "pwned", "csrf_token": csrf(c)})
    assert resp.status_code == 404
    assert rows(app, "SELECT title, body FROM records WHERE id = ?", (rid,)) == before


def test_user_cannot_delete_other_users_record(app):
    c = logged_in(app, "user1")
    rid = record_ids(app, "user2")[0]
    resp = c.post(f"/records/{rid}/delete", data={"csrf_token": csrf(c)})
    assert resp.status_code == 404
    assert rid in record_ids(app, "user2")


def test_user_can_create_update_and_delete_own_record(app):
    c = logged_in(app, "user1")
    resp = c.post("/records", data={"title": "new", "body": "hello", "csrf_token": csrf(c)})
    assert resp.status_code == 302
    rid = rows(app, "SELECT id FROM records WHERE title = 'new'")[0][0]
    assert rid in record_ids(app, "user1")

    resp = c.post(f"/records/{rid}/edit",
                  data={"title": "renamed", "body": "changed", "csrf_token": csrf(c)})
    assert resp.status_code == 302
    assert rows(app, "SELECT title, body FROM records WHERE id = ?", (rid,)) == [("renamed", "changed")]

    resp = c.post(f"/records/{rid}/delete", data={"csrf_token": csrf(c)})
    assert resp.status_code == 302
    assert rid not in record_ids(app, "user1")


# ---- A3: ownership comes from the session, never from client input -------

def test_owner_id_in_form_is_ignored_on_create(app):
    c = logged_in(app, "user1")
    user2_id = rows(app, "SELECT id FROM users WHERE username = 'user2'")[0][0]
    c.post("/records", data={"title": "forged", "body": "x", "owner_id": str(user2_id),
                             "csrf_token": csrf(c)})
    owner = rows(app, "SELECT u.username FROM records r JOIN users u ON u.id = r.owner_id"
                      " WHERE r.title = 'forged'")
    assert owner == [("user1",)]


def test_owner_id_in_form_is_ignored_on_update(app):
    c = logged_in(app, "user1")
    rid = record_ids(app, "user1")[0]
    user2_id = rows(app, "SELECT id FROM users WHERE username = 'user2'")[0][0]
    c.post(f"/records/{rid}/edit", data={"title": "t", "body": "b", "owner_id": str(user2_id),
                                         "csrf_token": csrf(c)})
    assert rid in record_ids(app, "user1")


@pytest.mark.parametrize("data", [
    {"title": "", "body": "b"},
    {"title": "t", "body": ""},
    {"title": "   ", "body": "b"},
    {"title": "x" * 101, "body": "b"},
    {"title": "t", "body": "x" * 5001},
])
def test_invalid_fields_are_rejected(app, data):
    c = logged_in(app, "user1")
    before = rows(app, "SELECT COUNT(*) FROM records")
    resp = c.post("/records", data={**data, "csrf_token": csrf(c)})
    assert resp.status_code == 400
    assert rows(app, "SELECT COUNT(*) FROM records") == before


def test_record_content_is_html_escaped(app):
    c = logged_in(app, "user1")
    c.post("/records", data={"title": "<script>alert(1)</script>", "body": "<b>x</b>",
                             "csrf_token": csrf(c)})
    rid = rows(app, "SELECT id FROM records WHERE body = '<b>x</b>'")[0][0]
    html = c.get(f"/records/{rid}").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


# ---- A4: admin-only protected operations ---------------------------------

def test_standard_user_is_forbidden_from_admin_records(app):
    c = logged_in(app, "user1")
    assert c.get("/admin/records").status_code == 403
    rid = record_ids(app, "user2")[0]
    assert c.post(f"/admin/records/{rid}/delete", data={"csrf_token": csrf(c)}).status_code == 403
    assert rid in record_ids(app, "user2")


def test_admin_lists_every_users_records(app):
    html = logged_in(app, "admin").get("/admin/records").get_data(as_text=True)
    assert "user1 private note" in html and "user2 private note" in html


def test_admin_can_delete_any_record(app):
    c = logged_in(app, "admin")
    rid = record_ids(app, "user2")[0]
    resp = c.post(f"/admin/records/{rid}/delete", data={"csrf_token": csrf(c)})
    assert resp.status_code == 302
    assert rid not in record_ids(app, "user2")
    assert c.post(f"/admin/records/{rid}/delete", data={"csrf_token": csrf(c)}).status_code == 404


def test_demoted_admin_loses_access_immediately(app):
    c = logged_in(app, "admin")
    assert c.get("/admin/records").status_code == 200
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("UPDATE users SET role = 'user' WHERE username = 'admin'")
    conn.commit()
    conn.close()
    assert c.get("/admin/records").status_code == 403


# ---- A5: state-changing record operations require the CSRF token ---------

@pytest.mark.parametrize("who,path", [
    ("user1", "/records"),
    ("user1", "/records/{own}/edit"),
    ("user1", "/records/{own}/delete"),
    ("admin", "/admin/records/{own}/delete"),
])
def test_record_writes_without_csrf_are_rejected(app, who, path):
    c = logged_in(app, who)
    own = record_ids(app, "user1")[0]
    before = rows(app, "SELECT id, title, body FROM records ORDER BY id")
    resp = c.post(path.format(own=own), data={"title": "x", "body": "y"})
    assert resp.status_code == 403
    assert rows(app, "SELECT id, title, body FROM records ORDER BY id") == before


# ---- session linkage: logout / revocation cut off record access ----------

def test_logout_cuts_off_record_access(app):
    c = logged_in(app, "user1")
    assert c.get("/records").status_code == 200
    c.post("/logout", data={"csrf_token": csrf(c)})
    assert c.get("/records").status_code == 302


def test_admin_revocation_cuts_off_record_access(app):
    victim = logged_in(app, "user1")
    assert victim.get("/records").status_code == 200
    admin = logged_in(app, "admin")
    user1_id = rows(app, "SELECT id FROM users WHERE username = 'user1'")[0][0]
    admin.post(f"/admin/sessions/{user1_id}/revoke", data={"csrf_token": csrf(admin)})
    assert victim.get("/records").status_code == 302


def test_home_page_links_match_role(app):
    anon = app.test_client().get("/").get_data(as_text=True)
    assert "/records" not in anon
    user = logged_in(app, "user1").get("/").get_data(as_text=True)
    assert "/records" in user and "/admin/records" not in user
    admin = logged_in(app, "admin").get("/").get_data(as_text=True)
    assert "/admin/records" in admin
