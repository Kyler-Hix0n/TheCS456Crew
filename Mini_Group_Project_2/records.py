"""User-owned records and the protected operations on them.

Covers the assignment's authorization requirements:
  - standard users may view/modify ONLY their own records
  - administrators may view/delete ANY record
  - protected op #1: viewing private records  (list_records, view_record)
  - protected op #2: updating/deleting records (update_record, delete_record)

Golden rule for every function in this file:
  The owner is ALWAYS g.user["id"] (from the server-side session).
  Never read a user id / owner id from the URL, query string, or form.
  Put the ownership check INSIDE the SQL (WHERE id = ? AND owner_id = ?).

Every POST form rendered here needs:
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
(sessions.py already rejects POSTs without it with a 403.)

Do not use |safe on titles/bodies in templates; let Jinja autoescape them.
"""
from flask import Blueprint, abort, g, redirect, render_template_string, request, url_for

import sessions
from db import get_db

bp = Blueprint("records", __name__)

# Field limits used by _validate_fields.
TITLE_MAX = 100
BODY_MAX = 5000

# --------------------------------------------------------------------------
# Templates (fill in with HTML, same style as app.py / auth.py)
# --------------------------------------------------------------------------

# List of the caller's records + a "new record" form (POST /records).
LIST_PAGE = """
<!doctype html>
<title>My records</title>
<h1>My records</h1>
<p>Signed in as <b>{{ g.user['username'] }}</b>. You can only see records you own.</p>
{% if records %}
<ul>
{% for r in records %}
  <li><a href="{{ url_for('records.view_record', record_id=r['id']) }}">{{ r['title'] }}</a></li>
{% endfor %}
</ul>
{% else %}
<p>You have no records yet.</p>
{% endif %}
<h2>New record</h2>
<form method="post" action="{{ url_for('records.create_record') }}">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <label>Title <input name="title" maxlength="{{ title_max }}" required></label><br>
  <label>Body<br><textarea name="body" rows="4" cols="50" maxlength="{{ body_max }}" required></textarea></label><br>
  <button type="submit">Create</button>
</form>
<p><a href="{{ url_for('index') }}">Home</a></p>
"""

# One record, with Edit link and Delete form (POST, csrf_token).
DETAIL_PAGE = """
<!doctype html>
<title>Record</title>
<h1>{{ record['title'] }}</h1>
<p style="white-space:pre-wrap">{{ record['body'] }}</p>
<p><a href="{{ url_for('records.edit_record_form', record_id=record['id']) }}">Edit</a></p>
<form method="post" action="{{ url_for('records.delete_record', record_id=record['id']) }}">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <button type="submit">Delete</button>
</form>
<p><a href="{{ url_for('records.list_records') }}">Back</a></p>
"""

# Edit form pre-filled with the record's current title/body (POST, csrf_token).
EDIT_PAGE = """
<!doctype html>
<title>Edit record</title>
<h1>Edit record</h1>
<form method="post" action="{{ url_for('records.update_record', record_id=record['id']) }}">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <label>Title <input name="title" value="{{ record['title'] }}" maxlength="{{ title_max }}" required></label><br>
  <label>Body<br><textarea name="body" rows="4" cols="50" maxlength="{{ body_max }}" required>{{ record['body'] }}</textarea></label><br>
  <button type="submit">Save</button>
</form>
<p><a href="{{ url_for('records.view_record', record_id=record['id']) }}">Cancel</a></p>
"""

# Admin view: every record with its owner's username and a delete form.
ADMIN_LIST_PAGE = """
<!doctype html>
<title>All records</title>
<h1>All records (admin)</h1>
<table border="1" cellpadding="4">
<tr><th>ID</th><th>Owner</th><th>Title</th><th></th></tr>
{% for r in records %}
<tr>
  <td>{{ r['id'] }}</td><td>{{ r['username'] }}</td><td>{{ r['title'] }}</td>
  <td><form method="post" action="{{ url_for('records.admin_delete_record', record_id=r['id']) }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Delete</button></form></td>
</tr>
{% else %}
<tr><td colspan="4">No records.</td></tr>
{% endfor %}
</table>
<p><a href="{{ url_for('index') }}">Home</a></p>
"""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _owned_record_or_404(record_id):
    """Return the record row only if the CURRENT user owns it.

    - SELECT id, owner_id, title, body, created_at, updated_at FROM records
      WHERE id = ? AND owner_id = ?    -- with (record_id, g.user["id"])
    - If no row: abort(404). Use 404, not 403, so a user cannot tell whether
      another user's record id exists.
    - This is the ONE place ownership is checked for reads; every per-user
      route that loads a single record must call it.
    Enforces: A2
    """
    record = get_db().execute(
        "SELECT id, owner_id, title, body, created_at, updated_at FROM records"
        " WHERE id = ? AND owner_id = ?",
        (record_id, g.user["id"]),
    ).fetchone()
    if record is None:
        abort(404)
    return record


def _validate_fields(form):
    """Read and validate title/body from a submitted form.

    - title = form.get("title", "").strip(); body likewise.
    - Require 1..TITLE_MAX chars for title, 1..BODY_MAX chars for body,
      otherwise abort(400).
    - Return (title, body) ONLY. Deliberately ignore any other field such as
      "owner_id" or "id" that an attacker might add to the form.
    Enforces: A3
    """
    title = form.get("title", "").strip()
    body = form.get("body", "").strip()
    if not (1 <= len(title) <= TITLE_MAX) or not (1 <= len(body) <= BODY_MAX):
        abort(400, description="Title and body are required and must be within length limits.")
    return title, body


# --------------------------------------------------------------------------
# Standard-user routes (own records only)
# --------------------------------------------------------------------------

@bp.get("/records")
@sessions.login_required
def list_records():
    """Protected op #1: list the caller's own records.

    - SELECT ... FROM records WHERE owner_id = ? ORDER BY updated_at DESC
      with g.user["id"].
    - Render LIST_PAGE with records=rows.
    - Anonymous visitors never get here (login_required -> 302 /login).
    Enforces: A1, A2
    """
    rows = get_db().execute(
        "SELECT id, title, updated_at FROM records WHERE owner_id = ?"
        " ORDER BY updated_at DESC, id DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template_string(
        LIST_PAGE, records=rows, title_max=TITLE_MAX, body_max=BODY_MAX
    )


@bp.post("/records")
@sessions.login_required
def create_record():
    """Create a record owned by the caller.

    - (title, body) = _validate_fields(request.form)
    - INSERT INTO records (owner_id, title, body, created_at, updated_at)
      VALUES (g.user["id"], title, body, now, now)   -- now = sessions._now()
    - commit, then redirect to url_for("records.list_records").
    - CSRF is already checked by sessions.py before this runs.
    Enforces: A3, A5
    """
    title, body = _validate_fields(request.form)
    now = sessions._now()
    db = get_db()
    db.execute(
        "INSERT INTO records (owner_id, title, body, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (g.user["id"], title, body, now, now),
    )
    db.commit()
    return redirect(url_for("records.list_records"))


@bp.get("/records/<int:record_id>")
@sessions.login_required
def view_record(record_id):
    """Protected op #1: show one of the caller's records.

    - record = _owned_record_or_404(record_id)
    - Render DETAIL_PAGE with record=record.
    - Another user's id -> 404 (from the helper).
    Enforces: A1, A2
    """
    record = _owned_record_or_404(record_id)
    return render_template_string(DETAIL_PAGE, record=record)


@bp.get("/records/<int:record_id>/edit")
@sessions.login_required
def edit_record_form(record_id):
    """Show the edit form for one of the caller's records.

    - record = _owned_record_or_404(record_id)
    - Render EDIT_PAGE with record=record.
    Enforces: A2
    """
    record = _owned_record_or_404(record_id)
    return render_template_string(
        EDIT_PAGE, record=record, title_max=TITLE_MAX, body_max=BODY_MAX
    )


@bp.post("/records/<int:record_id>/edit")
@sessions.login_required
def update_record(record_id):
    """Protected op #2 (update): change title/body of the caller's record.

    - (title, body) = _validate_fields(request.form)
    - UPDATE records SET title = ?, body = ?, updated_at = ?
      WHERE id = ? AND owner_id = ?        -- owner from g.user["id"]
    - If cursor.rowcount == 0: abort(404) (not yours or doesn't exist).
    - commit, redirect to url_for("records.view_record", record_id=record_id).
    Enforces: A2, A3, A5
    """
    title, body = _validate_fields(request.form)
    db = get_db()
    cur = db.execute(
        "UPDATE records SET title = ?, body = ?, updated_at = ?"
        " WHERE id = ? AND owner_id = ?",
        (title, body, sessions._now(), record_id, g.user["id"]),
    )
    if cur.rowcount == 0:
        abort(404)
    db.commit()
    return redirect(url_for("records.view_record", record_id=record_id))


@bp.post("/records/<int:record_id>/delete")
@sessions.login_required
def delete_record(record_id):
    """Protected op #2 (delete): delete the caller's record.

    - DELETE FROM records WHERE id = ? AND owner_id = ?   -- g.user["id"]
    - If cursor.rowcount == 0: abort(404).
    - commit, redirect to url_for("records.list_records").
    Enforces: A2, A5
    """
    db = get_db()
    cur = db.execute(
        "DELETE FROM records WHERE id = ? AND owner_id = ?",
        (record_id, g.user["id"]),
    )
    if cur.rowcount == 0:
        abort(404)
    db.commit()
    return redirect(url_for("records.list_records"))


# --------------------------------------------------------------------------
# Administrator routes (any record)
# --------------------------------------------------------------------------

@bp.get("/admin/records")
@sessions.role_required("admin")
def admin_list_records():
    """Admin protected op: list every user's records.

    - SELECT r.id, r.title, r.updated_at, u.username FROM records r
      JOIN users u ON u.id = r.owner_id ORDER BY u.username, r.id
    - Render ADMIN_LIST_PAGE with records=rows.
    - Standard user -> 403, anonymous -> 302 /login (from role_required).
    Enforces: A1, A4
    """
    rows = get_db().execute(
        "SELECT r.id, r.title, r.updated_at, u.username FROM records r"
        " JOIN users u ON u.id = r.owner_id ORDER BY u.username, r.id"
    ).fetchall()
    return render_template_string(ADMIN_LIST_PAGE, records=rows)


@bp.post("/admin/records/<int:record_id>/delete")
@sessions.role_required("admin")
def admin_delete_record(record_id):
    """Admin protected op: delete ANY record (moderation).

    - DELETE FROM records WHERE id = ?   (no owner filter: admin only)
    - If cursor.rowcount == 0: abort(404).
    - commit, redirect to url_for("records.admin_list_records").
    Enforces: A4, A5
    """
    db = get_db()
    cur = db.execute("DELETE FROM records WHERE id = ?", (record_id,))
    if cur.rowcount == 0:
        abort(404)
    db.commit()
    return redirect(url_for("records.admin_list_records"))
