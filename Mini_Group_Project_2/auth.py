"""Login and logout. Verifies identity, then hands off to sessions.py."""
from flask import Blueprint, g, redirect, render_template_string, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import sessions
from db import PASSWORD_METHOD, get_db

bp = Blueprint("auth", __name__)

# Checked when the username does not exist, so a miss costs the same time as
# a wrong password and response timing does not reveal valid usernames.
_DUMMY_HASH = generate_password_hash("not-a-real-password", method=PASSWORD_METHOD)

LOGIN_PAGE = """
<!doctype html>
<title>Log in</title>
<h1>Log in</h1>
{% if error %}<p style="color:#b00020">{{ error }}</p>{% endif %}
<form method="post" autocomplete="off">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <label>Username <input name="username" required></label><br>
  <label>Password <input name="password" type="password" required></label><br>
  <button type="submit">Log in</button>
</form>
<p><a href="{{ url_for('index') }}">Home</a></p>
"""


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        password_ok = check_password_hash(
            user["password_hash"] if user else _DUMMY_HASH, password
        )
        if user and password_ok:
            sessions.login_user(user["id"])  # new session identifier issued here
            return redirect(url_for("index"))
        # Same message for unknown user and wrong password.
        error = "Invalid username or password."
    status = 401 if error else 200
    return render_template_string(LOGIN_PAGE, error=error), status


@bp.route("/logout", methods=["POST"])  # POST + CSRF token: no logout-by-link
def logout():
    sessions.logout_user()
    return redirect(url_for("index"))
