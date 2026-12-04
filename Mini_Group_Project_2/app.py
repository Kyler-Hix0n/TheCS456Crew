"""Application factory and a small set of routes that exercise all three
states: anonymous visitor, standard user, and administrator.

Run locally:
    python app.py            ->  http://localhost:8000
"""
import os
from pathlib import Path

from flask import Flask, abort, g, redirect, render_template_string, request, url_for

import auth
import db
import records
import sessions

HOME_PAGE = """
<!doctype html>
<title>Session demo</title>
<body style="{{ 'background:#111;color:#eee' if theme == 'dark' else '' }}">
<h1>Session demo</h1>
{% if g.user %}
  <p>Signed in as <b>{{ g.user['username'] }}</b> (role: {{ g.user['role'] }}).</p>
  <p><a href="{{ url_for('me') }}">My session</a>
  {% if g.user['role'] == 'admin' %}| <a href="{{ url_for('admin_sessions') }}">Admin: active sessions</a>{% endif %}</p>
  <p><a href="{{ url_for('records.list_records') }}">My records</a>
  {% if g.user['role'] == 'admin' %}| <a href="{{ url_for('records.admin_list_records') }}">Admin: all records</a>{% endif %}</p>
  <form method="post" action="{{ url_for('auth.logout') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Log out</button>
  </form>
{% else %}
  <p>You are an anonymous visitor. <a href="{{ url_for('auth.login') }}">Log in</a></p>
{% endif %}
<h2>Preference (works without logging in)</h2>
<p>Theme: {{ theme }}</p>
<form method="post" action="{{ url_for('set_theme') }}">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <button name="theme" value="light">Light</button>
  <button name="theme" value="dark">Dark</button>
</form>
</body>
"""

ME_PAGE = """
<!doctype html>
<title>My session</title>
<h1>My session</h1>
<ul>
  <li>User: {{ g.user['username'] }} ({{ g.user['role'] }})</li>
  <li>Session age: {{ age }} s</li>
  <li>Stored data: {{ g.session.data }}</li>
</ul>
<p><a href="{{ url_for('index') }}">Home</a></p>
"""

ADMIN_PAGE = """
<!doctype html>
<title>Active sessions</title>
<h1>Active sessions</h1>
<table border="1" cellpadding="4">
<tr><th>User</th><th>Sessions</th><th></th></tr>
{% for row in rows %}
<tr>
  <td>{{ row['username'] }}</td><td>{{ row['n'] }}</td>
  <td><form method="post" action="{{ url_for('admin_revoke', user_id=row['id']) }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Revoke all</button></form></td>
</tr>
{% endfor %}
</table>
<p>Anonymous sessions: {{ anonymous }}</p>
<p><a href="{{ url_for('index') }}">Home</a></p>
"""


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config["DATABASE"] = str(Path(app.instance_path) / "app.sqlite3")
    app.config["SID_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE") == "1"
    if test_config:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    sessions.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(records.bp)  # user-owned records + admin ops

    @app.get("/")
    def index():
        return render_template_string(HOME_PAGE, theme=g.session.get("theme", "light"))

    @app.post("/preferences/theme")
    def set_theme():
        # Anonymous visitors have server-side state too.
        theme = request.form.get("theme")
        if theme not in ("light", "dark"):
            abort(400)
        g.session.set("theme", theme)
        return redirect(url_for("index"))

    @app.get("/me")
    @sessions.login_required
    def me():
        age = sessions._now() - g.session.created_at
        return render_template_string(ME_PAGE, age=age)

    @app.get("/admin/sessions")
    @sessions.role_required("admin")
    def admin_sessions():
        conn = db.get_db()
        rows = conn.execute(
            "SELECT u.id, u.username, COUNT(s.token_hash) AS n FROM users u"
            " LEFT JOIN sessions s ON s.user_id = u.id GROUP BY u.id ORDER BY u.username"
        ).fetchall()
        anonymous = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE user_id IS NULL"
        ).fetchone()[0]
        return render_template_string(ADMIN_PAGE, rows=rows, anonymous=anonymous)

    @app.post("/admin/sessions/<int:user_id>/revoke")
    @sessions.role_required("admin")
    def admin_revoke(user_id):
        sessions.destroy_user_sessions(user_id)
        return redirect(url_for("admin_sessions"))

    return app


if __name__ == "__main__":
    # debug stays off: the Werkzeug debugger allows code execution.
    create_app().run(host="127.0.0.1", port=8000, debug=False)
