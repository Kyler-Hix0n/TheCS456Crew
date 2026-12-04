# Session Management

Server-side session management for the CS456 Mini Group Project 2 (Part 1, blue team). This document holds the session-related Quality Attribute Scenario, the security requirements derived from it, and where each requirement is enforced in the code.

## Running

Requires Python 3. SQLite ships with Python, so there is no database service to install.

```
python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
python app.py        # http://localhost:8000
pytest               # 20 tests
```

Pre-seeded test accounts (created on first start):

| Account | Password | Role |
| --- | --- | --- |
| user1 | user1-Pass!23 | user |
| user2 | user2-Pass!23 | user |
| admin | admin-Pass!23 | admin |

## QAS #1: Unauthorized Access to Protected Resources

| QAS Component | Description |
| --- | --- |
| Source | An unauthenticated visitor or an authenticated standard user trying to view or modify another user's private data, or trying to run an admin only operation. |
| Stimulus | The actor sends an HTTP request directly to a protected resource owned by another user or to an administrative endpoint. |
| Environment | Normal operation. The application is running with active user and administrator accounts stored in SQLite. |
| Artifact | The authentication and authorization layer. |
| Response | Before running the operation, the system checks the requester's session-bound identity and verifies their role against the database. Unauthenticated requests are denied and redirected to the login page, while authenticated requests that fail ownership or role checks are blocked without exposing or changing the target resource. |
| Response Measure | 100% of unauthenticated requests to protected routes redirect to `/login`  (or return HTTP 401/403). 100% of cross-user access or privilege escalation attempts return HTTP 403 or 404, with 0 unauthorized reads or state changes. |

## QAS #2: Replay of an invalid session identifier

| QAS Component | Description |
| --- | --- |
| Source | An external attacker with no valid credentials who holds a session identifier they should not be able to use: one planted in the victim's browser before login (fixation), one copied from a shared computer after the victim logged out or walked away, or one they guessed. |
| Stimulus | The attacker sends an HTTP request to a protected route with that identifier in the session cookie. |
| Environment | Normal operation. The application is running, and the victim has since logged in, logged out, or been inactive past the timeout. |
| Artifact | The session management component: the server-side session store, the session cookie, and the per-request validation hook that links authentication to authorization. |
| Response | The server hashes the presented identifier and looks it up in the server-side store. It rejects any identifier it did not issue, that was replaced at login, that was destroyed at logout, or that has expired. The request is treated as anonymous, a fresh anonymous identifier is issued, and no protected data or operation is provided. |
| Response Measure | 100% of requests carrying such an identifier receive a redirect to the login page or HTTP 403, and 0 bytes of protected data. Identifiers carry 256 bits from a cryptographically secure generator. The identifier changes on every successful login. A logged-out identifier is rejected from the very next request. Sessions expire after 15 minutes idle and 8 hours total. |

## Session security requirements

| ID | Requirement |
| --- | --- |
| S1 | The system shall generate every session identifier from a cryptographically secure random generator with at least 256 bits of entropy. |
| S2 | The system shall treat a request as authenticated only if its session cookie matches an unexpired record in the server-side session store; every other request shall be handled as anonymous. |
| S3 | On every successful login, the system shall invalidate the pre-login session identifier and issue a new one in the same response. |
| S4 | On logout, the system shall delete the server-side session record so that the identifier is rejected on all later requests. |
| S5 | The system shall reject a session after 15 minutes without a request, and after 8 hours from its creation regardless of activity. |
| S6 | The system shall send the session identifier only in a cookie marked HttpOnly and SameSite=Lax, and shall never accept it from a URL or request body. |
| S7 | The system shall reject with HTTP 403 any POST, PUT, PATCH or DELETE request that lacks the CSRF token bound to the requester's session. |

## Where and how each requirement is enforced

Every requirement is enforced in one place, `sessions.py`, through a `before_request` hook that runs ahead of every route, so no route can skip it. Each has at least one test in `tests/test_sessions.py`.

| ID | Where | How | Test |
| --- | --- | --- | --- |
| S1 | `sessions._create` | The identifier is `secrets.token_urlsafe(32)`: 32 bytes (256 bits) from the operating system's secure generator. Only its SHA-256 hash is written to the `sessions` table, so a leaked database cannot be replayed as cookies. | `test_identifier_has_256_bits_and_is_unique`, `test_only_hash_of_identifier_is_stored` |
| S2 | `sessions._load_session`, `sessions._lookup` | The hook hashes the cookie value and looks it up in SQLite. An unknown or expired value is never adopted; the server issues a fresh anonymous session instead. `g.user` is set only from a valid record, and the user's role is re-read from the `users` table on every request. | `test_unknown_identifier_is_not_adopted`, `test_valid_identifier_is_reused` |
| S3 | `sessions.login_user`, called from `auth.login` | After the password check passes, the pre-login row is deleted and a new identifier and CSRF token are generated. Anonymous preferences are copied to the new session. | `test_identifier_rotates_on_login_and_old_one_dies` |
| S4 | `sessions.logout_user`, called from `auth.logout` | The session row is deleted from the store, then a new anonymous session is issued. Logout is POST-only and needs the CSRF token. An administrator can also revoke all of a user's sessions with `destroy_user_sessions`. | `test_logout_destroys_session_server_side`, `test_admin_revocation_ends_user_sessions` |
| S5 | `sessions._lookup` | Each row stores `created_at` and `last_seen_at`. A lookup deletes and rejects the row when it has been idle more than 900 seconds or is older than 28,800 seconds. Both limits are checked server-side; the cookie's own expiry is not trusted. | `test_idle_timeout`, `test_absolute_timeout_even_when_active` |
| S6 | `sessions._save_cookie`, `sessions._load_session` | The cookie is set with HttpOnly, SameSite=Lax and Path=/. The Secure flag is added when `COOKIE_SECURE=1`. The identifier is read only from `request.cookies`. | `test_anonymous_visitor_gets_hardened_cookie`, `test_identifier_in_url_is_ignored`, `test_secure_flag_when_enabled` |
| S7 | `sessions._load_session` | Each session row holds a random CSRF token. For any method other than GET, HEAD or OPTIONS the hook compares the submitted token in constant time and aborts with 403 on a mismatch. This covers the login form too. | `test_post_without_csrf_token_is_rejected`, `test_csrf_token_of_another_session_is_rejected` |

## User states

All three states go through the same hook.

- **Anonymous visitor:** has a session row with no user attached and can store preferences (the theme setting on the home page).
- **Standard user:** has a session row bound to their account after login.
- **Administrator:** the same, with role `admin` read from the `users` table on each request.

The `login_required` and `role_required` decorators check `g.user` before a protected route runs.

## Using the session module in new routes

- Put `@sessions.login_required` or `@sessions.role_required("admin")` on each protected route.
- Read the caller from `g.user["id"]`, `g.user["username"]` and `g.user["role"]`. Never take a user id from the form or URL to decide ownership.
- Enforce ownership in the query itself, for example `WHERE id = ? AND owner_id = ?` with `g.user["id"]`, and return 404 when nothing matches.
- Every form that posts needs `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`, or the request gets a 403.
- Add new tables to `SCHEMA` in `db.py`.

## Configuration

| Setting | Default | Where |
| --- | --- | --- |
| Idle timeout | 900 s (15 minutes) | `SESSION_IDLE_TIMEOUT` in `sessions.py` |
| Absolute timeout | 28,800 s (8 hours) | `SESSION_ABSOLUTE_TIMEOUT` in `sessions.py` |
| Cookie Secure flag | off | environment variable `COOKIE_SECURE=1` turns it on |
| Port | 8000, bound to 127.0.0.1 | `app.py` |
| Database file | `instance/app.sqlite3` | created on first start; keep `instance/` out of git |

## Known limits

- There is no login rate limit or lockout, so password guessing is not slowed down.
- Traffic on localhost is plain HTTP. A real deployment needs HTTPS with `COOKIE_SECURE=1`.
