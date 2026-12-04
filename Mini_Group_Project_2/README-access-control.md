# Access Control

Authorization and protected operations for the CS456 Mini Group Project 2 (Part 1, blue team). This document lists the access-control requirements, the roles, the protected operations, and where each requirement is enforced in the code. Session requirements (S1-S7) are in [README-sessions.md](README-sessions.md).

## Roles

| Role | How it is identified | What it may do |
| --- | --- | --- |
| Anonymous visitor | Session row with `user_id IS NULL` | Home page, theme preference, log in. No record access. |
| Standard user (`user1`, `user2`) | Session bound to a `users` row with `role = 'user'` | View, create, update and delete **only their own** records. |
| Administrator (`admin`) | Session bound to a `users` row with `role = 'admin'` | Everything a user can do, plus list every user's records, delete any record, view and revoke sessions. |

The role is re-read from the `users` table on every request (`sessions._load_user`), so a role change or account deletion takes effect on the next request.

## Protected operations

| # | Operation | Route(s) | Who |
| --- | --- | --- | --- |
| 1 | View private records | `GET /records`, `GET /records/<id>` | Owner only |
| 2 | Update / delete a record | `POST /records/<id>/edit`, `POST /records/<id>/delete` | Owner only |
| 3 | Moderate any record | `GET /admin/records`, `POST /admin/records/<id>/delete` | Admin only |
| 4 | Revoke a user's sessions | `GET /admin/sessions`, `POST /admin/sessions/<id>/revoke` | Admin only |

Each user starts with seeded records (`db.SEED_RECORDS`), so testers have cross-user targets.

## Access-control requirements

| ID | Requirement |
| --- | --- |
| A1 | The system shall redirect any unauthenticated request for a record or admin route to `/login`, and shall return 0 bytes of record data and make no change to stored records. |
| A2 | The system shall allow a standard user to view, update or delete a record only when the record's `owner_id` equals the user ID bound to the requester's server-side session; any other record ID shall receive HTTP 404, the same response as for a record that does not exist. |
| A3 | The system shall set a record's owner only from the server-side session, and shall ignore any owner or ID value sent in the URL query, form body or headers. Titles must be 1-100 characters and bodies 1-5000 characters, otherwise the request receives HTTP 400. |
| A4 | The system shall allow only sessions whose user currently has `role = 'admin'` to list all records, delete another user's record, or view/revoke sessions; an authenticated non-admin shall receive HTTP 403. |
| A5 | The system shall reject with HTTP 403, and without changing any record, every create, update or delete request that lacks the CSRF token bound to the requester's session. |

## Where and how each requirement is enforced

| ID | Where | How | Tests (`tests/test_records.py`) |
| --- | --- | --- | --- |
| A1 | `sessions.login_required` and `sessions.role_required` decorators on every route in `records.py` and the admin routes in `app.py` | The decorator checks `g.user`, which `_load_session` sets only from a valid, unexpired server-side session. If it is `None`, the view never runs and the response is a 302 to `/login`. | `test_anonymous_get_redirects_to_login`, `test_anonymous_post_changes_nothing`, `test_logout_cuts_off_record_access`, `test_admin_revocation_cuts_off_record_access` |
| A2 | `records._owned_record_or_404` (reads), and the `UPDATE`/`DELETE` statements in `update_record` and `delete_record` | The ownership check is inside the SQL: `WHERE id = ? AND owner_id = ?` with `g.user["id"]`. No match (someone else's record or no record) returns 404, so a user cannot tell whether another user's record ID exists. | `test_user_cannot_view_or_edit_other_users_record`, `test_other_users_record_and_missing_record_look_identical`, `test_user_cannot_update_other_users_record`, `test_user_cannot_delete_other_users_record`, `test_user_lists_only_own_records` |
| A3 | `records._validate_fields`, `records.create_record`, `records.update_record` | `_validate_fields` returns only `(title, body)` and ignores extra fields such as `owner_id`. `create_record` always inserts `g.user["id"]` as the owner. Length limits return 400. Templates rely on Jinja autoescaping (no `|safe`), so stored HTML is shown as text. | `test_owner_id_in_form_is_ignored_on_create`, `test_owner_id_in_form_is_ignored_on_update`, `test_invalid_fields_are_rejected`, `test_record_content_is_html_escaped` |
| A4 | `sessions.role_required("admin")` on `admin_list_records`, `admin_delete_record`, `admin_sessions`, `admin_revoke` | The decorator compares `g.user["role"]`, re-read from the `users` table on every request, with `"admin"`, and returns 403 if they differ. `admin_delete_record` is the only `DELETE` without an owner filter. | `test_standard_user_is_forbidden_from_admin_records`, `test_admin_lists_every_users_records`, `test_admin_can_delete_any_record`, `test_demoted_admin_loses_access_immediately` |
| A5 | `sessions._load_session` (before every request), plus a hidden `csrf_token` field in every form in `records.py` | Every POST is checked against the session's CSRF token with `hmac.compare_digest` before any view runs. A missing or wrong token returns 403. | `test_record_writes_without_csrf_are_rejected` |

## Verification

- `pytest`: 55 tests (20 session, 35 access control), all passing.
- Live simulation against `http://localhost:8000`: anonymous access, cross-user view/edit/delete (IDOR), privilege escalation to admin routes, forged `owner_id`, missing CSRF token, stored-XSS escaping, admin moderation, and replay of a logged-out session cookie. All 26 checks passed.
