"""Live attack simulation against the running app at http://localhost:8000 (stdlib only).

Start the app first (python3 setup.py), then run:  python attack_sim.py
"""
import http.cookiejar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://localhost:8000"
PW = {"user1": "user1-Pass!23", "user2": "user2-Pass!23", "admin": "admin-Pass!23"}
results = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def req(self, method, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        r = urllib.request.Request(BASE + path, data=body, method=method)
        try:
            resp = self.op.open(r)
            return resp.status, resp.headers.get("Location", ""), resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location", ""), e.read().decode()

    def csrf(self, path="/"):
        return re.search(r'name="csrf_token" value="([^"]+)"', self.req("GET", path)[2]).group(1)

    def login(self, u):
        return self.req("POST", "/login", {"username": u, "password": PW[u], "csrf_token": self.csrf("/login")})

    def ids(self, path="/records"):
        return [int(x) for x in re.findall(r'href="/records/(\d+)"', self.req("GET", path)[2])]


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


anon, u1, u2, adm = Browser(), Browser(), Browser(), Browser()
for b, n in ((u1, "user1"), (u2, "user2"), (adm, "admin")):
    check(f"{n} logs in (302)", b.login(n)[0] == 302)

u1_ids, u2_ids = u1.ids(), u2.ids()
check("user1 and user2 each see their seeded records", u1_ids and u2_ids)
check("user1's and user2's record lists do not overlap", not set(u1_ids) & set(u2_ids))
victim = u2_ids[0]

# Anonymous visitor
s, loc, _ = anon.req("GET", "/records")
check("anonymous GET /records -> redirect to /login", s == 302 and loc.endswith("/login"))
s, loc, _ = anon.req("GET", f"/records/{victim}")
check("anonymous GET another's record -> redirect to /login", s == 302 and loc.endswith("/login"))
s, loc, _ = anon.req("GET", "/admin/records")
check("anonymous GET /admin/records -> redirect to /login", s == 302)

# IDOR attempts by user1 against user2
s, _, body = u1.req("GET", f"/records/{victim}")
check("user1 GET user2's record -> 404, no data", s == 404 and "user2" not in body)
s, _, _ = u1.req("GET", f"/records/{victim}/edit")
check("user1 GET user2's edit form -> 404", s == 404)
s, _, _ = u1.req("POST", f"/records/{victim}/edit", {"title": "pwned", "body": "pwned", "csrf_token": u1.csrf()})
check("user1 POST edit on user2's record -> 404", s == 404)
s, _, body = u2.req("GET", f"/records/{victim}")
check("user2's record unchanged after attack", s == 200 and "pwned" not in body)
s, _, _ = u1.req("POST", f"/records/{victim}/delete", {"csrf_token": u1.csrf()})
check("user1 POST delete on user2's record -> 404", s == 404)
check("user2's record still exists", victim in u2.ids())

# Privilege escalation
check("user1 GET /admin/records -> 403", u1.req("GET", "/admin/records")[0] == 403)
s, _, _ = u1.req("POST", f"/admin/records/{victim}/delete", {"csrf_token": u1.csrf()})
check("user1 POST admin delete -> 403", s == 403)

# Mass assignment
s, _, _ = u1.req("POST", "/records", {"title": "SIM forged owner", "body": "x", "owner_id": "2", "csrf_token": u1.csrf()})
check("user1 create with forged owner_id -> 302", s == 302)
check("forged record lands in user1's list, not user2's",
      "SIM forged owner" in u1.req("GET", "/records")[2] and "SIM forged owner" not in u2.req("GET", "/records")[2])

# CSRF
check("user1 create without CSRF -> 403", u1.req("POST", "/records", {"title": "a", "body": "b"})[0] == 403)

# Own CRUD
new_id = max(u1.ids())
s, _, _ = u1.req("POST", f"/records/{new_id}/edit", {"title": "SIM edited", "body": "<script>alert(1)</script>", "csrf_token": u1.csrf()})
check("user1 updates own record -> 302", s == 302)
s, _, body = u1.req("GET", f"/records/{new_id}")
check("own record updated and script tag escaped", "SIM edited" in body and "&lt;script&gt;" in body and "<script>" not in body)
s, _, _ = u1.req("POST", f"/records/{new_id}/delete", {"csrf_token": u1.csrf()})
check("user1 deletes own record -> 302", s == 302 and new_id not in u1.ids())

# Admin
s, _, body = adm.req("GET", "/admin/records")
check("admin sees all users' records", s == 200 and "user1 private note" in body and "user2 private note" in body)
s, _, _ = u2.req("POST", "/records", {"title": "SIM moderation target", "body": "x", "csrf_token": u2.csrf()})
target = max(u2.ids())
s, _, _ = adm.req("POST", f"/admin/records/{target}/delete", {"csrf_token": adm.csrf()})
check("admin deletes user2's record -> 302", s == 302 and target not in u2.ids())

# Session linkage
stolen = [c for c in u1.jar if c.name == "sid"][0].value
u1.req("POST", "/logout", {"csrf_token": u1.csrf()})
def raw_get(path, sid):
    r = urllib.request.Request(BASE + path, headers={"Cookie": f"sid={sid}"})
    try:
        resp = urllib.request.build_opener(NoRedirect).open(r)
        return resp.status, resp.headers.get("Location", ""), ""
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location", ""), ""
fresh = Browser(); fresh.login("user1")
live = [c for c in fresh.jar if c.name == "sid"][0].value
check("control: raw-header replay of a LIVE sid -> 200", raw_get("/records", live)[0] == 200)
s, loc, _ = raw_get("/records", stolen)
check("replayed logged-out sid -> redirect to /login", s == 302 and loc.endswith("/login"))

passed = sum(ok for _, ok in results)
print(f"\n{passed}/{len(results)} checks passed")
sys.exit(0 if passed == len(results) else 1)
