"""Members portal /contact: honeypot, CSRF, validation, rate limit (ALTCHA itself is covered by test_altcha.py and stubbed here)."""
import os, sys, tempfile, sqlite3, re
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", ALTCHA_HMAC_KEY="k" * 64)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "portal"))
import app as A
A.altcha_passed = lambda: True
A.init_db()
mails = []
A.send_mail = lambda to, subj, body, **k: mails.append((to, subj, body, k)) or True
H = {"base_url": "https://members.test"}
DB = lambda: sqlite3.connect(A.DB_PATH)
def ok(m): print("PASS", m)
def client():
    cl = A.app.test_client(); cl.get("/contact", **H); return cl
def pc(cl): return (cl.get_cookie("club_pcsrf", domain="members.test") or cl.get_cookie("club_pcsrf")).value
def post(cl, environ_base=None, **f):
    data = dict(pcsrf=pc(cl), name="Test Rider", email="rider@example.org", subject="Hello", message="Ciao, test message.")
    data.update(f); return cl.post("/contact", data=data, environ_base=environ_base or {}, **H)
def count(): return DB().execute("select count(*) from contact_messages").fetchone()[0]

# page: ALTCHA widget, no Cloudflare; normal message goes through
cl = client(); r = cl.get("/contact", **H); html = r.get_data(as_text=True)
assert r.status_code == 200 and "<altcha-widget" in html and "cloudflare" not in html.lower()
assert "cloudflare" not in r.headers["Content-Security-Policy"]
assert "admin@example.org" not in html
r = post(cl); assert r.status_code == 302 and "sent=1" in r.headers["Location"], r.status_code
assert count() == 1 and mails[-1][0] == A.CONTACT_TO and "Reply-To" in mails[-1][3]["headers"]
ok("message stored + mailed (to CONTACT_TO, Reply-To set)")

# honeypot: pretend success, nothing stored or mailed
n, m = count(), len(mails)
r = post(client(), website="http://spam.example"); assert r.status_code == 302 and "sent=1" in r.headers["Location"]
assert count() == n and len(mails) == m
ok("honeypot filled: fake success, nothing stored or mailed")

# CSRF missing
r = A.app.test_client().post("/contact", data=dict(email="a@b.co", message="x"), **H); assert r.status_code == 400
ok("missing public CSRF token: 400")

# validation + header injection
r = post(client(), email="bad"); assert r.status_code == 400
r = post(client(), subject="Hi\r\nBcc: victim@example.org", email="rider2@example.org"); assert r.status_code == 302
assert "\n" not in mails[-1][1] and "\r" not in mails[-1][1]
ok("invalid email rejected; CR/LF in subject flattened (no header injection)")

# rate limit per IP (5/h): reset keys off
codes = [post(client(), email=f"r{i}@example.org", environ_base={"REMOTE_ADDR": "9.9.9.9"}).status_code for i in range(7)]
assert codes[:5] == [302]*5 and codes[5] == 429, codes
ok("rate limit: 6th message from one IP within an hour -> 429")

# footer link + no club address on account/signin pages
assert '<a href="/contact">Contact</a>' in A.app.test_client().get("/", **H).get_data(as_text=True)
src = open(os.path.join(os.path.dirname(__file__), "..", "portal", "templates", "account.html")).read()
assert "admin@example.org" not in src
ok("footer Contact link present; club address removed from templates")
print("ALL OK")
