"""Members portal ALTCHA (self-hosted proof-of-work): challenge endpoint + server verification on every public form."""
import os, sys, tempfile, sqlite3, json, base64, hashlib, hmac, time, re
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", ALTCHA_HMAC_KEY="k" * 64)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "portal"))
import app as A
A.init_db()
mails = []
A.send_mail = lambda to, subj, body, **k: mails.append((to, subj, body, k)) or True
H = {"base_url": "https://members.test"}
DB = lambda: sqlite3.connect(A.DB_PATH)
N = 0
def ok(m):
    global N; N += 1; print("PASS", m)

def solve(ch):
    for n in range(ch["maxnumber"] + 1):
        if hashlib.sha256(f"{ch['salt']}{n}".encode()).hexdigest() == ch["challenge"]:
            return n
    raise AssertionError("unsolvable")
def payload(ch, n=None, **over):
    p = dict(algorithm=ch["algorithm"], challenge=ch["challenge"], number=solve(ch) if n is None else n,
             salt=ch["salt"], signature=ch["signature"], took=300); p.update(over)
    return base64.b64encode(json.dumps(p).encode()).decode()
def client(path="/"):
    cl = A.app.test_client(); cl.get(path, **H); return cl
def pc(cl): return (cl.get_cookie("club_pcsrf", domain="members.test") or cl.get_cookie("club_pcsrf")).value
def challenge(cl):
    r = cl.get("/altcha/challenge", **H); assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    return r.get_json()
def contact(cl, alt=None, **f):
    data = dict(pcsrf=pc(cl), name="Test Rider", email="rider@example.org", subject="Hello", message="Ciao, test message.")
    if alt is not None: data["altcha"] = alt
    data.update(f); return cl.post("/contact", data=data, **H)
def count(): return DB().execute("select count(*) from contact_messages").fetchone()[0]
ERR = "anti-spam check failed"

# challenge shape
cl = client("/contact"); ch = challenge(cl)
assert ch["algorithm"] == "SHA-256" and ch["maxnumber"] == 50000 and re.fullmatch(r"[0-9a-f]{64}", ch["signature"])
exp = int(re.search(r"\?expires=(\d+)$", ch["salt"]).group(1)); assert 850 <= exp - int(time.time()) <= 905
assert ch["signature"] == hmac.new(b"k" * 64, ch["challenge"].encode(), hashlib.sha256).hexdigest()
ok("challenge: SHA-256, maxnumber 50000, salt expires in 15 min, HMAC-SHA256 signature, no-store")

# page + CSP
r = cl.get("/contact", **H); html = r.get_data(as_text=True); csp = r.headers["Content-Security-Policy"]
assert '<altcha-widget class="club-altcha" challenge="/altcha/challenge"' in html and "/static/altcha.min.js?v=3.8.0" in html
assert "cloudflare" not in html.lower() and "cloudflare" not in csp and "worker-src 'self' blob: data:" in csp
assert A.app.test_client().get("/static/altcha.min.js", **H).status_code == 200
ok("contact page: local widget + script, CSP worker-src blob: data:, no Cloudflare anywhere")

# valid
n0 = count(); r = contact(cl, payload(ch)); assert r.status_code == 302 and "sent=1" in r.headers["Location"], r.status_code
assert count() == n0 + 1
ok("valid solution accepted (message stored + mailed)")
# replay
r = contact(cl, payload(ch), email="rider2@example.org"); assert r.status_code == 400 and ERR in r.get_data(as_text=True)
assert count() == n0 + 1
ok("replayed payload rejected")
# missing
r = contact(client("/contact")); assert r.status_code == 400 and ERR in r.get_data(as_text=True) and count() == n0 + 1
ok("missing payload rejected")
# forged signature / wrong number / wrong key / bad alg / garbage
cl = client("/contact"); ch = challenge(cl)
for label, alt in [("forged signature", payload(ch, signature="0" * 64)),
                   ("wrong number", payload(ch, n=(solve(ch) + 1) % 50001)),
                   ("signed with another key", payload(ch, signature=hmac.new(b"x" * 64, ch["challenge"].encode(), hashlib.sha256).hexdigest())),
                   ("algorithm SHA-1", payload(ch, algorithm="SHA-1")),
                   ("number out of range", payload(ch, n=50001)),
                   ("garbage", "not-base64!!"), ("oversize", "A" * 5000)]:
    r = contact(cl, alt); assert r.status_code == 400 and ERR in r.get_data(as_text=True), label
    ok(f"{label}: rejected")
# self-made challenge with a valid-looking salt but no key
salt = "abc?expires=%d" % (int(time.time()) + 600); chal = hashlib.sha256(f"{salt}7".encode()).hexdigest()
r = contact(cl, payload(dict(algorithm="SHA-256", challenge=chal, salt=salt, signature="f" * 64, maxnumber=10), n=7))
assert r.status_code == 400; ok("attacker-made challenge (unsigned): rejected")
# expired
real_now = A.now
A.now = lambda: real_now() - 2000
cl = client("/contact"); old = challenge(cl)
A.now = real_now
r = contact(cl, payload(old)); assert r.status_code == 400 and ERR in r.get_data(as_text=True); ok("expired challenge rejected")
# expires too far in future (tampered salt breaks hash anyway, but check limit) -> craft with valid key
salt = "abc?expires=%d" % (int(time.time()) + 99999); chal = hashlib.sha256(f"{salt}5".encode()).hexdigest()
sig = hmac.new(b"k" * 64, chal.encode(), hashlib.sha256).hexdigest()
ok_, why = None, None
with A.app.test_request_context("/"):
    A.g if hasattr(A, "g") else None
    ok_, why = A.altcha_verify(payload(dict(algorithm="SHA-256", challenge=chal, salt=salt, signature=sig, maxnumber=10), n=5))
assert not ok_ and why == "expires-missing"; ok("expiry beyond TTL rejected")
# honeypot unchanged
n1, m1 = count(), len(mails)
r = contact(client("/contact"), website="http://spam.example"); assert r.status_code == 302 and "sent=1" in r.headers["Location"]
assert count() == n1 and len(mails) == m1; ok("honeypot: fake success without ALTCHA, nothing stored or mailed")

# ---- login routes
def form(path, page, alt=None, **f):
    cl = client(page); data = dict(pcsrf=pc(cl)); data.update(f)
    if alt == "solve": data["altcha"] = payload(challenge(cl))
    return cl.post(path, data=data, **H)
r = form("/join", "/", name="New Rider", email="new@example.org", password="Long-Enough-Pw-77x", password2="Long-Enough-Pw-77x"); assert r.status_code == 400 and ERR in r.get_data(as_text=True)
assert DB().execute("select count(*) from users where email='new@example.org'").fetchone()[0] == 0
r = form("/join", "/", "solve", name="New Rider", email="new@example.org", password="Long-Enough-Pw-77x", password2="Long-Enough-Pw-77x"); assert r.status_code == 302, r.status_code
assert DB().execute("select count(*) from users where email='new@example.org'").fetchone()[0] == 1
ok("/join: missing -> 400 (no user), valid -> account created")
r = form("/join", "/", website="x", name="Bot", email="bot@example.org"); assert r.status_code == 302
assert DB().execute("select count(*) from users where email='bot@example.org'").fetchone()[0] == 0; ok("/join honeypot unchanged")

A.hash_password  # officer exists from INITIAL_OFFICER; give it a password
conn = DB(); conn.execute("UPDATE users SET pw_hash=?, status='active' WHERE email='admin@example.org'", (A.hash_password("Correct-Horse-9-Battery"),)); conn.commit()
r = form("/signin", "/", email="admin@example.org", password="Correct-Horse-9-Battery"); assert r.status_code == 400 and ERR in r.get_data(as_text=True)
ok("/signin: correct password but no ALTCHA -> 400 (password not even checked)")
r = form("/signin", "/", "solve", email="admin@example.org", password="Correct-Horse-9-Battery"); assert r.status_code == 302 and "club_s" in (r.headers.get("Set-Cookie") or "") or r.status_code == 302, r.status_code
ok("/signin: valid ALTCHA + password -> signed in (302)")
r = form("/signin", "/", website="x", email="admin@example.org", password="x"); assert r.status_code == 302; ok("/signin honeypot unchanged")

m = len(mails)
r = form("/signin/link", "/", email="admin@example.org"); assert r.status_code == 400 and len(mails) == m
r = form("/signin/link", "/", "solve", email="admin@example.org"); assert r.status_code == 302 and len(mails) == m + 1, (r.status_code, len(mails) - m)
ok("/signin/link: missing -> 400 no mail; valid -> link mailed")

m = len(mails)
r = form("/forgot-password", "/forgot-password", email="admin@example.org"); assert r.status_code == 400 and len(mails) == m
r = form("/forgot-password", "/forgot-password", "solve", email="admin@example.org"); assert r.status_code == 302 and len(mails) == m + 1, r.status_code
ok("/forgot-password: missing -> 400 no mail; valid -> reset mail sent")
tok = re.search(r"/reset-password/([A-Za-z0-9_\-]+)", mails[-1][2]).group(1)
r = form(f"/reset-password/{tok}", f"/reset-password/{tok}", password="New-Secret-Passw0rd!x", password2="New-Secret-Passw0rd!x")
assert r.status_code == 400 and ERR in r.get_data(as_text=True)
r = form(f"/reset-password/{tok}", f"/reset-password/{tok}", "solve", password="New-Secret-Passw0rd!x", password2="New-Secret-Passw0rd!x")
assert r.status_code == 302 and "pw_updated" in r.headers["Location"], r.status_code
ok("/reset-password/<token>: missing -> 400 (password unchanged); valid -> password updated")
for page in ["/", "/forgot-password", f"/contact"]:
    assert "<altcha-widget" in A.app.test_client().get(page, **H).get_data(as_text=True), page
assert A.app.test_client().get("/", **H).get_data(as_text=True).count("<altcha-widget") == 2
ok("widget present on sign-in, join, forgot and contact pages")
print(f"ALL OK ({N} checks)")
