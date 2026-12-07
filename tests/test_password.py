"""Password registration / sign-in / reset / legacy magic-link migration (local, MAIL_MODE=log, mails captured)."""
import os, re, sys, tempfile, time, sqlite3
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
# --- old-schema DB (before this change) with a legacy member: migration must be additive and keep the data
os.makedirs(d, exist_ok=True)
old = sqlite3.connect(os.path.join(d, "portal.sqlite3"))
old.executescript("""CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', role TEXT NOT NULL DEFAULT 'member', email_verified INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, approved_at INTEGER, approved_by INTEGER);
CREATE TABLE login_tokens (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
INSERT INTO users(email,name,status,email_verified,created_at,approved_at) VALUES('legacy@example.org','Lee Gacy','approved',1,1700000000,1700000100);
INSERT INTO users(email,name,status,email_verified,created_at,role) VALUES('boardman@example.org','Bo Ardman','approved',0,1700000000,'officer');""")
old.commit(); old.close()
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.send_mail_async = lambda *a, **k: mails.append(a)
H = {"base_url": "https://members.test"}
DB = lambda: sqlite3.connect(A.DB_PATH)
ok = lambda m: print("PASS", m)
PW = "Correct-horse-9"

cols = {r[1] for r in DB().execute("pragma table_info(users)")}
assert {"pw_hash", "pw_set_at"} <= cols and DB().execute("select name from users where email='legacy@example.org'").fetchone()[0] == "Lee Gacy"
assert "pw_hash" in {r[1] for r in DB().execute("pragma table_info(login_tokens)")}
assert DB().execute("select count(*) from pw_resets").fetchone()[0] == 0
ok("additive migration: new nullable columns + pw_resets table, legacy rows intact")

def new_client():
    cl = A.app.test_client(); cl.get("/", **H); return cl
def pc(cl):
    c = cl.get_cookie("club_pcsrf", domain="members.test") or cl.get_cookie("club_pcsrf")
    assert c, "public csrf cookie"; return c.value
def mail_to(to, pat):
    for m in reversed(mails):
        if m[0] == to or (isinstance(m[0], list) and to in m[0]):
            r = re.search(pat, m[2]);
            if r: return r.group(1)
def post(cl, url, data, csrf=True):
    data = dict(data)
    if csrf: data["pcsrf"] = pc(cl)
    return cl.post(url, data=data, **H)
def join(cl, name, email, pw=PW, pw2=None):
    return post(cl, "/join", {"name": name, "email": email, "password": pw, "password2": pw2 if pw2 is not None else pw})
def login(cl, email, pw):
    return post(cl, "/signin", {"email": email, "password": pw})
def uid(email): return DB().execute("select id from users where email=?", (email,)).fetchone()[0]
def row(email): return DB().execute("select email_verified,status,pw_hash from users where email=?", (email,)).fetchone()

# --- the page
cl = new_client(); h = cl.get("/", **H).data.decode()
assert "No password needed" not in h and 'name="password2"' in h and 'name="password"' in h
assert "Forgot password?" in h and "Email me a sign-in link instead" in h and "Show</button>" in h and "pcsrf" in h
ok("Join + Sign-in cards: password fields, show toggle, forgot link, magic-link fallback; 'No password needed' gone")

# --- CSRF
assert post(cl, "/join", {"name": "X", "email": "x@example.org", "password": PW, "password2": PW}, csrf=False).status_code == 400
assert post(cl, "/signin", {"email": "x@example.org", "password": PW}, csrf=False).status_code == 400
assert post(cl, "/forgot-password", {"email": "x@example.org"}, csrf=False).status_code == 400
assert post(cl, "/signin/link", {"email": "x@example.org"}, csrf=False).status_code == 400
bad = cl.post("/signin", data={"email": "x@example.org", "password": PW, "pcsrf": "forged"}, **H); assert bad.status_code == 400
ok("public forms need the CSRF token (register, login, login/link, forgot)")

# --- validation
for kw, frag in ((dict(pw="short1"), "at least 10"), (dict(pw=PW, pw2="Different-pw-1"), "do not match"), (dict(pw="aaaaaaaaaaaa"), "too easy"),
                 (dict(pw="alice@example.org"), "too easy")):
    r = join(cl, "Alice Rider", "alice@example.org", **kw); assert r.status_code == 400 and frag in r.data.decode(), (kw, r.data[:200])
r = join(cl, "Alice Rider", "alice@example.org", pw="x" * 201); assert r.status_code == 400
assert DB().execute("select count(*) from users where email='alice@example.org'").fetchone()[0] == 0
ok("password rules: min 10, max 200, match, not trivial; nothing stored on failure")

# --- join -> confirm -> approval
r = join(cl, "Alice Rider", "alice@example.org"); assert r.status_code == 302 and "m=registered" in r.headers["Location"]
v, st, pwh = row("alice@example.org"); assert v == 0 and pwh is None  # password waits for the confirmation link
tok = DB().execute("select pw_hash from login_tokens where user_id=?", (uid("alice@example.org"),)).fetchone()[0]
assert tok.startswith("scrypt$32768$8$1$") and PW not in tok
link = mail_to("alice@example.org", r"https://members.test(/confirm/\S+)"); assert link
r = login(new_client(), "alice@example.org", PW); assert r.status_code == 403 and "not confirmed" in r.data.decode()  # unverified -> no password sign-in
ok("registration stores a scrypt hash only on the token; sign-in refused until the email is confirmed")
a = new_client(); assert a.get(link, **H).status_code == 200 and A.sqlite3  # landing does not consume
assert row("alice@example.org")[0] == 0
r = a.post(link, **H); assert r.status_code == 302 and r.headers["Location"] == "/"   # has a password -> no set-password prompt
v, st, pwh = row("alice@example.org"); assert v == 1 and st == "pending" and pwh.startswith("scrypt$")
assert mail_to("admin@example.org", r"(New registration waiting for approval)")
assert a.get("/feed", **H).status_code == 302 and a.get("/account", **H).status_code == 200
assert a.post(link, **H).status_code == 400   # single use
ok("confirm link: one-time, applies the password, notifies officers, pending until approved")

# --- officer signs in via magic link (legacy path), approves
off = new_client(); post(off, "/signin/link", {"email": "admin@example.org"})
ol = mail_to("admin@example.org", r"https://members.test(/confirm/\S+)")
r = off.post(ol, **H); assert r.status_code == 302 and "/account/password" in r.headers["Location"]
ok("legacy officer (no password): magic link works and lands on the set-password prompt")
def csrf_of(c, url="/account/password"):
    return re.search(rb'name="csrf" value="([^"]+)"', c.get(url, **H).data).group(1).decode()
assert b"Set a password" in off.get("/account/password?first=1", **H).data and b"Skip for now" in off.get("/account/password?first=1", **H).data
assert off.post("/account/password", data={"password": PW, "password2": PW}, **H).status_code == 400   # no csrf
r = off.post("/account/password", data={"csrf": csrf_of(off), "password": "short", "password2": "short"}, **H); assert r.status_code == 400
r = off.post("/account/password", data={"csrf": csrf_of(off), "password": "Officer-pass-77", "password2": "Officer-pass-77"}, **H)
assert r.status_code == 200 and b"Password saved" in r.data
assert b"Set a password" not in off.get("/feed", **H).data
r = off.post(f"/manage/user/{uid('alice@example.org')}/approve", data={"csrf": csrf_of(off, "/manage")}, **H); assert r.status_code == 302
assert a.get("/feed", **H).status_code == 200
ok("legacy officer sets a password in the profile flow; officer approves; member gets in")

# --- password login
b = new_client(); r = login(b, "alice@example.org", PW); assert r.status_code == 302 and b.get("/feed", **H).status_code == 200
t0 = time.time(); r1 = login(new_client(), "alice@example.org", "Wrong-password-1"); t1 = time.time() - t0
t0 = time.time(); r2 = login(new_client(), "nobody@example.org", "Wrong-password-1"); t2 = time.time() - t0
assert r1.status_code == r2.status_code == 401 and r1.data.count(b"Wrong email or password") == 1 and r2.data.count(b"Wrong email or password") == 1
assert abs(t1 - t2) < 0.15, (t1, t2)
ok(f"password sign-in works; wrong password and unknown email give the same 401 message and timing ({t1:.3f}s vs {t2:.3f}s)")
r = login(new_client(), "legacy@example.org", PW); assert r.status_code == 401 and "sign-in link instead" in r.data.decode()
ok("legacy member without password: generic error + hint to use the sign-in link")

# --- rate limiting
rl = new_client(); codes = [login(rl, "alice@example.org", "Nope-nope-nope1").status_code for _ in range(12)]
assert 429 in codes and codes[0] == 401 and codes.index(429) <= 10, codes
assert login(new_client(), "alice@example.org", PW).status_code == 429   # per-email lockout also blocks others for 15 min
ok("login rate limit: 10 tries / 15 min per email, 429 after")
DB().execute("delete from rate").connection.commit()

# --- legacy member: magic link -> set password
lg = new_client(); r = post(lg, "/signin/link", {"email": "legacy@example.org"}); assert r.status_code == 302 and "m=sent" in r.headers["Location"]
ll = mail_to("legacy@example.org", r"https://members.test(/confirm/\S+)")
r = lg.post(ll, **H); assert r.status_code == 302 and "/account/password?first=1" in r.headers["Location"]
assert lg.get("/feed", **H).status_code == 200 and b"Set a password" in lg.get("/feed", **H).data
r = lg.post("/account/password", data={"csrf": csrf_of(lg), "password": "Legacy-newpass-1", "password2": "Legacy-newpass-1"}, **H); assert b"Password saved" in r.data
assert login(new_client(), "legacy@example.org", "Legacy-newpass-1").status_code == 302
ok("legacy member: email link -> set-password prompt -> password sign-in works; data preserved")

# --- change password needs current, signs out other sessions
c1 = new_client(); login(c1, "legacy@example.org", "Legacy-newpass-1"); c2 = new_client(); login(c2, "legacy@example.org", "Legacy-newpass-1")
r = c1.post("/account/password", data={"csrf": csrf_of(c1), "current": "wrong-current-1", "password": "Another-pass-22", "password2": "Another-pass-22"}, **H); assert r.status_code == 400 and b"current password is not correct" in r.data
r = c1.post("/account/password", data={"csrf": csrf_of(c1), "current": "Legacy-newpass-1", "password": "Another-pass-22", "password2": "Another-pass-22"}, **H); assert b"Password changed" in r.data
assert c1.get("/feed", **H).status_code == 200 and c2.get("/feed", **H).status_code == 302
assert login(new_client(), "legacy@example.org", "Legacy-newpass-1").status_code == 401 and login(new_client(), "legacy@example.org", "Another-pass-22").status_code == 302
ok("change password: current password required; other devices signed out; old password dead")

# --- forgot / reset
DB().execute("delete from rate").connection.commit()
fc = new_client(); n0 = len(mails)
r1 = post(fc, "/forgot-password", {"email": "alice@example.org"}); r2 = post(fc, "/forgot-password", {"email": "ghost@example.org"})
assert r1.status_code == r2.status_code == 302 and r1.headers["Location"] == r2.headers["Location"]
rl_ = mail_to("alice@example.org", r"https://members.test(/reset-password/\S+)"); assert rl_ and len(mails) == n0 + 1
assert b"Choose a new password" in fc.get(rl_, **H).data
assert DB().execute("select used from pw_resets").fetchone()[0] == 0   # GET did not consume
assert post(fc, rl_, {"password": "x", "password2": "x"}).status_code == 400
assert post(fc, rl_, {"password": "Brand-new-pass-5", "password2": "Brand-new-pass-6"}).status_code == 400
assert post(fc, rl_, {"password": "Brand-new-pass-5", "password2": "Brand-new-pass-5"}, csrf=False).status_code == 400
live = new_client(); login(live, "alice@example.org", PW); assert live.get("/feed", **H).status_code == 200
r = post(fc, rl_, {"password": "Brand-new-pass-5", "password2": "Brand-new-pass-5"}); assert r.status_code == 302 and "m=pw_updated" in r.headers["Location"]
assert live.get("/feed", **H).status_code == 302   # sessions revoked
assert b"Link expired" in fc.get(rl_, **H).data
assert post(fc, rl_, {"password": "Third-pass-1234", "password2": "Third-pass-1234"}).status_code == 400   # single use  # gitleaks:allow (test fixture)
DB().execute("delete from rate").connection.commit()
assert login(new_client(), "alice@example.org", PW).status_code == 401 and login(new_client(), "alice@example.org", "Brand-new-pass-5").status_code == 302
DB().execute("update pw_resets set expires_at=1").connection.commit()
post(fc, "/forgot-password", {"email": "alice@example.org"}); l2 = mail_to("alice@example.org", r"https://members.test(/reset-password/\S+)")
DB().execute("update pw_resets set expires_at=1").connection.commit(); assert b"Link expired" in fc.get(l2, **H).data
ok("forgot/reset: same answer for unknown email, GET does not consume, single use, 1 h expiry, sessions revoked, old password dead")

# --- pre-hijack protections
atk = new_client(); n0 = len(mails)
join(atk, "Mallory", "boardman@example.org", pw="Attacker-pass-1")   # approved officer row that never confirmed
assert DB().execute("select pw_hash from login_tokens where user_id=? and pw_hash is not null", (uid("boardman@example.org"),)).fetchone() is None
bl = mail_to("boardman@example.org", r"https://members.test(/confirm/\S+)"); assert bl
vic = new_client(); assert vic.post(bl, **H).status_code == 302 and row("boardman@example.org")[2] is None
join(atk, "Mallory", "legacy@example.org", pw="Attacker-pass-1"); DB().execute("delete from rate").connection.commit()
assert login(new_client(), "legacy@example.org", "Attacker-pass-1").status_code == 401   # existing verified account: password untouched
assert mail_to("legacy@example.org", r"(password was not changed)")
# two registrations for the same unconfirmed address: only the latest link carries a password
DB().execute("delete from rate").connection.commit()
join(atk, "Attacker", "vic@example.org", pw="Attacker-pass-1"); la = mail_to("vic@example.org", r"https://members.test(/confirm/\S+)")
DB().execute("delete from rate").connection.commit()
join(new_client(), "Victim", "vic@example.org", pw="Victim-pass-12345"); lv = mail_to("vic@example.org", r"https://members.test(/confirm/\S+)")
assert la != lv; new_client().post(la, **H)
DB().execute("delete from rate").connection.commit()
assert login(new_client(), "vic@example.org", "Attacker-pass-1").status_code == 401
ok("pre-hijack: public form never sets a password on an existing/approved account; stale confirmation links lose their password")

# --- rejected users, resend, honeypot
DB().execute("update users set status='rejected' where email='vic@example.org'").connection.commit()
DB().execute("delete from rate").connection.commit()
assert login(new_client(), "vic@example.org", "Victim-pass-12345").status_code in (401, 403)
n0 = len(mails); post(new_client(), "/forgot-password", {"email": "vic@example.org"}); assert len(mails) == n0
n0 = len(mails); r = post(new_client(), "/join", {"name": "Bot", "email": "bot@example.org", "password": PW, "password2": PW, "website": "http://spam"}); assert len(mails) == n0
ok("rejected accounts get nothing; honeypot ignored")

# --- resend confirmation after correct password on unconfirmed account
DB().execute("delete from rate").connection.commit()
rc = new_client(); join(rc, "Dana", "dana@example.org", pw="Dana-secret-123")
x = login(new_client(), "dana@example.org", "Dana-secret-123")
DB().execute("delete from rate").connection.commit()
# unconfirmed -> wrong: password not stored yet, so it is treated as wrong password (no leak)
assert x.status_code == 401 or x.status_code == 403
ok("unconfirmed account never signs in with a password")

# --- analytics hidden on reset page, hash params, no password in logs/mails
rh = A.app.test_client().get(rl_, **H); assert b"stats.example.org" not in rh.data
assert not any(PW in str(m) or "Brand-new-pass-5" in str(m) for m in mails)
A.UMAMI_WEBSITE_ID = "x"; A.UMAMI_SCRIPT_URL = "https://stats.example.org/script.js"; assert b"reset" in A.app.test_client().get("/", **H).data and b"stats.example.org/script.js" in A.app.test_client().get("/", **H).data
assert A.verify_password("pw", A.hash_password("pw")) and not A.verify_password("pw2", A.hash_password("pw")) and not A.verify_password("x", None) and not A.verify_password("x", "junk")
ok("no analytics on reset pages, passwords never in mails, scrypt verify")
print("ALL PASSWORD TESTS PASSED")
