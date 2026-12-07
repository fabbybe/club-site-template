"""Render every portal e-mail to .eml (MAIL_MODE=file), check multipart/alternative + escaping."""
import email, glob, io, os, re, shutil, sys, tempfile
from email import policy
d = tempfile.mkdtemp(); out = d + "/mail-out"
shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
os.environ.update(DATA_DIR=d, MAIL_MODE="file", MAIL_OUT_DIR=out, BASE_URL="https://members.test",
                  LEGACY_HOSTS="foto.test", INITIAL_OFFICER="admin@example.org")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
# synchronous sending so files exist right away
A.send_mail_async = lambda *a, **k: A.send_mail(*a, **k)
from PIL import Image
H = {"base_url": "https://members.test"}
DB = lambda: A.sqlite3.connect(A.DB_PATH)
EVIL = 'Eve <b>"x"</b> & <script>alert(1)</script>'

def mails():
    return [email.message_from_bytes(open(f, "rb").read(), policy=policy.default) for f in sorted(glob.glob(out + "/*.eml"))]
def last_link(to):
    for m in reversed(mails()):
        if to in (m["To"] or "") or to in (m["Bcc"] or ""):
            t = m.get_body(("plain",)).get_content()
            x = re.search(r"https://members.test(/confirm/\S+)", t)
            if x: return x.group(1)
def csrf(cl, url="/feed"):
    m = re.search(rb'name="csrf" value="([^"]+)"', cl.get(url, **H).data); assert m; return m.group(1).decode()
def post(cl, url, data=None, **kw):
    data = dict(data or {}); data.setdefault("csrf", csrf(cl)); return cl.post(url, data=data, **H, **kw)
def signin(email_, name=None):
    cl = A.app.test_client()
    if name: cl.post("/join", data={"name": name, "email": email_, "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H)
    else: cl.post("/signin/link", data={"email": email_}, **H)
    p = last_link(email_); assert p, email_
    assert cl.post(p, **H).status_code == 302
    return cl
def uid(e): return DB().execute("select id from users where email=?", (e,)).fetchone()[0]
def jpg():
    b = io.BytesIO(); Image.new("RGB", (800, 600), (200, 30, 30)).save(b, "JPEG"); return b.getvalue()

off = signin("admin@example.org")             # sign-in link (login) -- officer exists from init_db
a = signin("alice@example.org", "Alice Rider")        # confirm email + new member registration
b = signin("eve@example.org", EVIL)                   # hostile name
ua, ub = uid("alice@example.org"), uid("eve@example.org")
post(off, f"/manage/user/{ua}/approve"); post(off, f"/manage/user/{ub}/approve")   # approved
post(off, "/manage/user/%d/reject" % ub) if False else None
post(b, f"/connect/{ua}/request")                      # connection request (from Eve)
post(b, f"/messages/{ua}", {"body": "hi"})             # chat
post(b, "/upload", {"caption": EVIL, "event": EVIL, "photos": [(io.BytesIO(jpg()), "c.jpg")]}, content_type="multipart/form-data")  # FYI new club photos
post(a, "/report", {"user_id": str(ub), "reason": EVIL})   # report
# ride cancelled
import time
r = post(a, "/rides/new", {"title": EVIL, "starts_at": time.strftime("%Y-%m-%dT10:00", time.localtime(time.time()+86400*3)),
                          "meeting_point": "Ferry Building", "description": "x", "max_riders": "5", "pace": "Relaxed", "level": "All levels"})
rid = DB().execute("select id from rides order by id desc limit 1").fetchone()[0]
post(b, f"/rides/{rid}/join"); post(a, f"/rides/{rid}/cancel")

subjects = []
for m in mails():
    subjects.append(m["Subject"])
    assert m.get_content_type() == "multipart/alternative", m["Subject"]
    kinds = [p.get_content_type() for p in m.iter_parts()]
    assert kinds == ["text/plain", "text/html"], kinds
    t = m.get_body(("plain",)).get_content(); h = m.get_body(("html",)).get_content()
    assert "https://members.test" in t, "full URL in plain text"
    urls = re.findall(r'href="([^"]+)"', h); assert urls
    assert "#CC0000" in h and "EXAMPLE CLUB" in h
    for u in set(urls):                                   # raw URL also visible as text
        if u.startswith("https://members.test"): assert re.search(r">\s*" + re.escape(u) + r"\s*<", h), (u, m["Subject"])
    assert "<script" not in h and "<b>" not in h, "unescaped user input in " + m["Subject"]
    if "Eve" in (m["Subject"] or "") or "Eve" in t: pass
print(len(subjects), "emails rendered:"); [print(" -", s) for s in subjects]
need = ["Confirm your email", "Your sign-in link", "New member registration", "new club photo(s)", "wants to connect",
        "New message from", "New report", "Ride cancelled", "account is approved"]
for n in need: assert any(n in s for s in subjects), "missing " + n
for i, m in enumerate(mails()):
    open(f"{out}/{i:02d}.html", "w").write(m.get_body(("html",)).get_content())
print("ALL MAIL CHECKS PASSED; html in", out)
