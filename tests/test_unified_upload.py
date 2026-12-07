"""Local test: ONE upload form (profile and/or club), 40 MB limit, server-side resize/cap, consent only for club photos."""
import io, os, re, sys, tempfile
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", SITE_ORIGIN="https://example.org")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
A.send_mail_async = lambda *a, **k: mails.append((a, k))
from PIL import Image
import pillow_heif
pillow_heif.register_heif_opener()
H = {"base_url": "https://members.test"}
DB = lambda: A.sqlite3.connect(A.DB_PATH)
ok = lambda m: print("PASS", m)

def link_last(to):
    for (a, k) in reversed(mails):
        if a[0] == to or (isinstance(a[0], list) and to in a[0]):
            return re.search(r"https://members.test(/confirm/\S+)", a[2]).group(1)
def csrf(cl, url="/feed"):
    return re.search(rb'name="csrf" value="([^"]+)"', cl.get(url, **H).data).group(1).decode()
def signin(email, name=None):
    cl = A.app.test_client()
    if name: cl.post("/join", data={"name": name, "email": email, "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H)
    else: cl.post("/signin/link", data={"email": email}, **H)
    p = link_last(email); assert cl.get(p, **H).status_code == 200; assert cl.post(p, **H).status_code == 302
    return cl
def img(fmt="JPEG", size=(3000, 2000), gps=False, q=95):
    im = Image.new("RGB", size, (200, 30, 30)); b = io.BytesIO(); kw = {}
    if gps:
        ex = Image.Exif(); ex[0x010F] = "TestCam"; ex[0x8825] = {1: "N", 2: (37.0, 46.0, 30.0), 3: "W", 4: (122.0, 25.0, 0.0)}; kw["exif"] = ex
    if fmt == "JPEG": kw["quality"] = q
    im.save(b, fmt, **kw); return b.getvalue()
def up(cl, files, **form):
    data = dict(csrf=csrf(cl), photos=[(io.BytesIO(b), n) for b, n in files]); data.update(form)
    return cl.post("/upload", data=data, content_type="multipart/form-data", **H)

off = signin("admin@example.org"); a = signin("alice@example.org", "Alice Rider")
ua = DB().execute("select id from users where email='alice@example.org'").fetchone()[0]
assert off.post(f"/manage/user/{ua}/approve", data={"csrf": csrf(off)}, **H).status_code == 302

# limits
assert A.MAX_FILE_BYTES == 40 * 1024 * 1024 and A.app.config["MAX_CONTENT_LENGTH"] >= 10 * 40 * 1024 * 1024
page = a.get("/upload", **H).data.decode()
assert "max 40 MB" in page and "15 MB" not in page and "resized automatically" in page and "dest_profile" in page and "dest_club" in page
assert 'name="unified"' in page and "data-resize" in page
assert "15 MB" not in a.get("/market/new", **H).data.decode() and "40 MB" in a.get("/market/new", **H).data.decode()
ok("single form with destination choice; texts say 40 MB + automatic resize; no 15 MB left")
# profile page: no second upload form any more, only a link
prof = a.get(f"/members/{ua}", **H).data.decode()
assert 'action="/my-photos"' not in prof and "/upload?to=profile" in prof
assert 'checked' in a.get("/upload?to=profile", **H).data.decode().split('id="dest_profile"')[1][:80]
ok("profile links to the unified form")

# 1) destination: profile only (consent ignored)
r = up(a, [(img(gps=True), "a.jpg")], unified="1", dest_profile="1", site_consent="1", caption="p only")
assert r.status_code == 200 and b"added to your profile" in r.data, r.data[:300]
assert DB().execute("select count(*) from personal_photos where user_id=?", (ua,)).fetchone()[0] == 1
assert DB().execute("select count(*) from photos where user_id=?", (ua,)).fetchone()[0] == 0
ok("profile-only upload stores only a personal photo")
# 2) club only, no consent
r = up(a, [(img(), "b.jpg")], unified="1", dest_club="1", caption="club")
assert r.status_code == 200 and b"sent to the club photos" in r.data and b"now visible to all members" in r.data
assert b"after an officer approves" not in a.get("/upload", **H).data
row = DB().execute("select id,site_consent,status,site_published from photos where user_id=?", (ua,)).fetchone()
assert row[1:] == (0, "approved", 0), row
assert a.get(f"/media/thumb/{row[0]}.jpg", **H).status_code == 200
assert A.app.test_client().get(f"/media/thumb/{row[0]}.jpg", **H).status_code == 404
assert b"club" in a.get("/feed", **H).data  # caption visible on the home feed
assert len(mails) and any("new club photo" in a_[1] and "to review" not in a_[1] for a_, k in mails)
ok("club-only upload: visible to members immediately, no consent, officers get an FYI")
# 3) both, with consent -> one decode, two independent copies, consent only on the club row
r = up(a, [(img(gps=True), "c.jpg"), (img("PNG", (800, 600)), "d.png")], unified="1", dest_club="1", dest_profile="1", site_consent="1", credit="Al")
assert r.status_code == 200 and b"2 added to your profile" in r.data and b"2 sent to the club photos" in r.data
n_p = DB().execute("select count(*) from personal_photos").fetchone()[0]; n_c = DB().execute("select count(*),sum(site_consent) from photos").fetchone()
assert n_p == 3 and n_c == (3, 2), (n_p, n_c)
pid = DB().execute("select id from personal_photos order by created_at desc, rowid desc limit 1").fetchone()[0]
cid = DB().execute("select id from photos where site_consent=1 limit 1").fetchone()[0]
assert pid != cid and os.path.exists(f"{d}/media/pweb/{pid}.jpg") and os.path.exists(f"{d}/media/web/{cid}.jpg")
ok("both destinations: separate files per destination, consent stored only on the club copy")
# no destination
r = up(a, [(img(), "e.jpg")], unified="1")
assert r.status_code == 400 and b"Choose where" in r.data
# legacy form without 'unified' still means club photos; /my-photos still works
before = DB().execute("select count(*) from photos").fetchone()[0]
assert up(a, [(img(), "f.jpg")], caption="legacy").status_code == 200
assert DB().execute("select count(*) from photos").fetchone()[0] == before + 1
r = a.post("/my-photos", data={"csrf": csrf(a), "photos": [(io.BytesIO(img()), "g.jpg")]}, content_type="multipart/form-data", **H)
assert r.status_code == 302 and "m=uploaded" in r.headers["Location"]
ok("no destination rejected; legacy /upload and /my-photos still work")
# consent without club never persisted
assert DB().execute("select count(*) from photos where site_consent=1").fetchone()[0] == 2

# server-side resize / cap / metadata
Image.MAX_IMAGE_PIXELS = 80_000_000
big = img(size=(6000, 4000), gps=True, q=90)
r = up(a, [(big, "big.jpg")], unified="1", dest_club="1", dest_profile="1")
assert r.status_code == 200
for sub, tbl in (("web", "photos"), ("pweb", "personal_photos")):
    pid = DB().execute(f"select id from {tbl} order by created_at desc, rowid desc limit 1").fetchone()[0]
    raw = open(f"{d}/media/{sub}/{pid}.jpg", "rb").read(); im = Image.open(io.BytesIO(raw))
    assert max(im.size) == 3000 and b"TestCam" not in raw and not im.getexif() and b"GPS" not in raw, (sub, im.size)
    t = Image.open(f"{d}/media/{sub.replace('web','thumb')}/{pid}.jpg"); assert max(t.size) == 480
ok("server caps stored copy at 3000 px, strips EXIF/GPS, thumbnails 480 px")
# HEIC
r = up(a, [(img("HEIF", (4000, 3000)), "h.heic")], unified="1", dest_profile="1")
assert r.status_code == 200 and b"added to your profile" in r.data
ok("HEIC accepted and resized server-side")
# EXIF orientation is applied
im = Image.new("RGB", (4000, 1000), (10, 200, 10)); ex = Image.Exif(); ex[0x0112] = 6; b = io.BytesIO(); im.save(b, "JPEG", exif=ex)
up(a, [(b.getvalue(), "rot.jpg")], unified="1", dest_profile="1")
pid = DB().execute("select id from personal_photos order by created_at desc, rowid desc limit 1").fetchone()[0]
w, h = Image.open(f"{d}/media/pweb/{pid}.jpg").size; assert h > w and h == 3000, (w, h)
ok("EXIF orientation applied before the cap")
# file sizes: 41 MB rejected with a clear message, 20 MB (> old 15 MB limit) accepted
import random
noise = os.urandom(3000 * 3000 * 3)
big20 = io.BytesIO(); Image.frombytes("RGB", (3000, 3000), noise).save(big20, "JPEG", quality=100); big20 = big20.getvalue()
print("  noisy jpeg size MB:", round(len(big20) / 1048576, 1))
assert len(big20) > 15 * 1048576, "test image should exceed the old 15 MB limit"
r = up(a, [(big20, "noisy.jpg")], unified="1", dest_profile="1")
assert r.status_code == 200 and b"added to your profile" in r.data, r.data[:400]
ok("a >15 MB photo is now accepted and shrunk")
A.MAX_FILE_BYTES_SAVED = A.MAX_FILE_BYTES
A.MAX_FILE_BYTES = 1024 * 1024
r = up(a, [(img(q=100), "x.jpg")] if len(img(q=100)) > 1024 * 1024 else [(big20, "x.jpg")], unified="1", dest_profile="1")
assert r.status_code == 400 and b"larger than" in r.data and b"MB" in r.data
A.MAX_FILE_BYTES = A.MAX_FILE_BYTES_SAVED
r = a.post("/upload", data={"csrf": csrf(a), "photos": (io.BytesIO(b"x" * (A.app.config["MAX_CONTENT_LENGTH"] + 10)), "z.jpg"), "unified": "1"},
           content_type="multipart/form-data", **H)
assert r.status_code == 413 and b"40 MB" in r.data
ok("over-limit file -> clear error; oversize request -> friendly 413 page mentioning 40 MB")
# avatar text
r = a.post("/profile/edit", data={"name": "Alice Rider", "avatar": (io.BytesIO(b"nope"), "av.jpg"), "csrf": csrf(a)}, content_type="multipart/form-data", **H)
assert r.status_code == 400 and b"under 40 MB" in r.data
# concurrency guard exists
assert A._PROC_SEM._value == 1
ok("avatar message 40 MB; processing semaphore present")

# leftover pending photos become visible to members on startup (init_db)
pending_id = "cafebabecafebabecafebabecafebabe"
c = DB(); c.execute("insert into photos(id,user_id,caption,status,hidden,width,height,created_at,site_consent,site_published) values(?,?,?,?,0,100,80,?,0,0)",
             (pending_id, ua, "was pending", "pending", int(__import__("time").time())))
c.commit(); c.close()
A.init_db()
c = DB()
assert c.execute("select status from photos where id=?", (pending_id,)).fetchone()[0] == "approved"
assert c.execute("select count(*) from photos where status='pending'").fetchone()[0] == 0
c.close()
ok("init_db promotes leftover pending club photos to approved")

print("ALL UNIFIED-UPLOAD TESTS PASSED")
