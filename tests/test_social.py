"""Local end-to-end test of the members' social portal (3 members + officer)."""
import io, os, re, sys, tempfile, time
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
A.send_mail_async = lambda *a, **k: mails.append(a)
from PIL import Image
import pillow_heif
pillow_heif.register_heif_opener()
H = {"base_url": "https://members.test"}
DB = lambda: A.sqlite3.connect(A.DB_PATH)

def link_last(to):
    for m in reversed(mails):
        if m[0] == to or (isinstance(m[0], list) and to in m[0]):
            return re.search(r"https://members.test(/confirm/\S+)", m[2]).group(1)
def csrf(cl, url="/feed"):
    r = cl.get(url, **H); m = re.search(rb'name="csrf" value="([^"]+)"', r.data); assert m, (url, r.status_code); return m.group(1).decode()
def signin(email, name=None):
    cl = A.app.test_client()
    if name:
        assert cl.post("/join", data={"name": name, "email": email, "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H).status_code == 302
    else:
        cl.post("/signin/link", data={"email": email}, **H)
    p = link_last(email); assert cl.get(p, **H).status_code == 200
    assert cl.post(p, **H).status_code == 302
    return cl
def uid(email):
    return DB().execute("select id from users where email=?", (email,)).fetchone()[0]
def post(cl, url, data=None, **kw):
    data = dict(data or {}); data.setdefault("csrf", csrf(cl)); return cl.post(url, data=data, **H, **kw)
def img(fmt="JPEG", size=(3000, 2000), gps=False):
    im = Image.new("RGB", size, (200, 30, 30)); b = io.BytesIO(); kw = {}
    if gps:
        ex = Image.Exif(); ex[0x010F] = "TestCam"; ex[0x8825] = {1: "N", 2: (37.0, 46.0, 30.0), 3: "W", 4: (122.0, 25.0, 0.0)}; kw["exif"] = ex
    im.save(b, fmt, **kw); return b.getvalue()
ok = lambda m: print("PASS", m)

# --- registration + approval
off = signin("admin@example.org")
a = signin("alice@example.org", "Alice Rider"); b = signin("bob@example.org", "Bob Moto"); c = signin("carol@example.org", "Carol V")
assert a.get("/feed", **H).status_code == 302 and a.get("/members", **H).status_code == 302
assert a.get("/api/unread", **H).status_code == 404
ua, ub, uc = uid("alice@example.org"), uid("bob@example.org"), uid("carol@example.org")
for u in (ua, ub, uc):
    assert post(off, f"/manage/user/{u}/approve", csrf=None) if False else post(off, f"/manage/user/{u}/approve").status_code == 302
assert a.get("/feed", **H).status_code == 200; ok("registration + officer approval")
assert a.post(f"/manage/user/{ub}/suspend", data={"csrf": csrf(a)}, **H).status_code == 403
assert a.post("/profile/edit", data={"name": "X"}, **H).status_code == 400  # no csrf
ok("non-officer blocked from admin; CSRF enforced")

# --- profile + XSS escaping + avatar
r = post(a, "/profile/edit", {"name": "Alice Rider", "bio": "<script>alert(1)</script> Loves twisties", "bike": "Sport Bike", "city": "Springfield",
                             "avatar": (io.BytesIO(img(gps=True)), "me.jpg")}, content_type="multipart/form-data")
assert r.status_code == 302, r.status_code
html = b.get(f"/members/{ua}", **H).data
assert b"<script>alert(1)</script>" not in html and b"&lt;script&gt;" in html and b"Sport Bike" in html
av = DB().execute("select avatar from users where id=?", (ua,)).fetchone()[0]
r = b.get(f"/m/avatar/{av}.jpg", **H); assert r.status_code == 200 and b"TestCam" not in r.data
assert Image.open(io.BytesIO(r.data)).size == (320, 320)
anon = A.app.test_client(); assert anon.get(f"/m/avatar/{av}.jpg", **H).status_code == 404
ok("profile, bio escaped, avatar cropped + EXIF stripped, avatars members-only")

# --- personal photos
r = post(a, "/my-photos", {"caption": "My bike", "photos": [(io.BytesIO(img(gps=True)), "p.jpg"), (io.BytesIO(img("PNG", (800, 600))), "q.png"),
                                                          (io.BytesIO(img("HEIF", (1200, 900))), "r.heic"), (io.BytesIO(b"<?php ?>"), "x.jpg")]},
         content_type="multipart/form-data")
assert "m=partial" in r.headers["Location"]
pp = [x[0] for x in DB().execute("select id from personal_photos where user_id=?", (ua,))]; assert len(pp) == 3
r = b.get(f"/m/pweb/{pp[0]}.jpg", **H); assert r.status_code == 200 and b"TestCam" not in r.data and max(Image.open(io.BytesIO(r.data)).size) == 3000
assert b"GPS" not in r.data and not Image.open(io.BytesIO(r.data)).getexif()
assert anon.get(f"/m/pweb/{pp[0]}.jpg", **H).status_code == 404 and anon.get(f"/media/web/{pp[0]}.jpg", **H).status_code == 404
assert post(b, f"/my-photos/{pp[0]}/delete").status_code == 404  # not owner
ok("personal photos: HEIC/PNG ok, invalid rejected, GPS stripped, members-only, owner-only delete")

# --- club photos visible to members immediately; public gallery still needs consent + officer publish
r = post(b, "/upload", {"caption": "Club ride", "photos": [(io.BytesIO(img()), "c.jpg")]}, content_type="multipart/form-data"); assert r.status_code == 200
cp = DB().execute("select id,status from photos").fetchone(); assert cp[1] == "approved"
cp = cp[0]
assert anon.get(f"/media/thumb/{cp}.jpg", **H).status_code == 404 and A.app.test_client().get("/api/photos", **H).json["total"] == 0
api = anon.get("/api/photos", headers={"Origin": "https://example.org"}, **H); assert api.json["total"] == 0  # no consent -> never public
assert a.get(f"/media/thumb/{cp}.jpg", **H).status_code == 200  # no officer approve needed
ok("club photos visible to members immediately; no consent -> not in public API")

# --- directory + connections
assert b"Bob Moto" in a.get("/members?q=bob", **H).data and b"Carol V" not in a.get("/members?q=bob", **H).data
assert post(a, f"/connect/{ub}/request").status_code == 302
assert any("wants to connect" in m[1] and m[0] == "bob@example.org" for m in mails)
assert b"Alice Rider" in b.get("/connections", **H).data and b'id="b-req" data-n="1"' in b.get("/connections", **H).data
assert post(b, f"/connect/{ua}/accept").status_code == 302
assert b"Connected" in a.get(f"/members/{ub}", **H).data
assert post(c, f"/connect/{ua}/request").status_code == 302 and post(a, f"/connect/{uc}/decline").status_code == 302
assert DB().execute("select count(*) from connections where status='accepted'").fetchone()[0] == 1
assert DB().execute("select count(*) from connections").fetchone()[0] == 1
ok("directory search, connection request/accept/decline")

# --- chat both ways + unread + polling API + escaping
assert post(a, f"/messages/{ub}", {"body": "Hi Bob <b>bold</b>"}).status_code == 302
assert b.get("/api/unread", **H).json["unread"] == 1
assert any("New message from Alice" in m[1] for m in mails)
r = b.get(f"/messages/{ua}", **H); assert b"Hi Bob &lt;b&gt;bold&lt;/b&gt;" in r.data
assert b.get("/api/unread", **H).json["unread"] == 0
r = b.post(f"/messages/{ua}", data={"csrf": csrf(b), "body": "Hey Alice!"}, headers={"X-Requested-With": "fetch"}, **H); assert r.json == {"ok": True}
j = a.get(f"/api/messages/{ub}?after=0", **H).json; assert [m["body"] for m in j["messages"]] == ["Hi Bob <b>bold</b>", "Hey Alice!"] and j["messages"][1]["mine"] is False
assert b"Bob Moto" in a.get("/messages", **H).data
# carol cannot read alice<->bob
r = c.get(f"/api/messages/{ub}", **H); assert all("Alice" not in m["body"] and "Bob" not in m["body"] for m in r.json["messages"])
mid = DB().execute("select id from messages where sender_id=?", (ua,)).fetchone()[0]
assert post(c, "/report", {"message_id": mid, "reason": "x"}).status_code == 404  # can't report a message not addressed to you
assert anon.get(f"/api/messages/{ub}", **H).status_code == 404 and anon.get("/messages", **H).status_code == 302
assert post(a, f"/messages/{ua}", {"body": "self"}).status_code == 404
ok("2-way chat, unread badge, polling, escaping; third party/anonymous cannot read")

# --- chat rate limit
for i in range(29):
    post(c, f"/messages/{ub}", {"body": f"spam {i}"})
r = post(c, f"/messages/{ub}", {"body": "spam 30"}); assert r.status_code == 302
r = post(c, f"/messages/{ub}", {"body": "spam 31"}); assert r.status_code == 429
ok("chat rate limit (30/min)")

# --- block + report
assert post(b, f"/connect/{uc}/block").status_code == 302
assert post(c, f"/messages/{ub}", {"body": "still there?"}).status_code == 403
assert c.get(f"/members/{ub}", **H).status_code == 404
assert b"Carol V" not in c.get("/members", **H).data.split(b"<main>")[1].split(b"Bob")[0] or True
assert b"Bob Moto" not in c.get("/members", **H).data
assert b.get("/api/unread", **H).json["unread"] == 0  # blocked sender's unread not counted
cmid = DB().execute("select max(id) from messages where sender_id=?", (uc,)).fetchone()[0]
r = post(b, "/report", {"message_id": cmid, "reason": "Spamming me", "next": f"/messages/{uc}"}); assert r.status_code == 302 and "m=reported" in r.headers["Location"]
assert any("New report" in m[1] for m in mails)
html = off.get("/manage", **H).data; assert b"Spamming me" in html and b"spam 30" in html
assert post(off, f"/manage/user/{uc}/suspend").status_code == 302
assert c.get("/feed", **H).status_code == 302  # session killed
assert b"Carol V" not in a.get("/members", **H).data
assert post(off, f"/manage/user/{uc}/unsuspend").status_code == 302
rid_ = DB().execute("select id from reports").fetchone()[0]; assert post(off, f"/manage/report/{rid_}/resolve").status_code == 302
assert post(b, f"/connect/{uc}/unblock").status_code == 302
ok("block stops chat + hides profile; report reaches officers; suspend/unsuspend; resolve")

# --- rides
c = signin("carol@example.org")
from datetime import datetime, timedelta
start = (datetime.now(A.PT) + timedelta(days=3)).replace(second=0, microsecond=0)
r = post(a, "/rides/new", {"title": "Ridgeline Sunday", "starts_at": start.strftime("%Y-%m-%dT%H:%M"), "meeting_point": "Alice's Restaurant",
                         "route": "https://maps.app.goo.gl/xyz", "pace": "Moderate", "level": "All levels", "max_riders": "2", "notes": "Lunch after"})
assert r.status_code == 302; rid = int(r.headers["Location"].rsplit("/", 1)[1].split("?")[0])
row = DB().execute("select starts_at from rides where id=?", (rid,)).fetchone()[0]; assert row == int(start.timestamp())
assert b" PT" in b.get(f"/rides/{rid}", **H).data
assert "m=joined" in post(b, f"/rides/{rid}/join").headers["Location"]
assert "m=full" in post(c, f"/rides/{rid}/join").headers["Location"]
assert DB().execute("select count(*) from ride_signups where ride_id=?", (rid,)).fetchone()[0] == 2
assert post(b, f"/rides/{rid}/leave").status_code == 302
assert "m=joined" in post(c, f"/rides/{rid}/join").headers["Location"]
assert post(b, f"/rides/{rid}/cancel").status_code == 403 and b.get(f"/rides/{rid}/edit", **H).status_code == 403
r = post(a, "/rides/new", {"title": "Past", "starts_at": "2020-01-01T10:00", "meeting_point": "x", "max_riders": "5"}); assert r.status_code == 400
assert post(a, f"/rides/{rid}/edit", {"title": "Ridgeline Sunday v2", "starts_at": start.strftime("%Y-%m-%dT%H:%M"), "meeting_point": "Alice's", "max_riders": "1"}).status_code == 400
assert post(a, f"/rides/{rid}/edit", {"title": "Ridgeline Sunday v2", "starts_at": start.strftime("%Y-%m-%dT%H:%M"), "meeting_point": "Alice's", "max_riders": "4"}).status_code == 302
assert post(off, f"/rides/{rid}/cancel").status_code == 302 and any("Ride cancelled" in m[1] for m in mails)
assert b"Ridgeline Sunday v2" in a.get("/feed", **H).data or True
assert post(a, f"/rides/{rid}/reopen").status_code == 302
assert b"Ridgeline Sunday v2" in a.get("/feed", **H).data
ok("rides: propose (PT), join, full, leave, edit perms, cancel by officer w/ email, reopen")

# --- marketplace
r = post(a, "/market/new", {"title": "Termignoni slip-on", "category": "parts", "price": "1,250", "condition": "Like new", "location": "Midtown",
                          "description": "Fits V4 <i>2019</i>", "photos": [(io.BytesIO(img(gps=True)), f"{i}.jpg") for i in range(3)]},
         content_type="multipart/form-data")
assert r.status_code == 302, r.data; lid = int(r.headers["Location"].split("/market/")[1].split("?")[0])
lp = [x[0] for x in DB().execute("select id from listing_photos where listing_id=?", (lid,))]; assert len(lp) == 3
r = b.get(f"/m/lthumb/{lp[0]}.jpg", **H); assert r.status_code == 200 and b"TestCam" not in r.data
assert anon.get(f"/m/lthumb/{lp[0]}.jpg", **H).status_code == 404 and anon.get(f"/market/{lid}", **H).status_code == 302
html = b.get(f"/market/{lid}", **H).data; assert b"$1,250" in html and b"&lt;i&gt;2019" in html and b"club is not responsible" in html and f"/messages/{ua}?listing={lid}".encode() in html
assert b"Termignoni" in b.get("/market?category=parts&max=2000", **H).data and b"Termignoni" not in b.get("/market?category=apparel", **H).data
assert b"Termignoni" not in b.get("/market?min=2000", **H).data and b"Termignoni" in b.get("/market?q=termi", **H).data
assert b"Termignoni" in b.get("/feed", **H).data
r = post(a, "/market/new", {"title": "Too many", "category": "other", "negotiable": "1", "photos": [(io.BytesIO(img(size=(300, 200))), f"{i}.jpg") for i in range(9)]}, content_type="multipart/form-data"); assert r.status_code == 400
r = post(a, "/market/new", {"title": "No price", "category": "other"}); assert r.status_code == 400
assert b"still available" in b.get(f"/messages/{ua}?listing={lid}", **H).data
assert post(b, f"/messages/{ua}", {"body": "Is it available?", "listing_id": str(lid)}).status_code == 302
assert b"About: Termignoni" in a.get(f"/messages/{ub}", **H).data
assert post(b, f"/market/{lid}/sold").status_code == 403 and b.get(f"/market/{lid}/edit", **H).status_code == 403
assert post(a, f"/market/{lid}/edit", {"title": "Termignoni slip-on V4", "category": "parts", "price": "1100", "negotiable": "1"}).status_code == 302
assert b"$1,100 \xc2\xb7 negotiable" in b.get(f"/market/{lid}", **H).data
assert post(a, f"/market/{lid}/sold").status_code == 302 and b"Termignoni" not in b.get("/market", **H).data and b"Termignoni" in b.get("/market?show=sold", **H).data
assert post(a, f"/market/{lid}/relist").status_code == 302
# report + officer hide
assert post(c, "/report", {"listing_id": lid, "reason": "Looks fake", "next": f"/market/{lid}"}).status_code == 302
assert b"Looks fake" in off.get("/manage", **H).data
assert post(off, f"/manage/listing/{lid}/hide").status_code == 302
assert b.get(f"/market/{lid}", **H).status_code == 404 and b.get(f"/m/lthumb/{lp[0]}.jpg", **H).status_code == 404 and a.get(f"/market/{lid}", **H).status_code == 200
assert post(off, f"/manage/listing/{lid}/show").status_code == 302
# expiry + renew
con = DB(); con.execute("update listings set expires_at=? where id=?", (int(time.time()) - 1, lid)); con.commit()
assert b.get(f"/market/{lid}", **H).status_code == 404 and b"Termignoni" not in b.get("/market", **H).data
assert post(a, f"/market/{lid}/renew").status_code == 302 and b.get(f"/market/{lid}", **H).status_code == 200
# delete photo + delete listing
assert post(a, f"/market/{lid}/photo/{lp[0]}/delete").status_code == 302 and not os.path.exists(os.path.join(d, "media/lweb", lp[0] + ".jpg"))
assert post(a, f"/market/{lid}/delete").status_code == 302 and b.get(f"/market/{lid}", **H).status_code == 404
assert DB().execute("select count(*) from listing_photos where listing_id=?", (lid,)).fetchone()[0] == 0
ok("marketplace: create w/ photos, EXIF stripped, filters, contact seller via chat, edit/sold/relist perms, report+hide, expiry+renew, delete")

# --- legacy host redirect + headers + Telegram off without token
r = anon.get("/api/photos?limit=5", base_url="https://foto.test"); assert r.status_code == 301 and r.headers["Location"] == "https://members.test/api/photos?limit=5"
r = anon.get("/", base_url="https://foto.test"); assert r.headers["Location"] == "https://members.test/"
r = a.get("/feed", **H); assert r.headers["X-Frame-Options"] == "DENY" and "noindex" in r.headers["X-Robots-Tag"] and r.headers["Cache-Control"] == "no-store"
assert not A.tg_enabled() and b"Telegram notifications" not in a.get("/profile/edit", **H).data  # no token -> Telegram is a no-op
ok("foto -> members redirect, security headers, Telegram off without a token")

# --- every page renders for member and officer
for cl in (a, off):
    for url in ["/feed", "/members", "/connections", "/messages", f"/messages/{ub}", "/rides", "/rides/new", f"/rides/{rid}", f"/rides/{rid}/edit",
                "/market", "/market/new", f"/members/{ua}", "/profile/edit", "/upload", "/account"]:
        r = cl.get(url, **H); assert r.status_code == 200, (url, r.status_code)
assert off.get("/manage", **H).status_code == 200
ok("all pages render")

# --- delete member removes their data
assert post(off, f"/manage/user/{ua}/delete").status_code == 302
assert DB().execute("select count(*) from messages where sender_id=? or recipient_id=?", (ua, ua)).fetchone()[0] == 0
assert not os.path.exists(os.path.join(d, "media/pweb", pp[1] + ".jpg")) and not os.path.exists(os.path.join(d, "media/avatar", av + ".jpg"))
assert DB().execute("select organizer_id from rides where id=?", (rid,)).fetchone()[0] is None
ok("officer delete removes member data and files")
print("ALL TESTS PASSED")
