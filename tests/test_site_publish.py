"""Local E2E: club photos -> example.org only with uploader consent AND officer publish."""
import io, os, re, sys, tempfile, json
d = tempfile.mkdtemp(); OUT = os.environ.get("SITE_TEST_OUT")
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", SITE_ORIGIN="https://example.org")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
A.send_mail_async = lambda *a, **k: mails.append((a, k))
from PIL import Image
H = {"base_url": "https://members.test"}
ORG = {"Origin": "https://example.org"}
DB = lambda: A.sqlite3.connect(A.DB_PATH)
ok = lambda m: print("PASS", m)

def link_last(to):
    for (a, k) in reversed(mails):
        if a[0] == to or (isinstance(a[0], list) and to in a[0]):
            return re.search(r"https://members.test(/confirm/\S+)", a[2]).group(1)
def csrf(cl, url="/feed"):
    r = cl.get(url, **H); return re.search(rb'name="csrf" value="([^"]+)"', r.data).group(1).decode()
def signin(email, name=None):
    cl = A.app.test_client()
    if name: cl.post("/join", data={"name": name, "email": email, "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H)
    else: cl.post("/signin/link", data={"email": email}, **H)
    p = link_last(email); cl.get(p, **H); cl.post(p, **H); return cl
def post(cl, url, data=None, **kw):
    data = dict(data or {}); data.setdefault("csrf", csrf(cl)); return cl.post(url, data=data, **H, **kw)
def img(color=(200, 30, 30), gps=True):
    im = Image.new("RGB", (3000, 2000), color); b = io.BytesIO(); ex = Image.Exif()
    ex[0x010F] = "TestCamGPS"; ex[0x8825] = {1: "N", 2: (37.0, 46.0, 30.0), 3: "W", 4: (122.0, 25.0, 0.0)}
    im.save(b, "JPEG", exif=ex if gps else b""); return b.getvalue()
def feed(origin=ORG):
    return anon.get("/public/photos.json?limit=200", headers=origin, **H)

off = signin("admin@example.org"); a = signin("alice@example.org", "Alice Rider"); b = signin("bob@example.org", "Bob Moto")
uid = lambda e: DB().execute("select id from users where email=?", (e,)).fetchone()[0]
for u in (uid("alice@example.org"), uid("bob@example.org")): post(off, f"/manage/user/{u}/approve")
anon = A.app.test_client()

# upload form shows the consent field, unticked by default
html = a.get("/upload", **H).data.decode()
m = re.search(r'<input id="site_consent"[^>]*>', html); assert m and "checked" not in m.group(0) and 'name="credit"' in html and 'value="Alice Rider"' in html
ok("upload form: consent checkbox unticked by default + 'Photo by' credit prefilled")

HOST = '<img src=x onerror=alert(1)>"\'</script><b>bold</b>'
r = post(a, "/upload", {"caption": HOST, "event": "Ridgeline <i>ride</i>", "credit": "Alice <svg/onload=alert(2)>", "site_consent": "1",
                        "photos": [(io.BytesIO(img()), "yes.jpg")]}, content_type="multipart/form-data")
assert r.status_code == 200 and b"You allowed them on example.org" in r.data
r = post(a, "/upload", {"caption": "no consent", "photos": [(io.BytesIO(img((20, 20, 200))), "no.jpg")]}, content_type="multipart/form-data")
assert r.status_code == 200 and b"members' portal only" in r.data
yes = DB().execute("select id from photos where site_consent=1").fetchone()[0]
no = DB().execute("select id from photos where site_consent=0").fetchone()[0]
assert DB().execute("select credit from photos where id=?", (no,)).fetchone()[0] == "Alice Rider"
assert any("allow the club to publish" in x[0][2] for x in mails) and any("no permission for example.org" in x[0][2] for x in mails)
ok("upload with and without consent stored; officer email says which")

assert feed().json["total"] == 0 and anon.get(f"/public/img/web/{yes}.jpg", **H).status_code == 404
assert anon.get(f"/media/web/{yes}.jpg", **H).status_code == 404
# already visible to members, still not on the public site
assert b.get(f"/media/web/{yes}.jpg", **H).status_code == 200 and b.get(f"/media/web/{no}.jpg", **H).status_code == 200
# publish without consent is blocked; publish with consent goes public (no prior approve needed)
r = post(off, f"/manage/photo/{no}/publish")
assert "did not allow" in r.headers["Location"].replace("+", " ").replace("%20", " ") and feed().json["total"] == 0
assert anon.get(f"/public/img/web/{no}.jpg", **H).status_code == 404
ok("consented or not, members see club photos at once; public site still needs consent + officer publish")

# officer admin lists consented photos awaiting publish
ah = off.get("/manage", **H).data.decode()
assert "Waiting to publish on example.org" in ah and "Approve + publish to main site" not in ah
assert "member allows example.org" in ah and "no member permission" in ah and "Publish to main site" in ah
if OUT: open(os.path.join(OUT, "admin-pending.html"), "w").write(ah)
assert post(off, f"/manage/photo/{yes}/publish").status_code == 302
j = feed(); data = j.json
assert data["total"] == 1 and [p["id"] for p in data["photos"]] == [yes]
assert j.headers["Access-Control-Allow-Origin"] == "https://example.org" and "public" in j.headers["Cache-Control"] and j.headers.get("ETag")
assert "noindex" not in j.headers.get("X-Robots-Tag", "")
p = data["photos"][0]; assert set(p) == {"id", "caption", "event", "credit", "date", "width", "height", "thumb", "url"}
raw = j.data.decode(); assert "@" not in raw and "alice@example.org" not in raw and "Alice Rider" not in raw.replace(p["credit"], "")
print("DBG", p["url"], p["width"], p["height"]); assert p["url"] == f"https://members.test/public/img/web/{yes}.jpg" and p["width"] == 1600 and p["height"] in (1066, 1067)
assert p["caption"] == HOST  # raw text in JSON; the page escapes it
www = feed({"Origin": "https://www.example.org"}); assert www.headers["Access-Control-Allow-Origin"] == "https://www.example.org"
evil = feed({"Origin": "https://evil.example"}); assert "Access-Control-Allow-Origin" not in evil.headers
assert anon.get("/api/photos", **H).json["total"] == 1
assert anon.get("/public/photos.json", headers={**ORG, "If-None-Match": j.headers["ETag"]}, **H).status_code == 304
ok("publish: feed has only that photo, no private data, CORS only .org/www, cache headers + ETag/304")

for size, mx in (("web", 1600), ("thumb", 600)):
    r = anon.get(f"/public/img/{size}/{yes}.jpg", **H); assert r.status_code == 200 and r.mimetype == "image/jpeg"
    assert r.headers["Cross-Origin-Resource-Policy"] == "cross-origin" and "public" in r.headers["Cache-Control"]
    body = r.data; assert b"TestCamGPS" not in body and b"Exif" not in body[:400]
    im = Image.open(io.BytesIO(body)); assert max(im.size) == mx and not im.getexif() and "exif" not in im.info
assert anon.get(f"/public/img/big/{yes}.jpg", **H).status_code == 404 and anon.get("/public/img/web/../app.jpg", **H).status_code == 404
src_exif = Image.open(io.BytesIO(img())).getexif(); assert src_exif.get(0x010F) == "TestCamGPS"  # input really had EXIF/GPS
ok("public images: resized 1600/600, EXIF/GPS stripped, only approved+consented ids")

# hostile caption escaped in the portal pages
for cl, url in ((off, "/manage"), (a, "/account"), (b, "/feed")):
    h = cl.get(url, **H).data
    assert b"<img src=x onerror" not in h and b"<svg/onload" not in h and b"<b>bold</b>" not in h, url
ok("hostile caption/credit escaped in admin, account, feed")

# unpublish -> gone; republish; owner withdraws consent -> gone; hide -> gone; delete -> gone
post(off, f"/manage/photo/{yes}/unpublish"); assert feed().json["total"] == 0 and anon.get(f"/public/img/web/{yes}.jpg", **H).status_code == 404
assert not os.path.exists(os.path.join(d, "media/sweb", yes + ".jpg"))
post(off, f"/manage/photo/{yes}/publish"); assert feed().json["total"] == 1
acct = a.get("/account", **H).data.decode(); assert "on example.org" in acct and "Remove from example.org" in acct
if OUT: open(os.path.join(OUT, "account.html"), "w").write(acct)
assert post(b, f"/account/photo/{yes}/consent_off").status_code == 404  # not the owner
post(a, f"/account/photo/{yes}/consent_off"); assert feed().json["total"] == 0 and anon.get(f"/public/img/thumb/{yes}.jpg", **H).status_code == 404
post(off, f"/manage/photo/{yes}/publish"); assert feed().json["total"] == 0  # consent withdrawn: officer cannot republish
post(a, f"/account/photo/{yes}/consent_on"); post(off, f"/manage/photo/{yes}/publish"); assert feed().json["total"] == 1
post(off, f"/manage/photo/{yes}/hide"); assert feed().json["total"] == 0 and anon.get(f"/public/img/web/{yes}.jpg", **H).status_code == 404
post(off, f"/manage/photo/{yes}/show"); assert feed().json["total"] == 1
if OUT:
    json.dump(feed().json, open(os.path.join(OUT, "feed-sample.json"), "w"), indent=1)
    import shutil; shutil.copy(os.path.join(d, "media/sweb", yes + ".jpg"), os.path.join(OUT, "pub-web.jpg"))
    shutil.copy(os.path.join(d, "media/sthumb", yes + ".jpg"), os.path.join(OUT, "pub-thumb.jpg"))
    open(os.path.join(OUT, "admin-published.html"), "w").write(off.get("/manage", **H).data.decode())
    open(os.path.join(OUT, "upload.html"), "w").write(a.get("/upload", **H).data.decode())
post(a, f"/account/photo/{yes}/delete"); assert feed().json["total"] == 0 and DB().execute("select count(*) from photos where id=?", (yes,)).fetchone()[0] == 0
for sub in ("web", "thumb", "sweb", "sthumb"): assert not os.path.exists(os.path.join(d, "media", sub, yes + ".jpg"))
ok("unpublish, consent withdrawal, hide and delete all remove the photo from the feed and images; files deleted")

# rate limit on the feed
A._site_hits.clear(); codes = [anon.get("/public/photos.json", **H).status_code for _ in range(125)]
assert codes.count(429) == 5 and codes[0] == 200; A._site_hits.clear()
ok("feed rate limit 120/min per IP")
print("ALL SITE-PUBLISH TESTS PASSED")
