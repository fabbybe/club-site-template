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


# ---- secfix2: Pillow 13 + formats= allow-list (JPEG/PNG/WEBP/HEIC accepted, PSD/EPS rejected) ----
import PIL
print("Pillow", PIL.__version__, "pillow_heif", pillow_heif.__version__)
assert PIL.__version__ == "13.0.0" and pillow_heif.__version__ == "1.9.0"
def heic():
    b = io.BytesIO(); Image.new("RGB", (800, 600), (10, 120, 200)).save(b, "HEIF"); return b.getvalue()
def psd():  # minimal valid 1-channel 8-bit PSD
    import struct
    w, h = 4, 4
    hdr = b"8BPS" + struct.pack(">H6xHIIHH", 1, 1, h, w, 8, 1)
    return hdr + struct.pack(">I", 0) + struct.pack(">I", 0) + struct.pack(">I", 0) + struct.pack(">H", 0) + bytes(w * h)
def eps():
    return (b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n%%BeginBinary: -1\n%%EndBinary\nshowpage\n%%EOF\n")
good = {"JPEG": img("JPEG", (1200, 800)), "PNG": img("PNG", (900, 600)), "WEBP": img("WEBP", (900, 600)), "HEIC": heic()}
for k, b in good.items():
    out = A._decode(b); assert out is not None, k
ok("_decode accepts JPEG, PNG, WEBP, HEIC")
# sanity: the hostile files really are what they claim (Pillow can open them without the allow-list)
assert Image.open(io.BytesIO(psd())).format == "PSD"
bad = {"PSD": psd(), "EPS": eps(),
       "EPS behind PNG magic": b"\x89PNG\r\n\x1a\n" + eps(), "PSD behind ftyp magic": b"\x00\x00\x00\x18ftypheic" + psd()}
for k, b in bad.items():
    try:
        A._decode(b); raise SystemExit("ACCEPTED " + k)
    except SystemExit: raise
    except Exception: pass
ok("_decode rejects PSD, EPS and both behind forged magic bytes")
# through the real /upload endpoint (approved member)
for k, b in good.items():
    r = up(a, [(b, "t." + k.lower())]); assert r.status_code in (200, 302), (k, r.status_code)
n_ok = DB().execute("select count(*) from photos where user_id=?", (ua,)).fetchone()[0]
for k, b in bad.items():
    r = up(a, [(b, "x." + k.split()[0].lower())]); assert r.status_code in (200, 302, 400, 415, 422), (k, r.status_code)
n_after = DB().execute("select count(*) from photos where user_id=?", (ua,)).fetchone()[0]
assert n_ok >= 4 and n_after == n_ok, (n_ok, n_after)
ok(f"/upload stored {n_ok} good photos (JPEG/PNG/WEBP/HEIC), 0 of {len(bad)} hostile files")
print("ALL PILLOW-FORMAT TESTS PASSED")
