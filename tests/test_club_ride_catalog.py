"""Club ride dropdown on /rides/new: parse main-site #rides, hide past dates, prefill, cache, failures."""
import io, os, re, sys, tempfile, time
from datetime import datetime
from pathlib import Path
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", SITE_ORIGIN="https://example.org")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
A.send_mail_async = lambda *a, **k: mails.append((a, k))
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

FIX = """<!doctype html><html><body>
<section id="rides">
<article class="club-event club-ride" id="ride-skyline">
  <h3>Ridgeline &amp; Alice’s</h3>
  <p class="club-ride-dist">&asymp; 90 mi &middot; closed loop from Northtown</p>
  <p class="club-ride-loop"><strong>Loop:</strong> Northtown → Alice’s → Ridgeline</p>
  <p class="club-ride-note">Bring a layer.</p>
  <p class="club-ride-note club-ride-src">Source: <a href="https://evil.example/x">x</a></p>
  <script>document.title=document.cookie</script>
</article>
<article class="club-event club-ride" id="ride-old">
  <h3>Past dated ride</h3>
  <p class="club-ride-dist">Saturday, January 10, 2026 · closed loop from Lakeside</p>
</article>
<article class="club-event club-ride" id="ride-gala">
  <h3>Future dated ride</h3>
  <p class="club-ride-dist">Monday, December 14, 2026 · closed loop from Eastfield</p>
  <time datetime="2026-12-14T18:30">6:30 pm</time>
</article>
<article class="club-event club-ride" id="ride-season">
  <h3>Sierra seasonal</h3>
  <p class="club-ride-dist">closed loop from Southgate</p>
  <p class="club-ride-note">Best from late June to late October. Gate may close from November 1.</p>
</article>
<article class="club-event club-ride" id="not a slug!!">
  <h3>Ignored bad id</h3>
</article>
<article class="club-event" id="ride-not-a-ride">
  <h3>Dinner, not a ride</h3>
</article>
</section>
<section id="events"><article class="club-event" id="gala"><h3>Gala Dinner</h3></article></section>
</body></html>"""

now = int(datetime(2026, 12, 6, 22, 0, tzinfo=A.PT).timestamp())
rides = A.parse_club_rides(FIX, origin="https://example.org", now_ts=now)
ids = [r["id"] for r in rides]
assert ids == ["ride-skyline", "ride-gala", "ride-season"], ids
sky = rides[0]
assert sky["title"] == "Ridgeline & Alice’s" and sky["meeting_point"] == "Northtown"
assert sky["route"] == "https://example.org/#ride-skyline" and sky["starts_at"] == ""
assert "Loop: Northtown" in sky["notes"] and "Bring a layer." in sky["notes"]
assert "document.cookie" not in sky["notes"] and "evil.example" not in sky["notes"]
assert "Club ride guide: https://example.org/#ride-skyline" in sky["notes"]
gala = rides[1]
assert gala["starts_at"].startswith("2026-12-14T") and gala["meeting_point"] == "Eastfield"
assert rides[2]["starts_at"] == "" and rides[2]["meeting_point"] == "Southgate"
assert "Past dated" not in str(rides) and "Dinner" not in str(rides)
ok("parser: titles, meeting points, notes, main-site link; past dates hidden; seasonal notes kept; junk ignored")

# hostile title is escaped later by jinja; parser keeps text
hostile = '<section id="rides"><article class="club-event club-ride" id="ride-x"><h3>&lt;script&gt;alert(1)&lt;/script&gt; Twisties</h3><p class="club-ride-dist">closed loop from &quot;Midtown&quot;</p></article></section>'
r = A.parse_club_rides(hostile)[0]
assert r["title"] == "<script>alert(1)</script> Twisties" and r["meeting_point"] == '"Midtown"'
ok("parser unescapes entities (template autoescape will encode them)")

# empty / broken html
assert A.parse_club_rides("") == [] and A.parse_club_rides("<html>no section</html>") == []
ok("malformed HTML returns an empty list, no exception")

# catalog cache + fetch failure
A._club_rides_cache.update(exp=0, rides=[], ok=False, err=None)
A.fetch_club_rides_html = lambda: FIX
got = A.club_rides_catalog(force=True)
assert [r["id"] for r in got] == ["ride-skyline", "ride-gala", "ride-season"]
A.fetch_club_rides_html = lambda: (_ for _ in ()).throw(OSError("offline"))
# still within TTL: previous data
got2 = A.club_rides_catalog()
assert [r["id"] for r in got2] == [r["id"] for r in got]
A._club_rides_cache["exp"] = 0
got3 = A.club_rides_catalog(force=True)
assert got3 == []
ok("15-minute cache; fetch failure does not 500 (empty list after cache expires)")

# HTTP form
off = signin("admin@example.org")
a = signin("alice@example.org", "Alice Rider")
ua = DB().execute("select id from users where email='alice@example.org'").fetchone()[0]
assert off.post(f"/manage/user/{ua}/approve", data={"csrf": csrf(off)}, **H).status_code == 302
A._club_rides_cache.update(exp=time.time()+3600, rides=got, ok=True, err=None)
A.fetch_club_rides_html = lambda: FIX

page = a.get("/rides/new", **H)
assert page.status_code == 200
html = page.data.decode()
assert 'id="club_ride"' in html and "Choose a club ride" in html
assert "Other / new ride" in html and "Ridgeline &amp; Alice’s" in html and "Future dated ride" in html
assert "Past dated ride" not in html and "Gala Dinner" not in html
assert "club-rides-data" in html
assert 'value="ride-skyline"' in html
# default Other: fields blank
assert re.search(r'id="title"[^>]*value=""', html) or 'value=""' in html.split('id="title"')[1][:80]
ok("Propose a ride shows the dropdown (Other + current rides, not past / not events)")

pre = a.get("/rides/new?catalog=ride-skyline", **H).data.decode()
assert 'selected' in pre.split('value="ride-skyline"')[1][:40]
assert 'value="Ridgeline &amp; Alice’s"' in pre or "Ridgeline &amp; Alice" in pre
assert 'value="Northtown"' in pre
assert "https://example.org/#ride-skyline" in pre
assert "Bring a layer." in pre
ok("GET ?catalog= pre-fills title, meeting point, route (main-site link) and notes")

# unknown catalog id is ignored
blank = a.get("/rides/new?catalog=ride-nope", **H).data.decode()
assert 'value="Northtown"' not in blank
ok("unknown catalog id leaves the form blank")

# edit form has no catalog picker
start = (datetime.now(A.PT).replace(microsecond=0).timestamp() + 86400 * 3)
# use a valid datetime-local
import datetime as dt
start_s = dt.datetime.fromtimestamp(start, A.PT).strftime("%Y-%m-%dT10:00")
r = a.post("/rides/new", data={"csrf": csrf(a, "/rides/new"), "title": "Ridgeline Sunday", "starts_at": start_s,
                               "meeting_point": "Alice's", "max_riders": "8", "catalog": "ride-skyline",
                               "route": "https://example.org/#ride-skyline", "notes": "from catalog"}, **H)
assert r.status_code == 302, r.data[:300]
rid = int(r.headers["Location"].rsplit("/", 1)[-1].split("?")[0])
edit = a.get(f"/rides/{rid}/edit", **H).data.decode()
assert 'id="club_ride"' not in edit
ok("POST still works (catalog field ignored by validation); edit form has no dropdown")

# fetch failure: page still 200 with only Other
A._club_rides_cache.update(exp=0, rides=[], ok=False, err=None)
A.fetch_club_rides_html = lambda: (_ for _ in ()).throw(OSError("offline"))
fail = a.get("/rides/new", **H)
assert fail.status_code == 200 and b"Other / new ride" in fail.data and b"ride-skyline" not in fail.data
ok("if the main site cannot be fetched, the form still loads with only Other")
print("ALL CLUB-RIDE-CATALOG TESTS PASSED")
