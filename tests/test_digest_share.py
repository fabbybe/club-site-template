"""Daily digest e-mail (18:00 PT, only when there is news, opt-out, unsubscribe token, idempotent, resume, cap)
and the public ride share link (/r/<slug>)."""
import os, re, sys, tempfile, time
from datetime import datetime
from zoneinfo import ZoneInfo
d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", SITE_ORIGIN="https://example.org", DIGEST_DELAY="0")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
A.send_mail_async = lambda *a, **k: mails.append((a, k))
H = {"base_url": "https://members.test"}
ok = lambda m: print("PASS", m)
PT = ZoneInfo("America/Los_Angeles")
DB = lambda: A._conn()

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

off = signin("admin@example.org")
def approve(email, name):
    cl = A.app.test_client(); cl.post("/join", data={"name": name, "email": email, "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H)
    c = DB(); uid = c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()[0]
    c.execute("UPDATE users SET status='approved', email_verified=1 WHERE id=?", (uid,)); c.commit(); c.close()
    return signin(email), uid
ann, ann_id = approve("ann@x.test", "Ann")
bob, bob_id = approve("bob@x.test", "Bob")
cat, cat_id = approve("cat@x.test", "Cat")

# ---- schema / migration
c = DB()
cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}; assert "digest_optout" in cols
cols = {r[1] for r in c.execute("PRAGMA table_info(rides)")}; assert {"share_token", "share_enabled"} <= cols
c.close(); ok("columns exist")

# ---- profile checkbox
r = ann.get("/profile/edit", **H); assert b"Daily digest email" in r.data and b'name="digest"' in r.data and b"checked" in r.data
r = ann.post("/profile/edit", data={"csrf": csrf(ann), "name": "Ann", "digest_present": "1"}, **H); assert r.status_code == 302
c = DB(); assert c.execute("SELECT digest_optout FROM users WHERE id=?", (ann_id,)).fetchone()[0] == 1; c.close()
r = ann.post("/profile/edit", data={"csrf": csrf(ann), "name": "Ann"}, **H)  # no marker field: unchanged
c = DB(); assert c.execute("SELECT digest_optout FROM users WHERE id=?", (ann_id,)).fetchone()[0] == 1; c.close()
r = ann.post("/profile/edit", data={"csrf": csrf(ann), "name": "Ann", "digest_present": "1", "digest": "1"}, **H)
c = DB(); assert c.execute("SELECT digest_optout FROM users WHERE id=?", (ann_id,)).fetchone()[0] == 0; c.close()
ok("profile digest checkbox on/off, default on")

# ---- ride share: create, redirect with share UI, public page
def mk_ride(cl, title="Ridgeline Sunday", when=None, meeting="Alpine Inn, Portola Rd", route="https://example.org/#ride-skyline"):
    when = when or time.strftime("%Y-%m-%dT%H:%M", time.localtime(time.time() + 3 * 86400))
    r = cl.post("/rides/new", data={"csrf": csrf(cl), "title": title, "starts_at": when, "meeting_point": meeting, "route": route,
                                    "pace": "Spirited", "level": "Intermediate", "max_riders": "8", "notes": "Bring a layer."}, **H)
    assert r.status_code == 302 and "m=created" in r.headers["Location"], r.data[:300]
    return int(re.search(r"/rides/(\d+)", r.headers["Location"]).group(1)), r.headers["Location"]
rid, loc = mk_ride(ann)
page = ann.get(loc, **H).data.decode()
assert "Ride published" in page and "Share this ride" in page and "Copy link" in page and "wa.me/?text=" in page and "mailto:?subject=" in page and "navigator.share" in page
slug = re.search(r"https://members.test/r/([A-Za-z0-9_-]+)", page).group(1)
assert len(slug) >= 16
ok("share UI right after proposing")
anon = A.app.test_client()
r = anon.get(f"/r/{slug}", **H); assert r.status_code == 200
t = r.data.decode()
assert "Ridgeline Sunday" in t and "Alpine Inn" in t and "See the route card on example.org" in t and "Sign in to join this ride" in t and "Join Example Club" in t
assert 'property="og:title"' in t and 'property="og:image" content="https://example.org/assets/images/logo.png"' in t and 'property="og:description"' in t
assert "noindex" in t and "noindex" in r.headers.get("X-Robots-Tag", "")
for leak in ("Ann", "ann@x.test", "Riders", "riders", "admin@example.org"):
    assert leak not in t.replace("Example Club", ""), leak
ok("public preview page: info + OG + noindex, no member data")
assert anon.get("/r/doesnotexist1234", **H).status_code == 404 and anon.get("/r/x", **H).status_code == 404
ok("unknown slug 404")
# other members see the share box too; only proposer/officers get switches
assert b"Turn public link off" not in bob.get(f"/rides/{rid}", **H).data and b"Copy link" in bob.get(f"/rides/{rid}", **H).data
assert bob.post(f"/rides/{rid}/share_off", data={"csrf": csrf(bob)}, **H).status_code == 403
assert b"Turn public link off" in ann.get(f"/rides/{rid}", **H).data
r = ann.post(f"/rides/{rid}/share_off", data={"csrf": csrf(ann)}, **H); assert r.status_code == 302
assert anon.get(f"/r/{slug}", **H).status_code == 404
assert b"public link is off" in ann.get(f"/rides/{rid}", **H).data.lower() and b"Turn public link on" in ann.get(f"/rides/{rid}", **H).data
ann.post(f"/rides/{rid}/share_on", data={"csrf": csrf(ann)}, **H); assert anon.get(f"/r/{slug}", **H).status_code == 200
off.post(f"/rides/{rid}/share_off", data={"csrf": csrf(off)}, **H); assert anon.get(f"/r/{slug}", **H).status_code == 404   # officer can too
off.post(f"/rides/{rid}/share_on", data={"csrf": csrf(off)}, **H)
ann.post(f"/rides/{rid}/share_new", data={"csrf": csrf(ann)}, **H)
assert anon.get(f"/r/{slug}", **H).status_code == 404
slug2 = re.search(r"/r/([A-Za-z0-9_-]+)", ann.get(f"/rides/{rid}", **H).data.decode()).group(1); assert slug2 != slug and anon.get(f"/r/{slug2}", **H).status_code == 200
ok("proposer/officer can switch the link off/on/regenerate; others cannot")
# cancelled ride shows the notice; past ride notice
ann.post(f"/rides/{rid}/cancel", data={"csrf": csrf(ann)}, **H)
assert b"has been cancelled" in anon.get(f"/r/{slug2}", **H).data
ann.post(f"/rides/{rid}/reopen", data={"csrf": csrf(ann)}, **H)
c = DB(); c.execute("UPDATE rides SET starts_at=? WHERE id=?", (int(time.time()) - 3600, rid)); c.commit(); c.close()
assert b"already taken place" in anon.get(f"/r/{slug2}", **H).data
c = DB(); c.execute("UPDATE rides SET starts_at=? WHERE id=?", (int(time.time()) + 3 * 86400, rid)); c.commit(); c.close()
ok("cancelled / past notices")
# html in title is escaped
rid_x, _ = mk_ride(ann, title="<script>alert(1)</script>")
c = DB(); sx = c.execute("SELECT share_token FROM rides WHERE id=?", (rid_x,)).fetchone()[0]; c.close()
assert b"<script>alert(1)</script>" not in anon.get(f"/r/{sx}", **H).data
ok("escaping on the public page")
# backfill of a ride without token
c = DB(); c.execute("UPDATE rides SET share_token=NULL WHERE id=?", (rid_x,)); c.commit(); c.close()
A.init_db(); c = DB(); assert c.execute("SELECT share_token FROM rides WHERE id=?", (rid_x,)).fetchone()[0]; c.close()
ok("existing rides get a token")

# ---- digest
def at(day_str, hh, mm=0):
    return int(datetime.strptime(f"{day_str} {hh:02d}:{mm:02d}", "%Y-%m-%d %H:%M").replace(tzinfo=PT).timestamp())
sent = []
ORIG_SEND = A.send_mail
A.send_mail = lambda to, subj, body, html=None, headers=None: (sent.append(dict(to=to, subject=subj, body=body, html=html, headers=headers)) or True)
c = DB()
# fresh start: pretend cursor is long ago, rides/photos created "yesterday evening"
D0 = "2026-12-10"
cursor = at("2026-12-09", 18, 0)
c.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('digest_cursor',?)", (str(cursor),))
c.execute("UPDATE rides SET created_at=? ", (cursor - 7200,))      # old rides: not news
c.commit()
# before 18:00: nothing
assert A.digest_tick(at(D0, 17, 59)) is None and not sent
# 18:00 with no news -> nothing sent, cursor moves
assert A.digest_tick(at(D0, 18, 0)) == "empty" and not sent
assert int(A._kv_get(c, "digest_cursor")) == at(D0, 18, 0)
assert A.digest_tick(at(D0, 18, 5)) is None
ok("no news -> no mail; before 18:00 -> no run; no repeat")

# news on D1: a ride by Ann, photos by Bob
D1 = "2026-12-11"
c.execute("INSERT INTO rides(organizer_id,title,starts_at,meeting_point,route,created_at,updated_at,share_token) VALUES(?,?,?,?,?,?,?,?)",
          (ann_id, "Mt Example & Back", at("2026-12-20", 9), "Eastfield <Main St>", "", at(D1, 10), at(D1, 10), "tok-aaaaaaaaaaaa"))
for i in range(3):
    c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", (f"{i:032x}", bob_id, "", at(D1, 11)))
c.commit()
assert A.digest_tick(at(D1, 17, 0)) is None and not sent
res = A.digest_tick(at(D1, 18, 0)); assert res == "done", res
to = sorted(s["to"] for s in sent)
# Ann gets the photos only (her own ride is filtered), Bob gets the ride only, Cat + officer get both; Ann has opted in
assert to == sorted(["ann@x.test", "bob@x.test", "cat@x.test", "admin@example.org"]), to
byto = {s["to"]: s for s in sent}
assert "Mt Example" not in byto["ann@x.test"]["body"] and "3 new photos" in byto["ann@x.test"]["subject"]
assert "new photo" not in byto["bob@x.test"]["subject"] and "1 new ride" in byto["bob@x.test"]["subject"]
cs = byto["cat@x.test"]; assert "1 new ride and 3 new photos" in cs["subject"]
assert "Mt Example &amp; Back" in cs["html"] and "Eastfield &lt;Main St&gt;" in cs["html"] and "<Main St>" not in cs["html"]
assert "https://members.test/rides/" in cs["html"] and "https://members.test/feed" in cs["html"]
assert "/media" not in cs["html"] and "<img" not in cs["html"]            # never embeds private images
assert "Mt Example & Back" in cs["body"] and "Unsubscribe with one click: https://members.test/digest/unsubscribe/" in cs["body"]
assert "Unsubscribe" in cs["html"] and cs["html"].count("#CC0000") > 2
hl = cs["headers"]; assert re.fullmatch(r"<https://members.test/digest/unsubscribe/\d+\.[0-9a-f]{32}>", hl["List-Unsubscribe"]) and hl["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
ok("digest content, per-recipient filtering, headers, escaping, no private images")
n = len(sent)
assert A.digest_tick(at(D1, 18, 30)) is None and A.digest_tick(at(D1, 23, 0)) is None and len(sent) == n
ok("idempotent per day (restart-safe)")
run = c.execute("SELECT * FROM digest_runs WHERE day=?", (D1,)).fetchone(); assert run["status"] == "done" and run["n_sent"] == 4 and run["n_rides"] == 1 and run["n_photos"] == 3
# next day nothing new -> nothing
sent.clear(); assert A.digest_tick(at("2026-12-12", 18, 0)) == "empty" and not sent

# opt-out + unsubscribe token
tok = A.unsub_token(c, cat_id)
anon = A.app.test_client()
assert anon.get("/digest/unsubscribe/%d.%s" % (cat_id, "0" * 32), **H).status_code == 404
assert anon.get("/digest/unsubscribe/garbage", **H).status_code == 404
assert anon.get("/digest/unsubscribe/%d.%s" % (bob_id, tok.split(".")[1]), **H).status_code == 404   # token of another user
r = anon.get(f"/digest/unsubscribe/{tok}", **H); assert r.status_code == 200 and b"unsubscribed" in r.data
assert c.execute("SELECT digest_optout FROM users WHERE id=?", (cat_id,)).fetchone()[0] == 1
r = anon.post(f"/digest/unsubscribe/{tok}", data={"resubscribe": "1"}, **H); assert b"back on" in r.data
assert c.execute("SELECT digest_optout FROM users WHERE id=?", (cat_id,)).fetchone()[0] == 0
r = anon.post(f"/digest/unsubscribe/{tok}", data={"List-Unsubscribe": "One-Click"}, **H); assert r.status_code == 200 and r.data.strip() == b"unsubscribed"
assert c.execute("SELECT digest_optout FROM users WHERE id=?", (cat_id,)).fetchone()[0] == 1
ok("unsubscribe: signed token, one click GET, RFC 8058 POST, resubscribe, forged tokens rejected")

# new news on D3: Cat opted out -> no mail to Cat; blocked pair filtered; suspended skipped
D3 = "2026-12-13"
c.execute("INSERT INTO blocks(blocker_id,blocked_id,created_at) VALUES(?,?,?)", (bob_id, ann_id, 1)) if "created_at" in {r[1] for r in c.execute("PRAGMA table_info(blocks)")} else c.execute("INSERT INTO blocks(blocker_id,blocked_id) VALUES(?,?)", (bob_id, ann_id))
c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", ("a" * 32, ann_id, "", at(D3, 9)))
c.commit(); sent.clear()
assert A.digest_tick(at(D3, 18, 0)) == "done"
to = {s["to"] for s in sent}
assert "cat@x.test" not in to and "bob@x.test" not in to and "ann@x.test" not in to and "admin@example.org" in to, to
ok("opted-out, blocked and own-content filtering")

# SMTP failure for everyone -> cursor not advanced; items covered next day
D4, D5 = "2026-12-14", "2026-12-15"
c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", ("b" * 32, bob_id, "", at(D4, 9))); c.commit()
real = A.send_mail; A.send_mail = lambda *a, **k: False
cur_before = A._kv_get(c, "digest_cursor")
assert A.digest_tick(at(D4, 18, 0)) == "failed" and A._kv_get(c, "digest_cursor") == cur_before
A.send_mail = lambda to, subj, body, html=None, headers=None: (sent.append(dict(to=to, subject=subj)) or True)
sent.clear(); assert A.digest_tick(at(D5, 18, 0)) == "done" and sent
ok("all-fail keeps the cursor; next day's digest still includes the items")

# crash/resume: run row left 'running' with some recipients done
D6 = "2026-12-16"
c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", ("c" * 32, cat_id, "", at(D6, 9))); c.commit()
calls = []
def flaky(to, subj, body, html=None, headers=None):
    calls.append(to)
    if len(calls) == 2: raise KeyboardInterrupt   # simulated crash mid-run
    sent.append(dict(to=to)); return True
A.send_mail = flaky; sent.clear()
try: A.digest_tick(at(D6, 18, 0))
except KeyboardInterrupt: pass
assert len(sent) == 1
assert A.digest_tick(at(D6, 18, 2)) is None            # heartbeat fresh: another worker may still be running
A.send_mail = lambda to, subj, body, html=None, headers=None: (sent.append(dict(to=to, subject=subj)) or True)
assert A.digest_tick(at(D6, 18, 10)) == "done"
tos = [s["to"] for s in sent]; assert len(tos) == len(set(tos)), tos     # nobody twice
ok("resume after crash: no duplicates, no skips")

# hourly cap
D7 = "2026-12-17"
c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", ("d" * 32, bob_id, "", at(D7, 9))); c.commit()
c.execute("UPDATE users SET digest_optout=0 WHERE id=?", (cat_id,)); c.commit()
A.DIGEST_HOURLY_CAP = 1; sent.clear()
assert A.digest_tick(at(D7, 18, 0)) == "paused" and len(sent) == 1
assert A.digest_tick(at(D7, 18, 20)) is None
assert A.digest_tick(at(D7, 19, 2)) == "done" and len(sent) == 2 and len({x["to"] for x in sent}) == 2
A.DIGEST_HOURLY_CAP = 90
ok("hourly cap pauses and resumes later")

# throttle: sleep called between messages
A.DIGEST_DELAY = 1.5
c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", ("e" * 32, bob_id, "", at("2026-12-18", 9))); c.commit()
sl = []; A.digest_tick(at("2026-12-18", 18, 0), sleep=sl.append); assert sl and all(x == 1.5 for x in sl)
A.DIGEST_DELAY = 0
ok("throttle between messages")

# preview: only to the clicking officer, state untouched
sent.clear()
A.send_mail = lambda to, subj, body, html=None, headers=None: (sent.append(dict(to=to, subject=subj)) or True)
runs_before = c.execute("SELECT COUNT(*) FROM digest_runs").fetchone()[0]; cur0 = A._kv_get(c, "digest_cursor")
c.execute("INSERT INTO photos(id,user_id,caption,created_at) VALUES(?,?,?,?)", ("f" * 32, bob_id, "", int(time.time()) - 60)); c.commit()
r = ann.post("/manage/digest/preview", data={"csrf": csrf(ann)}, **H); assert r.status_code == 403 and not sent
r = off.post("/manage/digest/preview", data={"csrf": csrf(off)}, **H); assert r.status_code == 302 and "preview" in r.headers["Location"].lower()
assert [s["to"] for s in sent] == ["admin@example.org"] and sent[0]["subject"].startswith("[Preview]")
assert c.execute("SELECT COUNT(*) FROM digest_runs").fetchone()[0] == runs_before and A._kv_get(c, "digest_cursor") == cur0
adm = off.get("/manage", **H).data; assert b"Send digest preview to me" in adm and b"Daily digest email" in adm
ok("officer-only preview goes only to the officer, state untouched")

# real send_mail: headers and return values in file mode
A.send_mail = ORIG_SEND
A.MAIL_MODE = "file"; os.environ["MAIL_OUT_DIR"] = os.path.join(d, "out")
assert A.send_mail("z@x.test", "s", "b", html="<p>x</p>", headers={"List-Unsubscribe": "<https://u>"}) is True
eml = open(os.path.join(d, "out", os.listdir(os.path.join(d, "out"))[0])).read(); assert "List-Unsubscribe: <https://u>" in eml
ok("send_mail adds headers and returns True")
print("ALL OK")
