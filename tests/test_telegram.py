import re
"""Telegram integration (ClubBot): ride announcements + poll + reminder, poll RSVPs, group digest, commands,
member linking + private notifications, officer-only notifications with buttons, uptime monitor, outgoing webhook,
Umami script. Telegram, Open-Meteo and HTTP are mocked."""
import hashlib, hmac, io, json, logging, os, re, sys, tempfile, time, types
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
d = tempfile.mkdtemp()
TOKEN = "123456:TEST-SECRET-TOKEN-never-log"
os.environ.update(DATA_DIR=d, MAIL_MODE="log", BASE_URL="https://members.test", LEGACY_HOSTS="foto.test",
                  INITIAL_OFFICER="admin@example.org", SITE_ORIGIN="https://example.org", DIGEST_DELAY="0",
                  TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="-1001111111111", TELEGRAM_ADMIN_USER_ID="777",
                  TELEGRAM_WEBHOOK_SECRET="hook-secret-xyz", OUTGOING_WEBHOOK_URL="https://n8n.test/webhook/club",
                  OUTGOING_WEBHOOK_SECRET="out-secret", UMAMI_WEBSITE_ID="11111111-2222-3333-4444-555555555555", UMAMI_SCRIPT_URL="https://stats.example.org/script.js")
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "portal"))
logbuf = io.StringIO()
logging.getLogger().addHandler(logging.StreamHandler(logbuf))
mails = []
import app as A; A.altcha_passed = lambda: True  # ALTCHA itself: test_altcha.py
A.require_public_csrf = lambda: None  # public-form CSRF is covered by test_password.py
A.send_mail_async = lambda *a, **k: mails.append((a, k))
class SyncThread:   # run background work inline so the test is deterministic
    def __init__(self, target=None, args=(), kwargs=None, **_): self.t, self.a, self.k = target, args, kwargs or {}
    def start(self): self.t(*self.a, **self.k)
A.threading = types.SimpleNamespace(Thread=SyncThread, Lock=A.threading.Lock if hasattr(A.threading, "Lock") else None)
calls, out_events = [], []
fail_methods = {"pinChatMessage"}   # bot is not an admin: pin fails (best effort)
poll_seq = [0]
def fake_http(method, payload, timeout):
    calls.append((method, payload))
    if method in fail_methods:
        return {"ok": False, "description": "Bad Request: not enough rights to manage pinned messages in the chat"}
    if method == "sendPoll":
        poll_seq[0] += 1
        return {"ok": True, "result": {"message_id": 900 + poll_seq[0], "poll": {"id": f"poll{poll_seq[0]}"}}}
    if method == "sendMessage":
        return {"ok": True, "result": {"message_id": 100 + len(calls)}}
    return {"ok": True, "result": True}
A._tg_http = fake_http
A._outgoing_post = lambda event, body, ts: out_events.append((event, body, ts))
H = {"base_url": "https://members.test"}
ok = lambda m: print("PASS", m)
PT = ZoneInfo("America/Los_Angeles")
DB = lambda: A._conn()
WH = "/telegram-hook/" + A.tg_webhook_path()
HDR = {"X-Telegram-Bot-Api-Secret-Token": "hook-secret-xyz"}
upd_id = [1000]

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
def approve(email, name):
    cl = A.app.test_client(); cl.post("/join", data={"name": name, "email": email, "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H)
    c = DB(); uid = c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()[0]
    c.execute("UPDATE users SET status='approved', email_verified=1 WHERE id=?", (uid,)); c.commit(); c.close()
    return signin(email), uid
def hook(update, headers=HDR, path=None):
    upd_id[0] += 1
    update = dict(update, update_id=update.get("update_id", upd_id[0]))
    return anon.post(path or WH, data=json.dumps(update), content_type="application/json", headers=headers, **H)
def sent(method="sendMessage", chat=None):
    return [p for m, p in calls if m == method and (chat is None or str(p.get("chat_id")) == str(chat))]
def msg(text, chat_id, from_id, ctype="private", first="X", username=None, **extra):
    return {"message": dict({"message_id": 5, "text": text, "chat": {"id": chat_id, "type": ctype},
                             "from": {"id": from_id, "is_bot": False, "first_name": first, "username": username}}, **extra)}

anon = A.app.test_client()
off = signin("admin@example.org")
ann, ann_id = approve("ann@x.test", "Ann")
bob, bob_id = approve("bob@x.test", "Bob")
cat, cat_id = approve("cat@x.test", "Cat")
GROUP = "-1001111111111"

# ---- webhook auth
calls.clear()
assert hook({"message": {}}, headers={}).status_code == 404
assert hook({"message": {}}, headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"}).status_code == 404
assert hook({"message": {}}, path="/telegram-hook/" + "0" * 32).status_code == 404
assert hook(msg("/help", 501, 501)).status_code == 200 and "ClubBot" in sent(chat=501)[-1]["text"]
n = len(calls); hook(dict(msg("/help", 501, 501), update_id=upd_id[0])); assert len(calls) == n   # duplicate update ignored
ok("webhook: secret path + secret_token header required (404 otherwise), duplicate updates processed once")

# ---- member links Telegram from Edit profile
r = bob.get("/profile/edit", **H).data.decode()
assert "Telegram notifications" in r and 'href="/telegram/connect"' in r
page = bob.get("/telegram/connect", **H).data.decode()
tok = re.search(r"https://t.me/ExampleClubBot\?start=([A-Za-z0-9_-]+)", page).group(1)
assert len(tok) <= 64 and tok.startswith("l")
forged = tok[:-1] + ("0" if tok[-1] != "0" else "1")
hook(msg(f"/start {forged}", 601, 601, first="Bob", username="bobrides")); assert "expired" in sent(chat=601)[-1]["text"]
hook(msg(f"/start {tok}", 601, 601, first="Bob", username="bobrides")); assert "Linked to the portal account of <b>Bob</b>" in sent(chat=601)[-1]["text"]
hook(msg(f"/start {tok}", 602, 602)); assert "expired" in sent(chat=602)[-1]["text"]   # one-time
c = DB(); assert c.execute("SELECT tg_user_id FROM tg_links WHERE user_id=?", (bob_id,)).fetchone()[0] == 601; c.close()
hook(msg(f"/start {tok}", GROUP, 601, ctype="supergroup")); assert "ClubBot" in sent(chat=GROUP)[-1]["text"]   # never links from a group
r = bob.get("/profile/edit", **H).data.decode(); assert "@bobrides" in r and "Disconnect Telegram" in r and 'name="dm"' in r
assert anon.get("/telegram/connect", **H).status_code == 302
# cat links too (organizer later)
page = cat.get("/telegram/connect", **H).data.decode(); tok2 = re.search(r"start=([A-Za-z0-9_-]+)", page).group(1)
hook(msg(f"/start {tok2}", 701, 701, first="Cat"))
ok("linking: signed one-time deep link, forged/reused rejected, private chat only, profile shows status + toggles")

# ---- ride announcement + poll (group), no member names/e-mails
calls.clear()
when = (datetime.now(PT) + timedelta(days=3)).replace(hour=9, minute=30, second=0, microsecond=0)
r = cat.post("/rides/new", data={"csrf": csrf(cat), "title": "Ridgeline <Sunday>", "starts_at": when.strftime("%Y-%m-%dT%H:%M"),
                                 "meeting_point": "Alpine Inn, Portola Rd", "route": "", "pace": "Spirited", "level": "Intermediate",
                                 "max_riders": "3", "notes": ""}, **H)
rid = int(re.search(r"/rides/(\d+)", r.headers["Location"]).group(1))
c = DB(); share = c.execute("SELECT share_token FROM rides WHERE id=?", (rid,)).fetchone()[0]; c.close()
g = sent(chat=GROUP); assert len(g) == 1, g
t = g[0]["text"]
assert "Ridgeline &lt;Sunday&gt;" in t and when.strftime("%-I:%M %p PT") in t and "Alpine Inn" in t and "Spirited" in t and "Intermediate" in t
assert f"https://members.test/r/{share}" in t and f"https://members.test/rides/{rid}" in t
for leak in ("Cat", "cat@x.test", "ann@", "bob@"): assert leak not in t, leak
assert "message_thread_id" not in g[0]   # no topic set -> General
polls = sent("sendPoll"); assert len(polls) == 1 and polls[0]["is_anonymous"] is False and polls[0]["question"].startswith("Who's coming?")
assert [o["text"] for o in polls[0]["options"]] == A.POLL_OPTIONS
assert sent("pinChatMessage")   # tried; failure is fine
assert A.tg_announce_ride(rid) is None and len(sent(chat=GROUP)) == 1   # never twice
assert [e for e, _, _ in out_events] == ["ride.created"]
ev = json.loads(out_events[0][1]); assert ev["data"]["title"] == "Ridgeline <Sunday>" and ev["data"]["share_url"].endswith(share)
ok("new ride -> group post (PT time, meeting point, pace/level, /r/ + join links, no names) + native poll; pin best effort; once only; ride.created event")

# topic id honored when set
A.TG_THREAD_ID = "42"; A.tg_group_send("x"); assert sent(chat=GROUP)[-1]["message_thread_id"] == 42; A.TG_THREAD_ID = ""
calls.pop()

# ---- poll RSVPs
calls.clear(); out_events.clear()
hook({"poll_answer": {"poll_id": "poll1", "user": {"id": 601}, "option_ids": [0]}})   # Bob (linked)
c = DB(); assert c.execute("SELECT 1 FROM ride_signups WHERE ride_id=? AND user_id=?", (rid, bob_id)).fetchone(); c.close()
assert any("Bob" in p["text"] and "joined your ride" in p["text"] for p in sent(chat=701))   # organizer Cat notified privately
assert [e for e, _, _ in out_events] == ["ride.signup"]
hook({"poll_answer": {"poll_id": "poll1", "user": {"id": 990}, "option_ids": [0]}})   # unlinked
hook({"poll_answer": {"poll_id": "poll1", "user": {"id": 991}, "option_ids": [1]}})
page = cat.get(f"/rides/{rid}", **H).data.decode()
assert "Telegram poll: 1 &#34;I&#39;m in&#34;" in page or "Telegram poll: 1 \"I'm in\"" in page or "Telegram poll: 1" in page
assert "1 maybe" in page and "2/3" in page
hook({"poll_answer": {"poll_id": "poll1", "user": {"id": 601}, "option_ids": []}})   # Bob retracts
c = DB(); assert not c.execute("SELECT 1 FROM ride_signups WHERE ride_id=? AND user_id=?", (rid, bob_id)).fetchone(); c.close()
# a web signup is never removed by a poll retraction
bob.post(f"/rides/{rid}/join", data={"csrf": csrf(bob)}, **H)
hook({"poll_answer": {"poll_id": "poll1", "user": {"id": 601}, "option_ids": [2]}})
c = DB(); assert c.execute("SELECT 1 FROM ride_signups WHERE ride_id=? AND user_id=?", (rid, bob_id)).fetchone(); c.close()
assert A.ride_poll_counts(DB(), rid) == {"in_unlinked": 1, "maybe": 1, "no": 1, "in_linked": 0}
ok("poll: linked 'I'm in' = portal RSVP (organizer notified), retract undoes only poll RSVPs, unlinked votes counted separately")

# ---- private DM notifications + toggles
calls.clear()
ann.post(f"/messages/{bob_id}", data={"csrf": csrf(ann), "body": "Hi Bob, secret plans"}, **H)
dm = sent(chat=601); assert len(dm) == 1 and "New message from <b>Ann</b>" in dm[0]["text"] and "secret plans" not in dm[0]["text"]
ann.post(f"/messages/{bob_id}", data={"csrf": csrf(ann), "body": "again"}, **H); assert len(sent(chat=601)) == 1   # throttled 10 min
bob.post("/telegram/settings", data={"csrf": csrf(bob, "/profile/edit"), "signup": "1", "approval": "1"}, **H)
c = DB(); assert tuple(c.execute("SELECT n_dm, n_signup FROM tg_links WHERE user_id=?", (bob_id,)).fetchone()) == (0, 1); c.close()
c = DB(); c.execute("DELETE FROM rate WHERE bucket LIKE 'tgdm:%'"); c.commit(); c.close()
ann.post(f"/messages/{bob_id}", data={"csrf": csrf(ann), "body": "third"}, **H); assert len(sent(chat=601)) == 1
ok("DM notification (no message body), throttled, per-type toggle respected")

# ---- officer notifications ONLY to TELEGRAM_ADMIN_USER_ID, with working buttons
calls.clear(); mails.clear()
newc = A.app.test_client(); newc.post("/join", data={"name": "Dario", "email": "dario@x.test", "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H)
p = link_last("dario@x.test"); newc.post(p, **H)
adm = sent(chat=777); assert len(adm) == 1 and "New join request" in adm[0]["text"] and "dario@x.test" in adm[0]["text"]
assert {str(pp["chat_id"]) for m, pp in calls if m == "sendMessage"} == {"777"}   # nobody else
kb = [b[0] for b in adm[0]["reply_markup"]["inline_keyboard"]]
c = DB(); dario = c.execute("SELECT id FROM users WHERE email='dario@x.test'").fetchone()[0]; c.close()
assert kb[0]["callback_data"] == f"u:approve:{dario}" and kb[1]["callback_data"] == f"u:reject:{dario}"
def press(data, frm=777):
    return hook({"callback_query": {"id": "cb1", "from": {"id": frm}, "data": data,
                                    "message": {"message_id": 55, "chat": {"id": frm}, "text": "New join request"}}})
press(f"u:approve:{dario}", frm=888)
c = DB(); assert c.execute("SELECT status FROM users WHERE id=?", (dario,)).fetchone()[0] == "pending"; c.close()
assert sent("answerCallbackQuery")[-1]["text"] == "Not allowed."
press(f"u:approve:{dario}")
c = DB(); row = c.execute("SELECT status, approved_by FROM users WHERE id=?", (dario,)).fetchone(); c.close()
assert row[0] == "approved" and row[1] == 1
assert any(a[0] == "dario@x.test" and "approved" in a[1] for a, k in mails)   # same approval e-mail as the officer panel
assert "Approved: Dario" in sent("editMessageText")[-1]["text"]
press(f"u:reject:{dario}"); assert "Already approved" in sent("answerCallbackQuery")[-1]["text"]
ok("join request -> only the owner, Approve via button reuses approval path + e-mail; other Telegram users refused")

# photo with consent -> Publish / Keep
calls.clear(); out_events.clear()
from PIL import Image
buf = io.BytesIO(); Image.new("RGB", (800, 600), (200, 0, 0)).save(buf, "JPEG"); buf.seek(0)
r = ann.post("/upload", data={"csrf": csrf(ann, "/upload"), "unified": "1", "dest_club": "1", "site_consent": "1", "caption": "Ridgeline",
                              "photos": (buf, "a.jpg")}, content_type="multipart/form-data", **H)
assert r.status_code == 200
adm = sent(chat=777); assert len(adm) == 1 and "Photo waiting for example.org" in adm[0]["text"]
pid = re.search(r"p:publish:([0-9a-f]{32})", json.dumps(adm[0]["reply_markup"])).group(1)
press(f"p:keep:{pid}"); c = DB(); assert c.execute("SELECT site_published FROM photos WHERE id=?", (pid,)).fetchone()[0] == 0; c.close()
press(f"p:publish:{pid}", frm=601); c = DB(); assert c.execute("SELECT site_published FROM photos WHERE id=?", (pid,)).fetchone()[0] == 0; c.close()
press(f"p:publish:{pid}"); c = DB(); assert c.execute("SELECT site_published FROM photos WHERE id=?", (pid,)).fetchone()[0] == 1; c.close()
assert anon.get(f"/public/img/web/{pid}.jpg", **H).status_code == 200
assert [e for e, _, _ in out_events] == ["photo.published"]
# no consent -> no officer ping
calls.clear(); buf = io.BytesIO(); Image.new("RGB", (800, 600), (0, 0, 200)).save(buf, "JPEG"); buf.seek(0)
ann.post("/upload", data={"csrf": csrf(ann, "/upload"), "unified": "1", "dest_club": "1", "photos": (buf, "b.jpg")}, content_type="multipart/form-data", **H)
assert not sent(chat=777)
ok("consented photo -> Publish/Keep buttons (only the owner), Publish reuses the officer path; no consent -> no ping")

# report -> the owner only
calls.clear()
bob.post("/report", data={"csrf": csrf(bob), "user_id": str(ann_id), "reason": "spam"}, **H)
assert len(sent(chat=777)) == 1 and "New member report" in sent(chat=777)[0]["text"] and len(sent()) == 1
ok("member report -> only the owner")

# account approval notification for a member who linked while pending
calls.clear()
ec = A.app.test_client(); ec.post("/join", data={"name": "Elena", "email": "elena@x.test", "password": "Test-pass-1234", "password2": "Test-pass-1234"}, **H); ec.post(link_last("elena@x.test"), **H)
r = ec.get("/account", **H).data.decode(); assert "Connect Telegram" in r
tok3 = re.search(r"start=([A-Za-z0-9_-]+)", ec.get("/telegram/connect", **H).data.decode()).group(1)
hook(msg(f"/start {tok3}", 801, 801, first="Elena"))
c = DB(); elena = c.execute("SELECT id FROM users WHERE email='elena@x.test'").fetchone()[0]; c.close()
off.post(f"/manage/user/{elena}/approve", data={"csrf": csrf(off, "/manage")}, **H)
assert any("approved" in p["text"] for p in sent(chat=801))
ok("account approval -> private Telegram message to the linked member")

# ---- commands
calls.clear()
hook(msg("/rides@ExampleClubBot", GROUP, 990, ctype="supergroup", is_topic_message=True, message_thread_id=7))
rr = sent(chat=GROUP)[-1]; assert f"/r/{share}" in rr["text"] and "Ridgeline" in rr["text"] and rr["message_thread_id"] == 7
hook(msg("/rides@OtherBot", GROUP, 990, ctype="supergroup")); assert len(sent(chat=GROUP)) == 1
hook(msg("/waiver", 990, 990)); assert "https://example.org/waiver.html" in sent(chat=990)[-1]["text"]
hook(msg("/join", 990, 990)); assert "https://members.test" in sent(chat=990)[-1]["text"]
hook(msg("/start", 990, 990)); assert "/meteo" in sent(chat=990)[-1]["text"]
geo = []
A._geocode = lambda q: (geo.append(q), (37.38, -122.21, "Portola Valley") if "Portola" in q else None)[1]
fc = []
def fake_fc(lat, lon, day):
    fc.append((lat, lon, day))
    return {"daily": {"temperature_2m_max": [66.2], "temperature_2m_min": [48.1], "precipitation_probability_max": [10], "weather_code": [1]},
            "hourly": {"time": [f"{day}T{h:02d}:00" for h in range(24)], "temperature_2m": [55 + h * .1 for h in range(24)],
                       "precipitation_probability": [5] * 24, "weather_code": [2] * 24, "wind_speed_10m": [8] * 24}}
A.fetch_forecast = fake_fc
hook(msg("/meteo", 990, 990)); w = sent(chat=990)[-1]["text"]
assert "Weather for Ridgeline" in w and "Portola Valley" in w and "48–66°F" in w and "At 9:30 AM" in w and fc[-1][2] == when.strftime("%Y-%m-%d")
A._geocode = lambda q: None
assert A.geocode_meeting_point("Nowhere Cafe") == A.DEFAULT_PLACE
ok("commands: /rides (topic reply, @bot filter), /waiver, /join, /start help, /meteo via Open-Meteo with SF fallback")

# ---- reminder the evening before (dedup)
calls.clear()
c = DB(); c.execute("UPDATE tg_posts SET updated_at=updated_at-86400 WHERE kind='announce'"); c.commit(); c.close()
eve = int((when - timedelta(days=1)).replace(hour=18, minute=20).timestamp())
assert A.tg_reminders(eve - 3600) == 0   # 17:20: too early
assert A.tg_reminders(eve) == 1 and A.tg_reminders(eve + 120) == 0
rem = sent(chat=GROUP); assert len(rem) == 1 and "Tomorrow's ride" in rem[0]["text"] and "Cat" not in rem[0]["text"]
ok("reminder at 18:00 PT the evening before, once (DB claim)")

# ---- group digest
calls.clear()
NEWS1 = '<section id="news"><article class="club-news-card"><h3 class="club-news-card-title"><a href="https://press.test/a">Old story</a></h3></article></section>'
NEWS2 = NEWS1.replace("</section>", '<article class="club-news-card"><h3 class="club-news-card-title"><a href="https://press.test/b">Fresh &amp; new</a></h3></article></section>')
assert [n["title"] for n in A.parse_site_news(NEWS2)] == ["Old story", "Fresh & new"]
t0 = int(datetime.now(PT).replace(hour=19, minute=5).timestamp()) + 86400
c = DB(); c.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('tg_gdigest_cursor',?)", (str(t0 - 86400 * 3),)); c.commit(); c.close()
assert A.tg_group_digest(t0, fetch=lambda: NEWS1) == "sent"   # photos uploaded above; news only seeded
dg = sent(chat=GROUP)[-1]["text"]; assert "2 new club photos" in dg and "/feed" in dg and "Old story" not in dg and "<img" not in dg
assert A.tg_group_digest(t0 + 60, fetch=lambda: NEWS1) is None   # same day: once
assert A.tg_group_digest(t0 + 86400, fetch=lambda: NEWS1) == "empty" and len(sent(chat=GROUP)) == 1   # nothing new: nothing sent
assert A.tg_group_digest(t0 + 2 * 86400, fetch=lambda: NEWS2) == "sent"
dg = sent(chat=GROUP)[-1]["text"]; assert "Fresh &amp; new" in dg and "Old story" not in dg and "photo" not in dg
assert A.tg_group_digest(t0 + 3 * 86400 - 7200, fetch=lambda: NEWS2) is None   # before 19:00
ok("group digest: photo count + /feed, only news new since last time, nothing when nothing new, once a day")

# ---- uptime monitor
calls.clear()
state = {"ok": False}
chk = lambda url: (state["ok"] or "healthz" in url, "HTTP 503")
assert A.uptime_tick(chk) == [] and A.uptime_tick(chk) == [(A.UPTIME_TARGETS[0], "down")] and A.uptime_tick(chk) == []
state["ok"] = True
assert A.uptime_tick(chk) == [(A.UPTIME_TARGETS[0], "up")] and A.uptime_tick(chk) == []
al = sent(chat=777); assert len(al) == 2 and "DOWN" in al[0]["text"] and "Back up" in al[1]["text"] and len(sent()) == 2
ok("uptime: alert after 2 failures, one recovery message, only to the owner")

# ---- outgoing webhook signature + off by default
body = b'{"a":1}'; sig = A.outgoing_sign(body, 1700000000)
assert sig == "sha256=" + hmac.new(b"out-secret", b"1700000000." + body, hashlib.sha256).hexdigest()
out_events.clear(); A.OUT_WEBHOOK_URL = ""; A.outgoing_event("ride.created", {}); assert out_events == []
A.OUT_WEBHOOK_URL = "http://insecure.test"; A.outgoing_event("ride.created", {}); assert out_events == []
A.OUT_WEBHOOK_URL = "https://n8n.test/webhook/club"
ok("outgoing webhook: HMAC-SHA256 over 'ts.body', https only, off without URL")

# ---- admin page + admin claim (club account only)
r = off.get("/manage", **H).data.decode(); assert "Telegram (ClubBot)" in r and "General (no topic set)" in r and "/manage/telegram/claim" in r
assert ann.get("/manage/telegram/claim", **H).status_code == 403
page = off.get("/manage/telegram/claim", **H).data.decode(); atok = re.search(r"start=(a[A-Za-z0-9_-]+)", page).group(1)
hook(msg(f"/start {atok}", 778, 778, first="Tester"))
c = DB(); assert c.execute("SELECT value FROM kv WHERE key='tg_admin_user_id'").fetchone()[0] == "778"; c.close()
assert A.tg_admin_id() == 777   # env setting still wins
A.TG_ADMIN_ENV = ""; assert A.tg_admin_id() == 778; A.TG_ADMIN_ENV = "777"
ok("admin claim link: club account only, stored; env TELEGRAM_ADMIN_USER_ID takes priority")

# ---- unlink
bob.post("/telegram/unlink", data={"csrf": csrf(bob, "/profile/edit")}, **H)
c = DB(); assert not c.execute("SELECT 1 FROM tg_links WHERE user_id=?", (bob_id,)).fetchone(); c.close()
ok("unlink")

# ---- Umami + CSP
UM = 'src="https://stats.example.org/script.js" data-website-id="11111111-2222-3333-4444-555555555555" data-exclude-search="true" data-exclude-hash="true"'
for cl, url in ((anon, "/"), (anon, f"/r/{share}"), (ann, "/feed"), (ann, "/rides"), (off, "/manage")):
    r = cl.get(url, **H); assert UM in r.data.decode(), url
    csp = r.headers["Content-Security-Policy"]; assert re.search(r"script-src 'self' 'nonce-[A-Za-z0-9_-]{20,}' https://stats\.[a-z.]+", csp) and "unsafe-inline' https://stats" not in csp and "connect-src 'self' https://stats." in csp
x = A.app.test_client(); x.post("/signin/link", data={"email": "ann@x.test"}, **H); p = link_last("ann@x.test")
assert "stats.example.org" not in x.get(p, **H).data.decode()
c = DB(); ut = A.unsub_token(c, ann_id); c.close()
assert "stats.example.org" not in anon.get(f"/digest/unsubscribe/{ut}", **H).data.decode()
assert "stats.example.org" not in ann.get("/telegram/connect", **H).data.decode()
ok("Umami on every page (exclude-search/hash), not on token pages (/auth, unsubscribe, Telegram link); CSP allows stats")

# ---- token never logged, even on errors
def boom(method, payload, timeout): raise OSError(f"cannot reach https://api.telegram.org/bot{TOKEN}/{method}")
A._tg_http = boom; assert A.tg_api("getMe") is None; A._tg_http = fake_http
assert TOKEN not in logbuf.getvalue() and "<token>" in logbuf.getvalue()
ok("bot token never appears in logs")
print("ALL TESTS PASSED")
