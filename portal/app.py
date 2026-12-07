"""Example Club - members' portal (members.example.org).

Flask + SQLite. Email + password sign-in (scrypt hashes) with email confirmation, password reset and a magic-link fallback; member approval by officers,
profiles, personal galleries, club photos with moderation, connections,
1:1 chat, rides, marketplace, officer panel, Telegram bot (ClubBot), Umami analytics.
"""
import base64
import hashlib
from html import escape as _esc, unescape as _unescape
import hmac
import io
import json
import urllib.error
import urllib.parse
import urllib.request
import logging
import os
import re
import secrets
import sys
import smtplib
import sqlite3
import ssl
import threading
import time
import uuid
from datetime import datetime
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from urllib.parse import quote as urlquote
from functools import wraps
from zoneinfo import ZoneInfo

from flask import (Flask, abort, g, jsonify, make_response, redirect, render_template,
                   request, send_file, url_for)
from PIL import Image, ImageOps
import pillow_heif

pillow_heif.register_heif_opener()
Image.MAX_IMAGE_PIXELS = 80_000_000

# ---------------------------------------------------------------- config
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "portal.sqlite3")
MEDIA_DIR = os.path.join(DATA_DIR, "media")
BASE_URL = os.environ.get("BASE_URL", "https://members.example.org").rstrip("/")
CANONICAL_HOST = BASE_URL.split("://", 1)[1]
LEGACY_HOSTS = {h.strip().lower() for h in os.environ.get("LEGACY_HOSTS", "photos.example.org").split(",") if h.strip()}
SITE_ORIGIN = os.environ.get("SITE_ORIGIN", "https://example.org").rstrip("/")
_site_host = SITE_ORIGIN.split("://", 1)[-1]
SITE_ORIGINS = {SITE_ORIGIN, "https://" + (_site_host[4:] if _site_host.startswith("www.") else "www." + _site_host)}
INITIAL_OFFICER = os.environ.get("INITIAL_OFFICER", "admin@example.org").strip().lower()
MAIL_MODE = os.environ.get("MAIL_MODE", "smtp")
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "465") or 465)
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
MAIL_FROM = os.environ.get("MAIL_FROM", SMTP_USER)
MAIL_FROM_NAME = os.environ.get("MAIL_FROM_NAME", "Example Club")
# Optional Umami analytics: set UMAMI_WEBSITE_ID and UMAMI_SCRIPT_URL (e.g. https://stats.example.org/script.js). Both empty = no analytics.
# ALTCHA proof-of-work anti-spam (2026-12-06, self-hosted, no third parties): contact, join, sign-in, magic link, forgot/reset.
# HMAC key from env ALTCHA_HMAC_KEY (.env); if missing, a key derived from the DB secret is used (same for every worker).
ALTCHA_HMAC_KEY = os.environ.get("ALTCHA_HMAC_KEY", "").strip()
ALTCHA_MAXNUMBER = 50000   # ~25k SHA-256 on average: well under a second on a phone
ALTCHA_TTL = 900           # 15 minutes
CONTACT_TO = (os.environ.get("CONTACT_TO", "") or MAIL_FROM or INITIAL_OFFICER).strip()
UMAMI_WEBSITE_ID = os.environ.get("UMAMI_WEBSITE_ID", "").strip()   # empty = no script
UMAMI_SCRIPT_URL = os.environ.get("UMAMI_SCRIPT_URL", "").strip()
_umami_origin = "/".join(UMAMI_SCRIPT_URL.split("/")[:3]) if UMAMI_SCRIPT_URL.startswith("https://") else ""
# pages whose URL path carries a secret token never load the analytics script
NO_ANALYTICS_ENDPOINTS = {"auth_landing", "auth_consume", "reset_landing", "reset_consume", "digest_unsubscribe", "tg_webhook", "tg_connect", "tg_admin_claim"}
PT = ZoneInfo(os.environ.get("CLUB_TIMEZONE", "UTC"))   # the club's local time zone (IANA name); the name PT is historical
TZ_LABEL = os.environ.get("CLUB_TZ_LABEL", "UTC")      # suffix shown after times, e.g. "CET" or "PT"

MAX_FILE_BYTES = 40 * 1024 * 1024   # per original file; big photos are resized automatically (browser first, then server)
MAX_MB = MAX_FILE_BYTES // (1024 * 1024)
MAX_FILES = 10
MAX_LISTING_PHOTOS = 8
WEB_MAX, THUMB_MAX, AVATAR_MAX = 3000, 480, 320   # stored 'original' copy is capped at 3000 px, metadata stripped
SITE_WEB_MAX, SITE_THUMB_MAX = 1600, 600   # copies for example.org (re-encoded, no metadata)
SITE_MEDIA = {"web": "sweb", "thumb": "sthumb"}
# club photo shown on the main site only with uploader consent AND officer approval to publish
SITE_PUBLIC_SQL = "status='approved' AND hidden=0 AND site_consent=1 AND site_published=1"
TOKEN_TTL = 30 * 60
RESET_TTL = 60 * 60
PW_MIN, PW_MAX = 10, 200
PCSRF_COOKIE = "club_pcsrf"
SESSION_TTL = 30 * 24 * 3600
LISTING_TTL = 60 * 24 * 3600
ALLOWED_FORMATS = {"JPEG", "PNG", "WEBP", "HEIF"}
CATEGORIES = [("motorcycles", "Motorcycles"), ("parts", "Parts"),
              ("apparel", "Apparel & accessories"), ("other", "Other")]
CAT_LABEL = dict(CATEGORIES)
CONDITIONS = ["New", "Like new", "Good", "Fair", "For parts"]
PACES = ["Relaxed", "Moderate", "Spirited"]
LEVELS = ["All levels", "Intermediate", "Experienced"]
MEDIA_KINDS = {"web": "web", "thumb": "thumb"}  # club photos
PMEDIA = {"pweb", "pthumb"}   # personal photos
LMEDIA = {"lweb", "lthumb"}   # listing photos

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILES * MAX_FILE_BYTES + 2 * 1024 * 1024
log = logging.getLogger("portal")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
EMAIL_RE = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
HEX32 = re.compile(r"[0-9a-f]{32}")

# ---------------------------------------------------------------- db
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', role TEXT NOT NULL DEFAULT 'member',
  email_verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
  approved_at INTEGER, approved_by INTEGER);
CREATE TABLE IF NOT EXISTS login_tokens (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pw_resets (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (
  sid_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS photos (
  id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  caption TEXT NOT NULL DEFAULT '', event TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'approved', hidden INTEGER NOT NULL DEFAULT 0,
  width INTEGER, height INTEGER, created_at INTEGER NOT NULL, reviewed_at INTEGER, reviewed_by INTEGER);
CREATE TABLE IF NOT EXISTS rate (bucket TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS digest_runs (
  day TEXT PRIMARY KEY, window_from INTEGER NOT NULL, window_to INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'running', updated_at INTEGER NOT NULL,
  n_sent INTEGER NOT NULL DEFAULT 0, n_failed INTEGER NOT NULL DEFAULT 0, n_rides INTEGER NOT NULL DEFAULT 0, n_photos INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS digest_sent (
  day TEXT NOT NULL, user_id INTEGER NOT NULL, ts INTEGER NOT NULL, ok INTEGER NOT NULL, PRIMARY KEY(day, user_id));
CREATE INDEX IF NOT EXISTS rate_bucket ON rate(bucket, ts);
CREATE INDEX IF NOT EXISTS photos_status ON photos(status, hidden, created_at);
CREATE TABLE IF NOT EXISTS personal_photos (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  caption TEXT NOT NULL DEFAULT '', width INTEGER, height INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS connections (
  id INTEGER PRIMARY KEY, requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  addressee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, UNIQUE(requester_id, addressee_id));
CREATE TABLE IF NOT EXISTS blocks (
  blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, PRIMARY KEY(blocker_id, blocked_id));
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL, listing_id INTEGER REFERENCES listings(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL, read_at INTEGER);
CREATE INDEX IF NOT EXISTS messages_pair ON messages(sender_id, recipient_id, id);
CREATE INDEX IF NOT EXISTS messages_unread ON messages(recipient_id, read_at);
CREATE TABLE IF NOT EXISTS rides (
  id INTEGER PRIMARY KEY, organizer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  title TEXT NOT NULL, starts_at INTEGER NOT NULL, meeting_point TEXT NOT NULL,
  route TEXT NOT NULL DEFAULT '', pace TEXT NOT NULL DEFAULT '', level TEXT NOT NULL DEFAULT '',
  max_riders INTEGER NOT NULL DEFAULT 10, notes TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ride_signups (
  ride_id INTEGER NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, PRIMARY KEY(ride_id, user_id));
CREATE TABLE IF NOT EXISTS listings (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL, category TEXT NOT NULL, price_cents INTEGER, negotiable INTEGER NOT NULL DEFAULT 0,
  condition TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', hidden INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS listing_photos (
  id TEXT PRIMARY KEY, listing_id INTEGER NOT NULL REFERENCES listings(id) ON DELETE CASCADE,
  pos INTEGER NOT NULL DEFAULT 0, width INTEGER, height INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY, reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  reported_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
  listing_id INTEGER REFERENCES listings(id) ON DELETE SET NULL,
  reason TEXT NOT NULL DEFAULT '', snapshot TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', created_at INTEGER NOT NULL, resolved_at INTEGER, resolved_by INTEGER);
CREATE TABLE IF NOT EXISTS contact_messages (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL, user_id INTEGER, ip_hash TEXT NOT NULL DEFAULT '', mailed INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS altcha_used (challenge TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
"""
USER_COLUMNS = {"bio": "TEXT NOT NULL DEFAULT ''", "bike": "TEXT NOT NULL DEFAULT ''",
                "city": "TEXT NOT NULL DEFAULT ''", "avatar": "TEXT", "suspended": "INTEGER NOT NULL DEFAULT 0",
                "digest_optout": "INTEGER NOT NULL DEFAULT 0",   # daily digest e-mail: on by default
                # 2026-12-06 password sign-in (additive, nullable: members without a password keep using e-mail links)
                "pw_hash": "TEXT", "pw_set_at": "INTEGER"}
# the registration password travels with the confirmation token and is only applied when that token is used
LOGIN_TOKEN_COLUMNS = {"pw_hash": "TEXT"}
# 2026-12-06: public share link per ride (unguessable token; proposer/officers can switch it off)
RIDE_COLUMNS = {"share_token": "TEXT", "share_enabled": "INTEGER NOT NULL DEFAULT 1"}
# 2026-12-05: main-site publishing (non-destructive: new columns default to "not public")
PHOTO_COLUMNS = {"site_consent": "INTEGER NOT NULL DEFAULT 0", "consent_at": "INTEGER",
                 "credit": "TEXT NOT NULL DEFAULT ''", "site_published": "INTEGER NOT NULL DEFAULT 0",
                 "site_published_at": "INTEGER", "site_published_by": "INTEGER"}


def db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        g.db = conn
    return g.db


@app.teardown_appcontext
def _close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    for sub in ("web", "thumb", "pweb", "pthumb", "lweb", "lthumb", "avatar", "sweb", "sthumb"):
        os.makedirs(os.path.join(MEDIA_DIR, sub), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.executescript(SCHEMA)
    for table, cols in (("users", USER_COLUMNS), ("photos", PHOTO_COLUMNS), ("rides", RIDE_COLUMNS), ("login_tokens", LOGIN_TOKEN_COLUMNS)):
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for col, decl in cols.items():
            if col not in have:
                try:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
                except sqlite3.OperationalError as e:  # another gunicorn worker added it first
                    if "duplicate column" not in str(e):
                        raise
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS rides_share ON rides(share_token)")
    for (rid_,) in conn.execute("SELECT id FROM rides WHERE share_token IS NULL").fetchall():  # backfill existing rides
        conn.execute("UPDATE rides SET share_token=? WHERE id=? AND share_token IS NULL", (secrets.token_urlsafe(12), rid_))
    if conn.execute("SELECT 1 FROM kv WHERE key='secret_key'").fetchone() is None:  # signing key for unsubscribe links (kept in the data volume)
        conn.execute("INSERT OR IGNORE INTO kv(key,value) VALUES('secret_key',?)", (secrets.token_hex(32),))
    if conn.execute("SELECT 1 FROM kv WHERE key='digest_cursor'").fetchone() is None:  # first digest only covers things created after this
        conn.execute("INSERT OR IGNORE INTO kv(key,value) VALUES('digest_cursor',?)", (str(int(time.time())),))
    conn.execute("CREATE INDEX IF NOT EXISTS photos_site ON photos(site_published, site_consent, status, hidden, site_published_at)")
    # 2026-12-05: club photos are visible to members immediately (no officer approval for internal publishing)
    conn.execute("UPDATE photos SET status='approved' WHERE status='pending'")
    if INITIAL_OFFICER:
        t = int(time.time())
        row = conn.execute("SELECT id FROM users WHERE email=?", (INITIAL_OFFICER,)).fetchone()
        if row is None:
            conn.execute("INSERT INTO users(email,name,status,role,email_verified,created_at,approved_at) VALUES(?,?,?,?,1,?,?)",
                         (INITIAL_OFFICER, "Example Club", "approved", "officer", t, t))
        else:
            conn.execute("UPDATE users SET status='approved', role='officer', email_verified=1, suspended=0 WHERE id=?", (row[0],))
    conn.commit()
    conn.close()


def now():
    return int(time.time())


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def clean(s, n):
    return (s or "").replace("\r\n", "\n").strip()[:n]


# ---------------------------------------------------------------- time helpers (Pacific)
def pt_fmt(ts, fmt="%a %b %-d, %Y · %-I:%M %p PT"):
    fmt = fmt.replace(" PT", " " + TZ_LABEL) if fmt.endswith(" PT") else fmt
    return datetime.fromtimestamp(int(ts), PT).strftime(fmt)


def pt_input(ts):
    return datetime.fromtimestamp(int(ts), PT).strftime("%Y-%m-%dT%H:%M")


def parse_pt(value):
    dt = datetime.strptime(value, "%Y-%m-%dT%H:%M").replace(tzinfo=PT)
    return int(dt.timestamp())


app.jinja_env.filters["pt"] = pt_fmt
app.jinja_env.filters["ptdate"] = lambda ts: pt_fmt(ts, "%b %-d, %Y")


def money(l):
    if l["price_cents"] is None:
        return "Negotiable" if l["negotiable"] else "Ask"
    s = "${:,.0f}".format(l["price_cents"] / 100) if l["price_cents"] % 100 == 0 else "${:,.2f}".format(l["price_cents"] / 100)
    return s + (" · negotiable" if l["negotiable"] else "")


app.jinja_env.filters["money"] = money
app.jinja_env.globals.update(CATEGORIES=CATEGORIES, CAT_LABEL=CAT_LABEL, CONDITIONS=CONDITIONS,
                             PACES=PACES, LEVELS=LEVELS, MAX_MB=MAX_MB, MAX_FILES=MAX_FILES, now=now, pt_input=pt_input)


# ---------------------------------------------------------------- rate limiting
def client_ip():
    xff = request.headers.get("X-Forwarded-For", "")  # set by Traefik (only it can reach us)
    return (xff.split(",")[0].strip() if xff else (request.remote_addr or "?"))[:64]


def rate_hit_n(bucket, limit, window, n=1):
    conn = db()
    t = now()
    conn.execute("DELETE FROM rate WHERE ts < ?", (t - 86400,))
    used = conn.execute("SELECT COUNT(*) FROM rate WHERE bucket=? AND ts>=?", (bucket, t - window)).fetchone()[0]
    if used + n > limit:
        conn.commit()
        return False
    conn.executemany("INSERT INTO rate(bucket,ts) VALUES(?,?)", [(bucket, t)] * n)
    conn.commit()
    return True


def rate_ok(bucket, limit, window):
    return rate_hit_n(bucket, limit, window, 1)


# ---------------------------------------------------------------- mail
_mail_lock = threading.Lock()


def send_mail(to_addrs, subject, body, html=None, headers=None):
    """Returns True when the message was handed to SMTP (or written in log/file mode), else False."""
    if isinstance(to_addrs, str):
        to_addrs = [to_addrs]
    to_addrs = [a for a in to_addrs if a]
    if not to_addrs:
        return False
    msg = EmailMessage()
    msg["From"] = formataddr((MAIL_FROM_NAME, MAIL_FROM))
    if len(to_addrs) == 1:
        msg["To"] = to_addrs[0]
    else:
        msg["To"] = formataddr((MAIL_FROM_NAME, MAIL_FROM))
        msg["Bcc"] = ", ".join(to_addrs)
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain="example.org")
    for hk, hv in (headers or {}).items():
        msg[hk] = hv
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")  # multipart/alternative: plain text first, HTML second
    if MAIL_MODE == "file":  # local testing only: write .eml files instead of sending
        out = os.environ.get("MAIL_OUT_DIR", "/tmp/club-outbox")
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, f"{int(time.time()*1000)}-{uuid.uuid4().hex[:6]}.eml"), "wb") as fh:
            fh.write(bytes(msg))
        return True
    if MAIL_MODE != "smtp":
        log.info("MAIL(log mode) to=%s subject=%s\n%s", to_addrs, subject, body)
        return True
    if not SMTP_PASSWORD:
        log.error("mail not sent (SMTP_PASSWORD not configured): %s", subject)
        return False
    try:
        with _mail_lock:
            ctx = ssl.create_default_context()
            if SMTP_PORT == 465:
                with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx, timeout=20) as s:
                    s.login(SMTP_USER, SMTP_PASSWORD)
                    refused = s.send_message(msg)
            else:
                with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as s:
                    s.starttls(context=ctx)
                    s.login(SMTP_USER, SMTP_PASSWORD)
                    refused = s.send_message(msg)
        log.info("mail accepted by SMTP (250) for %d recipient(s), refused=%s: %s", len(to_addrs), refused or {}, subject)
        return not refused
    except Exception as e:
        log.error("mail failed: %s: %s", type(e).__name__, e)
        return False


# ---- HTML e-mail (table layout + inline styles; every dynamic value is escaped) ----
RED = "#CC0000"


def email_html(preheader, heading, paragraphs, button=None, items=None, footer=None, raw_html="", footer_links=None):
    """Simple, client-safe HTML e-mail. paragraphs/items are plain strings (escaped here).
    button = (label, url). The raw URL is shown again under the button as a fallback."""
    e = _esc
    font = "font-family:Arial,Helvetica,sans-serif;"
    parts = []
    for ptxt in paragraphs:
        parts.append(f'<p style="margin:0 0 16px 0;{font}font-size:16px;line-height:24px;color:#222222;">'
                     f'{e(ptxt).replace(chr(10), "<br>")}</p>')
    if items:
        lis = "".join(f'<li style="margin:0 0 6px 0;"><a href="{e(u, quote=True)}" style="color:{RED};">{e(u)}</a></li>'
                      for u in items)
        parts.append(f'<ul style="margin:0 0 16px 18px;padding:0;{font}font-size:14px;line-height:20px;color:#222222;">{lis}</ul>')
    if button:
        label, url = button
        parts.append(
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 16px 0;"><tr>'
            f'<td align="center" bgcolor="{RED}" style="background:{RED};border-radius:4px;">'
            f'<a href="{e(url, quote=True)}" target="_blank" style="display:inline-block;padding:14px 28px;{font}'
            f'font-size:16px;font-weight:bold;color:#ffffff;text-decoration:none;border-radius:4px;">{e(label)}</a>'
            '</td></tr></table>'
            f'<p style="margin:0 0 16px 0;{font}font-size:13px;line-height:19px;color:#666666;">'
            f'If the button does not work, copy and paste this link into your browser:<br>'
            f'<a href="{e(url, quote=True)}" style="color:{RED};word-break:break-all;">{e(url)}</a></p>')
    if footer:
        parts.append(f'<p style="margin:20px 0 0 0;{font}font-size:13px;line-height:19px;color:#666666;">{e(footer)}</p>')
    if raw_html:  # trusted, already-escaped HTML built by this module (digest sections)
        parts.insert(len(paragraphs), raw_html)
    foot_links = ""
    if footer_links:
        foot_links = ('<p style="margin:8px 0 0 0;' + font + 'font-size:12px;line-height:18px;color:#888888;">'
                      + " &middot; ".join(f'<a href="{e(u, quote=True)}" style="color:#888888;">{e(lbl)}</a>' for lbl, u in footer_links) + "</p>")
    body = "\n".join(parts)
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{e(heading)}</title></head>'
        '<body style="margin:0;padding:0;background:#f2f2f2;">'
        f'<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#f2f2f2;">{e(preheader)}</div>'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#f2f2f2" '
        'style="background:#f2f2f2;"><tr><td align="center" style="padding:24px 12px;">'
        '<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" '
        'style="width:100%;max-width:600px;background:#ffffff;border-radius:6px;">'
        f'<tr><td bgcolor="#111111" style="background:#111111;padding:20px 28px;border-radius:6px 6px 0 0;'
        f'border-bottom:4px solid {RED};">'
        f'<div style="{font}font-size:22px;font-weight:bold;letter-spacing:1px;color:#ffffff;">EXAMPLE CLUB</div>'
        f'<div style="{font}font-size:12px;letter-spacing:1px;color:#cccccc;margin-top:4px;">'
        'RIDING CLUB &middot; YOUR CITY</div></td></tr>'
        '<tr><td style="padding:28px;">'
        f'<h1 style="margin:0 0 16px 0;{font}font-size:22px;line-height:28px;color:#111111;">{e(heading)}</h1>'
        f'{body}</td></tr>'
        '<tr><td style="padding:16px 28px;border-top:1px solid #e5e5e5;">'
        f'<p style="margin:0;{font}font-size:12px;line-height:18px;color:#888888;">'
        "Example Club members' portal &middot; Your City Club</p>"
        f'{foot_links}</td></tr></table></td></tr></table></body></html>')


def send_mail_async(*a, **k):
    threading.Thread(target=send_mail, args=a, kwargs=k, daemon=True).start()


def officer_emails():
    return [r["email"] for r in db().execute(
        "SELECT email FROM users WHERE role='officer' AND status='approved' AND suspended=0")]


def issue_login_link(user_id, pw_hash=None):
    token = secrets.token_urlsafe(32)
    db().execute("INSERT INTO login_tokens(token_hash,user_id,expires_at,pw_hash) VALUES(?,?,?,?)",
                 (sha(token), user_id, now() + TOKEN_TTL, pw_hash))
    db().commit()
    return f"{BASE_URL}/confirm/{token}"


# ---------------------------------------------------------------- passwords
# scrypt (stdlib, memory-hard). Stored as scrypt$N$r$p$salt$hash (base64). Parameters live in the hash, so they can be raised later.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
_hash_slots = threading.BoundedSemaphore(2)   # at most 2 hashes at once per worker (~32 MB each)


def _scrypt(pw, salt, n, r, p, dklen=32):
    with _hash_slots:
        return hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r + (1 << 20), dklen=dklen)


def hash_password(pw, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P):
    salt = secrets.token_bytes(16)
    dk = _scrypt(pw, salt, n, r, p)
    return "scrypt$%d$%d$%d$%s$%s" % (n, r, p, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def _parse_hash(stored):
    try:
        alg, n, r, p, salt, dk = stored.split("$")
        if alg != "scrypt":
            return None
        return int(n), int(r), int(p), base64.b64decode(salt), base64.b64decode(dk)
    except Exception:
        return None


_DUMMY_HASH = []


def verify_password(pw, stored):
    """An unknown user, or one without a password, still costs one scrypt run (no timing difference)."""
    parsed = _parse_hash(stored) if stored else None
    real = parsed is not None
    if not real:
        if not _DUMMY_HASH:
            _DUMMY_HASH.append(hash_password(secrets.token_urlsafe(12)))
        parsed = _parse_hash(_DUMMY_HASH[0])
    n, r, p, salt, dk = parsed
    got = _scrypt(pw, salt, n, r, p, len(dk))
    return hmac.compare_digest(got, dk) and real


def needs_rehash(stored):
    parsed = _parse_hash(stored or "")
    return parsed is not None and parsed[:3] != (SCRYPT_N, SCRYPT_R, SCRYPT_P)


def password_problem(pw, email="", name=""):
    """Returns an error message, or None when the password is acceptable."""
    if len(pw) < PW_MIN:
        return f"Use at least {PW_MIN} characters for your password."
    if len(pw) > PW_MAX:
        return f"Use at most {PW_MAX} characters for your password."
    low = pw.lower()
    if len(set(pw)) < 4 or low in (email, (email or "").split("@")[0]) or (name and low == name.lower()):
        return "That password is too easy to guess. Please choose another one."
    return None


def public_csrf_token():
    """Double-submit cookie for the forms shown before sign-in (sign in, join, forgot/reset password)."""
    if "pcsrf" not in g:
        g.pcsrf = request.cookies.get(PCSRF_COOKIE) or secrets.token_urlsafe(24)
        g.pcsrf_new = g.pcsrf != request.cookies.get(PCSRF_COOKIE)
    return g.pcsrf


def require_public_csrf():
    sent, have = request.form.get("pcsrf", ""), request.cookies.get(PCSRF_COOKIE, "")
    if not have or not sent or not hmac.compare_digest(sent, have):
        abort(400, "Invalid form token. Reload the page and try again.")


# ---------------------------------------------------------------- sessions / permissions
COOKIE = "club_sid"


def current_user():
    if "user" in g:
        return g.user
    g.user, g.csrf = None, None
    sid = request.cookies.get(COOKIE)
    if sid:
        row = db().execute(
            "SELECT u.*, s.csrf AS csrf FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.sid_hash=? AND s.expires_at>?", (sha(sid), now())).fetchone()
        if row:
            g.user, g.csrf = row, row["csrf"]
    return g.user


def is_active(u):
    return bool(u) and u["status"] == "approved" and not u["suspended"]


def is_officer(u):
    return is_active(u) and u["role"] == "officer"


def require_csrf():
    sent = request.form.get("csrf", "") or request.headers.get("X-CSRF-Token", "")
    if not g.get("csrf") or not hmac.compare_digest(sent, g.csrf):
        abort(400, "Invalid form token. Reload the page and try again.")


def login_required(fn):
    @wraps(fn)
    def w(*a, **k):
        if not current_user():
            return redirect(url_for("index"))
        if request.method == "POST":
            require_csrf()
        return fn(*a, **k)
    return w


def member_required(fn):
    """Approved, not suspended. Every member-only page and file uses this."""
    @wraps(fn)
    def w(*a, **k):
        u = current_user()
        if not u:
            if request.path.startswith(("/api/", "/m/")):
                abort(404)
            return redirect(url_for("index"))
        if not is_active(u):
            if request.path.startswith(("/api/", "/m/")):
                abort(404)
            return redirect(url_for("account"))
        if request.method == "POST":
            require_csrf()
        return fn(*a, **k)
    return w


approved_required = member_required


def officer_required(fn):
    @wraps(fn)
    def w(*a, **k):
        u = current_user()
        if not u:
            return redirect(url_for("index"))
        if not is_officer(u):
            abort(403)
        if request.method == "POST":
            require_csrf()
        return fn(*a, **k)
    return w


def counts_for(u):
    if not is_active(u):
        return {"unread": 0, "requests": 0}
    c = db()
    unread = c.execute(
        "SELECT COUNT(*) FROM messages m WHERE m.recipient_id=? AND m.read_at IS NULL "
        "AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id=? AND b.blocked_id=m.sender_id)",
        (u["id"], u["id"])).fetchone()[0]
    req = c.execute("SELECT COUNT(*) FROM connections WHERE addressee_id=? AND status='pending'", (u["id"],)).fetchone()[0]
    return {"unread": unread, "requests": req}


@app.context_processor
def _ctx():
    u = current_user()
    return {"me": u, "csrf": g.get("csrf"), "site": SITE_ORIGIN, "is_officer": is_officer(u),
            "is_member": is_active(u), "counts": counts_for(u),
            "pcsrf": public_csrf_token, "csp_nonce": csp_nonce, "has_password": bool(u and u["pw_hash"]),
            "umami_id": UMAMI_WEBSITE_ID if (UMAMI_SCRIPT_URL and request.endpoint not in NO_ANALYTICS_ENDPOINTS) else "",
            "umami_script": UMAMI_SCRIPT_URL}


@app.before_request
def _legacy_host_redirect():
    host = (request.host or "").split(":")[0].lower()
    if host in LEGACY_HOSTS:
        target = BASE_URL + request.full_path.rstrip("?")
        resp = redirect(target, code=301 if request.method in ("GET", "HEAD") else 308)
        resp.headers["Access-Control-Allow-Origin"] = SITE_ORIGIN
        return resp


def csp_nonce():
    """Per-request CSP nonce for inline <script> blocks (secfix2: no 'unsafe-inline' in script-src)."""
    if "csp_nonce" not in g:
        g.csp_nonce = secrets.token_urlsafe(18)
    return g.csp_nonce


@app.after_request
def _headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
        f"script-src 'self' 'nonce-{csp_nonce()}' {_umami_origin}; connect-src 'self' {_umami_origin}; "
        "worker-src 'self' blob: data:; "   # ALTCHA runs its proof-of-work in inline web workers
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if g.get("pcsrf_new"):
        resp.set_cookie(PCSRF_COOKIE, g.pcsrf, max_age=86400, path="/", secure=True, httponly=True, samesite="Lax")
    p = request.path
    if p.startswith("/static/"):
        resp.headers["Cache-Control"] = "public, max-age=604800, immutable"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    elif not (p.startswith(("/api/photos", "/public/")) or p == "/healthz"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


def blocked_between(a, b):
    return db().execute("SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)",
                        (a, b, b, a)).fetchone() is not None


def get_member(uid):
    """Another active member, or 404."""
    row = db().execute("SELECT * FROM users WHERE id=? AND status='approved' AND suspended=0", (uid,)).fetchone()
    if row is None:
        abort(404)
    return row


# ---------------------------------------------------------------- public pages / auth
@app.get("/")
def index():
    u = current_user()
    if u:
        return redirect(url_for("feed") if is_active(u) else url_for("account"))
    return render_template("index.html", msg=request.args.get("m"), tab=request.args.get("tab"))


# ---------------------------------------------------------------- public contact form (2026-12-06)
_altcha_key_cache = []


def altcha_key():
    if not _altcha_key_cache:
        if len(ALTCHA_HMAC_KEY) >= 32:
            _altcha_key_cache.append(ALTCHA_HMAC_KEY.encode())
        else:
            log.warning("ALTCHA_HMAC_KEY not set: using a key derived from the DB secret")
            conn = sqlite3.connect(DB_PATH, timeout=15)
            try:
                sec = conn.execute("SELECT value FROM kv WHERE key='secret_key'").fetchone()[0]
            finally:
                conn.close()
            _altcha_key_cache.append(hmac.new(sec.encode(), b"club-altcha-v1", hashlib.sha256).hexdigest().encode())
    return _altcha_key_cache[0]


def altcha_challenge():
    salt = f"{secrets.token_hex(12)}?expires={now() + ALTCHA_TTL}"
    number = secrets.randbelow(ALTCHA_MAXNUMBER + 1)
    challenge = hashlib.sha256(f"{salt}{number}".encode()).hexdigest()
    return {"algorithm": "SHA-256", "challenge": challenge, "maxnumber": ALTCHA_MAXNUMBER, "salt": salt,
            "signature": hmac.new(altcha_key(), challenge.encode(), hashlib.sha256).hexdigest()}


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def altcha_verify(payload):
    """(ok, reason). Checks algorithm, expiry, HMAC signature, solution and single use (table altcha_used)."""
    payload = (payload or "").strip()
    if not payload or len(payload) > 4096:
        return False, "missing"
    try:
        d = json.loads(base64.b64decode(payload, validate=True).decode())
    except Exception:
        return False, "malformed"
    if not isinstance(d, dict) or d.get("algorithm") != "SHA-256":
        return False, "algorithm"
    chal, sig, salt, num = d.get("challenge"), d.get("signature"), d.get("salt"), d.get("number")
    if not (isinstance(chal, str) and _HEX64.match(chal) and isinstance(sig, str) and _HEX64.match(sig)
            and isinstance(salt, str) and len(salt) <= 200):
        return False, "malformed"
    if isinstance(num, str) and num.isdigit():
        num = int(num)
    if isinstance(num, bool) or not isinstance(num, int) or not 0 <= num <= ALTCHA_MAXNUMBER:
        return False, "number"
    qs = urllib.parse.parse_qs(salt.split("?", 1)[1]) if "?" in salt else {}
    exp = qs.get("expires", [""])[0]
    t = now()
    if not exp.isdigit() or int(exp) > t + ALTCHA_TTL + 60:
        return False, "expires-missing"
    if int(exp) < t:
        return False, "expired"
    if not hmac.compare_digest(hmac.new(altcha_key(), chal.encode(), hashlib.sha256).hexdigest(), sig):
        return False, "signature"
    if not hmac.compare_digest(hashlib.sha256(f"{salt}{num}".encode()).hexdigest(), chal):
        return False, "solution"
    conn = db()
    conn.execute("DELETE FROM altcha_used WHERE expires_at < ?", (t,))
    try:
        conn.execute("INSERT INTO altcha_used(challenge, expires_at) VALUES(?,?)", (chal, int(exp)))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.commit()
        return False, "replay"
    return True, "ok"


def altcha_passed():
    ok, why = altcha_verify(request.form.get("altcha", ""))
    if not ok:
        log.info("altcha rejected on %s: %s", request.path, why)
    return ok


ALTCHA_ERROR = "The anti-spam check failed. Please tick \u201cI\u2019m not a robot\u201d and try again."


@app.get("/altcha/challenge")
def altcha_challenge_route():
    if not rate_ok("altcha-ip:" + client_ip(), 300, 600):
        return jsonify({"error": "rate"}), 429
    resp = jsonify(altcha_challenge())
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _contact_page(status=200, **kw):
    u = current_user()
    kw.setdefault("f_name", u["name"] if u else "")
    kw.setdefault("f_email", u["email"] if u else "")
    return render_template("contact.html", **kw), status


@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "GET":
        return _contact_page(sent=request.args.get("sent") == "1")
    require_public_csrf()
    if request.form.get("website"):   # honeypot: pretend success to bots
        return redirect(url_for("contact", sent=1))
    name = " ".join(clean(request.form.get("name"), 100).split())
    email = _norm_email(request.form.get("email"))[:254]
    subject = " ".join(clean(request.form.get("subject"), 150).split())
    message = (request.form.get("message") or "").replace("\0", "").strip()
    kw = dict(f_name=name, f_email=email, f_subject=subject, f_message=message)
    if not EMAIL_RE.match(email):
        return _contact_page(400, error="Please enter a valid email address.", **kw)
    if not message or len(message) > 5000:
        return _contact_page(400, error="Please write a message (max 5000 characters).", **kw)
    if len(re.findall(r"https?://", message, re.I)) > 3:
        return _contact_page(400, error="Too many links in the message.", **kw)
    ip = client_ip()
    if not altcha_passed():
        return _contact_page(400, error=ALTCHA_ERROR, **kw)
    if not rate_ok("contact-ip:" + ip, 5, 3600) or not rate_ok("contact-all", 40, 3600):
        return _contact_page(429, error="Too many messages. Please try again later.", **kw)
    u = current_user()
    conn = db()
    cur = conn.execute("INSERT INTO contact_messages(name,email,subject,message,user_id,ip_hash,created_at) VALUES(?,?,?,?,?,?,?)",
                       (name, email, subject, message, u["id"] if u else None, sha(ip)[:16], now()))
    conn.commit()
    mid = cur.lastrowid
    body = (f"Name: {name or '(not given)'}\nEmail: {email}\nSubject: {subject or '(none)'}\n"
            f"Member account: {('#' + str(u['id']) + ' ' + u['name']) if u else 'not signed in'}\n"
            f"Sent: {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} UTC\n\n{message}\n")
    ok_mail = send_mail(CONTACT_TO, "[Members portal] " + (subject or "New message from the contact form"), body,
                        headers={"Reply-To": formataddr((name or email, email))})
    if ok_mail:
        conn.execute("UPDATE contact_messages SET mailed=1 WHERE id=?", (mid,))
        conn.commit()
    return redirect(url_for("contact", sent=1))


@app.get("/healthz")
def healthz():
    db().execute("SELECT 1").fetchone()
    return {"ok": True}


def _norm_email(e):
    return (e or "").strip().lower()


def _mail_confirm(row, link):
    send_mail_async(row["email"], "Confirm your email – Example Club members",
                    f"Hi {row['name']},\n\nClick this link to confirm your email and sign in to the "
                    f"Example Club members' portal (valid for 30 minutes):\n\n{link}\n\n"
                    "After you confirm, a club officer will review your registration.\n"
                    "If you did not request this, ignore this email.\n",
                    html=email_html("Confirm your email to join the Example Club members' portal.",
                                    "Confirm your email",
                                    [f"Hi {row['name']},",
                                     "Click the button to confirm your email and sign in to the Example Club "
                                     "members' portal. The link is valid for 30 minutes.",
                                     "After you confirm, a club officer will review your registration."],
                                    button=("Confirm email", link),
                                    footer="If you did not request this, ignore this email."))


def _mail_signin_link(row, link, existing=False):
    extra = ("You already have an account, so your password was not changed. " if existing else "")
    send_mail_async(row["email"], "Your sign-in link – Example Club members",
                    f"Hi {row['name']},\n\n{extra}Here is your sign-in link for the Example Club "
                    f"members' portal (valid for 30 minutes, single use):\n\n{link}\n\n"
                    "If you did not request this, ignore this email.\n",
                    html=email_html("Your sign-in link for the Example Club members' portal.",
                                    "Your sign-in link",
                                    [f"Hi {row['name']},",
                                     extra + "Here is your sign-in link for the Example Club members' portal. "
                                     "It is valid for 30 minutes and can be used once."],
                                    button=("Sign in", link),
                                    footer="If you did not request this, ignore this email."))


def _login_page(error=None, status=200, **kw):
    return render_template("index.html", error=error, **kw), status


@app.post("/join")
def register():
    require_public_csrf()
    if request.form.get("website"):  # honeypot
        return redirect(url_for("index", m="registered"))
    name = clean(request.form.get("name"), 80)
    email = _norm_email(request.form.get("email"))
    pw, pw2 = request.form.get("password") or "", request.form.get("password2") or ""
    kw = dict(tab="join", f_name=name, f_email=email)
    if not name or not EMAIL_RE.match(email):
        return _login_page("Please enter your name and a valid email address.", 400, **kw)
    if not altcha_passed():
        return _login_page(ALTCHA_ERROR, 400, **kw)
    err = password_problem(pw, email, name)
    if err:
        return _login_page(err, 400, **kw)
    if pw != pw2:
        return _login_page("The two passwords do not match.", 400, **kw)
    if not rate_ok("reg-ip:" + client_ip(), 5, 3600) or not rate_ok("mail:" + email, 3, 3600) \
            or not rate_ok("reg-all", 60, 3600):
        return _login_page("Too many requests. Please try again later.", 429, tab="join")
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    pwh = None
    if row is None:
        conn.execute("INSERT INTO users(email,name,created_at) VALUES(?,?,?)", (email, name, now()))
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        pwh = hash_password(pw)
    elif not row["email_verified"] and row["status"] == "pending" and not row["pw_hash"]:
        pwh = hash_password(pw)   # still unconfirmed: this registration's password waits for its own confirmation link
    if row["status"] != "rejected":
        if pwh:   # newest registration wins: older unused confirmation links no longer carry a password
            conn.execute("UPDATE login_tokens SET pw_hash=NULL WHERE user_id=? AND used=0", (row["id"],))
            link = issue_login_link(row["id"], pwh)
            _mail_confirm(row, link)
        else:     # existing account: never change its password from the public form; just send a sign-in link
            link = issue_login_link(row["id"])
            if row["email_verified"]:
                _mail_signin_link(row, link, existing=True)
            else:
                _mail_confirm(row, link)
    return redirect(url_for("index", m="registered"))  # same answer either way (no enumeration)


@app.post("/signin")
def login():
    """Email + password."""
    require_public_csrf()
    if request.form.get("website"):
        return redirect(url_for("index"))
    email = _norm_email(request.form.get("email"))
    pw = request.form.get("password") or ""
    if not EMAIL_RE.match(email) or not pw:
        return _login_page("Please enter your email and password.", 400, f_email=email)
    if not altcha_passed():
        return _login_page(ALTCHA_ERROR, 400, f_email=email)
    if not rate_ok("login-ip:" + client_ip(), 20, 3600) or not rate_ok("login:" + email, 10, 900):
        return _login_page("Too many attempts. Please try again later.", 429, f_email=email)
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    ok_pw = verify_password(pw[:PW_MAX + 1], row["pw_hash"] if row is not None else None)
    if not ok_pw:
        # registered but not confirmed yet: the password still waits on the confirmation link; say so (only when it matches)
        pend = None
        if row is not None and not row["email_verified"] and row["status"] != "rejected":
            pend = conn.execute("SELECT pw_hash FROM login_tokens WHERE user_id=? AND used=0 AND pw_hash IS NOT NULL "
                                "ORDER BY expires_at DESC LIMIT 1", (row["id"],)).fetchone()
        if verify_password(pw[:PW_MAX + 1], pend["pw_hash"] if pend else None):   # always one more hash: same timing either way
            return _login_page(None, 403, f_email=email, unverified=email)
        return _login_page("Wrong email or password. If you have not set a password yet, use \u201cEmail me a sign-in link instead\u201d.",
                           401, f_email=email)
    if row["status"] == "rejected":
        return _login_page("This account cannot sign in. Please contact the club through the Contact page (link at the bottom).", 403, f_email=email)
    if not row["email_verified"]:
        return _login_page(None, 403, f_email=email, unverified=email)
    if needs_rehash(row["pw_hash"]):
        conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(pw), row["id"]))
        conn.commit()
    return start_session(row["id"], url_for("index"))


@app.post("/signin/link")
def login_link():
    """Fallback: email me a one-time sign-in link (also how members without a password get in)."""
    require_public_csrf()
    if request.form.get("website"):
        return redirect(url_for("index", m="sent"))
    email = _norm_email(request.form.get("email"))
    if not EMAIL_RE.match(email):
        return _login_page("Please enter your email address, then ask for the link.", 400, f_email=email)
    if not altcha_passed():
        return _login_page(ALTCHA_ERROR, 400, f_email=email)
    if not rate_ok("login-ip:" + client_ip(), 10, 3600) or not rate_ok("mail:" + email, 3, 3600):
        return _login_page("Too many requests. Please try again later.", 429, f_email=email)
    row = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if row is not None and row["status"] != "rejected":
        _mail_signin_link(row, issue_login_link(row["id"]))
    return redirect(url_for("index", m="sent"))


@app.post("/resend")
def resend():
    """Send the email-confirmation link again (shown after a correct password on an unconfirmed account)."""
    require_public_csrf()
    email = _norm_email(request.form.get("email"))
    if EMAIL_RE.match(email) and rate_ok("resend-ip:" + client_ip(), 5, 3600) and rate_ok("mail:" + email, 3, 3600):
        row = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if row is not None and row["status"] != "rejected":
            _mail_confirm(row, issue_login_link(row["id"]))
    return redirect(url_for("index", m="resent"))


@app.get("/confirm/<token>")
def auth_landing(token):
    # GET only shows a button: link scanners that prefetch URLs do not consume the token.
    row = db().execute("SELECT 1 FROM login_tokens WHERE token_hash=? AND used=0 AND expires_at>?",
                       (sha(token), now())).fetchone()
    return render_template("auth.html", token=token, valid=bool(row))


def start_session(user_id, target):
    conn = db()
    sid = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO sessions(sid_hash,user_id,csrf,expires_at) VALUES(?,?,?,?)",
                 (sha(sid), user_id, secrets.token_urlsafe(24), now() + SESSION_TTL))
    conn.execute("DELETE FROM sessions WHERE expires_at<?", (now(),))
    conn.commit()
    resp = make_response(redirect(target))
    resp.set_cookie(COOKIE, sid, max_age=SESSION_TTL, secure=True, httponly=True, samesite="Lax")
    return resp


def notify_new_registration(user):
    send_mail_async(officer_emails(), "New member registration – Example Club",
                    f"New registration waiting for approval:\n\nName: {user['name']}\n"
                    f"Email: {user['email']}\n\nReview it here: {BASE_URL}/admin\n",
                    html=email_html("A new member is waiting for your approval.",
                                    "New member registration",
                                    ["A new registration is waiting for approval:",
                                     f"Name: {user['name']}\nEmail: {user['email']}",
                                     "Sign in as a club officer to review it."],
                                    button=("Review member", f"{BASE_URL}/manage")))
    tg_notify_admin(f"🆕 <b>New join request</b>\nName: {tg_esc(user['name'])}\nEmail: {tg_esc(user['email'])}",
                    [("✅ Approve", None, f"u:approve:{user['id']}"), ("❌ Reject", None, f"u:reject:{user['id']}"),
                     ("Officer panel", f"{BASE_URL}/manage")])


@app.post("/confirm/<token>")
def auth_consume(token):
    conn = db()
    if not rate_ok("auth-ip:" + client_ip(), 30, 3600):
        abort(429)
    row = conn.execute("SELECT * FROM login_tokens WHERE token_hash=? AND used=0 AND expires_at>?",
                       (sha(token), now())).fetchone()
    if not row:
        return render_template("auth.html", token=token, valid=False), 400
    conn.execute("UPDATE login_tokens SET used=1 WHERE token_hash=?", (sha(token),))
    user = conn.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    if user is None or user["status"] == "rejected":
        conn.commit()
        abort(403)
    first_verify = not user["email_verified"]
    if first_verify:
        conn.execute("UPDATE users SET email_verified=1 WHERE id=?", (user["id"],))
        if row["pw_hash"] and not user["pw_hash"] and user["status"] == "pending":
            conn.execute("UPDATE users SET pw_hash=?, pw_set_at=? WHERE id=? AND pw_hash IS NULL",
                         (row["pw_hash"], now(), user["id"]))
    conn.execute("DELETE FROM login_tokens WHERE expires_at<? OR used=1", (now() - 3600,))
    conn.commit()
    if first_verify and user["status"] == "pending":
        notify_new_registration(user)
    has_pw = conn.execute("SELECT pw_hash FROM users WHERE id=?", (user["id"],)).fetchone()["pw_hash"]
    # members who still sign in by e-mail link are invited to set a password (they can skip)
    return start_session(user["id"], url_for("index") if has_pw else url_for("password_page", first=1))


# ---- forgot / reset password
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot():
    if request.method == "GET":
        return render_template("forgot.html", f_email=_norm_email(request.args.get("email")))
    require_public_csrf()
    if request.form.get("website"):
        return redirect(url_for("index", m="reset_sent"))
    email = _norm_email(request.form.get("email"))
    if not EMAIL_RE.match(email):
        return render_template("forgot.html", error="Please enter a valid email address.", f_email=email), 400
    if not altcha_passed():
        return render_template("forgot.html", error=ALTCHA_ERROR, f_email=email), 400
    if not rate_ok("forgot-ip:" + client_ip(), 10, 3600) or not rate_ok("mail:" + email, 3, 3600):
        return render_template("forgot.html", error="Too many requests. Please try again later.", f_email=email), 429
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if row is not None and row["status"] != "rejected":
        if not row["email_verified"]:   # nothing to reset yet: send the confirmation link instead
            _mail_confirm(row, issue_login_link(row["id"]))
        else:
            tok = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO pw_resets(token_hash,user_id,expires_at) VALUES(?,?,?)", (sha(tok), row["id"], now() + RESET_TTL))
            conn.execute("DELETE FROM pw_resets WHERE expires_at<?", (now() - 86400,))
            conn.commit()
            link = f"{BASE_URL}/reset-password/{tok}"
            send_mail_async(email, "Reset your password – Example Club members",
                            f"Hi {row['name']},\n\nUse this link to choose a new password for the Example Club "
                            f"members' portal (valid for 1 hour, single use):\n\n{link}\n\n"
                            "If you did not ask for this, ignore this email: your password stays as it is.\n",
                            html=email_html("Choose a new password for the Example Club members' portal.",
                                            "Reset your password",
                                            [f"Hi {row['name']},",
                                             "Click the button to choose a new password. The link is valid for 1 hour and can be used once."],
                                            button=("Choose a new password", link),
                                            footer="If you did not ask for this, ignore this email: your password stays as it is."))
    return redirect(url_for("index", m="reset_sent"))   # same answer either way (no enumeration)


def _reset_row(token):
    return db().execute("SELECT * FROM pw_resets WHERE token_hash=? AND used=0 AND expires_at>?", (sha(token), now())).fetchone()


@app.get("/reset-password/<token>")
def reset_landing(token):
    # GET only shows the form (nothing is consumed), so link scanners are harmless.
    return render_template("reset.html", token=token, valid=bool(_reset_row(token)))


@app.post("/reset-password/<token>")
def reset_consume(token):
    require_public_csrf()
    if not rate_ok("auth-ip:" + client_ip(), 30, 3600):
        abort(429)
    row = _reset_row(token)
    if not row:
        return render_template("reset.html", token=token, valid=False), 400
    if not altcha_passed():
        return render_template("reset.html", token=token, valid=True, error=ALTCHA_ERROR), 400
    conn = db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    pw, pw2 = request.form.get("password") or "", request.form.get("password2") or ""
    err = password_problem(pw, user["email"], user["name"]) or (None if pw == pw2 else "The two passwords do not match.")
    if err:
        return render_template("reset.html", token=token, valid=True, error=err), 400
    conn.execute("UPDATE users SET pw_hash=?, pw_set_at=? WHERE id=?", (hash_password(pw), now(), user["id"]))
    conn.execute("UPDATE pw_resets SET used=1 WHERE user_id=?", (user["id"],))
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))   # everyone signed in elsewhere is signed out
    conn.commit()
    return redirect(url_for("index", m="pw_updated"))


@app.route("/account/password", methods=["GET", "POST"])
@login_required
def password_page():
    u = current_user()
    first = bool(request.args.get("first"))
    if request.method == "GET":
        return render_template("password.html", first=first)
    conn = db()
    pw, pw2, cur = request.form.get("password") or "", request.form.get("password2") or "", request.form.get("current") or ""
    err = None
    if u["pw_hash"]:
        if not rate_ok(f"pwchg:{u['id']}", 5, 900):
            return render_template("password.html", error="Too many attempts. Please try again later."), 429
        if not verify_password(cur[:PW_MAX + 1], u["pw_hash"]):
            err = "Your current password is not correct."
    err = err or password_problem(pw, u["email"], u["name"]) or (None if pw == pw2 else "The two passwords do not match.")
    if err:
        return render_template("password.html", error=err, first=first), 400
    conn.execute("UPDATE users SET pw_hash=?, pw_set_at=? WHERE id=?", (hash_password(pw), now(), u["id"]))
    keep = request.cookies.get(COOKIE)
    conn.execute("DELETE FROM sessions WHERE user_id=? AND sid_hash<>?", (u["id"], sha(keep or "")))   # other devices are signed out
    conn.commit()
    return render_template("password.html", done=True, had=bool(u["pw_hash"]))


@app.post("/signout")
@login_required
def logout():
    sid = request.cookies.get(COOKIE)
    if sid:
        db().execute("DELETE FROM sessions WHERE sid_hash=?", (sha(sid),))
        db().commit()
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie(COOKIE)
    return resp


# ---------------------------------------------------------------- images
def _decode(raw):
    head = raw[:16]
    magic_ok = (head.startswith(b"\xff\xd8\xff") or head.startswith(b"\x89PNG\r\n\x1a\n")
                or (head[:4] == b"RIFF" and raw[8:12] == b"WEBP") or raw[4:8] == b"ftyp")
    if not magic_ok:
        raise ValueError("unsupported file type")
    im = Image.open(io.BytesIO(raw), formats=("JPEG", "PNG", "WEBP", "HEIF"))  # only these decoders may parse uploads (secfix2; without formats= Pillow 13 still opens a raw EPS)
    fmt = (im.format or "").upper()
    if fmt not in ALLOWED_FORMATS:
        raise ValueError("unsupported file type")
    im.seek(0)
    if fmt == "JPEG":
        try:
            im.draft("RGB", (WEB_MAX, WEB_MAX))   # decode big JPEGs at reduced scale: far less memory
        except Exception:
            pass
    im.load()
    im = ImageOps.exif_transpose(im)
    if im.mode in ("RGBA", "LA", "P", "PA"):
        im = im.convert("RGBA")
        bg = Image.new("RGB", im.size, (255, 255, 255))
        bg.paste(im, mask=im.split()[-1])
        im = bg
    elif im.mode != "RGB":
        im = im.convert("RGB")
    return im


def _jpeg(im, box, q):
    c = im.copy()
    c.thumbnail((box, box), Image.LANCZOS)
    out = io.BytesIO()
    c.save(out, "JPEG", quality=q, optimize=True, progressive=True)  # pixels only: no EXIF/GPS/XMP
    return out.getvalue(), c.width, c.height


_PROC_SEM = threading.BoundedSemaphore(1)   # one image decoded at a time per worker (memory bound)


def process_image(raw):
    """Validate real type, strip metadata, return (web_jpeg, thumb_jpeg, w, h)."""
    with _PROC_SEM:
        im = _decode(raw)
        web, w, h = _jpeg(im, WEB_MAX, 85)
        thumb, _, _ = _jpeg(im, THUMB_MAX, 80)
        del im
    return web, thumb, w, h


def process_avatar(raw):
    with _PROC_SEM:
        return _process_avatar(raw)


def _process_avatar(raw):
    im = _decode(raw)
    s = min(im.size)
    left, top = (im.width - s) // 2, (im.height - s) // 2
    im = im.crop((left, top, left + s, top + s))
    data, _, _ = _jpeg(im, AVATAR_MAX, 85)
    return data


def _write(sub, pid, data):
    with open(os.path.join(MEDIA_DIR, sub, pid + ".jpg"), "wb") as fh:
        fh.write(data)


def _unlink(sub, pid):
    try:
        os.remove(os.path.join(MEDIA_DIR, sub, pid + ".jpg"))
    except (FileNotFoundError, TypeError):
        pass


def save_uploads(files, web_sub, thumb_sub, uid):
    """Shared upload pipeline. Returns ([(pid,w,h)], [errors])."""
    saved, errors = [], []
    for f in files:
        raw = f.stream.read(MAX_FILE_BYTES + 1)
        name = (f.filename or "file")[:80]
        if len(raw) > MAX_FILE_BYTES:
            errors.append(f"{name}: larger than {MAX_MB} MB")
            continue
        try:
            web, thumb, w, h = process_image(raw)
        except Exception as e:
            log.info("rejected upload from user %s: %s", uid, e)
            errors.append(f"{name}: not a valid JPEG, PNG, WebP or HEIC image")
            continue
        pid = uuid.uuid4().hex
        _write(web_sub, pid, web)
        _write(thumb_sub, pid, thumb)
        saved.append((pid, w, h))
    return saved, errors


# ---------------------------------------------------------------- main-site copies (example.org)
_site_cache = {}          # (limit, offset) -> (expires, payload); per worker, cleared on every publish change
_site_hits = {}           # ip -> [window_start, count]; per worker


def site_render(pid):
    """Re-encode the stored web copy into the public sizes (pixels only: no EXIF/GPS/XMP)."""
    with open(os.path.join(MEDIA_DIR, "web", pid + ".jpg"), "rb") as fh:
        im = _decode(fh.read())
    web, w, h = _jpeg(im, SITE_WEB_MAX, 82)
    thumb, _, _ = _jpeg(im, SITE_THUMB_MAX, 78)
    _write("sweb", pid, web)
    _write("sthumb", pid, thumb)
    return w, h


def site_unlink(pid):
    _unlink("sweb", pid)
    _unlink("sthumb", pid)
    _site_cache.clear()


def site_rate_ok(limit=120, window=60):
    ip, t = client_ip(), time.time()
    if len(_site_hits) > 5000:
        _site_hits.clear()
    w = _site_hits.get(ip)
    if not w or t - w[0] > window:
        _site_hits[ip] = [t, 1]
        return True
    w[1] += 1
    return w[1] <= limit


def site_cors(resp):
    origin = request.headers.get("Origin", "")
    if origin in SITE_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
    resp.headers["Vary"] = "Origin"
    return resp


def upload_quota(uid, n):
    return rate_hit_n(f"up-user:{uid}", 40, 3600, n) and rate_hit_n("up-all", 300, 3600, n)


def get_files(field):
    return [f for f in request.files.getlist(field) if f and f.filename]


# ---------------------------------------------------------------- account / profile
@app.get("/account")
@login_required
def account():
    u = current_user()
    photos = db().execute("SELECT * FROM photos WHERE user_id=? ORDER BY created_at DESC LIMIT 200", (u["id"],)).fetchall()
    return render_template("account.html", photos=photos, msg=request.args.get("m"), tglink=tg_link_row(u["id"]))


@app.route("/profile/edit", methods=["GET", "POST"])
@member_required
def profile_edit():
    u = current_user()
    if request.method == "GET":
        return render_template("profile_edit.html", u=u, msg=request.args.get("m"), tglink=tg_link_row(u["id"]))
    name = clean(request.form.get("name"), 80)
    if not name:
        return render_template("profile_edit.html", u=u, error="Name is required."), 400
    fields = (name, clean(request.form.get("bio"), 1000), clean(request.form.get("bike"), 120),
              clean(request.form.get("city"), 80))
    conn = db()
    conn.execute("UPDATE users SET name=?, bio=?, bike=?, city=? WHERE id=?", fields + (u["id"],))
    if request.form.get("digest_present"):  # the checkbox is only sent unchecked as "absent", so look for the marker field
        conn.execute("UPDATE users SET digest_optout=? WHERE id=?", (0 if request.form.get("digest") else 1, u["id"]))
    av = request.files.get("avatar")
    if av and av.filename:
        if not upload_quota(u["id"], 1):
            conn.commit()
            return render_template("profile_edit.html", u=u, error="Upload limit reached. Try again later."), 429
        raw = av.stream.read(MAX_FILE_BYTES + 1)
        try:
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError("too big")
            data = process_avatar(raw)
        except Exception:
            conn.commit()
            return render_template("profile_edit.html", u=current_user(),
                                   error=f"Profile photo must be a JPEG, PNG, WebP or HEIC image under {MAX_MB} MB."), 400
        aid = uuid.uuid4().hex
        _write("avatar", aid, data)
        old = u["avatar"]
        conn.execute("UPDATE users SET avatar=? WHERE id=?", (aid, u["id"]))
        _unlink("avatar", old)
    elif request.form.get("remove_avatar"):
        _unlink("avatar", u["avatar"])
        conn.execute("UPDATE users SET avatar=NULL WHERE id=?", (u["id"],))
    conn.commit()
    return redirect(url_for("profile", uid=u["id"]))


def relation(me_id, other_id):
    """'self' | 'connected' | 'sent' | 'received' | None"""
    if me_id == other_id:
        return "self"
    r = db().execute("SELECT * FROM connections WHERE (requester_id=? AND addressee_id=?) OR (requester_id=? AND addressee_id=?)",
                     (me_id, other_id, other_id, me_id)).fetchone()
    if r is None:
        return None
    if r["status"] == "accepted":
        return "connected"
    return "sent" if r["requester_id"] == me_id else "received"


@app.get("/members/<int:uid>")
@member_required
def profile(uid):
    me = current_user()
    u = get_member(uid)
    conn = db()
    i_blocked = conn.execute("SELECT 1 FROM blocks WHERE blocker_id=? AND blocked_id=?", (me["id"], uid)).fetchone() is not None
    they_blocked = conn.execute("SELECT 1 FROM blocks WHERE blocker_id=? AND blocked_id=?", (uid, me["id"])).fetchone() is not None
    if they_blocked and not is_officer(me):
        abort(404)
    personal = conn.execute("SELECT * FROM personal_photos WHERE user_id=? ORDER BY created_at DESC LIMIT 120", (uid,)).fetchall()
    club = conn.execute("SELECT * FROM photos WHERE user_id=? AND status='approved' AND hidden=0 ORDER BY created_at DESC LIMIT 24", (uid,)).fetchall()
    listings = conn.execute("SELECT * FROM listings WHERE user_id=? AND status='active' AND hidden=0 AND expires_at>? ORDER BY created_at DESC LIMIT 12",
                            (uid, now())).fetchall()
    nconn = conn.execute("SELECT COUNT(*) FROM connections WHERE status='accepted' AND (requester_id=? OR addressee_id=?)", (uid, uid)).fetchone()[0]
    return render_template("profile.html", u=u, rel=relation(me["id"], uid), i_blocked=i_blocked,
                           personal=personal, club=club, listings=listings, nconn=nconn, msg=request.args.get("m"))


# ---------------------------------------------------------------- personal photos (members only)
@app.post("/my-photos")
@member_required
def personal_upload():
    u = current_user()
    files = get_files("photos")
    caption = clean(request.form.get("caption"), 300)
    back = url_for("profile", uid=u["id"])
    if not files or len(files) > MAX_FILES:
        return redirect(back + "?m=badcount")
    if not upload_quota(u["id"], len(files)):
        return redirect(back + "?m=limit")
    saved, errors = save_uploads(files, "pweb", "pthumb", u["id"])
    for pid, w, h in saved:
        db().execute("INSERT INTO personal_photos(id,user_id,caption,width,height,created_at) VALUES(?,?,?,?,?,?)",
                     (pid, u["id"], caption, w, h, now()))
    db().commit()
    return redirect(back + ("?m=uploaded" if saved and not errors else "?m=partial" if saved else "?m=invalid"))


@app.post("/my-photos/<pid>/delete")
@member_required
def personal_delete(pid):
    u = current_user()
    row = db().execute("SELECT * FROM personal_photos WHERE id=?", (pid,)).fetchone()
    if row is None or (row["user_id"] != u["id"] and not is_officer(u)):
        abort(404)
    db().execute("DELETE FROM personal_photos WHERE id=?", (pid,))
    db().commit()
    _unlink("pweb", pid)
    _unlink("pthumb", pid)
    return redirect(url_for("profile", uid=row["user_id"]))


# ---------------------------------------------------------------- one upload form: profile and/or club photos
def save_multi(files, uid, club, personal):
    """Decode each file once, store it for every chosen destination.
    Returns ([(club_pid or None, personal_pid or None, w, h)], [errors])."""
    saved, errors = [], []
    for f in files:
        raw = f.stream.read(MAX_FILE_BYTES + 1)
        name = (f.filename or "file")[:80]
        if len(raw) > MAX_FILE_BYTES:
            errors.append(f"{name}: larger than {MAX_MB} MB")
            continue
        try:
            web, thumb, w, h = process_image(raw)
        except Exception as e:
            log.info("rejected upload from user %s: %s", uid, e)
            errors.append(f"{name}: not a valid JPEG, PNG, WebP or HEIC image")
            continue
        cpid = ppid = None
        if club:
            cpid = uuid.uuid4().hex
            _write("web", cpid, web)
            _write("thumb", cpid, thumb)
        if personal:
            ppid = uuid.uuid4().hex
            _write("pweb", ppid, web)
            _write("pthumb", ppid, thumb)
        saved.append((cpid, ppid, w, h))
    return saved, errors


def _upload_page(u, **kw):
    kw.setdefault("to", request.args.get("to", "club"))
    return render_template("upload.html", **kw)


@app.route("/upload", methods=["GET", "POST"])
@member_required
def upload():
    u = current_user()
    if request.method == "GET":
        return _upload_page(u)
    files = get_files("photos")
    caption = clean(request.form.get("caption"), 300)
    event = clean(request.form.get("event"), 120)
    if request.form.get("unified") == "1":
        to_club = request.form.get("dest_club") == "1"
        to_profile = request.form.get("dest_profile") == "1"
    else:   # old clients / old form: club photos, as before
        to_club, to_profile = True, False
    # consent only means something for club photos; never stored otherwise
    consent = 1 if (to_club and request.form.get("site_consent") == "1") else 0
    credit = clean(request.form.get("credit"), 80).replace("\n", " ") or u["name"]
    if not (to_club or to_profile):
        return _upload_page(u, error="Choose where the photos go: your profile, the club photos, or both."), 400
    if not files:
        return _upload_page(u, error="Choose at least one photo."), 400
    if len(files) > MAX_FILES:
        return _upload_page(u, error=f"At most {MAX_FILES} photos per upload."), 400
    if not upload_quota(u["id"], len(files)):
        return _upload_page(u, error="Upload limit reached. Please try again later."), 429
    saved, errors = save_multi(files, u["id"], to_club, to_profile)
    c = db()
    for cpid, ppid, w, h in saved:
        if cpid:
            c.execute("INSERT INTO photos(id,user_id,caption,event,status,width,height,created_at,site_consent,consent_at,credit) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (cpid, u["id"], caption, event, "approved", w, h, now(), consent, now() if consent else None, credit))
        if ppid:
            c.execute("INSERT INTO personal_photos(id,user_id,caption,width,height,created_at) VALUES(?,?,?,?,?,?)",
                      (ppid, u["id"], caption, w, h, now()))
    c.commit()
    club_saved = [p for p, _, _, _ in saved if p]
    if club_saved:
        send_mail_async(officer_emails(), f"{len(club_saved)} new club photo(s) – Example Club",
                        f"{u['name']} <{u['email']}> uploaded {len(club_saved)} new club photo(s)"
                        + (f" for \"{event}\"" if event else "") + ".\n"
                        "They are already visible to members.\n"
                        + ("They allow the club to publish them on example.org (photo by " + credit + "). "
                           "Publish them from the officer panel if you agree.\n\n" if consent
                           else "Members' portal only: no permission for example.org.\n\n")
                        + "\n".join(f"- {BASE_URL}/manage#p-{p}" for p in club_saved)
                        + f"\n\nOfficer panel: {BASE_URL}/admin\n",
                        html=email_html("New club photos are already visible to members.",
                                        f"{len(club_saved)} new club photo(s)",
                                        [f"{u['name']} <{u['email']}> uploaded {len(club_saved)} new club photo(s)"
                                         + (f" for \"{event}\"" if event else "") + ".",
                                         "They are already visible to members.",
                                         ("They allow the club to publish them on example.org (photo by " + credit + "). "
                                          "Publish them from the officer panel if you agree."
                                          if consent else "Members' portal only: no permission for example.org.")],
                                        button=("Open the officer panel", f"{BASE_URL}/manage"),
                                        items=[f"{BASE_URL}/manage#p-{p}" for p in club_saved]))
        if consent:
            for p in club_saved[:10]:
                tg_notify_photo(p, u["name"], credit, caption or event)
    if errors and not saved:
        return _upload_page(u, error="; ".join(errors)), 400
    return _upload_page(u, done=len(saved), consent=consent, n_club=len(club_saved),
                        n_profile=len([1 for _, p, _, _ in saved if p]),
                        error="; ".join(errors) if errors else None)


@app.post("/account/photo/<pid>/<action>")
@login_required
def my_club_photo(pid, action):
    """The uploader decides about example.org (and can delete the photo)."""
    require_csrf()
    u = current_user()
    if not HEX32.fullmatch(pid):
        abort(404)
    c = db()
    row = c.execute("SELECT * FROM photos WHERE id=? AND user_id=?", (pid, u["id"])).fetchone()
    if row is None:
        abort(404)
    if action == "consent_on":
        c.execute("UPDATE photos SET site_consent=1, consent_at=? WHERE id=?", (now(), pid))
        m = "Thanks: an officer can now publish this photo on example.org."
        if not row["site_consent"] and not row["site_published"] and row["status"] == "approved" and not row["hidden"]:
            tg_notify_photo(pid, u["name"], row["credit"] or u["name"], row["caption"] or row["event"])
    elif action == "consent_off":
        c.execute("UPDATE photos SET site_consent=0, consent_at=NULL, site_published=0 WHERE id=?", (pid,))
        site_unlink(pid)
        m = "Done: this photo is no longer on example.org."
    elif action == "delete":
        c.execute("DELETE FROM photos WHERE id=?", (pid,))
        _unlink("web", pid); _unlink("thumb", pid); site_unlink(pid)
        m = "Photo deleted."
    else:
        abort(400)
    c.commit()
    _site_cache.clear()
    return redirect(url_for("account", m=m))


# ---------------------------------------------------------------- media
def _send_jpeg(sub, pid, public=False):
    path = os.path.join(MEDIA_DIR, sub, pid + ".jpg")
    if not os.path.exists(path):
        abort(404)
    resp = send_file(path, mimetype="image/jpeg", conditional=True)
    if public:
        resp.headers["Cache-Control"] = "public, max-age=3600"
        resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    else:
        resp.headers["Cache-Control"] = "private, no-store"
    return resp


@app.get("/media/<size>/<pid>.jpg")
def media(size, pid):
    if size not in MEDIA_KINDS or not HEX32.fullmatch(pid):
        abort(404)
    row = db().execute("SELECT * FROM photos WHERE id=?", (pid,)).fetchone()
    if row is None:
        abort(404)
    u = current_user()
    member_ok = row["status"] == "approved" and not row["hidden"] and is_active(u)
    if not (member_ok or (u and (is_officer(u) or u["id"] == row["user_id"]))):
        abort(404)
    return _send_jpeg(size, pid)


@app.get("/m/<kind>/<pid>.jpg")
@member_required
def member_media(kind, pid):
    """Personal photos, listing photos and avatars: approved members only."""
    if not HEX32.fullmatch(pid):
        abort(404)
    me = current_user()
    c = db()
    if kind in PMEDIA:
        row = c.execute("SELECT user_id AS owner FROM personal_photos WHERE id=?", (pid,)).fetchone()
    elif kind in LMEDIA:
        row = c.execute("SELECT l.user_id AS owner, l.hidden, l.status FROM listing_photos p JOIN listings l ON l.id=p.listing_id WHERE p.id=?",
                        (pid,)).fetchone()
        if row is not None and (row["hidden"] or row["status"] == "deleted") and row["owner"] != me["id"] and not is_officer(me):
            abort(404)
    elif kind == "avatar":
        row = c.execute("SELECT id AS owner FROM users WHERE avatar=?", (pid,)).fetchone()
    else:
        abort(404)
    if row is None:
        abort(404)
    return _send_jpeg(kind, pid)


def _site_feed(limit, offset):
    key = (limit, offset)
    hit = _site_cache.get(key)
    if hit and hit[0] > time.time():
        return hit[1]
    c = db()
    rows = c.execute("SELECT id,caption,event,credit,width,height,created_at,site_published_at FROM photos WHERE "
                     + SITE_PUBLIC_SQL + " ORDER BY site_published_at DESC, created_at DESC LIMIT ? OFFSET ?",
                     (limit, offset)).fetchall()
    total = c.execute("SELECT COUNT(*) FROM photos WHERE " + SITE_PUBLIC_SQL).fetchone()[0]
    photos = []
    for r in rows:
        w, h = r["width"] or 0, r["height"] or 0
        k = min(1.0, SITE_WEB_MAX / max(w, h, 1))
        photos.append({"id": r["id"], "caption": r["caption"], "event": r["event"],
                       "credit": r["credit"] or "a club member",
                       "date": pt_fmt(r["created_at"], "%Y-%m-%d"),
                       "width": round(w * k), "height": round(h * k),
                       "thumb": f"{BASE_URL}/public/img/thumb/{r['id']}.jpg",
                       "url": f"{BASE_URL}/public/img/web/{r['id']}.jpg"})
    payload = {"total": total, "photos": photos, "gallery": SITE_ORIGIN + "/gallery.html"}
    _site_cache[key] = (time.time() + 30, payload)
    return payload


@app.get("/public/photos.json")
@app.get("/api/photos")   # old name, same data
def public_photos():
    """Read-only feed for example.org: only photos with uploader consent AND officer publish."""
    if not site_rate_ok():
        resp = jsonify({"error": "rate limited"})
        resp.status_code = 429
        resp.headers["Retry-After"] = "60"
        return site_cors(resp)
    try:
        limit = max(1, min(int(request.args.get("limit", 60)), 200))
        offset = max(0, min(int(request.args.get("offset", 0)), 100000))
    except ValueError:
        limit, offset = 60, 0
    resp = jsonify(_site_feed(limit, offset))
    resp.headers["Cache-Control"] = "public, max-age=120"
    resp.headers["Access-Control-Allow-Methods"] = "GET"
    resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    resp.add_etag()
    resp.make_conditional(request)
    return site_cors(resp)


@app.get("/public/img/<size>/<pid>.jpg")
def public_img(size, pid):
    if size not in SITE_MEDIA or not HEX32.fullmatch(pid):
        abort(404)
    if not db().execute("SELECT 1 FROM photos WHERE id=? AND " + SITE_PUBLIC_SQL, (pid,)).fetchone():
        abort(404)
    path = os.path.join(MEDIA_DIR, SITE_MEDIA[size], pid + ".jpg")
    if not os.path.exists(path):
        try:
            site_render(pid)
        except (OSError, ValueError):
            abort(404)
    resp = send_file(path, mimetype="image/jpeg", conditional=True, max_age=600)
    resp.headers["Cache-Control"] = "public, max-age=600"
    resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    return resp


# ---------------------------------------------------------------- feed
@app.get("/feed")
@member_required
def feed():
    me = current_user()
    c = db()
    photos = c.execute("SELECT * FROM photos WHERE status='approved' AND hidden=0 ORDER BY created_at DESC LIMIT 12").fetchall()
    rides = c.execute("SELECT r.*, u.name AS org_name, (SELECT COUNT(*) FROM ride_signups s WHERE s.ride_id=r.id) AS n "
                      "FROM rides r LEFT JOIN users u ON u.id=r.organizer_id WHERE r.status='active' AND r.starts_at>? "
                      "ORDER BY r.starts_at LIMIT 5", (now() - 3 * 3600,)).fetchall()
    members = c.execute("SELECT * FROM users WHERE status='approved' AND suspended=0 AND id NOT IN "
                        "(SELECT blocked_id FROM blocks WHERE blocker_id=?) AND id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id=?) "
                        "ORDER BY approved_at DESC LIMIT 8", (me["id"], me["id"])).fetchall()
    listings = c.execute(LISTING_SELECT + " WHERE l.status='active' AND l.hidden=0 AND l.expires_at>? ORDER BY l.updated_at DESC LIMIT 6",
                         (now(),)).fetchall()
    return render_template("feed.html", photos=photos, rides=rides, members=members, listings=listings)


# ---------------------------------------------------------------- directory + connections + blocks
@app.get("/members")
@member_required
def directory():
    me = current_user()
    q = clean(request.args.get("q"), 80)
    sql = ("SELECT * FROM users WHERE status='approved' AND suspended=0 AND id NOT IN "
           "(SELECT blocker_id FROM blocks WHERE blocked_id=?)")
    args = [me["id"]]
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " AND (name LIKE ? ESCAPE '\\' OR city LIKE ? ESCAPE '\\' OR bike LIKE ? ESCAPE '\\')"
        args += [like, like, like]
    rows = db().execute(sql + " ORDER BY name COLLATE NOCASE LIMIT 500", args).fetchall()
    return render_template("directory.html", members=rows, q=q)


@app.get("/connections")
@member_required
def connections():
    me = current_user()
    c = db()
    friends = c.execute("SELECT u.* FROM connections k JOIN users u ON u.id = CASE WHEN k.requester_id=? THEN k.addressee_id ELSE k.requester_id END "
                        "WHERE k.status='accepted' AND (k.requester_id=? OR k.addressee_id=?) AND u.status='approved' AND u.suspended=0 "
                        "ORDER BY u.name COLLATE NOCASE", (me["id"], me["id"], me["id"])).fetchall()
    incoming = c.execute("SELECT u.*, k.created_at AS req_at FROM connections k JOIN users u ON u.id=k.requester_id "
                         "WHERE k.addressee_id=? AND k.status='pending' AND u.status='approved' AND u.suspended=0", (me["id"],)).fetchall()
    outgoing = c.execute("SELECT u.* FROM connections k JOIN users u ON u.id=k.addressee_id WHERE k.requester_id=? AND k.status='pending'",
                         (me["id"],)).fetchall()
    blocked = c.execute("SELECT u.* FROM blocks b JOIN users u ON u.id=b.blocked_id WHERE b.blocker_id=?", (me["id"],)).fetchall()
    return render_template("connections.html", friends=friends, incoming=incoming, outgoing=outgoing, blocked=blocked)


@app.post("/connect/<int:uid>/<action>")
@member_required
def connect_action(uid, action):
    me = current_user()
    c = db()
    if uid == me["id"]:
        abort(400)
    back = request.form.get("next") or url_for("profile", uid=uid)
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    if action == "request":
        other = get_member(uid)
        if blocked_between(me["id"], uid):
            abort(404)
        rel = relation(me["id"], uid)
        if rel == "received":
            c.execute("UPDATE connections SET status='accepted' WHERE requester_id=? AND addressee_id=?", (uid, me["id"]))
        elif rel is None:
            if not rate_ok(f"conn:{me['id']}", 30, 86400):
                abort(429)
            c.execute("INSERT INTO connections(requester_id,addressee_id,created_at) VALUES(?,?,?)", (me["id"], uid, now()))
            c.commit()
            send_mail_async(other["email"], f"{me['name']} wants to connect – Example Club",
                            f"Hi {other['name']},\n\n{me['name']} sent you a connection request on the Example Club "
                            f"members' portal.\n\nSee it here: {BASE_URL}/connections\n",
                            html=email_html(f"{me['name']} sent you a connection request.",
                                            f"{me['name']} wants to connect",
                                            [f"Hi {other['name']},",
                                             f"{me['name']} sent you a connection request on the Example Club "
                                             "members' portal."],
                                            button=("View request", f"{BASE_URL}/connections")))
    elif action == "accept":
        c.execute("UPDATE connections SET status='accepted' WHERE requester_id=? AND addressee_id=? AND status='pending'", (uid, me["id"]))
    elif action in ("decline", "cancel", "remove"):
        c.execute("DELETE FROM connections WHERE (requester_id=? AND addressee_id=?) OR (requester_id=? AND addressee_id=?)",
                  (me["id"], uid, uid, me["id"]))
    elif action == "block":
        if not db().execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
            abort(404)
        c.execute("INSERT OR IGNORE INTO blocks(blocker_id,blocked_id,created_at) VALUES(?,?,?)", (me["id"], uid, now()))
        c.execute("DELETE FROM connections WHERE (requester_id=? AND addressee_id=?) OR (requester_id=? AND addressee_id=?)",
                  (me["id"], uid, uid, me["id"]))
        back = url_for("connections")
    elif action == "unblock":
        c.execute("DELETE FROM blocks WHERE blocker_id=? AND blocked_id=?", (me["id"], uid))
    else:
        abort(404)
    c.commit()
    return redirect(back)


# ---------------------------------------------------------------- chat (1:1)
def conversations_for(uid):
    return db().execute(
        "SELECT u.id, u.name, u.avatar, MAX(m.id) AS last_id, "
        "SUM(CASE WHEN m.recipient_id=? AND m.read_at IS NULL THEN 1 ELSE 0 END) AS unread "
        "FROM messages m JOIN users u ON u.id = CASE WHEN m.sender_id=? THEN m.recipient_id ELSE m.sender_id END "
        "WHERE (m.sender_id=? OR m.recipient_id=?) "
        "AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id=? AND b.blocked_id=u.id) "
        "GROUP BY u.id ORDER BY last_id DESC LIMIT 200", (uid, uid, uid, uid, uid)).fetchall()


@app.get("/messages")
@member_required
def inbox():
    me = current_user()
    convs = conversations_for(me["id"])
    last = {}
    if convs:
        ids = [r["last_id"] for r in convs]
        for m in db().execute(f"SELECT * FROM messages WHERE id IN ({','.join('?' * len(ids))})", ids):
            last[m["id"]] = m
    return render_template("inbox.html", convs=convs, last=last)


def _thread(me_id, uid, after=0):
    return db().execute(
        "SELECT m.*, l.title AS listing_title FROM messages m LEFT JOIN listings l ON l.id=m.listing_id "
        "WHERE ((m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?)) AND m.id>? "
        "ORDER BY m.id DESC LIMIT 300", (me_id, uid, uid, me_id, after)).fetchall()[::-1]


def _can_chat(me, other_id):
    return not blocked_between(me["id"], other_id)


@app.route("/messages/<int:uid>", methods=["GET", "POST"])
@member_required
def thread(uid):
    me = current_user()
    if uid == me["id"]:
        abort(404)
    other = get_member(uid)
    c = db()
    if request.method == "POST":
        if not _can_chat(me, uid):
            abort(403)
        body = clean(request.form.get("body"), 4000)
        listing_id = request.form.get("listing_id", type=int)
        if listing_id and not c.execute("SELECT 1 FROM listings WHERE id=? AND user_id=?", (listing_id, uid)).fetchone():
            listing_id = None
        if body:
            if not rate_ok(f"chat:{me['id']}", 30, 60) or not rate_ok(f"chat-h:{me['id']}", 300, 3600):
                if request.headers.get("X-Requested-With") == "fetch":
                    return jsonify({"error": "Slow down: too many messages."}), 429
                abort(429)
            first = c.execute("SELECT 1 FROM messages WHERE sender_id=? AND recipient_id=? AND created_at>?",
                              (me["id"], uid, now() - 6 * 3600)).fetchone() is None
            c.execute("INSERT INTO messages(sender_id,recipient_id,body,listing_id,created_at) VALUES(?,?,?,?,?)",
                      (me["id"], uid, body, listing_id, now()))
            c.commit()
            if first and rate_ok(f"chatmail:{uid}", 6, 3600):
                send_mail_async(other["email"], f"New message from {me['name']} – Example Club",
                                f"Hi {other['name']},\n\n{me['name']} sent you a message on the Example Club members' portal.\n\n"
                                f"Read and reply here: {BASE_URL}/messages/{me['id']}\n",
                                html=email_html(f"{me['name']} sent you a message.",
                                                f"New message from {me['name']}",
                                                [f"Hi {other['name']},",
                                                 f"{me['name']} sent you a message on the Example Club members' portal."],
                                                button=("Read and reply", f"{BASE_URL}/messages/{me['id']}")))
            if rate_ok(f"tgdm:{me['id']}:{uid}", 1, 600):
                tg_notify_member(uid, "dm", f"💬 New message from <b>{tg_esc(me['name'])}</b> on the members' portal.",
                                 [("Read and reply", f"{BASE_URL}/messages/{me['id']}")])
        if request.headers.get("X-Requested-With") == "fetch":
            return jsonify({"ok": True})
        return redirect(url_for("thread", uid=uid))
    c.execute("UPDATE messages SET read_at=? WHERE sender_id=? AND recipient_id=? AND read_at IS NULL", (now(), uid, me["id"]))
    c.commit()
    listing = None
    lid = request.args.get("listing", type=int)
    if lid:
        listing = c.execute("SELECT * FROM listings WHERE id=? AND user_id=? AND hidden=0 AND status!='deleted'", (lid, uid)).fetchone()
    return render_template("thread.html", other=other, msgs=_thread(me["id"], uid), can_chat=_can_chat(me, uid),
                           i_blocked=c.execute("SELECT 1 FROM blocks WHERE blocker_id=? AND blocked_id=?", (me["id"], uid)).fetchone() is not None,
                           listing=listing, msg=request.args.get("m"))


@app.get("/api/messages/<int:uid>")
@member_required
def api_thread(uid):
    me = current_user()
    get_member(uid)
    after = request.args.get("after", 0, type=int)
    rows = _thread(me["id"], uid, after)
    db().execute("UPDATE messages SET read_at=? WHERE sender_id=? AND recipient_id=? AND read_at IS NULL", (now(), uid, me["id"]))
    db().commit()
    return jsonify({"messages": [{"id": m["id"], "mine": m["sender_id"] == me["id"], "body": m["body"],
                                  "time": pt_fmt(m["created_at"], "%b %-d, %-I:%M %p"),
                                  "listing": m["listing_title"]} for m in rows]})


@app.get("/api/unread")
@member_required
def api_unread():
    return jsonify(counts_for(current_user()))


# ---------------------------------------------------------------- reports
@app.post("/report")
@member_required
def report():
    me = current_user()
    reason = clean(request.form.get("reason"), 1000)
    uid = request.form.get("user_id", type=int)
    mid = request.form.get("message_id", type=int)
    lid = request.form.get("listing_id", type=int)
    c = db()
    snapshot = ""
    if mid:
        m = c.execute("SELECT * FROM messages WHERE id=? AND recipient_id=?", (mid, me["id"])).fetchone()
        if m is None:
            abort(404)  # you can only report messages you received
        uid, snapshot = m["sender_id"], m["body"][:2000]
    elif lid:
        l = c.execute("SELECT * FROM listings WHERE id=? AND status!='deleted'", (lid,)).fetchone()
        if l is None:
            abort(404)
        uid, snapshot = l["user_id"], f"{l['title']}\n{l['description']}"[:2000]
    elif uid:
        if not c.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
            abort(404)
    else:
        abort(400)
    if uid == me["id"]:
        abort(400)
    if not rate_ok(f"report:{me['id']}", 10, 86400):
        abort(429)
    c.execute("INSERT INTO reports(reporter_id,reported_user_id,message_id,listing_id,reason,snapshot,created_at) VALUES(?,?,?,?,?,?,?)",
              (me["id"], uid, mid, lid, reason, snapshot, now()))
    c.commit()
    target = c.execute("SELECT name FROM users WHERE id=?", (uid,)).fetchone()
    send_mail_async(officer_emails(), "New report – Example Club members",
                    f"{me['name']} reported {target['name'] if target else 'a member'}"
                    + (" (a message)" if mid else " (a marketplace listing)" if lid else "") + ".\n\n"
                    + (f"Reason: {reason}\n\n" if reason else "") + f"Review it here: {BASE_URL}/manage#reports\n",
                    html=email_html("A member report needs your attention.",
                                    "New report",
                                    [f"{me['name']} reported {target['name'] if target else 'a member'}"
                                     + (" (a message)" if mid else " (a marketplace listing)" if lid else "") + "."]
                                    + ([f"Reason: {reason}"] if reason else []),
                                    button=("Review report", f"{BASE_URL}/manage#reports")))
    tg_notify_admin(f"🚩 <b>New member report</b>\n{tg_esc(me['name'])} reported {tg_esc(target['name'] if target else 'a member')}"
                    + (" (a message)" if mid else " (a marketplace listing)" if lid else "")
                    + (f"\nReason: {tg_esc(reason[:500])}" if reason else ""), [("Review report", f"{BASE_URL}/manage#reports")])
    back = request.form.get("next") or "/"
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    return redirect(back + ("&" if "?" in back else "?") + "m=reported")



# ---------------------------------------------------------------- club ride catalog (from example.org #rides)
CLUB_RIDES_TTL = 15 * 60
CLUB_RIDES_FAIL_TTL = 2 * 60
CLUB_RIDES_MAX_BYTES = 2_000_000
_club_rides_cache = {"exp": 0, "rides": [], "ok": False, "err": None}
_MONTHS = {"january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
           "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12}
_DATE_RE = re.compile(
    r"(?:(?P<iso>20\d{2}-\d{2}-\d{2})(?:[T ](?P<hm>\d{1,2}:\d{2}))?)"
    r"|(?:(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday),?\s+)?"
    r"(?P<mon>January|February|March|April|May|June|July|August|September|October|November|December)\s+"
    r"(?P<day>\d{1,2}),\s+(?P<year>20\d{2})",
    re.I)
_SLUG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,80}$")


def _plain(html):
    t = _unescape(re.sub(r"<[^>]+>", " ", html or ""))
    return re.sub(r"\s+", " ", t).strip()


def _meeting_point(*texts):
    for src in texts:
        m = re.search(r"(?:closed loop|loop|one way)\s+from\s+([^·.<]+)", src or "", re.I)
        if not m:
            continue
        t = re.split(r"\s+(?:Includes|overnight)\b", m.group(1), 1, flags=re.I)[0]
        t = re.split(r",\s+through\b", t, 1)[0]
        t = t.strip(" ,;·")
        if t:
            return t[:200]
    return ""


def _ride_event_start(text, now_ts):
    """Return a Pacific timestamp if the card names a specific calendar date, else None.
    Seasonal notes without a year (e.g. 'late June to late October') are ignored."""
    if not text:
        return None
    # Prefer <time datetime> if the caller passes it separately; here we scan visible text.
    best = None
    for m in _DATE_RE.finditer(text):
        try:
            if m.group("iso"):
                y, mo, d = map(int, m.group("iso").split("-"))
                hm = m.group("hm") or "09:00"
            else:
                y, mo, d = int(m.group("year")), _MONTHS[m.group("mon").lower()], int(m.group("day"))
                hm = "09:00"
            hh, mm = map(int, hm.split(":"))
            ts = int(datetime(y, mo, d, hh, mm, tzinfo=PT).timestamp())
        except (ValueError, TypeError, OverflowError):
            continue
        if best is None or ts < best:
            best = ts
    return best


def parse_club_rides(html, origin=None, now_ts=None):
    """Extract ride cards from the #rides section of example.org. Safe: text and https links only."""
    origin = (origin or SITE_ORIGIN).rstrip("/")
    now_ts = int(now_ts if now_ts is not None else now())
    sec = re.search(r'<section\b[^>]*\bid=["\']rides["\'][^>]*>(.*?)</section>', html or "", re.I | re.S)
    if not sec:
        return []
    out, seen = [], set()
    for attrs, body in re.findall(r"<article\b([^>]*)>(.*?)</article>", sec.group(1), re.I | re.S):
        if not re.search(r'class=["\'][^"\']*\bclub-ride\b', attrs, re.I):
            continue
        mid = re.search(r'\bid=["\']([^"\']+)', attrs, re.I)
        slug = mid.group(1).strip() if mid else ""
        if not _SLUG_RE.match(slug) or slug in seen:
            continue
        title = _plain((re.search(r"<h3\b[^>]*>(.*?)</h3>", body, re.I | re.S) or [None, ""])[1])
        if not title or len(title) > 200:
            continue
        dist = _plain((re.search(r'<p\b[^>]*class=["\'][^"\']*\bclub-ride-dist\b[^"\']*["\'][^>]*>(.*?)</p>', body, re.I | re.S) or [None, ""])[1])
        loop = _plain((re.search(r'<p\b[^>]*class=["\'][^"\']*\bclub-ride-loop\b[^"\']*["\'][^>]*>(.*?)</p>', body, re.I | re.S) or [None, ""])[1])
        notes_bits = [dist, loop]
        for nm in re.findall(r'<p\b[^>]*class=["\']([^"\']+)["\'][^>]*>(.*?)</p>', body, re.I | re.S):
            if re.search(r"\bclub-ride-note\b", nm[0]) and not re.search(r"\bclub-ride-src\b", nm[0]):
                notes_bits.append(_plain(nm[1]))
        blob = " ".join(x for x in notes_bits if x)
        starts = None
        for tm in re.findall(r'<time\b[^>]*datetime=["\']([^"\']+)["\']', body, re.I):
            starts = _ride_event_start(tm, now_ts) or starts
        if starts is None:
            starts = _ride_event_start(blob, now_ts)
        if starts is not None and starts < now_ts - 12 * 3600:  # hide rides whose date has passed (PT day, with slack)
            continue
        meeting = _meeting_point(dist, loop)
        url = f"{origin}/#{slug}"
        notes = "\n\n".join(x for x in notes_bits if x)
        if url not in notes:
            notes = (notes + ("\n\n" if notes else "") + f"Club ride guide: {url}").strip()
        notes = notes[:2000]
        seen.add(slug)
        out.append({
            "id": slug,
            "title": title[:120],
            "meeting_point": meeting,
            "route": url[:500],
            "notes": notes,
            "url": url,
            "starts_at": pt_input(starts) if starts and starts >= now_ts - 12 * 3600 else "",
            "distance": dist[:240],
        })
    return out


def fetch_club_rides_html():
    """GET the main site homepage. Overridable in tests."""
    req = urllib.request.Request(
        SITE_ORIGIN.rstrip("/") + "/",
        headers={"User-Agent": "ExampleClub-members-portal/1.0", "Accept": "text/html"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        if getattr(resp, "status", 200) not in (200, 203):
            raise ValueError(f"HTTP {resp.status}")
        raw = resp.read(CLUB_RIDES_MAX_BYTES + 1)
        if len(raw) > CLUB_RIDES_MAX_BYTES:
            raise ValueError("response too large")
        return raw.decode("utf-8", "replace")


def club_rides_catalog(force=False):
    """Cached list of upcoming/undated club rides from the main site (15 minutes)."""
    t = time.time()
    if not force and _club_rides_cache["exp"] > t:
        return list(_club_rides_cache["rides"])
    try:
        rides = parse_club_rides(fetch_club_rides_html())
        _club_rides_cache.update(exp=t + CLUB_RIDES_TTL, rides=rides, ok=True, err=None)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, OSError) as e:
        log.warning("club ride catalog fetch failed: %s", e)
        # keep previous good data a little longer; otherwise an empty list (dropdown still has Other)
        if _club_rides_cache["ok"] and _club_rides_cache["rides"] and not force:
            _club_rides_cache["exp"] = t + CLUB_RIDES_FAIL_TTL
            return list(_club_rides_cache["rides"])
        _club_rides_cache.update(exp=t + CLUB_RIDES_FAIL_TTL, rides=[], ok=False, err=str(e)[:200])
        rides = []
    return list(rides)


def catalog_prefill(catalog, catalog_id):
    row = next((r for r in catalog if r["id"] == catalog_id), None)
    if not row:
        return "", None
    return row["id"], {
        "title": row["title"],
        "meeting_point": row["meeting_point"],
        "route": row["route"],
        "notes": row["notes"],
        "starts_at": row.get("starts_at") or "",
    }


# ---------------------------------------------------------------- rides
def _ride_or_404(rid):
    r = db().execute("SELECT r.*, u.name AS org_name FROM rides r LEFT JOIN users u ON u.id=r.organizer_id WHERE r.id=?", (rid,)).fetchone()
    if r is None:
        abort(404)
    return r


def _ride_form():
    f = request.form
    title = clean(f.get("title"), 120)
    meeting = clean(f.get("meeting_point"), 200)
    route = clean(f.get("route"), 500)
    notes = clean(f.get("notes"), 2000)
    pace = f.get("pace") if f.get("pace") in PACES else ""
    level = f.get("level") if f.get("level") in LEVELS else ""
    try:
        starts = parse_pt(f.get("starts_at", ""))
    except ValueError:
        return None, "Please choose a valid date and time."
    try:
        maxr = int(f.get("max_riders", "10"))
    except ValueError:
        maxr = 0
    if not title or not meeting:
        return None, "Title and meeting point are required."
    if not 1 <= maxr <= 200:
        return None, "Max riders must be between 1 and 200."
    if route and not re.match(r"^https?://", route) and len(route) > 300:
        return None, "Route is too long."
    return dict(title=title, starts_at=starts, meeting_point=meeting, route=route, pace=pace, level=level,
                max_riders=maxr, notes=notes), None


@app.get("/rides")
@member_required
def rides():
    c = db()
    q = ("SELECT r.*, u.name AS org_name, (SELECT COUNT(*) FROM ride_signups s WHERE s.ride_id=r.id) AS n "
         "FROM rides r LEFT JOIN users u ON u.id=r.organizer_id ")
    upcoming = c.execute(q + "WHERE r.starts_at>=? ORDER BY r.starts_at LIMIT 200", (now() - 3 * 3600,)).fetchall()
    past = c.execute(q + "WHERE r.starts_at<? ORDER BY r.starts_at DESC LIMIT 50", (now() - 3 * 3600,)).fetchall()
    return render_template("rides.html", upcoming=upcoming, past=past)


@app.route("/rides/new", methods=["GET", "POST"])
@member_required
def ride_new():
    me = current_user()
    catalog = club_rides_catalog()
    catalog_id, prefill = catalog_prefill(catalog, request.args.get("catalog") or request.form.get("catalog") or "")
    if request.method == "GET":
        return render_template("ride_form.html", r=None, catalog=catalog, catalog_id=catalog_id, form=prefill)
    data, err = _ride_form()
    if err:
        return render_template("ride_form.html", r=None, error=err, form=request.form, catalog=catalog, catalog_id=catalog_id), 400
    if data["starts_at"] < now():
        return render_template("ride_form.html", r=None, error="The ride must start in the future.", form=request.form, catalog=catalog, catalog_id=catalog_id), 400
    if not rate_ok(f"ride:{me['id']}", 5, 86400):
        return render_template("ride_form.html", r=None, error="You can propose up to 5 rides per day.", form=request.form, catalog=catalog, catalog_id=catalog_id), 429
    c = db()
    cur = c.execute("INSERT INTO rides(organizer_id,title,starts_at,meeting_point,route,pace,level,max_riders,notes,created_at,updated_at,share_token) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (me["id"], data["title"], data["starts_at"], data["meeting_point"], data["route"], data["pace"], data["level"],
                     data["max_riders"], data["notes"], now(), now(), secrets.token_urlsafe(12)))
    rid = cur.lastrowid
    c.execute("INSERT INTO ride_signups(ride_id,user_id,created_at) VALUES(?,?,?)", (rid, me["id"], now()))
    c.commit()
    on_ride_created(rid)
    return redirect(url_for("ride_view", rid=rid, m="created"))


@app.get("/rides/<int:rid>")
@member_required
def ride_view(rid):
    me = current_user()
    r = _ensure_share_token(_ride_or_404(rid))
    riders = db().execute("SELECT u.id,u.name,u.avatar FROM ride_signups s JOIN users u ON u.id=s.user_id WHERE s.ride_id=? ORDER BY s.created_at",
                          (rid,)).fetchall()
    joined = any(x["id"] == me["id"] for x in riders)
    can_edit = r["organizer_id"] == me["id"] or is_officer(me)
    return render_template("ride.html", r=r, riders=riders, joined=joined, can_edit=can_edit, msg=request.args.get("m"),
                           share=share_info(r) if r["share_enabled"] else None, poll=ride_poll_counts(db(), rid))


@app.route("/rides/<int:rid>/edit", methods=["GET", "POST"])
@member_required
def ride_edit(rid):
    me = current_user()
    r = _ride_or_404(rid)
    if not (r["organizer_id"] == me["id"] or is_officer(me)):
        abort(403)
    if request.method == "GET":
        return render_template("ride_form.html", r=r, catalog=[], catalog_id="")
    data, err = _ride_form()
    if err:
        return render_template("ride_form.html", r=r, error=err, form=request.form, catalog=[], catalog_id=""), 400
    n = db().execute("SELECT COUNT(*) FROM ride_signups WHERE ride_id=?", (rid,)).fetchone()[0]
    if data["max_riders"] < n:
        return render_template("ride_form.html", r=r, error=f"{n} riders already signed up: max riders can't be lower.", form=request.form, catalog=[], catalog_id=""), 400
    db().execute("UPDATE rides SET title=?,starts_at=?,meeting_point=?,route=?,pace=?,level=?,max_riders=?,notes=?,updated_at=? WHERE id=?",
                 (data["title"], data["starts_at"], data["meeting_point"], data["route"], data["pace"], data["level"],
                  data["max_riders"], data["notes"], now(), rid))
    db().commit()
    return redirect(url_for("ride_view", rid=rid, m="saved"))


@app.post("/rides/<int:rid>/<action>")
@member_required
def ride_action(rid, action):
    me = current_user()
    r = _ride_or_404(rid)
    c = db()
    if action == "join":
        if r["status"] != "active" or r["starts_at"] < now():
            return redirect(url_for("ride_view", rid=rid, m="closed"))
        if r["organizer_id"] and blocked_between(me["id"], r["organizer_id"]):
            abort(403)
        try:
            c.execute("BEGIN IMMEDIATE")
            n = c.execute("SELECT COUNT(*) FROM ride_signups WHERE ride_id=?", (rid,)).fetchone()[0]
            if n >= r["max_riders"]:
                c.execute("ROLLBACK")
                return redirect(url_for("ride_view", rid=rid, m="full"))
            cur = c.execute("INSERT OR IGNORE INTO ride_signups(ride_id,user_id,created_at) VALUES(?,?,?)", (rid, me["id"], now()))
            new_signup = cur.rowcount == 1
            c.execute("COMMIT")
        except sqlite3.Error:
            c.execute("ROLLBACK")
            raise
        if new_signup:
            threading.Thread(target=on_ride_signup, args=(rid, me["id"]), daemon=True).start()
        return redirect(url_for("ride_view", rid=rid, m="joined"))
    if action == "leave":
        c.execute("DELETE FROM ride_signups WHERE ride_id=? AND user_id=?", (rid, me["id"]))
        c.commit()
        return redirect(url_for("ride_view", rid=rid, m="left"))
    if not (r["organizer_id"] == me["id"] or is_officer(me)):
        abort(403)
    if action in ("share_on", "share_off", "share_new"):
        if action == "share_new":
            c.execute("UPDATE rides SET share_token=?, share_enabled=1 WHERE id=?", (secrets.token_urlsafe(12), rid))
        else:
            c.execute("UPDATE rides SET share_enabled=? WHERE id=?", (1 if action == "share_on" else 0, rid))
        c.commit()
        return redirect(url_for("ride_view", rid=rid, m={"share_on": "share_on", "share_off": "share_off", "share_new": "share_new"}[action]))
    if action in ("cancel", "reopen"):
        c.execute("UPDATE rides SET status=?, updated_at=? WHERE id=?", ("cancelled" if action == "cancel" else "active", now(), rid))
        c.commit()
        if action == "cancel":
            emails = [x["email"] for x in c.execute("SELECT u.email FROM ride_signups s JOIN users u ON u.id=s.user_id "
                                                     "WHERE s.ride_id=? AND u.id!=?", (rid, me["id"]))]
            if emails:
                send_mail_async(emails, f"Ride cancelled: {r['title']} – Example Club",
                                f"The ride \"{r['title']}\" on {pt_fmt(r['starts_at'])} has been cancelled.\n\n{BASE_URL}/rides/{rid}\n",
                                html=email_html("A ride you signed up for was cancelled.",
                                                "Ride cancelled",
                                                [f"The ride \"{r['title']}\" on {pt_fmt(r['starts_at'])} has been cancelled."],
                                                button=("View ride", f"{BASE_URL}/rides/{rid}")))
        return redirect(url_for("ride_view", rid=rid))
    if action == "delete":
        c.execute("DELETE FROM rides WHERE id=?", (rid,))
        c.commit()
        return redirect(url_for("rides"))
    abort(404)


# ---------------------------------------------------------------- marketplace
LISTING_SELECT = ("SELECT l.*, u.name AS seller_name, "
                  "(SELECT p.id FROM listing_photos p WHERE p.listing_id=l.id ORDER BY p.pos, p.created_at LIMIT 1) AS cover "
                  "FROM listings l JOIN users u ON u.id=l.user_id")


def _listing_or_404(lid, for_edit=False):
    me = current_user()
    l = db().execute(LISTING_SELECT + " WHERE l.id=? AND l.status!='deleted'", (lid,)).fetchone()
    if l is None:
        abort(404)
    owner = l["user_id"] == me["id"]
    if for_edit and not (owner or is_officer(me)):
        abort(403)
    if (l["hidden"] or l["expires_at"] <= now()) and not (owner or is_officer(me)):
        abort(404)
    seller = db().execute("SELECT status, suspended FROM users WHERE id=?", (l["user_id"],)).fetchone()
    if not owner and not is_officer(me) and (seller["status"] != "approved" or seller["suspended"] or blocked_between(me["id"], l["user_id"])):
        abort(404)
    return l


def _parse_price(s):
    s = (s or "").replace("$", "").replace(",", "").strip()
    if not s:
        return None
    v = float(s)
    if v < 0 or v > 10_000_000:
        raise ValueError
    return int(round(v * 100))


def _listing_form():
    f = request.form
    title = clean(f.get("title"), 120)
    cat = f.get("category")
    cond = f.get("condition") if f.get("condition") in CONDITIONS else ""
    negotiable = 1 if f.get("negotiable") else 0
    try:
        price = _parse_price(f.get("price"))
    except ValueError:
        return None, "Please enter a valid price in USD."
    if not title or cat not in CAT_LABEL:
        return None, "Title and category are required."
    if price is None and not negotiable:
        return None, "Enter a price or tick “negotiable”."
    return dict(title=title, category=cat, price_cents=price, negotiable=negotiable, condition=cond,
                location=clean(f.get("location"), 80), description=clean(f.get("description"), 4000)), None


def _add_listing_photos(lid, uid, files):
    have = db().execute("SELECT COUNT(*) FROM listing_photos WHERE listing_id=?", (lid,)).fetchone()[0]
    if have + len(files) > MAX_LISTING_PHOTOS:
        return f"At most {MAX_LISTING_PHOTOS} photos per listing."
    if files and not upload_quota(uid, len(files)):
        return "Upload limit reached. Please try again later."
    saved, errors = save_uploads(files, "lweb", "lthumb", uid)
    for i, (pid, w, h) in enumerate(saved):
        db().execute("INSERT INTO listing_photos(id,listing_id,pos,width,height,created_at) VALUES(?,?,?,?,?,?)",
                     (pid, lid, have + i, w, h, now()))
    db().commit()
    return "; ".join(errors) if errors else None


@app.get("/market")
@member_required
def market():
    me = current_user()
    cat = request.args.get("category", "")
    q = clean(request.args.get("q"), 80)
    sql = (LISTING_SELECT + " WHERE l.status IN ('active','sold') AND l.hidden=0 AND l.expires_at>? AND u.status='approved' AND u.suspended=0 "
           "AND l.user_id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=?) "
           "AND l.user_id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id=?)")
    args = [now(), me["id"], me["id"]]
    if cat in CAT_LABEL:
        sql += " AND l.category=?"
        args.append(cat)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " AND (l.title LIKE ? ESCAPE '\\' OR l.description LIKE ? ESCAPE '\\')"
        args += [like, like]
    for key, op in (("min", ">="), ("max", "<=")):
        try:
            v = _parse_price(request.args.get(key))
        except ValueError:
            v = None
        if v is not None:
            sql += f" AND l.price_cents IS NOT NULL AND l.price_cents {op} ?"
            args.append(v)
    if request.args.get("show") != "sold":
        sql += " AND l.status='active'"
    order = {"price_asc": "l.price_cents IS NULL, l.price_cents ASC", "price_desc": "l.price_cents DESC"}.get(request.args.get("sort"), "l.updated_at DESC")
    rows = db().execute(sql + f" ORDER BY {order} LIMIT 300", args).fetchall()
    mine = db().execute(LISTING_SELECT + " WHERE l.user_id=? AND l.status!='deleted' ORDER BY l.updated_at DESC", (me["id"],)).fetchall()
    return render_template("market.html", listings=rows, mine=mine, cat=cat, q=q, args=request.args)


@app.route("/market/new", methods=["GET", "POST"])
@member_required
def listing_new():
    me = current_user()
    if request.method == "GET":
        return render_template("listing_form.html", l=None, photos=[])
    data, err = _listing_form()
    files = get_files("photos")
    if not err and len(files) > MAX_LISTING_PHOTOS:
        err = f"At most {MAX_LISTING_PHOTOS} photos per listing."
    if err:
        return render_template("listing_form.html", l=None, photos=[], error=err, form=request.form), 400
    if not rate_ok(f"listing:{me['id']}", 10, 86400):
        return render_template("listing_form.html", l=None, photos=[], error="You can post up to 10 listings per day.", form=request.form), 429
    t = now()
    cur = db().execute("INSERT INTO listings(user_id,title,category,price_cents,negotiable,condition,location,description,created_at,updated_at,expires_at) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (me["id"], data["title"], data["category"], data["price_cents"], data["negotiable"], data["condition"],
                        data["location"], data["description"], t, t, t + LISTING_TTL))
    db().commit()
    lid = cur.lastrowid
    perr = _add_listing_photos(lid, me["id"], files)
    return redirect(url_for("listing_view", lid=lid, m="photoerr" if perr else "created"))


@app.get("/market/<int:lid>")
@member_required
def listing_view(lid):
    me = current_user()
    l = _listing_or_404(lid)
    photos = db().execute("SELECT * FROM listing_photos WHERE listing_id=? ORDER BY pos, created_at", (lid,)).fetchall()
    return render_template("listing.html", l=l, photos=photos, owner=l["user_id"] == me["id"],
                           expired=l["expires_at"] <= now(), msg=request.args.get("m"))


@app.route("/market/<int:lid>/edit", methods=["GET", "POST"])
@member_required
def listing_edit(lid):
    me = current_user()
    l = _listing_or_404(lid, for_edit=True)
    photos = db().execute("SELECT * FROM listing_photos WHERE listing_id=? ORDER BY pos, created_at", (lid,)).fetchall()
    if request.method == "GET":
        return render_template("listing_form.html", l=l, photos=photos)
    data, err = _listing_form()
    if err:
        return render_template("listing_form.html", l=l, photos=photos, error=err, form=request.form), 400
    db().execute("UPDATE listings SET title=?,category=?,price_cents=?,negotiable=?,condition=?,location=?,description=?,updated_at=? WHERE id=?",
                 (data["title"], data["category"], data["price_cents"], data["negotiable"], data["condition"],
                  data["location"], data["description"], now(), lid))
    db().commit()
    files = get_files("photos")
    perr = _add_listing_photos(lid, l["user_id"], files) if files else None
    if perr:
        photos = db().execute("SELECT * FROM listing_photos WHERE listing_id=? ORDER BY pos, created_at", (lid,)).fetchall()
        return render_template("listing_form.html", l=_listing_or_404(lid, True), photos=photos, error=perr), 400
    return redirect(url_for("listing_view", lid=lid, m="saved"))


@app.post("/market/<int:lid>/photo/<pid>/delete")
@member_required
def listing_photo_delete(lid, pid):
    _listing_or_404(lid, for_edit=True)
    if not HEX32.fullmatch(pid):
        abort(404)
    cur = db().execute("DELETE FROM listing_photos WHERE id=? AND listing_id=?", (pid, lid))
    db().commit()
    if cur.rowcount:
        _unlink("lweb", pid)
        _unlink("lthumb", pid)
    return redirect(url_for("listing_edit", lid=lid))


def _delete_listing_files(lid):
    for p in db().execute("SELECT id FROM listing_photos WHERE listing_id=?", (lid,)).fetchall():
        _unlink("lweb", p["id"])
        _unlink("lthumb", p["id"])
    db().execute("DELETE FROM listing_photos WHERE listing_id=?", (lid,))


@app.post("/market/<int:lid>/<action>")
@member_required
def listing_action(lid, action):
    l = _listing_or_404(lid, for_edit=True)
    c = db()
    if action == "sold":
        c.execute("UPDATE listings SET status='sold', updated_at=? WHERE id=?", (now(), lid))
    elif action == "relist":
        c.execute("UPDATE listings SET status='active', updated_at=?, expires_at=? WHERE id=?", (now(), now() + LISTING_TTL, lid))
    elif action == "renew":
        c.execute("UPDATE listings SET updated_at=?, expires_at=? WHERE id=?", (now(), now() + LISTING_TTL, lid))
    elif action == "delete":
        _delete_listing_files(lid)
        c.execute("UPDATE listings SET status='deleted', title='(deleted)', description='', updated_at=? WHERE id=?", (now(), lid))
        c.commit()
        return redirect(url_for("market", m="deleted"))
    else:
        abort(404)
    c.commit()
    return redirect(url_for("listing_view", lid=lid, m=action))


# ---------------------------------------------------------------- officer panel
@app.get("/manage")
@officer_required
def admin():
    conn = db()
    return render_template(
        "admin.html",
        pending_users=conn.execute("SELECT * FROM users WHERE status='pending' AND email_verified=1 ORDER BY created_at").fetchall(),
        unverified=conn.execute("SELECT COUNT(*) FROM users WHERE status='pending' AND email_verified=0").fetchone()[0],
        awaiting_site=conn.execute("SELECT p.*, u.name AS uname, u.email AS uemail FROM photos p LEFT JOIN users u ON u.id=p.user_id "
                                   "WHERE p.status='approved' AND p.hidden=0 AND p.site_consent=1 AND p.site_published=0 ORDER BY p.created_at").fetchall(),
        published=conn.execute("SELECT p.*, u.name AS uname FROM photos p LEFT JOIN users u ON u.id=p.user_id WHERE p.status='approved' ORDER BY p.created_at DESC LIMIT 300").fetchall(),
        members=conn.execute("SELECT * FROM users WHERE status='approved' ORDER BY role DESC, name COLLATE NOCASE").fetchall(),
        reports=conn.execute("SELECT r.*, a.name AS reporter, b.name AS reported, b.suspended AS reported_suspended, l.title AS listing_title, l.hidden AS listing_hidden "
                             "FROM reports r LEFT JOIN users a ON a.id=r.reporter_id LEFT JOIN users b ON b.id=r.reported_user_id "
                             "LEFT JOIN listings l ON l.id=r.listing_id ORDER BY r.status='open' DESC, r.created_at DESC LIMIT 200").fetchall(),
        rides=conn.execute("SELECT r.*, u.name AS org_name, (SELECT COUNT(*) FROM ride_signups s WHERE s.ride_id=r.id) AS n FROM rides r "
                           "LEFT JOIN users u ON u.id=r.organizer_id WHERE r.starts_at>? ORDER BY r.starts_at LIMIT 100", (now() - 86400,)).fetchall(),
        listings=conn.execute(LISTING_SELECT + " WHERE l.status!='deleted' ORDER BY l.hidden DESC, l.updated_at DESC LIMIT 200").fetchall(),
        digest=conn.execute("SELECT * FROM digest_runs ORDER BY day DESC LIMIT 1").fetchone(),
        digest_optouts=conn.execute("SELECT COUNT(*) FROM users WHERE status='approved' AND digest_optout=1").fetchone()[0],
        tg=tg_status(conn), msg=request.args.get("m"))


def _delete_user_media(conn, uid):
    for p in conn.execute("SELECT id FROM photos WHERE user_id=?", (uid,)).fetchall():
        _unlink("web", p["id"]); _unlink("thumb", p["id"]); site_unlink(p["id"])
    for p in conn.execute("SELECT id FROM personal_photos WHERE user_id=?", (uid,)).fetchall():
        _unlink("pweb", p["id"]); _unlink("pthumb", p["id"])
    for p in conn.execute("SELECT p.id FROM listing_photos p JOIN listings l ON l.id=p.listing_id WHERE l.user_id=?", (uid,)).fetchall():
        _unlink("lweb", p["id"]); _unlink("lthumb", p["id"])
    row = conn.execute("SELECT avatar FROM users WHERE id=?", (uid,)).fetchone()
    if row:
        _unlink("avatar", row["avatar"])
    conn.execute("DELETE FROM photos WHERE user_id=?", (uid,))


def user_admin_action(conn, me, uid, action):
    """Shared by the officer panel and the Telegram Approve/Reject buttons. -> (ok, message). Commits on success."""
    user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if user is None:
        return False, "Member not found."
    protected = user["email"] == INITIAL_OFFICER or uid == me["id"]
    if action == "approve" and user["status"] != "approved":
        conn.execute("UPDATE users SET status='approved', approved_at=?, approved_by=? WHERE id=?", (now(), me["id"], uid))
        conn.commit()
        send_mail_async(user["email"], "Your Example Club member account is approved",
                        f"Hi {user['name']},\n\nA club officer approved your account. Welcome to the members' portal: "
                        f"profile, photos, chat, rides and marketplace.\n\n{BASE_URL}/\n\n"
                        "Sign in with your email address; we will send you a sign-in link.\n",
                        html=email_html("A club officer approved your account.",
                                        "Your account is approved",
                                        [f"Hi {user['name']},",
                                         "A club officer approved your account. Welcome to the members' portal: "
                                         "profile, photos, chat, rides and marketplace.",
                                         "Sign in with your email address and we will send you a sign-in link."],
                                        button=("Open the members' portal", f"{BASE_URL}/")))
        tg_notify_member(uid, "approval", "✅ <b>Your Example Club member account is approved.</b>\n"
                         "Welcome to the members' portal: profile, photos, chat, rides and marketplace.",
                         [("Open the members' portal", f"{BASE_URL}/")])
        return True, "Approved."
    elif action == "reject" and user["role"] != "officer":
        conn.execute("UPDATE users SET status='rejected' WHERE id=?", (uid,))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    elif action == "suspend" and not protected:
        conn.execute("UPDATE users SET suspended=1 WHERE id=?", (uid,))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    elif action == "unsuspend":
        conn.execute("UPDATE users SET suspended=0 WHERE id=?", (uid,))
    elif action == "promote" and user["status"] == "approved" and not user["suspended"]:
        conn.execute("UPDATE users SET role='officer' WHERE id=?", (uid,))
    elif action == "demote" and user["role"] == "officer":
        if user["email"] == INITIAL_OFFICER:
            return False, "The club account stays an officer."
        conn.execute("UPDATE users SET role='member' WHERE id=?", (uid,))
    elif action == "delete" and user["role"] != "officer":
        _delete_user_media(conn, uid)
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
    else:
        return False, "Action not allowed."
    conn.commit()
    return True, {"reject": "Rejected."}.get(action, "Saved.")


@app.post("/manage/user/<int:uid>/<action>")
@officer_required
def admin_user(uid, action):
    conn = db()
    if conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone() is None:
        abort(404)
    ok_, m = user_admin_action(conn, current_user(), uid, action)
    return redirect(url_for("admin", m="Saved." if ok_ else m))


@app.post("/manage/officer")
@officer_required
def admin_add_officer():
    email = _norm_email(request.form.get("email"))
    name = clean(request.form.get("name"), 80) or email.split("@")[0]
    if not EMAIL_RE.match(email):
        return redirect(url_for("admin", m="Invalid email."))
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO users(email,name,status,role,created_at,approved_at,approved_by) VALUES(?,?,?,?,?,?,?)",
                     (email, name, "approved", "officer", now(), now(), current_user()["id"]))
    else:
        conn.execute("UPDATE users SET status='approved', role='officer', suspended=0 WHERE id=?", (row["id"],))
    conn.commit()
    return redirect(url_for("admin", m=f"{email} is now an officer. They sign in with their email."))


def photo_admin_action(conn, me, pid, action):
    """Shared by the officer panel and the Telegram Publish/Keep buttons. -> (ok, message); None row -> (None, ...)."""
    row = conn.execute("SELECT * FROM photos WHERE id=?", (pid,)).fetchone()
    if row is None:
        return None, "Photo not found."
    m = "Saved."
    if action in ("approve", "approve_publish"):
        conn.execute("UPDATE photos SET status='approved', hidden=0, reviewed_at=?, reviewed_by=? WHERE id=?", (now(), me["id"], pid))
    if action == "approve":
        pass
    elif action in ("publish", "approve_publish"):
        if not row["site_consent"]:
            return False, "The member did not allow this photo on example.org."
        if row["status"] != "approved":
            conn.execute("UPDATE photos SET status='approved', hidden=0, reviewed_at=?, reviewed_by=? WHERE id=?", (now(), me["id"], pid))
        try:
            site_render(pid)
        except (OSError, ValueError) as e:
            log.warning("site render failed for %s: %s", pid, e)
            return False, "Could not prepare the web copy of this photo."
        already = bool(row["site_published"])
        conn.execute("UPDATE photos SET site_published=1, site_published_at=?, site_published_by=? WHERE id=?", (now(), me["id"], pid))
        m = "Published on example.org."
        if not already:
            conn.commit()
            outgoing_event("photo.published", {"photo_id": pid, "caption": row["caption"], "event": row["event"], "credit": row["credit"],
                                                "image_url": f"{BASE_URL}/public/img/web/{pid}.jpg",
                                                "thumb_url": f"{BASE_URL}/public/img/thumb/{pid}.jpg"})
    elif action == "unpublish":
        conn.execute("UPDATE photos SET site_published=0 WHERE id=?", (pid,))
        site_unlink(pid)
        m = "Removed from example.org."
    elif action in ("reject", "delete"):
        _unlink("web", pid); _unlink("thumb", pid); site_unlink(pid)
        conn.execute("DELETE FROM photos WHERE id=?", (pid,))
    elif action == "hide":
        conn.execute("UPDATE photos SET hidden=1 WHERE id=?", (pid,))
    elif action == "show":
        conn.execute("UPDATE photos SET hidden=0 WHERE id=?", (pid,))
    else:
        return False, "bad action"
    conn.commit()
    _site_cache.clear()
    return True, m


@app.post("/manage/photo/<pid>/<action>")
@officer_required
def admin_photo(pid, action):
    if not HEX32.fullmatch(pid):
        abort(404)
    ok_, m = photo_admin_action(db(), current_user(), pid, action)
    if ok_ is None:
        abort(404)
    if ok_ is False and m == "bad action":
        abort(400)
    if ok_ is False:
        return redirect(url_for("admin", m=m) + f"#p-{pid}")
    return redirect(url_for("admin", m=m) + (f"#p-{pid}" if action not in ("reject", "delete") else ""))


@app.post("/manage/report/<int:rid>/<action>")
@officer_required
def admin_report(rid, action):
    if action not in ("resolve", "reopen"):
        abort(400)
    db().execute("UPDATE reports SET status=?, resolved_at=?, resolved_by=? WHERE id=?",
                 ("resolved" if action == "resolve" else "open", now(), current_user()["id"], rid))
    db().commit()
    return redirect(url_for("admin", m="Saved.") + "#reports")


@app.post("/manage/listing/<int:lid>/<action>")
@officer_required
def admin_listing(lid, action):
    c = db()
    if not c.execute("SELECT 1 FROM listings WHERE id=?", (lid,)).fetchone():
        abort(404)
    if action in ("hide", "show"):
        c.execute("UPDATE listings SET hidden=? WHERE id=?", (1 if action == "hide" else 0, lid))
    elif action == "delete":
        _delete_listing_files(lid)
        c.execute("UPDATE listings SET status='deleted', title='(deleted)', description='', updated_at=? WHERE id=?", (now(), lid))
    else:
        abort(400)
    c.commit()
    return redirect(url_for("admin", m="Saved.") + "#listings")


# ---------------------------------------------------------------- daily digest (new photos / proposed rides)
DIGEST_HOUR = int(os.environ.get("DIGEST_HOUR", "18") or 18)                 # 18:00 America/Los_Angeles
DIGEST_DELAY = float(os.environ.get("DIGEST_DELAY", "2.0") or 0)             # seconds between messages (SMTP throttle)
DIGEST_HOURLY_CAP = int(os.environ.get("DIGEST_HOURLY_CAP", "90") or 90)     # stay under typical shared-SMTP hourly limits
DIGEST_STALE = 300                                                            # a 'running' run with no heartbeat for 5 min can be resumed


def _conn():
    """Standalone connection (scheduler thread / no Flask context)."""
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def _kv_get(conn, key, default=None):
    row = conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def unsub_token(conn, uid):
    key = _kv_get(conn, "secret_key") or ""
    sig = hmac.new(key.encode(), f"digest-unsub:{int(uid)}".encode(), hashlib.sha256).hexdigest()[:32]
    return f"{int(uid)}.{sig}"


def unsub_uid(conn, token):
    try:
        uid_s, sig = (token or "").split(".", 1)
        uid = int(uid_s)
    except ValueError:
        return None
    return uid if hmac.compare_digest(unsub_token(conn, uid), f"{uid}.{sig}") else None


def digest_collect(conn, w_from, w_to):
    """New rides (still open, in the future) and new club photos (visible to members) created in (w_from, w_to]."""
    rides = conn.execute("SELECT id,organizer_id,title,starts_at,meeting_point FROM rides WHERE status='active' AND created_at>? AND created_at<=? "
                         "AND starts_at>? ORDER BY starts_at", (w_from, w_to, w_to)).fetchall()
    photos = conn.execute("SELECT id,user_id FROM photos WHERE status='approved' AND hidden=0 AND created_at>? AND created_at<=? "
                          "ORDER BY created_at", (w_from, w_to)).fetchall()
    return rides, photos


def digest_for_user(conn, uid, rides, photos):
    """Drop what the member did themselves or what comes from someone they blocked / who blocked them."""
    bad = {uid}
    for b in conn.execute("SELECT blocker_id,blocked_id FROM blocks WHERE blocker_id=? OR blocked_id=?", (uid, uid)):
        bad.add(b[0]); bad.add(b[1])
    return ([r for r in rides if r["organizer_id"] not in bad], [p for p in photos if p["user_id"] not in bad])


def _plural(n, one, many):
    return f"{n} {one if n == 1 else many}"


def digest_render(conn, uid, rides, photos, preview=False):
    """-> (subject, text, html, headers) for one member."""
    e = _esc
    bits = []
    if rides:
        bits.append(_plural(len(rides), "new ride", "new rides"))
    if photos:
        bits.append(_plural(len(photos), "new photo", "new photos"))
    subject = ("[Preview] " if preview else "") + "Example Club: " + " and ".join(bits)
    unsub = f"{BASE_URL}/digest/unsubscribe/{unsub_token(conn, uid)}"
    settings = f"{BASE_URL}/profile/edit"
    font = "font-family:Arial,Helvetica,sans-serif;"
    btn = (lambda label, url: '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:6px 0 0 0;"><tr>'
           f'<td align="center" bgcolor="{RED}" style="background:{RED};border-radius:4px;"><a href="{e(url, quote=True)}" target="_blank" '
           f'style="display:inline-block;padding:10px 20px;{font}font-size:14px;font-weight:bold;color:#ffffff;text-decoration:none;border-radius:4px;">{e(label)}</a></td></tr></table>')
    sect = lambda t: (f'<h2 style="margin:24px 0 10px 0;{font}font-size:15px;letter-spacing:1px;text-transform:uppercase;color:{RED};'
                      f'border-bottom:2px solid #111111;padding-bottom:6px;">{e(t)}</h2>')
    html, text = [], ["What's new in the club since the last update.", ""]
    if rides:
        html.append(sect("New rides"))
        text.append("NEW RIDES")
        for r in rides:
            url = f"{BASE_URL}/rides/{r['id']}"
            html.append(f'<div style="margin:0 0 16px 0;padding:12px 14px;background:#f7f7f7;border-left:4px solid {RED};">'
                        f'<div style="{font}font-size:17px;font-weight:bold;color:#111111;">{e(r["title"])}</div>'
                        f'<div style="{font}font-size:14px;line-height:21px;color:#333333;margin-top:4px;">{e(pt_fmt(r["starts_at"]))}<br>'
                        f'Meeting point: {e(r["meeting_point"])}</div>{btn("View ride", url)}</div>')
            text += [f"* {r['title']}", f"  {pt_fmt(r['starts_at'])}", f"  Meeting point: {r['meeting_point']}", f"  {url}", ""]
    if photos:
        html.append(sect("New club photos"))
        n = len(photos)
        html.append(f'<p style="margin:0 0 6px 0;{font}font-size:16px;line-height:24px;color:#222222;">'
                    f'{e(_plural(n, "new photo was", "new photos were"))} added to the club gallery. '
                    f'Photos are for signed-in members only, so open the portal to see them.</p>{btn("See the new photos", BASE_URL + "/feed")}')
        text += ["NEW CLUB PHOTOS", f"{_plural(n, 'new photo was', 'new photos were')} added. Sign in to see them: {BASE_URL}/feed", ""]
    text += ["--", f"You get this e-mail at most once a day, only when there is something new.",
             f"Unsubscribe with one click: {unsub}", f"Notification settings: {settings}"]
    page = email_html("What's new in the club: " + " and ".join(bits) + ".", "What's new in the club",
                      ["Here is what happened in the club since the last update."], raw_html="\n".join(html),
                      footer="You are getting this because you are an approved member. At most one e-mail a day, only when there is news.",
                      footer_links=[("Unsubscribe", unsub), ("Notification settings", settings)])
    headers = {"List-Unsubscribe": f"<{unsub}>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}
    return subject, "\n".join(text), page, headers


def digest_recipients(conn):
    return conn.execute("SELECT id,email FROM users WHERE status='approved' AND suspended=0 AND digest_optout=0 ORDER BY id").fetchall()


def digest_tick(now_ts=None, sleep=time.sleep):
    """Run (or resume) today's digest if it is past DIGEST_HOUR PT and nobody has done it yet.
    Safe with several workers/containers: the day row in digest_runs is claimed atomically."""
    t = int(now_ts if now_ts is not None else time.time())
    dt = datetime.fromtimestamp(t, PT)
    if dt.hour < DIGEST_HOUR:
        return None
    day = dt.strftime("%Y-%m-%d")
    t0 = time.time()
    clock = lambda: t + int(time.time() - t0)   # follows the (possibly simulated) tick time
    conn = _conn()
    try:
        cursor = int(_kv_get(conn, "digest_cursor", str(t)))
        cur = conn.execute("INSERT OR IGNORE INTO digest_runs(day,window_from,window_to,status,updated_at) VALUES(?,?,?,'running',?)",
                           (day, cursor, t, t))
        conn.commit()
        if cur.rowcount != 1:  # already started: resume only if its worker died / paused for the hourly cap
            cur = conn.execute("UPDATE digest_runs SET updated_at=? WHERE day=? AND status='running' AND updated_at<?", (t, day, t - DIGEST_STALE))
            conn.commit()
            if cur.rowcount != 1:
                return None
        run = conn.execute("SELECT * FROM digest_runs WHERE day=?", (day,)).fetchone()
        rides, photos = digest_collect(conn, run["window_from"], run["window_to"])
        if not rides and not photos:
            conn.execute("UPDATE digest_runs SET status='empty' WHERE day=?", (day,))
            conn.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('digest_cursor',?)", (str(run["window_to"]),))
            conn.commit()
            log.info("digest %s: nothing new, nothing sent", day)
            return "empty"
        conn.execute("UPDATE digest_runs SET n_rides=?, n_photos=? WHERE day=?", (len(rides), len(photos), day))
        conn.commit()
        done = {r[0] for r in conn.execute("SELECT user_id FROM digest_sent WHERE day=?", (day,))}
        sent_now = 0
        for u in digest_recipients(conn):
            if u["id"] in done:
                continue
            r2, p2 = digest_for_user(conn, u["id"], rides, photos)
            if not r2 and not p2:
                conn.execute("INSERT OR IGNORE INTO digest_sent(day,user_id,ts,ok) VALUES(?,?,?,2)", (day, u["id"], clock()))
                conn.commit()
                continue
            if sent_now >= DIGEST_HOURLY_CAP:  # pause; the next tick after the stale window continues with the rest
                conn.execute("UPDATE digest_runs SET updated_at=? WHERE day=?", (clock() + 3600 - DIGEST_STALE, day))
                conn.commit()
                log.warning("digest %s: hourly cap (%d) reached, continuing in about an hour", day, DIGEST_HOURLY_CAP)
                return "paused"
            subject, text, page, headers = digest_render(conn, u["id"], r2, p2)
            ok = bool(send_mail(u["email"], subject, text, html=page, headers=headers))
            sent_now += 1
            conn.execute("INSERT OR IGNORE INTO digest_sent(day,user_id,ts,ok) VALUES(?,?,?,?)", (day, u["id"], clock(), 1 if ok else 0))
            conn.execute("UPDATE digest_runs SET updated_at=?, n_sent=n_sent+?, n_failed=n_failed+? WHERE day=?",
                         (clock(), 1 if ok else 0, 0 if ok else 1, day))
            conn.commit()
            if DIGEST_DELAY:
                sleep(DIGEST_DELAY)
        run = conn.execute("SELECT * FROM digest_runs WHERE day=?", (day,)).fetchone()
        if run["n_sent"] == 0 and run["n_failed"] > 0:  # SMTP down: keep the cursor so tomorrow's digest still covers these items
            conn.execute("UPDATE digest_runs SET status='failed' WHERE day=?", (day,))
            conn.commit()
            log.error("digest %s: every send failed (%d); cursor not advanced", day, run["n_failed"])
            return "failed"
        conn.execute("UPDATE digest_runs SET status='done' WHERE day=?", (day,))
        conn.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('digest_cursor',?)", (str(run["window_to"]),))
        conn.commit()
        log.info("digest %s: done, sent=%d failed=%d rides=%d photos=%d", day, run["n_sent"], run["n_failed"], len(rides), len(photos))
        return "done"
    finally:
        conn.close()


_digest_started = False


def _digest_loop():
    time.sleep(10 + secrets.randbelow(20))
    while True:
        try:
            digest_tick()
        except Exception:
            log.exception("digest tick failed")
        time.sleep(60 + secrets.randbelow(15))


def start_digest_scheduler():
    global _digest_started
    if _digest_started:
        return
    _digest_started = True
    threading.Thread(target=_digest_loop, name="digest", daemon=True).start()


@app.route("/digest/unsubscribe/<token>", methods=["GET", "POST"])
def digest_unsubscribe(token):
    """Public, token-authenticated. GET = one click unsubscribe; POST (RFC 8058 one-click) too; POST resubscribe=1 turns it back on."""
    if not rate_ok(f"unsub:{client_ip()}", 60, 3600):
        abort(429)
    c = db()
    uid = unsub_uid(c, token)
    if uid is None:
        abort(404)
    again = request.method == "POST" and request.form.get("resubscribe") == "1"
    c.execute("UPDATE users SET digest_optout=? WHERE id=?", (0 if again else 1, uid))
    c.commit()
    if request.method == "POST" and not again and request.form.get("List-Unsubscribe") == "One-Click":
        return "unsubscribed\n", 200, {"Content-Type": "text/plain"}
    return render_template("digest_unsub.html", on=again, token=token)


@app.post("/manage/digest/preview")
@officer_required
def admin_digest_preview():
    """Send the digest to the officer who clicks (only to them), covering what is new since the last digest
    (or the last 14 days when nothing is new). Does not touch the digest state."""
    me = current_user()
    if not rate_ok(f"digest-preview:{me['id']}", 10, 3600):
        abort(429)
    c = db()
    t = now()
    cursor = int(_kv_get(c, "digest_cursor", str(t)))
    rides, photos = digest_collect(c, cursor, t)
    span = "since the last digest"
    if not rides and not photos:
        rides, photos = digest_collect(c, t - 14 * 86400, t)
        span = "in the last 14 days"
    if not rides and not photos:
        return redirect(url_for("admin", m="Digest preview: nothing new in the last 14 days, so there is nothing to show.") + "#digest")
    subject, text, page, headers = digest_render(c, me["id"], rides, photos, preview=True)
    ok = send_mail(me["email"], subject, text, html=page, headers=headers)
    return redirect(url_for("admin", m=(f"Digest preview sent to {me['email']} ({span})." if ok else "Digest preview could not be sent.")) + "#digest")


# ---------------------------------------------------------------- ride share link (public preview)
def share_info(r):
    """Share URL + ready-made WhatsApp / e-mail links for a ride row (needs share_token)."""
    url = f"{BASE_URL}/r/{r['share_token']}"
    text = f"Join me on a Example Club ride: {r['title']} – {pt_fmt(r['starts_at'])}"
    return {"url": url, "text": text, "wa": "https://wa.me/?text=" + urlquote(text + "\n" + url, safe=""),
            "mail": "mailto:?subject=" + urlquote(r["title"] + " – Example Club ride", safe="") +
                    "&body=" + urlquote(text + "\n\n" + url, safe="")}


def _ensure_share_token(r):
    if r["share_token"]:
        return r
    c = db()
    c.execute("UPDATE rides SET share_token=? WHERE id=? AND share_token IS NULL", (secrets.token_urlsafe(12), r["id"]))
    c.commit()
    return _ride_or_404(r["id"])


@app.get("/r/<slug>")
def ride_public(slug):
    """Public preview of ONE ride for sharing: no participants, no names, no member data."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,40}", slug):
        abort(404)
    if not rate_ok(f"share:{client_ip()}", 120, 600):
        abort(429)
    r = db().execute("SELECT id,title,starts_at,meeting_point,route,pace,level,notes,status,share_token FROM rides "
                     "WHERE share_token=? AND share_enabled=1", (slug,)).fetchone()
    if r is None:
        abort(404)
    route = r["route"] or ""
    is_url = route.startswith(("https://", "http://"))
    on_site = any(route.startswith(o + "/") or route == o for o in SITE_ORIGINS)
    desc = f"{pt_fmt(r['starts_at'])} · Meeting point: {r['meeting_point']}. Join Example Club to ride with the club."
    return render_template("public_ride.html", r=r, route=route, is_url=is_url, on_site=on_site, desc=desc,
                           url=f"{BASE_URL}/r/{slug}", logo=f"{SITE_ORIGIN}/assets/images/logo.png",
                           past=r["starts_at"] < now())


# ---------------------------------------------------------------- Telegram (ClubBot) + outgoing webhook + uptime monitor
# Everything here is a no-op unless TELEGRAM_BOT_TOKEN is set. The token is never logged.
TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TG_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
TG_THREAD_ID = os.environ.get("TELEGRAM_THREAD_ID", "").strip()          # forum topic (message_thread_id); empty = General
TG_ADMIN_ENV = os.environ.get("TELEGRAM_ADMIN_USER_ID", "").strip()       # the ONLY recipient of officer notifications
TG_WEBHOOK_SECRET = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
TG_BOT_USERNAME = os.environ.get("TELEGRAM_BOT_USERNAME", "ExampleClubBot").strip().lstrip("@")
TG_REMINDER_HOUR = int(os.environ.get("TELEGRAM_REMINDER_HOUR", "18") or 18)     # evening before the ride, PT
TG_DIGEST_HOUR = int(os.environ.get("TELEGRAM_DIGEST_HOUR", "19") or 19)         # group digest, PT
TG_PIN = os.environ.get("TELEGRAM_PIN_RIDES", "1") == "1"                         # best effort: bot is not an admin today
WAIVER_URL = os.environ.get("WAIVER_URL", SITE_ORIGIN + "/waiver.html")
OUT_WEBHOOK_URL = os.environ.get("OUTGOING_WEBHOOK_URL", "").strip()              # n8n etc. Off when empty
OUT_WEBHOOK_SECRET = os.environ.get("OUTGOING_WEBHOOK_SECRET", "").strip()
UPTIME_TARGETS = [u.strip() for u in os.environ.get(
    "UPTIME_URLS", f"{SITE_ORIGIN}/,{BASE_URL}/healthz").split(",") if u.strip()]
UPTIME_EVERY = int(os.environ.get("UPTIME_INTERVAL", "300") or 300)
DEFAULT_PLACE = (51.4779, -0.0015, os.environ.get("CLUB_DEFAULT_PLACE_NAME", "Greenwich"))   # (lat, lon, name) for ride weather fallback; set CLUB_DEFAULT_LAT/LON
try:
    DEFAULT_PLACE = (float(os.environ.get("CLUB_DEFAULT_LAT", DEFAULT_PLACE[0])), float(os.environ.get("CLUB_DEFAULT_LON", DEFAULT_PLACE[1])), DEFAULT_PLACE[2])
except ValueError:
    pass
POLL_OPTIONS = ["I'm in 🏍️", "Maybe", "Can't make it"]
TG_KINDS = {"dm": "New private messages", "signup": "Sign-ups to rides I organize", "approval": "My account approval"}

TG_SCHEMA = """
CREATE TABLE IF NOT EXISTS tg_links (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, tg_user_id INTEGER UNIQUE NOT NULL,
  tg_username TEXT NOT NULL DEFAULT '', tg_first_name TEXT NOT NULL DEFAULT '', linked_at INTEGER NOT NULL,
  n_dm INTEGER NOT NULL DEFAULT 1, n_signup INTEGER NOT NULL DEFAULT 1, n_approval INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS tg_tokens (
  nonce_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tg_posts (
  kind TEXT NOT NULL, ref TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'claimed', tries INTEGER NOT NULL DEFAULT 0,
  chat_id TEXT, message_id INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(kind, ref));
CREATE TABLE IF NOT EXISTS tg_polls (
  poll_id TEXT PRIMARY KEY, ride_id INTEGER NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
  chat_id TEXT NOT NULL, message_id INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tg_poll_votes (
  poll_id TEXT NOT NULL, tg_user_id INTEGER NOT NULL, option_ids TEXT NOT NULL DEFAULT '',
  user_id INTEGER, signed_up INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL, PRIMARY KEY(poll_id, tg_user_id));
CREATE TABLE IF NOT EXISTS tg_updates (update_id INTEGER PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS uptime_state (
  url TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
  last_check INTEGER, last_change INTEGER, last_error TEXT NOT NULL DEFAULT '');
"""


def tg_init_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.executescript(TG_SCHEMA)
    conn.execute("INSERT OR IGNORE INTO kv(key,value) VALUES('tg_gdigest_cursor',?)", (str(int(time.time())),))  # first group digest: only new things
    conn.commit()
    conn.close()


def tg_enabled():
    return bool(TG_TOKEN)


def _redact(s):
    s = str(s)
    return s.replace(TG_TOKEN, "<token>") if TG_TOKEN else s


def _tg_http(method, payload, timeout):
    """The only place that touches the bot token. Overridden in tests."""
    req = urllib.request.Request(f"https://api.telegram.org/bot{TG_TOKEN}/{method}",
                                 data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read(2_000_000).decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read(100_000).decode())
        except ValueError:
            return {"ok": False, "description": f"HTTP {e.code}"}


def tg_api(method, timeout=15, **payload):
    """-> result or None. Never raises, never logs the token."""
    if not TG_TOKEN:
        return None
    payload = {k: v for k, v in payload.items() if v is not None}
    try:
        out = _tg_http(method, payload, timeout)
    except Exception as e:  # network / JSON
        log.warning("telegram %s failed: %s", method, _redact(type(e).__name__ + ": " + str(e))[:200])
        return None
    if not out or not out.get("ok"):
        log.warning("telegram %s error: %s", method, _redact((out or {}).get("description", "?"))[:200])
        return None
    return out.get("result", True)


def tg_esc(s):
    return _esc(str(s or ""), quote=False)


def _kb(buttons):
    """[(label, url) | (label, None, callback_data)] in rows of one."""
    rows = []
    for b in buttons or []:
        rows.append([{"text": b[0], "url": b[1]} if b[1] else {"text": b[0], "callback_data": b[2]}])
    return {"inline_keyboard": rows} if rows else None


def tg_send(chat_id, text, buttons=None, thread_id=None, silent=False):
    if not chat_id:
        return None
    return tg_api("sendMessage", chat_id=chat_id, text=text[:4000], parse_mode="HTML", disable_web_page_preview=True,
                  message_thread_id=int(thread_id) if thread_id else None, reply_markup=_kb(buttons),
                  disable_notification=True if silent else None)


def tg_group_send(text, buttons=None):
    return tg_send(TG_CHAT_ID, text, buttons, thread_id=TG_THREAD_ID or None)


def tg_admin_id(conn=None):
    """the club owner's Telegram user id: env, or the one he claimed from the portal (kv)."""
    if TG_ADMIN_ENV:
        try:
            return int(TG_ADMIN_ENV)
        except ValueError:
            return None
    own = conn is None
    conn = conn or _conn()
    try:
        v = _kv_get(conn, "tg_admin_user_id")
    finally:
        if own:
            conn.close()
    return int(v) if v and v.lstrip("-").isdigit() else None


def tg_notify_admin(text, buttons=None):
    """Officer notifications: ONLY to TELEGRAM_ADMIN_USER_ID (private chat). Never to other officers or the group."""
    if not tg_enabled():
        return
    aid = tg_admin_id()
    if not aid:
        return
    threading.Thread(target=tg_send, args=(aid, text, buttons), daemon=True).start()


def tg_notify_member(uid, kind, text, buttons=None):
    """Private notification to a member who linked Telegram and kept this type on. Email stays the default."""
    if not tg_enabled() or kind not in TG_KINDS:
        return
    conn = _conn()
    try:
        row = conn.execute(f"SELECT l.tg_user_id FROM tg_links l JOIN users u ON u.id=l.user_id WHERE l.user_id=? "
                           f"AND l.n_{kind}=1 AND u.status!='rejected' AND u.suspended=0", (uid,)).fetchone()
    finally:
        conn.close()
    if row:
        threading.Thread(target=tg_send, args=(row[0], text, buttons), daemon=True).start()


# ---- signed one-time deep-link tokens (t.me/<bot>?start=<token>; 64 chars max, [A-Za-z0-9_-])
TG_TOKEN_TTL = 30 * 60


def _tg_sig(conn, purpose, uid, nonce):
    key = _kv_get(conn, "secret_key") or ""
    return hmac.new(key.encode(), f"tg:{purpose}:{uid}:{nonce}".encode(), hashlib.sha256).hexdigest()[:20]


def tg_make_token(conn, uid, purpose="link"):
    nonce = secrets.token_hex(8)
    conn.execute("INSERT INTO tg_tokens(nonce_hash,user_id,purpose,expires_at) VALUES(?,?,?,?)",
                 (sha(nonce), uid, purpose, now() + TG_TOKEN_TTL))
    conn.execute("DELETE FROM tg_tokens WHERE expires_at<?", (now() - 86400,))
    conn.commit()
    return f"{'a' if purpose == 'admin' else 'l'}{int(uid)}_{nonce}_{_tg_sig(conn, purpose, uid, nonce)}"


def tg_use_token(conn, token):
    """-> (purpose, uid) if valid, unused and unexpired; consumes it."""
    m = re.fullmatch(r"([la])(\d{1,10})_([0-9a-f]{16})_([0-9a-f]{20})", token or "")
    if not m:
        return None
    purpose = "admin" if m.group(1) == "a" else "link"
    uid, nonce, sig = int(m.group(2)), m.group(3), m.group(4)
    if not hmac.compare_digest(_tg_sig(conn, purpose, uid, nonce), sig):
        return None
    cur = conn.execute("UPDATE tg_tokens SET used=1 WHERE nonce_hash=? AND user_id=? AND purpose=? AND used=0 AND expires_at>?",
                       (sha(nonce), uid, purpose, now()))
    conn.commit()
    return (purpose, uid) if cur.rowcount == 1 else None


def tg_deep_link(token):
    return f"https://t.me/{TG_BOT_USERNAME}?start={token}"


# ---- outgoing signed webhook (for n8n later: Instagram, newsletter, Google Sheet). Off by default.
def outgoing_sign(body, ts):
    return "sha256=" + hmac.new(OUT_WEBHOOK_SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()


def _outgoing_post(event, body, ts):
    for attempt in range(2):
        try:
            req = urllib.request.Request(OUT_WEBHOOK_URL, data=body, headers={
                "Content-Type": "application/json", "User-Agent": "ExampleClub-members-portal/1.0",
                "X-CLUB-Event": event, "X-CLUB-Timestamp": str(ts), "X-CLUB-Signature": outgoing_sign(body, ts)})
            with urllib.request.urlopen(req, timeout=10) as r:
                if 200 <= getattr(r, "status", 200) < 300:
                    return True
        except Exception as e:
            log.warning("outgoing webhook %s attempt %d failed: %s", event, attempt + 1, type(e).__name__)
        time.sleep(5)
    return False


def outgoing_event(event, data):
    """ride.created / ride.signup / photo.published -> POST JSON to OUTGOING_WEBHOOK_URL (HMAC-SHA256 signed)."""
    if not (OUT_WEBHOOK_URL.startswith("https://") and OUT_WEBHOOK_SECRET):
        return
    ts = now()
    body = json.dumps({"event": event, "id": uuid.uuid4().hex, "ts": ts, "data": data}, ensure_ascii=False).encode()
    threading.Thread(target=_outgoing_post, args=(event, body, ts), daemon=True).start()


def ride_payload(r):
    d = {"ride_id": r["id"], "title": r["title"], "starts_at": datetime.fromtimestamp(r["starts_at"], PT).isoformat(),
         "starts_at_text": pt_fmt(r["starts_at"]), "meeting_point": r["meeting_point"], "pace": r["pace"], "level": r["level"],
         "route": r["route"], "notes": r["notes"], "max_riders": r["max_riders"], "portal_url": f"{BASE_URL}/rides/{r['id']}"}
    if r["share_enabled"] and r["share_token"]:
        d["share_url"] = f"{BASE_URL}/r/{r['share_token']}"
    return d


# ---- ride announcements, polls and reminders (group). No names, no e-mails, no participant lists.
def _claim(conn, kind, ref, retry_failed=False):
    """Atomic claim so only ONE worker/container posts. -> True if this caller should post."""
    t = now()
    cur = conn.execute("INSERT OR IGNORE INTO tg_posts(kind,ref,status,tries,created_at,updated_at) VALUES(?,?,'claimed',1,?,?)",
                       (kind, ref, t, t))
    conn.commit()
    if cur.rowcount == 1:
        return True
    if retry_failed:
        cur = conn.execute("UPDATE tg_posts SET status='claimed', tries=tries+1, updated_at=? WHERE kind=? AND ref=? AND "
                           "((status='failed' AND tries<4) OR (status='claimed' AND updated_at<?))", (t, kind, ref, t - 600))
        conn.commit()
        return cur.rowcount == 1
    return False


def _done(conn, kind, ref, res):
    conn.execute("UPDATE tg_posts SET status=?, chat_id=?, message_id=?, updated_at=? WHERE kind=? AND ref=?",
                 ("sent" if res else "failed", TG_CHAT_ID if res else None,
                  res.get("message_id") if isinstance(res, dict) else None, now(), kind, ref))
    conn.commit()


def ride_group_text(r, header="🏍️ <b>New club ride</b>"):
    lines = [header, f"<b>{tg_esc(r['title'])}</b>", f"📅 {tg_esc(pt_fmt(r['starts_at']))}",
             f"📍 Meeting point: {tg_esc(r['meeting_point'])}"]
    pl = " · ".join(x for x in (r["pace"] and f"Pace: {r['pace']}", r["level"] and f"Level: {r['level']}") if x)
    if pl:
        lines.append(f"⚡ {tg_esc(pl)}")
    if r["share_enabled"] and r["share_token"]:
        lines.append(f"🔗 Details: {BASE_URL}/r/{r['share_token']}")
    lines.append(f"✅ Join on the members' portal: {BASE_URL}/rides/{r['id']}")
    return "\n".join(lines)


def ride_buttons(r):
    b = []
    if r["share_enabled"] and r["share_token"]:
        b.append(("Ride details", f"{BASE_URL}/r/{r['share_token']}"))
    b.append(("Join on the members' portal", f"{BASE_URL}/rides/{r['id']}"))
    return b


def tg_announce_ride(rid, retry=False):
    """Post a new ride + its 'Who's coming?' poll to the group (once per ride)."""
    if not (tg_enabled() and TG_CHAT_ID):
        return None
    conn = _conn()
    try:
        r = conn.execute("SELECT * FROM rides WHERE id=?", (rid,)).fetchone()
        if r is None or r["status"] != "active" or r["starts_at"] < now():
            return None
        if not _claim(conn, "announce", str(rid), retry_failed=retry):
            return None
        res = tg_group_send(ride_group_text(r), ride_buttons(r))
        _done(conn, "announce", str(rid), res)
        if not res:
            return False
        if TG_PIN and isinstance(res, dict):
            tg_api("pinChatMessage", chat_id=TG_CHAT_ID, message_id=res.get("message_id"), disable_notification=True)  # best effort
        if _claim(conn, "poll", str(rid)):
            q = f"Who's coming? {r['title']} – {pt_fmt(r['starts_at'], '%a %b %-d, %-I:%M %p')}"
            pres = tg_api("sendPoll", chat_id=TG_CHAT_ID, question=q[:300], options=[{"text": o} for o in POLL_OPTIONS],
                          is_anonymous=False, allows_multiple_answers=False,
                          message_thread_id=int(TG_THREAD_ID) if TG_THREAD_ID else None)
            _done(conn, "poll", str(rid), pres)
            if isinstance(pres, dict) and pres.get("poll"):
                conn.execute("INSERT OR IGNORE INTO tg_polls(poll_id,ride_id,chat_id,message_id,created_at) VALUES(?,?,?,?,?)",
                             (pres["poll"]["id"], rid, TG_CHAT_ID, pres.get("message_id"), now()))
                conn.commit()
        return True
    finally:
        conn.close()


def on_ride_created(rid):
    conn = _conn()
    try:
        r = conn.execute("SELECT * FROM rides WHERE id=?", (rid,)).fetchone()
    finally:
        conn.close()
    if r is None:
        return
    outgoing_event("ride.created", ride_payload(r))
    if tg_enabled() and TG_CHAT_ID:
        threading.Thread(target=tg_announce_ride, args=(rid,), daemon=True).start()


def on_ride_signup(rid, uid, via="portal"):
    conn = _conn()
    try:
        r = conn.execute("SELECT * FROM rides WHERE id=?", (rid,)).fetchone()
        u = conn.execute("SELECT id,name,email FROM users WHERE id=?", (uid,)).fetchone()
        n = conn.execute("SELECT COUNT(*) FROM ride_signups WHERE ride_id=?", (rid,)).fetchone()[0]
    finally:
        conn.close()
    if r is None or u is None:
        return
    outgoing_event("ride.signup", {"ride": ride_payload(r), "member": {"id": u["id"], "name": u["name"], "email": u["email"]},
                                   "via": via, "riders": n})
    if r["organizer_id"] and r["organizer_id"] != uid:
        tg_notify_member(r["organizer_id"], "signup",
                         f"🏍️ <b>{tg_esc(u['name'])}</b> joined your ride <b>{tg_esc(r['title'])}</b>"
                         f" ({tg_esc(pt_fmt(r['starts_at']))}). Riders: {n}/{r['max_riders']}.",
                         [("Open the ride", f"{BASE_URL}/rides/{rid}")])


def tg_poll_answer(pa):
    """poll_answer: linked members voting 'I'm in' are signed up on the portal; unlinked votes are only counted."""
    poll_id = str(pa.get("poll_id", ""))
    tg_uid = (pa.get("user") or {}).get("id")
    opts = [int(x) for x in pa.get("option_ids") or [] if isinstance(x, int)]
    if not poll_id or not tg_uid:
        return
    conn = _conn()
    conn.execute("PRAGMA foreign_keys=ON")
    joined = None
    try:
        p = conn.execute("SELECT * FROM tg_polls WHERE poll_id=?", (poll_id,)).fetchone()
        if p is None:
            return
        rid = p["ride_id"]
        link = conn.execute("SELECT l.user_id FROM tg_links l JOIN users u ON u.id=l.user_id WHERE l.tg_user_id=? "
                            "AND u.status='approved' AND u.suspended=0", (tg_uid,)).fetchone()
        uid = link[0] if link else None
        prev = conn.execute("SELECT * FROM tg_poll_votes WHERE poll_id=? AND tg_user_id=?", (poll_id, tg_uid)).fetchone()
        signed = prev["signed_up"] if prev else 0
        prev_uid = prev["user_id"] if prev else None
        yes = opts == [0]
        r = conn.execute("SELECT * FROM rides WHERE id=?", (rid,)).fetchone()
        if r is None:
            return
        if signed and prev_uid and (not yes or prev_uid != uid):  # vote retracted/changed: undo only what the poll created
            conn.execute("DELETE FROM ride_signups WHERE ride_id=? AND user_id=?", (rid, prev_uid))
            signed = 0
        if yes and uid and not signed and r["status"] == "active" and r["starts_at"] > now() \
                and not (r["organizer_id"] and conn.execute(
                    "SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)",
                    (uid, r["organizer_id"], r["organizer_id"], uid)).fetchone()):
            conn.execute("BEGIN IMMEDIATE")
            already = conn.execute("SELECT 1 FROM ride_signups WHERE ride_id=? AND user_id=?", (rid, uid)).fetchone()
            n = conn.execute("SELECT COUNT(*) FROM ride_signups WHERE ride_id=?", (rid,)).fetchone()[0]
            if not already and n < r["max_riders"]:
                conn.execute("INSERT INTO ride_signups(ride_id,user_id,created_at) VALUES(?,?,?)", (rid, uid, now()))
                signed, joined = 1, uid
            conn.execute("COMMIT")
        conn.execute("INSERT OR REPLACE INTO tg_poll_votes(poll_id,tg_user_id,option_ids,user_id,signed_up,updated_at) VALUES(?,?,?,?,?,?)",
                     (poll_id, tg_uid, ",".join(map(str, opts)), uid, signed, now()))
        conn.commit()
    finally:
        conn.close()
    if joined:
        on_ride_signup(rid, joined, via="telegram")


def ride_poll_counts(conn, rid):
    """Telegram votes not tied to a portal account (count only) + linked 'in' votes."""
    out = {"in_unlinked": 0, "maybe": 0, "no": 0, "in_linked": 0}
    for v in conn.execute("SELECT v.option_ids, v.user_id FROM tg_poll_votes v JOIN tg_polls p ON p.poll_id=v.poll_id WHERE p.ride_id=?", (rid,)):
        o = v[0]
        if o == "0":
            out["in_linked" if v[1] else "in_unlinked"] += 1
        elif o == "1":
            out["maybe"] += 1
        elif o == "2":
            out["no"] += 1
    return out


def tg_reminders(t):
    """Evening before (>= TG_REMINDER_HOUR PT): remind the group of tomorrow's rides. One per ride per date."""
    dt = datetime.fromtimestamp(t, PT)
    if dt.hour < TG_REMINDER_HOUR:
        return 0
    tomorrow = datetime.fromordinal(dt.date().toordinal() + 1)
    start = int(datetime(tomorrow.year, tomorrow.month, tomorrow.day, tzinfo=PT).timestamp())
    end = int(datetime.fromordinal(tomorrow.toordinal() + 1).replace(tzinfo=PT).timestamp())
    conn = _conn()
    n = 0
    try:
        for r in conn.execute("SELECT * FROM rides WHERE status='active' AND starts_at>=? AND starts_at<? AND starts_at>?",
                              (start, end, t)).fetchall():
            ref = f"{r['id']}:{tomorrow.strftime('%Y-%m-%d')}"
            ann = conn.execute("SELECT updated_at FROM tg_posts WHERE kind='announce' AND ref=? AND status='sent'", (str(r["id"]),)).fetchone()
            if ann and ann[0] > t - 3 * 3600:   # just announced: no reminder on top
                conn.execute("INSERT OR IGNORE INTO tg_posts(kind,ref,status,created_at,updated_at) VALUES('reminder',?,'skipped',?,?)", (ref, t, t))
                conn.commit()
                continue
            if not _claim(conn, "reminder", ref):
                continue
            res = tg_group_send(ride_group_text(r, "⏰ <b>Tomorrow's ride</b>"), ride_buttons(r))
            _done(conn, "reminder", ref, res)
            n += 1 if res else 0
    finally:
        conn.close()
    return n


# ---- group digest: new club photos (count + /feed link, no images) and news newly on example.org
def parse_site_news(html):
    sec = re.search(r'<section\b[^>]*\bid=["\']news["\'][^>]*>(.*?)</section>', html or "", re.I | re.S)
    out, seen = [], set()
    if not sec:
        return out
    for _attrs, body in re.findall(r"<article\b([^>]*)>(.*?)</article>", sec.group(1), re.I | re.S):
        m = re.search(r'<h3\b[^>]*club-news-card-title[^>]*>(.*?)</h3>', body, re.I | re.S) or re.search(r"<h3\b[^>]*>(.*?)</h3>", body, re.I | re.S)
        if not m:
            continue
        title = _plain(m.group(1))[:200]
        href = re.search(r'href=["\'](https://[^"\']+)["\']', m.group(1)) or re.search(r'href=["\'](https://[^"\']+)["\']', body)
        url = _unescape(href.group(1)) if href else SITE_ORIGIN + "/#news"
        key = sha(title.lower())[:16]
        if title and key not in seen:
            seen.add(key)
            out.append({"key": key, "title": title, "url": url})
    return out


def tg_group_digest(t, fetch=None):
    """Once a day (>= TG_DIGEST_HOUR PT), only when something is new. First run only seeds the news list."""
    dt = datetime.fromtimestamp(t, PT)
    if dt.hour < TG_DIGEST_HOUR:
        return None
    day = dt.strftime("%Y-%m-%d")
    conn = _conn()
    try:
        if conn.execute("SELECT 1 FROM tg_posts WHERE kind='gdigest' AND ref=?", (day,)).fetchone():
            return None
        try:
            news = parse_site_news((fetch or fetch_club_rides_html)())
            news_ok = True
        except Exception as e:
            log.warning("group digest: news fetch failed: %s", type(e).__name__)
            news, news_ok = [], False
        seen_raw = _kv_get(conn, "tg_news_seen")
        seen = set(json.loads(seen_raw)) if seen_raw else None
        fresh = [n for n in news if seen is not None and n["key"] not in seen]
        cursor = int(_kv_get(conn, "tg_gdigest_cursor", str(t)) or t)
        photos = conn.execute("SELECT COUNT(*) FROM photos WHERE status='approved' AND hidden=0 AND created_at>? AND created_at<=?",
                              (cursor, t)).fetchone()[0]
        if not _claim(conn, "gdigest", day):
            return None
        if not fresh and not photos:
            res, status = True, "empty"
        else:
            lines = ["📰 <b>Example Club – today in the club</b>"]
            if photos:
                lines.append(f"📸 {photos} new club photo{'' if photos == 1 else 's'} in the members' area: {BASE_URL}/feed")
            for n in fresh[:5]:
                lines.append(f"🗞️ <a href=\"{_esc(n['url'], quote=True)}\">{tg_esc(n['title'])}</a>")
            if fresh:
                lines.append(f"More news: {SITE_ORIGIN}/#news")
            res = tg_group_send("\n".join(lines))
            status = "sent" if res else "failed"
        conn.execute("UPDATE tg_posts SET status=?, updated_at=? WHERE kind='gdigest' AND ref=?", (status, now(), day))
        if res:
            conn.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('tg_gdigest_cursor',?)", (str(t),))
            if news_ok and news:
                conn.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('tg_news_seen',?)",
                             (json.dumps(sorted((seen or set()) | {n["key"] for n in news})),))
        else:   # let a later tick retry today
            conn.execute("DELETE FROM tg_posts WHERE kind='gdigest' AND ref=? AND status='failed'", (day,))
        conn.commit()
        return status
    finally:
        conn.close()


def tg_tick(now_ts=None):
    if not (tg_enabled() and TG_CHAT_ID):
        return
    t = int(now_ts if now_ts is not None else time.time())
    conn = _conn()
    try:   # retry failed announcements of rides that are still ahead
        retry = [int(x[0]) for x in conn.execute("SELECT p.ref FROM tg_posts p JOIN rides r ON r.id=CAST(p.ref AS INTEGER) WHERE p.kind='announce' "
                                                 "AND ((p.status='failed' AND p.tries<4) OR (p.status='claimed' AND p.updated_at<?)) AND r.status='active' AND r.starts_at>? AND p.updated_at<?",
                                                 (t - 600, t, t - 120)).fetchall()]
    finally:
        conn.close()
    for rid in retry:
        tg_announce_ride(rid, retry=True)
    tg_reminders(t)
    tg_group_digest(t)


_tg_started = False


def _tg_loop():
    time.sleep(15 + secrets.randbelow(20))
    while True:
        try:
            tg_tick()
        except Exception:
            log.exception("telegram tick failed")
        time.sleep(60 + secrets.randbelow(15))


def start_tg_scheduler():
    global _tg_started
    if _tg_started or not tg_enabled():
        return
    _tg_started = True
    threading.Thread(target=_tg_loop, name="telegram", daemon=True).start()


# ---- bot commands
def _geocode(q):
    url = "https://geocoding-api.open-meteo.com/v1/search?" + urllib.parse.urlencode({"name": q, "count": 1, "language": "en", "format": "json"})
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ExampleClub-members-portal/1.0"}), timeout=8) as r:
        res = (json.loads(r.read(500_000).decode()).get("results") or [])
    for x in res:
        if x.get("country_code", "US") == "US":
            return x["latitude"], x["longitude"], x.get("name", q)
    return None


def geocode_meeting_point(text):
    """Try the whole meeting point, then its comma parts; fall back to DEFAULT_PLACE."""
    parts = [p.strip() for p in re.split(r"[,;/()·]", text or "") if len(p.strip()) >= 3]
    for q in [text] + parts[::-1] + parts:
        try:
            hit = _geocode(q[:100]) if q else None
        except Exception:
            hit = None
        if hit:
            return hit
    return DEFAULT_PLACE


WMO = {0: "clear", 1: "mostly clear", 2: "partly cloudy", 3: "overcast", 45: "fog", 48: "fog", 51: "light drizzle", 53: "drizzle",
       55: "heavy drizzle", 61: "light rain", 63: "rain", 65: "heavy rain", 71: "light snow", 73: "snow", 75: "heavy snow",
       80: "showers", 81: "showers", 82: "heavy showers", 95: "thunderstorm", 96: "thunderstorm", 99: "thunderstorm"}


def fetch_forecast(lat, lon, day):
    q = urllib.parse.urlencode({"latitude": lat, "longitude": lon, "timezone": "America/Los_Angeles", "temperature_unit": "fahrenheit",
                                "wind_speed_unit": "mph", "start_date": day, "end_date": day,
                                "hourly": "temperature_2m,precipitation_probability,weather_code,wind_speed_10m",
                                "daily": "temperature_2m_max,temperature_2m_min,precipitation_probability_max,weather_code"})
    with urllib.request.urlopen(urllib.request.Request("https://api.open-meteo.com/v1/forecast?" + q,
                                                       headers={"User-Agent": "ExampleClub-members-portal/1.0"}), timeout=10) as r:
        return json.loads(r.read(1_000_000).decode())


def cmd_meteo():
    conn = _conn()
    try:
        r = conn.execute("SELECT * FROM rides WHERE status='active' AND starts_at>? ORDER BY starts_at LIMIT 1", (now(),)).fetchone()
    finally:
        conn.close()
    t = r["starts_at"] if r else now()
    if r and t - now() > 15 * 86400:
        r, t = None, now()
    lat, lon, place = geocode_meeting_point(r["meeting_point"]) if r else DEFAULT_PLACE
    when = datetime.fromtimestamp(t, PT)
    try:
        f = fetch_forecast(lat, lon, when.strftime("%Y-%m-%d"))
        d = f["daily"]
        hi, lo, pp, wc = d["temperature_2m_max"][0], d["temperature_2m_min"][0], d["precipitation_probability_max"][0], d["weather_code"][0]
        hour = ""
        if r:
            h = f["hourly"]; idx = min(when.hour, len(h["time"]) - 1)
            hour = (f"\nAt {when.strftime('%-I:%M %p')}: {round(h['temperature_2m'][idx])}°F, {WMO.get(h['weather_code'][idx], 'n/a')}, "
                    f"rain {h['precipitation_probability'][idx]}%, wind {round(h['wind_speed_10m'][idx])} mph")
        head = (f"🌤️ <b>Weather for {tg_esc(r['title'])}</b>\n📅 {tg_esc(pt_fmt(t))}\n📍 {tg_esc(r['meeting_point'])}"
                f" (forecast for {tg_esc(place)})" if r else f"🌤️ <b>Weather in {tg_esc(DEFAULT_PLACE[2])} today</b> (no ride in the next 15 days)")
        return (f"{head}\n{WMO.get(wc, 'n/a').capitalize()}, {round(lo)}–{round(hi)}°F, rain chance {pp}%{hour}\n"
                "<i>Forecast: Open-Meteo.com</i>")
    except Exception as e:
        log.warning("meteo failed: %s", type(e).__name__)
        return "Sorry, the weather service is not answering right now. Try again in a few minutes."


def cmd_rides():
    conn = _conn()
    try:
        rows = conn.execute("SELECT * FROM rides WHERE status='active' AND starts_at>? ORDER BY starts_at LIMIT 8", (now(),)).fetchall()
    finally:
        conn.close()
    if not rows:
        return f"No upcoming club rides yet. Propose one on the members' portal: {BASE_URL}/rides/new"
    out = ["🏍️ <b>Upcoming club rides</b>"]
    for r in rows:
        link = f"{BASE_URL}/r/{r['share_token']}" if (r["share_enabled"] and r["share_token"]) else f"{BASE_URL}/rides/{r['id']}"
        out.append(f"\n<b>{tg_esc(r['title'])}</b>\n📅 {tg_esc(pt_fmt(r['starts_at']))}\n📍 {tg_esc(r['meeting_point'])}\n🔗 {link}")
    return "\n".join(out)


HELP = ("🏍️ <b>ClubBot – Example Club</b>\n"
        "/rides – upcoming club rides\n/meteo – weather for the next ride\n/waiver – the club ride waiver\n"
        "/join – join the members' portal\n/help – this list\n\n"
        "Members can get private notifications here: on the portal open My profile → Edit profile → Telegram.")
BOT_COMMANDS = [("rides", "Upcoming club rides"), ("meteo", "Weather for the next ride"), ("waiver", "The club ride waiver"),
                ("join", "Join the members' portal"), ("help", "What ClubBot can do")]


def tg_link_account(conn, uid, frm):
    tgid = int(frm["id"])
    conn.execute("DELETE FROM tg_links WHERE tg_user_id=? OR user_id=?", (tgid, uid))
    conn.execute("INSERT INTO tg_links(user_id,tg_user_id,tg_username,tg_first_name,linked_at) VALUES(?,?,?,?,?)",
                 (uid, tgid, clean(frm.get("username"), 64), clean(frm.get("first_name"), 64), now()))
    conn.commit()


def tg_handle_start(chat, frm, arg):
    if chat.get("type") != "private" or not arg:
        return HELP
    conn = _conn()
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        got = tg_use_token(conn, arg)
        if not got:
            return "This link has expired or was already used. Open My profile on the members' portal and press Connect Telegram again."
        purpose, uid = got
        u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if u is None or u["status"] == "rejected":
            return "This portal account is not available."
        if purpose == "admin":
            if u["email"] != INITIAL_OFFICER or u["role"] != "officer":
                return "This link is not valid."
            conn.execute("INSERT OR REPLACE INTO kv(key,value) VALUES('tg_admin_user_id',?)", (str(int(frm["id"])),))
            conn.commit()
            tg_link_account(conn, uid, frm)
            return ("✅ Done: officer notifications (join requests, photos to publish, reports) now come only to this chat."
                    + ("\n(The server setting TELEGRAM_ADMIN_USER_ID still takes priority.)" if TG_ADMIN_ENV and TG_ADMIN_ENV != str(frm["id"]) else ""))
        tg_link_account(conn, uid, frm)
        return (f"✅ Linked to the portal account of <b>{tg_esc(u['name'])}</b>.\n"
                "You'll get private messages here for new chats, sign-ups to your rides and your account approval. "
                f"Change or switch them off in Edit profile: {BASE_URL}/profile/edit")
    finally:
        conn.close()


def tg_handle_message(msg):
    text = (msg.get("text") or "").strip()
    chat, frm = msg.get("chat") or {}, msg.get("from") or {}
    if not text.startswith("/") or not chat.get("id"):
        return
    cmd, _, arg = text.partition(" ")
    cmd, _, target = cmd[1:].partition("@")
    if target and target.lower() != TG_BOT_USERNAME.lower():
        return
    cmd = cmd.lower()
    conn = _conn()
    try:   # light flood guard per chat
        t = now()
        conn.execute("DELETE FROM rate WHERE ts < ?", (t - 86400,))
        used = conn.execute("SELECT COUNT(*) FROM rate WHERE bucket=? AND ts>=?", (f"tgcmd:{chat['id']}", t - 60)).fetchone()[0]
        if used >= 12:
            conn.commit()
            return
        conn.execute("INSERT INTO rate(bucket,ts) VALUES(?,?)", (f"tgcmd:{chat['id']}", t))
        conn.commit()
    finally:
        conn.close()
    if cmd == "start":
        reply = tg_handle_start(chat, frm, arg.strip())
    elif cmd == "help":
        reply = HELP
    elif cmd == "rides":
        reply = cmd_rides()
    elif cmd in ("meteo", "weather"):
        reply = cmd_meteo()
    elif cmd == "waiver":
        reply = f"📝 Club ride waiver: {WAIVER_URL}\nPlease sign it before your first ride with Example Club."
    elif cmd == "join":
        reply = (f"🔐 Members' portal: {BASE_URL}\nTap <b>Join</b>, enter your name and email, and an officer approves your account. "
                 "Already approved? Use <b>Sign in</b>.")
    else:
        return
    tg_api("sendMessage", chat_id=chat["id"], text=reply, parse_mode="HTML", disable_web_page_preview=True,
           message_thread_id=msg.get("message_thread_id") if msg.get("is_topic_message") else None)


def tg_officer_actor(conn):
    """Portal account used for approvals made from Telegram: the club owner's linked officer account, else the club account."""
    aid = tg_admin_id(conn)
    row = conn.execute("SELECT u.* FROM tg_links l JOIN users u ON u.id=l.user_id WHERE l.tg_user_id=? AND u.role='officer' "
                       "AND u.status='approved' AND u.suspended=0", (aid,)).fetchone() if aid else None
    return row or conn.execute("SELECT * FROM users WHERE email=?", (INITIAL_OFFICER,)).fetchone()


def tg_handle_callback(cq):
    """Approve/Reject join requests, Publish/Keep photos. ONLY the club owner's Telegram user id may press them."""
    cid, frm, data = cq.get("id"), cq.get("from") or {}, cq.get("data") or ""
    msg = cq.get("message") or {}
    with app.app_context():
        conn = db()
        aid = tg_admin_id(conn)
        if not aid or frm.get("id") != aid:
            tg_api("answerCallbackQuery", callback_query_id=cid, text="Not allowed.", show_alert=True)
            log.warning("telegram callback refused for user %s", frm.get("id"))
            return
        actor = tg_officer_actor(conn)
        m = re.fullmatch(r"u:(approve|reject):(\d{1,10})|p:(publish|keep):([0-9a-f]{32})", data)
        if not m or actor is None:
            tg_api("answerCallbackQuery", callback_query_id=cid, text="Unknown action.")
            return
        if m.group(1):
            uid = int(m.group(2))
            u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if u is None:
                result = "Member not found (deleted?)."
            elif u["status"] != "pending":
                result = f"Already {u['status']}: nothing changed."
            else:
                ok_, result = user_admin_action(conn, actor, uid, m.group(1))
                result = (f"{'✅ Approved' if m.group(1) == 'approve' else '❌ Rejected'}: {u['name']}") if ok_ else result
        else:
            pid = m.group(4)
            if m.group(3) == "keep":
                ok_, result = (True, "👍 Kept in the members' portal only (you can still publish it from the officer panel).") \
                    if conn.execute("SELECT 1 FROM photos WHERE id=?", (pid,)).fetchone() else (None, "Photo not found.")
            else:
                ok_, result = photo_admin_action(conn, actor, pid, "publish")
                result = ("🌐 " + result) if ok_ else (result or "Photo not found.")
    tg_api("answerCallbackQuery", callback_query_id=cid, text=result[:190])
    if msg.get("message_id") and msg.get("chat"):
        tg_api("editMessageText", chat_id=msg["chat"]["id"], message_id=msg["message_id"],
               text=(msg.get("text") or "")[:3500] + "\n\n→ " + result, disable_web_page_preview=True)


def tg_process_update(upd):
    try:
        if upd.get("message"):
            tg_handle_message(upd["message"])
        elif upd.get("callback_query"):
            tg_handle_callback(upd["callback_query"])
        elif upd.get("poll_answer"):
            tg_poll_answer(upd["poll_answer"])
    except Exception:
        log.exception("telegram update failed")


def tg_webhook_path():
    return hmac.new(TG_WEBHOOK_SECRET.encode(), b"club-webhook-path", hashlib.sha256).hexdigest()[:32] if TG_WEBHOOK_SECRET else ""


@app.post("/telegram-hook/<path_key>")
def tg_webhook(path_key):
    """Telegram webhook. Path key AND the secret_token header must match; otherwise 404."""
    if not (tg_enabled() and TG_WEBHOOK_SECRET) or not hmac.compare_digest(path_key, tg_webhook_path()) \
            or not hmac.compare_digest(request.headers.get("X-Telegram-Bot-Api-Secret-Token", ""), TG_WEBHOOK_SECRET):
        abort(404)
    upd = request.get_json(silent=True) or {}
    uid = upd.get("update_id")
    if not isinstance(uid, int):
        return {"ok": True}
    c = db()
    cur = c.execute("INSERT OR IGNORE INTO tg_updates(update_id,ts) VALUES(?,?)", (uid, now()))
    c.execute("DELETE FROM tg_updates WHERE ts<?", (now() - 7 * 86400,))
    c.commit()
    if cur.rowcount == 1:   # Telegram retries: process each update once
        threading.Thread(target=tg_process_update, args=(upd,), daemon=True).start()
    return {"ok": True}


# ---- member linking UI (My profile -> Edit profile -> Telegram)
def tg_link_row(uid):
    return db().execute("SELECT * FROM tg_links WHERE user_id=?", (uid,)).fetchone()


@app.get("/telegram/connect")
@login_required
def tg_connect():
    u = current_user()
    if u["status"] == "rejected" or not tg_enabled():
        abort(404)
    if not rate_ok(f"tglink:{u['id']}", 10, 3600):
        abort(429)
    token = tg_make_token(db(), u["id"], "link")
    return render_template("tg_connect.html", link=tg_deep_link(token), bot=TG_BOT_USERNAME, purpose="link")


@app.post("/telegram/settings")
@login_required
def tg_settings():
    u = current_user()
    vals = [1 if request.form.get(k) == "1" else 0 for k in TG_KINDS]
    db().execute("UPDATE tg_links SET n_dm=?, n_signup=?, n_approval=? WHERE user_id=?", (*vals, u["id"]))
    db().commit()
    return redirect(url_for("profile_edit" if is_active(u) else "account", m="tg_saved") + "#telegram")


@app.post("/telegram/unlink")
@login_required
def tg_unlink():
    u = current_user()
    db().execute("DELETE FROM tg_links WHERE user_id=?", (u["id"],))
    db().commit()
    return redirect(url_for("profile_edit" if is_active(u) else "account", m="tg_unlinked") + "#telegram")


@app.get("/manage/telegram/claim")
@officer_required
def tg_admin_claim():
    """Admin-claim deep link: only for the club account (the owner)."""
    u = current_user()
    if u["email"] != INITIAL_OFFICER or not tg_enabled():
        abort(404)
    token = tg_make_token(db(), u["id"], "admin")
    return render_template("tg_connect.html", link=tg_deep_link(token), bot=TG_BOT_USERNAME, purpose="admin")


def tg_status(conn):
    aid = tg_admin_id(conn)
    return {"enabled": tg_enabled(), "group": bool(TG_CHAT_ID), "thread": TG_THREAD_ID, "admin_set": bool(aid),
            "webhook": bool(TG_WEBHOOK_SECRET), "outgoing": bool(OUT_WEBHOOK_URL and OUT_WEBHOOK_SECRET),
            "linked": conn.execute("SELECT COUNT(*) FROM tg_links").fetchone()[0],
            "posts": conn.execute("SELECT kind, status, COUNT(*) AS n FROM tg_posts GROUP BY kind, status ORDER BY kind").fetchall(),
            "uptime": conn.execute("SELECT * FROM uptime_state ORDER BY url").fetchall()}


app.jinja_env.globals.update(TG_KINDS=TG_KINDS, tg_on=tg_enabled, INITIAL_OFFICER=INITIAL_OFFICER)


# ---- uptime monitor (runs in its own 'monitor' compose service: python -c "import app; app.uptime_loop()")
def _check_url(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ExampleClub-uptime/1.0", "Cache-Control": "no-cache"})
        with urllib.request.urlopen(req, timeout=20) as r:
            code = getattr(r, "status", 200)
            r.read(200_000)
            return (200 <= code < 400), f"HTTP {code}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}"
    except Exception as e:
        return False, type(e).__name__ + (": " + str(getattr(e, "reason", ""))[:80] if getattr(e, "reason", None) else "")


def uptime_tick(check=None, now_ts=None):
    """2 consecutive failures -> one DOWN alert; first success after that -> one RECOVERED message. Only to the owner."""
    check = check or _check_url
    t = int(now_ts if now_ts is not None else time.time())
    conn = _conn()
    sent = []
    try:
        for url in UPTIME_TARGETS:
            ok_, info = check(url)
            row = conn.execute("SELECT * FROM uptime_state WHERE url=?", (url,)).fetchone()
            fails, down = (row["fails"], row["down"]) if row else (0, 0)
            change = None
            if ok_:
                if down:
                    change = "up"
                fails, down = 0, 0
            else:
                fails += 1
                if fails >= 2 and not down:
                    down, change = 1, "down"
            conn.execute("INSERT OR REPLACE INTO uptime_state(url,fails,down,last_check,last_change,last_error) VALUES(?,?,?,?,?,?)",
                         (url, fails, down, t, t if change else (row["last_change"] if row else None), "" if ok_ else info[:200]))
            conn.commit()
            if change:
                aid = tg_admin_id(conn)
                when = pt_fmt(t, "%b %-d, %-I:%M %p PT")
                text = (f"🔴 <b>DOWN</b>: {tg_esc(url)}\n{tg_esc(info)} (2 checks in a row) · {when}" if change == "down"
                        else f"🟢 <b>Back up</b>: {tg_esc(url)} · {when}")
                if aid and tg_send(aid, text):
                    sent.append((url, change))
    finally:
        conn.close()
    return sent


def uptime_loop():
    if not (tg_enabled() and tg_admin_id()):
        log.warning("uptime monitor: Telegram admin not configured; checks run but alerts are skipped")
    time.sleep(30)
    while True:
        try:
            uptime_tick()
        except Exception:
            log.exception("uptime tick failed")
        time.sleep(UPTIME_EVERY)




def tg_notify_photo(pid, uname, credit, caption):
    tg_notify_admin(f"📸 <b>Photo waiting for example.org</b>\n{tg_esc(uname)} allowed this club photo on the main site"
                    f" (photo by {tg_esc(credit)})." + (f"\n“{tg_esc(caption[:200])}”" if caption else ""),
                    [("🌐 Publish to main site", None, f"p:publish:{pid}"), ("Keep members-only", None, f"p:keep:{pid}"),
                     ("See it in the officer panel", f"{BASE_URL}/manage#p-{pid}")])


if "gunicorn" in os.path.basename(sys.argv[0] or "") and os.environ.get("DIGEST_SCHEDULER", "1") == "1":
    start_digest_scheduler()
if "gunicorn" in os.path.basename(sys.argv[0] or "") and os.environ.get("TELEGRAM_SCHEDULER", "1") == "1":
    start_tg_scheduler()


# ---------------------------------------------------------------- errors
@app.errorhandler(413)
def too_large(e):
    return render_template("error.html", code=413, text=f"Upload too large: at most {MAX_FILES} photos of {MAX_MB} MB each. Large photos are resized automatically in your browser: try fewer photos at a time."), 413


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(429)
def err(e):
    text = getattr(e, "description", "")
    if e.code == 429:
        text = "Too many requests. Please slow down and try again later."
    return render_template("error.html", code=e.code, text=text), e.code


init_db()
tg_init_db()
