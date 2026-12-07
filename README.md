# Club Site Template

A self-hosted starter kit for a small club (riding club, hobby group, association): a **public website**, a **members area** and a **photo gallery** that members feed and officers curate. Python/Flask + SQLite, no external services required.

> Built with **Grok Bot**, an AI assistant. The code started as the production site of a real club and was cleaned up, de-branded and turned into this reusable template, also with Grok Bot.

## What is in the box

| Folder | What |
|--------|------|
| `site/` | Static public website: home (about, events, rides, news), gallery page, privacy page. Plain HTML/CSS/JS, host anywhere. |
| `portal/` | The members area (Flask + gunicorn + SQLite, Pillow for images). |
| `deploy/` | `docker-compose.yml` (portal, daily backup, uptime monitor). |
| `tests/` | Offline test-suite (`tests/run_all.sh`). |
| `scripts/rebrand.py` | One command to replace the placeholder name, domain and e-mail. |

## Features

**Members area**
- Sign up with e-mail confirmation, password or magic-link sign-in, password reset; officer approval of new members.
- Profile (avatar, bio, vehicle, city), member directory and search, connections, blocking.
- 1:1 chat (polling) with unread badge and e-mail notification for the first message.
- Rides/events: propose, join/leave, max riders, edit/cancel with e-mail to participants; optional catalogue read from the public site.
- Marketplace: categories, up to 8 photos per listing, contact seller through chat, 60-day expiry, reports, no payments handled.
- Reports to officers, suspend/ban, officer panel, daily digest e-mail (opt-out).
- Anti-spam with self-hosted **ALTCHA** proof-of-work (no third-party captcha), honeypot and rate limits everywhere.

**Photo gallery**
- Members upload club photos (JPEG, PNG, WebP, HEIC). EXIF/GPS metadata is stripped, big files are resized.
- A photo is public on the website **only** if the uploader gave consent **and** an officer pressed "Publish". Withdrawing consent removes it immediately.
- Public read-only feed `GET /public/photos.json` with CORS restricted to your site; `site/gallery.html` renders it with a lightbox.

**Security and privacy**
- CSRF on every POST, permission check on every route, Jinja auto-escaping, strict CSP with per-request nonce, HSTS, `noindex` and `no-store` on private pages.
- Member media is served only to approved sessions; 80-megapixel decompression-bomb guard.
- Sign-in/admin routes are intentionally not the usual ones: `/signin`, `/join`, `/signout`, `/confirm/<token>`, `/forgot-password`, `/reset-password/<token>`, admin panel at `/manage`. Change them in `portal/app.py` and the templates if you want your own.

**Optional integrations (all off unless configured)**
- Telegram bot: ride announcements, reminders, polls, group digest, member linking, officer alerts (`/telegram-hook/<secret>` webhook).
- Signed outgoing webhook (HMAC-SHA256) for n8n/Zapier.
- Umami analytics (`UMAMI_SCRIPT_URL` + `UMAMI_WEBSITE_ID`).
- Uptime monitor with alerts.
- Daily SQLite online backup with hard-linked media snapshots, 14-day retention.

## Quick start (local)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r portal/requirements.txt
bash tests/run_all.sh                      # offline tests, every line should say ok

# run the portal locally, mails are written to /tmp instead of being sent
cd portal
DATA_DIR=./data MAIL_MODE=log BASE_URL=http://localhost:8000 \
INITIAL_OFFICER=you@example.org gunicorn -b 127.0.0.1:8000 app:app
```

Open <http://localhost:8000>. The first officer is `INITIAL_OFFICER`: use "Email me a sign-in link" and read the link in `/tmp/club-outbox/`.
Note: cookies are marked `Secure`; use HTTPS (a reverse proxy) or a browser that allows secure cookies on localhost.

## Make it yours

```bash
python3 scripts/rebrand.py --name "Riverside Riders" --domain my-club.example --email info@my-club.example
```

Then replace `portal/static/logo.png|webp` and `site/assets/images/logo.png`, edit the text in `site/`, and set the colour in the `--accent` CSS variable (`site/assets/css/style.css`; the portal has its own palette in `portal/templates/base.html`).

## Deploy

1. Copy `.env.example` to `deploy/.env` and fill it in (SMTP, `BASE_URL`, `SITE_ORIGIN`, `CLUB_TIMEZONE`, `ALTCHA_HMAC_KEY`, ...).
2. `cd deploy && docker compose up -d --build` - the portal listens on `127.0.0.1:8000`.
3. Put a TLS reverse proxy in front, for example Caddy:
   ```
   members.example.org { reverse_proxy 127.0.0.1:8000 }
   ```
4. Upload `site/` to any static host (your domain `SITE_ORIGIN`). The gallery page reads `https://members.<your-domain>/public/photos.json`.
5. Back-ups are written to `deploy/backups/` every night; copy them off the server.

Deploy hint: never let a tool overwrite `deploy/.env` on upgrades, it holds your SMTP password.

## Catalogues read from your public site

The portal can read `<section id="rides">` (cards `article.club-ride`) and `<section id="news">` (cards `article.club-news-card`) from `SITE_ORIGIN`. See `site/index.html` for the markup. That is how club rides appear in the "propose a ride" form and in the Telegram group digest.

## Tests

`tests/run_all.sh` runs the offline test-suite: registration, officer approval, gallery publishing and consent, passwords, ALTCHA, contact form, image formats, e-mail rendering, digest, Telegram (mocked). It sets `CLUB_TIMEZONE=America/Los_Angeles` and `CLUB_TZ_LABEL=PT` because the tests assume a US Pacific clock.

## Licence

MIT, see [LICENSE](LICENSE). Bundles [ALTCHA](https://altcha.org) (MIT, `portal/static/ALTCHA-LICENSE.txt`).
