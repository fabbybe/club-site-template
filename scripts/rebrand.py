#!/usr/bin/env python3
"""Replace the template placeholders with your club's details.

  python3 scripts/rebrand.py --name "Riverside Riders" --domain my-club.example --email info@my-club.example

Rewrites portal/, site/, tests/ and deploy/ in place (commit first so you can review the diff).
Defaults to the 'members.<domain>' and 'photos.<domain>' sub-domains used in the examples.
"""
import argparse, os

ap = argparse.ArgumentParser()
ap.add_argument("--name", required=True, help="club name, e.g. 'Riverside Riders'")
ap.add_argument("--domain", required=True, help="public website domain, e.g. my-club.example")
ap.add_argument("--email", required=True, help="club contact / first officer e-mail")
ap.add_argument("--bot", default=None, help="Telegram bot username (optional)")
a = ap.parse_args()
bot = a.bot or "".join(c for c in a.name if c.isalnum()) + "Bot"
pairs = [("admin@example.org", a.email), ("members.example.org", "members." + a.domain),
         ("photos.example.org", "photos." + a.domain), ("stats.example.org", "stats." + a.domain),
         ("example.org", a.domain), ("EXAMPLE CLUB", a.name.upper()), ("Example Club", a.name),
         ("ExampleClubBot", bot), ("ExampleClub-", "".join(c for c in a.name if c.isalnum()) + "-")]
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
n = 0
for top in ("portal", "site", "tests", "deploy", "README.md", ".env.example"):
    p = os.path.join(root, top)
    walk = [(p, [], [""])] if os.path.isfile(p) else os.walk(p)
    for d, _, fs in walk:
        for f in fs:
            fp = os.path.join(d, f) if f else d
            if fp.endswith((".png", ".webp", ".jpg", ".ico")) or f in ("altcha.min.js", ".env.backup") or "ALTCHA" in fp:
                continue
            try:
                s = open(fp, encoding="utf-8").read()
            except (UnicodeDecodeError, IsADirectoryError):
                continue
            o = s
            for x, y in pairs:
                s = s.replace(x, y)
            if s != o:
                open(fp, "w", encoding="utf-8").write(s); n += 1
print(f"updated {n} files. Now replace portal/static/logo.* and site/assets/images/logo.png with your own logo.")
