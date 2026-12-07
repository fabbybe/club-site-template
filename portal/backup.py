"""Daily backup of the members' portal: consistent SQLite snapshot + media, 14-day rotation.

Runs as the `backup` service (same image). Writes to BACKUP_DIR (a host folder outside the
Docker volume). Media files never change once written (random names), so unchanged files are
hard-linked to the previous snapshot: 14 daily snapshots cost little more than one.
Usage: python backup.py --loop   (daily at BACKUP_HOUR Pacific)   |   python backup.py --now
"""
import json, os, shutil, sqlite3, sys, time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

DATA_DIR = os.environ.get("DATA_DIR", "/data")
BACKUP_DIR = os.environ.get("BACKUP_DIR", "/backups")
KEEP_DAYS = int(os.environ.get("BACKUP_KEEP_DAYS", "14"))
HOUR = int(os.environ.get("BACKUP_HOUR", "3"))
PT = ZoneInfo(os.environ.get("CLUB_TIMEZONE", "UTC"))


def log(*a):
    print(datetime.now(PT).strftime("%Y-%m-%d %H:%M:%S %Z"), *a, flush=True)


def snapshots():
    if not os.path.isdir(BACKUP_DIR):
        return []
    return sorted(d for d in os.listdir(BACKUP_DIR) if len(d) == 10 and d[4] == "-" and os.path.isdir(os.path.join(BACKUP_DIR, d)))


def run_backup():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    day = datetime.now(PT).strftime("%Y-%m-%d")
    prev = [s for s in snapshots() if s != day]
    prev_dir = os.path.join(BACKUP_DIR, prev[-1]) if prev else None
    tmp = os.path.join(BACKUP_DIR, f".tmp-{day}")
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    # 1) consistent database copy (online backup API, safe while the app is writing)
    src = sqlite3.connect(os.path.join(DATA_DIR, "portal.sqlite3"), timeout=60)
    dst = sqlite3.connect(os.path.join(tmp, "portal.sqlite3"))
    src.backup(dst)
    src.close()
    ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
    counts = {t: dst.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
              for t in ("users", "photos", "personal_photos", "messages", "rides", "listings")
              if dst.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()}
    dst.close()
    if ok != "ok":
        raise RuntimeError(f"integrity_check failed: {ok}")
    # 2) media, hard-linking unchanged files to the previous snapshot
    copied = linked = nbytes = 0
    msrc = os.path.join(DATA_DIR, "media")
    for root, _, files in os.walk(msrc):
        rel = os.path.relpath(root, msrc)
        os.makedirs(os.path.join(tmp, "media", rel), exist_ok=True)
        for f in files:
            s = os.path.join(root, f)
            d = os.path.join(tmp, "media", rel, f)
            p = os.path.join(prev_dir, "media", rel, f) if prev_dir else None
            st = os.stat(s)
            if p and os.path.exists(p) and os.stat(p).st_size == st.st_size:
                os.link(p, d)
                linked += 1
            else:
                shutil.copy2(s, d)
                copied += 1
                nbytes += st.st_size
    manifest = {"date": day, "created": datetime.now(PT).isoformat(), "db_integrity": ok, "rows": counts,
                "media_copied": copied, "media_linked": linked, "bytes_copied": nbytes}
    with open(os.path.join(tmp, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
    final = os.path.join(BACKUP_DIR, day)
    shutil.rmtree(final, ignore_errors=True)
    os.rename(tmp, final)
    # 3) rotation: keep the newest KEEP_DAYS snapshots
    for old in snapshots()[:-KEEP_DAYS]:
        shutil.rmtree(os.path.join(BACKUP_DIR, old), ignore_errors=True)
        log("rotated out", old)
    log("backup ok", json.dumps(manifest))
    return manifest


def seconds_until_next():
    n = datetime.now(PT)
    t = n.replace(hour=HOUR, minute=30, second=0, microsecond=0)
    if t <= n:
        t += timedelta(days=1)
    return (t - n).total_seconds()


if __name__ == "__main__":
    if "--now" in sys.argv:
        run_backup()
        sys.exit(0)
    log(f"backup service started: daily at {HOUR}:30 Pacific, keep {KEEP_DAYS} days, dir {BACKUP_DIR}")
    today = datetime.now(PT).strftime("%Y-%m-%d")
    if today not in snapshots():
        try:
            run_backup()
        except Exception as e:
            log("BACKUP FAILED", type(e).__name__, e)
    while True:
        time.sleep(seconds_until_next())
        for attempt in range(3):
            try:
                run_backup()
                break
            except Exception as e:
                log("BACKUP FAILED", type(e).__name__, e)
                time.sleep(600)
