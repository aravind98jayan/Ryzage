"""Scan history in SQLite (standard library). Thread-safe: the folder watcher
writes from a background thread while the UI reads."""

import datetime
import os
import json
import sqlite3
import threading

from ryzage_gui.core import attack, paths

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    path TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT,
    kind TEXT,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha256);
CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scanned_at);
CREATE TABLE IF NOT EXISTS seen (path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime REAL NOT NULL);
CREATE TABLE IF NOT EXISTS techniques (scan_id INTEGER NOT NULL, technique TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_tech_scan ON techniques(scan_id);
CREATE TABLE IF NOT EXISTS trusted (sha256 TEXT PRIMARY KEY, filename TEXT, added_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS known_good (
    hash TEXT NOT NULL, algo TEXT NOT NULL, source TEXT NOT NULL, added_at TEXT NOT NULL,
    PRIMARY KEY (hash, source));
CREATE INDEX IF NOT EXISTS idx_known_source ON known_good(source);
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL, filename TEXT NOT NULL, original_path TEXT NOT NULL,
    stored_path TEXT NOT NULL, verdict TEXT, score INTEGER, quarantined_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS arrivals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, original_path TEXT NOT NULL, stored_path TEXT NOT NULL, started_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS removed (sha256 TEXT PRIMARY KEY, filename TEXT, removed_at TEXT NOT NULL, how TEXT);
CREATE TABLE IF NOT EXISTS vt_usage (day TEXT PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS restored (sha256 TEXT PRIMARY KEY, restored_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fingerprints (
    scan_id INTEGER PRIMARY KEY, sha256 TEXT, imphash TEXT, fuzzy TEXT, fuzzy_block INTEGER, sections TEXT);
CREATE INDEX IF NOT EXISTS idx_fp_imp ON fingerprints(imphash);
CREATE INDEX IF NOT EXISTS idx_fp_block ON fingerprints(fuzzy_block);
CREATE TABLE IF NOT EXISTS notices (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, text TEXT NOT NULL, sig TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL, dismissed INTEGER NOT NULL DEFAULT 0);
"""

HIGH_PREFIXES = ("HIGH", "CRITICAL")
KNOWN_GOOD_NOTE = "known-good: "


def _utc_iso(when=None):
    when = when or datetime.datetime.now(datetime.timezone.utc)
    return when.astimezone(datetime.timezone.utc).isoformat(timespec="seconds")


def _local_day(iso):
    return datetime.datetime.fromisoformat(iso).astimezone().date()
_LIST_COLUMNS = "id, scanned_at, path, filename, sha256, kind, score, verdict"


def day_bounds(day):
    """UTC ISO strings [start, end) covering one local calendar day (handles 23/25-hour days)."""
    local = datetime.datetime.now().astimezone().tzinfo
    start = datetime.datetime.combine(day, datetime.time.min, tzinfo=local)
    end = datetime.datetime.combine(day + datetime.timedelta(days=1), datetime.time.min, tzinfo=local)
    return _utc_iso(start), _utc_iso(end)


def _escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class HistoryStore:
    def __init__(self, db_path=None):
        self._lock = threading.Lock()
        self._closed = False             # a late timer must see this instead of touching the closed connection
        self.recovered_note = ""         # set when a damaged database had to be set aside
        target = db_path or paths.history_db()
        try:
            self._open(target)
        except sqlite3.DatabaseError:
            if target == ":memory:":
                raise
            self._set_aside(target)
            self._open(target)

    def _set_aside(self, target):
        """A corrupt history file must not stop the app from starting: keep it (nothing is deleted) and start fresh."""
        try:
            self._db.close()
        except Exception:  # noqa: BLE001
            pass
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        kept = "{}.damaged-{}".format(target, stamp)
        for suffix in ("", "-wal", "-shm"):
            try:
                os.replace(target + suffix, kept + suffix)
            except OSError:
                pass
        self.recovered_note = ("The history database was damaged and could not be opened, so a new one was started. "
                               "The damaged file was kept as {}. Trusted-file and quarantine records are in that file; "
                               "quarantined files themselves are still in the vault folder.".format(kept))

    def _open(self, target):
        self._db = sqlite3.connect(target, check_same_thread=False, timeout=30)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            try:   # fast, crash-safe writes for a many-small-inserts workload (no-op for in-memory databases)
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.DatabaseError as exc:
                if "malformed" in str(exc) or "not a database" in str(exc):
                    raise
            self._db.executescript(_SCHEMA)
            columns = {r["name"] for r in self._db.execute("PRAGMA table_info(trusted)").fetchall()}
            if "note" not in columns:            # databases from before known-good lists
                self._db.execute("ALTER TABLE trusted ADD COLUMN note TEXT")
            qcolumns = {r["name"] for r in self._db.execute("PRAGMA table_info(quarantine)").fetchall()}
            if "held" not in qcolumns:            # 1 = held by real-time protection, waiting for the user's decision
                self._db.execute("ALTER TABLE quarantine ADD COLUMN held INTEGER NOT NULL DEFAULT 0")
            self._db.commit()
            self._db.execute("SELECT count(*) FROM scans").fetchone()         # touches the pages: surfaces damage now

    def add(self, report, limit=None, when=None):
        risk = report["risk_assessment"]
        path = report.get("file", "")
        row = (
            _utc_iso(when),
            path,
            path.replace("\\", "/").rsplit("/", 1)[-1] or path,
            (report.get("hashes") or {}).get("sha256"),
            (report.get("file_info") or {}).get("kind"),
            int(risk["score"]),
            risk["verdict"],
            json.dumps(report, default=str),
        )
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO scans (scanned_at, path, filename, sha256, kind, score, verdict, report_json) "
                "VALUES (?,?,?,?,?,?,?,?)", row)
            new_id = cur.lastrowid
            if row[3]:
                self._db.execute("DELETE FROM removed WHERE sha256 = ?", (row[3],))
            self._add_fingerprint(new_id, row[3], report.get("similarity"))
            for technique in attack.extract_techniques(report):
                self._db.execute("INSERT INTO techniques (scan_id, technique) VALUES (?,?)", (new_id, technique))
            self._db.commit()
        if limit and self.count() > limit + max(limit // 20, 1):   # amortised: prune in batches, not on every insert
            self.prune(limit)
        return new_id

    def _add_fingerprint(self, scan_id, sha256, fp):
        if not fp or not fp.get("available") or not (fp.get("imphash") or fp.get("fuzzy") or fp.get("section_hashes")):
            return
        from analyzers import similarity
        parsed = similarity.parse(fp.get("fuzzy"))
        self._db.execute("INSERT OR REPLACE INTO fingerprints (scan_id, sha256, imphash, fuzzy, fuzzy_block, sections) "
                         "VALUES (?,?,?,?,?,?)",
                         (scan_id, sha256, fp.get("imphash"), fp.get("fuzzy"), parsed[0] if parsed else None,
                          json.dumps(fp.get("section_hashes") or [])))

    def similar_to(self, report, limit=8, min_fuzzy=40):
        """Earlier scans that look like this file: same imphash, shared PE sections, or a close fuzzy hash.
        Files with the same SHA-256 are the same file, so they are left out. Only scans made since this
        feature existed carry fingerprints."""
        from analyzers import similarity
        fp = report.get("similarity") or {}
        sha = (report.get("hashes") or {}).get("sha256")
        if not fp.get("available"):
            return []
        found = {}
        mine_sections = set(fp.get("section_hashes") or [])

        def note(row, why, rank):
            key = row["sha256"] or row["path"]
            cur = found.get(key)
            if cur is None:
                found[key] = {"filename": row["filename"], "path": row["path"], "sha256": row["sha256"],
                              "verdict": row["verdict"], "score": row["score"], "why": [why], "rank": rank,
                              "scan_id": row["id"]}
            else:
                if why not in cur["why"]:
                    cur["why"].append(why)
                cur["rank"] = max(cur["rank"], rank)

        base = ("SELECT s.id, s.path, s.filename, s.sha256, s.verdict, s.score, f.imphash, f.fuzzy, f.sections "
                "FROM fingerprints f JOIN scans s ON s.id = f.scan_id WHERE (s.sha256 IS NULL OR s.sha256 != ?) ")
        with self._lock:
            rows = []
            if fp.get("imphash"):
                rows += self._db.execute(base + "AND f.imphash = ? ORDER BY s.id DESC LIMIT 200",
                                         (sha or "", fp["imphash"])).fetchall()
            blocks = similarity.comparable_blocks(fp.get("fuzzy") or "")
            if blocks:
                marks = ",".join("?" * len(blocks))
                rows += self._db.execute(base + "AND f.fuzzy_block IN (%s) ORDER BY s.id DESC LIMIT 500" % marks,
                                         (sha or "", *blocks)).fetchall()
            if mine_sections:
                rows += self._db.execute(base + "AND f.sections != '[]' ORDER BY s.id DESC LIMIT 500",
                                         (sha or "",)).fetchall()
        keys = ("id", "path", "filename", "sha256", "verdict", "score", "imphash", "fuzzy", "sections")
        for values in rows:
            row = dict(zip(keys, values))
            if fp.get("imphash") and row["imphash"] == fp["imphash"]:
                note(row, "same imports (imphash)", 90)
            if fp.get("fuzzy") and row["fuzzy"]:
                pct = similarity.compare(fp["fuzzy"], row["fuzzy"])
                if pct >= min_fuzzy:
                    note(row, "content {}% alike".format(pct), pct)
            if mine_sections:
                try:
                    shared = len(mine_sections & set(json.loads(row["sections"] or "[]")))
                except ValueError:
                    shared = 0
                if shared:
                    note(row, "{} identical section(s)".format(shared), 60 + min(shared, 5))
        ranked = sorted(found.values(), key=lambda m: -m["rank"])
        return ranked[:limit]

    def list(self, search="", verdict=None, limit=500, day=None):
        """`day` is a local calendar date (datetime.date): only scans made on that day."""
        query, args = "SELECT {} FROM scans".format(_LIST_COLUMNS), []
        clauses = []
        if day is not None:
            start, end = day_bounds(day)
            clauses.append("scanned_at >= ? AND scanned_at < ?")
            args += [start, end]
        if search:
            like = "%{}%".format(_escape_like(search.strip()))
            clauses.append("(filename LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\')")
            args += [like, like, like]
        if verdict:
            clauses.append("verdict LIKE ?")
            args.append(verdict + "%")
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            return [dict(r) for r in self._db.execute(query, args).fetchall()]

    def get(self, scan_id):
        with self._lock:
            row = self._db.execute("SELECT report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return json.loads(row["report_json"]) if row else None

    def delete(self, ids):
        ids = [int(i) for i in ids]
        if not ids:
            return 0
        with self._lock:
            marks = ",".join("?" * len(ids))
            self._db.execute("DELETE FROM techniques WHERE scan_id IN ({})".format(marks), ids)
            self._db.execute("DELETE FROM fingerprints WHERE scan_id IN ({})".format(marks), ids)
            cur = self._db.execute("DELETE FROM scans WHERE id IN ({})".format(marks), ids)
            self._db.commit()
            return cur.rowcount

    def scans_under(self, folder):
        """Scan rows (id, path) whose file is inside a folder."""
        import os
        base = os.path.normcase(os.path.abspath(folder)).rstrip("\\/") + os.sep
        with self._lock:
            rows = self._db.execute("SELECT id, path FROM scans").fetchall()
        return [{"id": r["id"], "path": r["path"]} for r in rows if os.path.normcase(os.path.abspath(r["path"] or "")).startswith(base)]

    def clear(self):
        with self._lock:
            self._db.execute("DELETE FROM seen")
            self._db.execute("DELETE FROM techniques")
            self._db.execute("DELETE FROM fingerprints")
            self._db.execute("DELETE FROM scans")
            self._db.commit()

    def count(self):
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    def prune(self, keep):
        with self._lock:
            self._db.execute("DELETE FROM techniques WHERE scan_id NOT IN "
                             "(SELECT id FROM scans ORDER BY id DESC LIMIT ?)", (int(keep),))
            self._db.execute("DELETE FROM fingerprints WHERE scan_id NOT IN "
                             "(SELECT id FROM scans ORDER BY id DESC LIMIT ?)", (int(keep),))
            self._db.execute(
                "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)", (int(keep),))
            self._db.commit()

    def is_unchanged(self, path, size, mtime):
        """True if this exact file (same size and modification time) was scanned before."""
        with self._lock:
            row = self._db.execute("SELECT size, mtime FROM seen WHERE path = ?", (path,)).fetchone()
        return bool(row) and row["size"] == size and abs(row["mtime"] - mtime) < 1e-6

    def remember(self, path, size, mtime):
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO seen (path, size, mtime) VALUES (?,?,?)", (path, size, mtime))
            self._db.commit()

    def forget_seen(self):
        with self._lock:
            self._db.execute("DELETE FROM seen")
            self._db.commit()

    # ---- dashboard statistics ------------------------------------------
    def verdict_counts(self, since=None):
        """{verdict-prefix-bucket: count}; since is an aware datetime or None."""
        from ryzage_gui.core.dashboard import verdict_bucket
        query, args = "SELECT verdict, COUNT(*) AS n FROM scans", []
        if since is not None:
            query += " WHERE scanned_at >= ?"
            args.append(_utc_iso(since))
        counts = {}
        with self._lock:
            for row in self._db.execute(query + " GROUP BY verdict", args).fetchall():
                bucket = verdict_bucket(row["verdict"])
                counts[bucket] = counts.get(bucket, 0) + row["n"]
        return counts

    def daily_counts(self, days=7, today=None):
        """Oldest-first [{"date", "total", "high"}] for the last `days` local days."""
        today = today or datetime.datetime.now().astimezone().date()
        first = today - datetime.timedelta(days=days - 1)
        since = datetime.datetime.combine(first, datetime.time.min).astimezone()
        buckets = {first + datetime.timedelta(days=i): {"total": 0, "high": 0} for i in range(days)}
        with self._lock:
            rows = self._db.execute("SELECT scanned_at, verdict FROM scans WHERE scanned_at >= ?",
                                    (_utc_iso(since),)).fetchall()
        for row in rows:
            day = _local_day(row["scanned_at"])
            if day in buckets:
                buckets[day]["total"] += 1
                buckets[day]["high"] += row["verdict"].startswith(HIGH_PREFIXES)
        return [{"date": d, "total": v["total"], "high": v["high"]} for d, v in sorted(buckets.items())]

    def top_techniques(self, since=None, limit=6):
        query = ("SELECT t.technique AS technique, COUNT(*) AS n FROM techniques t "
                 "JOIN scans s ON s.id = t.scan_id")
        args = []
        if since is not None:
            query += " WHERE s.scanned_at >= ?"
            args.append(_utc_iso(since))
        query += " GROUP BY t.technique ORDER BY n DESC, t.technique LIMIT ?"
        args.append(int(limit))
        with self._lock:
            return [(r["technique"], r["n"]) for r in self._db.execute(query, args).fetchall()]

    def scans_for_technique(self, technique, since=None, limit=200):
        """Newest scans (list columns) whose report mapped to an ATT&CK technique."""
        query = ("SELECT {} FROM scans WHERE id IN (SELECT scan_id FROM techniques WHERE technique = ?)"
                 .format(_LIST_COLUMNS))
        args = [technique]
        if since is not None:
            query += " AND scanned_at >= ?"
            args.append(_utc_iso(since))
        query += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            return [dict(r) for r in self._db.execute(query, args).fetchall()]

    def technique_counts(self, since=None):
        """{technique id: number of scans} over the whole history (or since a date), for a Navigator layer."""
        return dict(self.top_techniques(since=since, limit=1000))

    def attention_candidates(self, limit=200, min_score=None):
        """Newest scans that reach the alert score, one per distinct file hash, minus trusted and quarantined
        hashes. With no score (older callers), the HIGH/CRITICAL verdicts are used instead."""
        with self._lock:
            if min_score is None:
                where, args = "(verdict LIKE 'HIGH%' OR verdict LIKE 'CRITICAL%')", []
            else:
                where, args = "score >= ?", [int(min_score)]
            rows = [dict(r) for r in self._db.execute(
                "SELECT {} FROM scans WHERE {} ORDER BY id DESC LIMIT ?".format(_LIST_COLUMNS, where),
                (*args, int(limit))).fetchall()]
            trusted = {r[0] for r in self._db.execute("SELECT sha256 FROM trusted").fetchall()}
            # in the vault (held files are listed separately by held_list(), as their original path is empty now)
            quarantined = {r[0] for r in self._db.execute("SELECT sha256 FROM quarantine").fetchall()}
            removed = {r[0] for r in self._db.execute("SELECT sha256 FROM removed").fetchall()}
        seen, result = set(), []
        for row in rows:
            key = row["sha256"] or row["path"]
            if key in seen or row["sha256"] in trusted or row["sha256"] in quarantined or row["sha256"] in removed:
                continue
            seen.add(key)
            result.append(row)
        return result

    # ---- trusted files -----------------------------------------------------
    def trust(self, sha256, filename="", note=None):
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO trusted (sha256, filename, added_at, note) VALUES (?,?,?,?)",
                             (sha256, filename, _utc_iso(), note))
            self._db.execute("DELETE FROM restored WHERE sha256 = ?", (sha256,))      # the user decided
            self._db.commit()

    def untrust(self, sha256):
        with self._lock:
            self._db.execute("DELETE FROM trusted WHERE sha256 = ?", (sha256,))
            self._db.commit()

    def is_trusted(self, sha256):
        if not sha256:
            return False
        with self._lock:
            return self._db.execute("SELECT 1 FROM trusted WHERE sha256 = ?", (sha256,)).fetchone() is not None

    def trusted_list(self):
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT * FROM trusted ORDER BY added_at DESC").fetchall()]

    # ---- known-good hash lists ---------------------------------------------
    def import_known_good(self, source, hashes, batch=5000, cancel=None):
        """Store (algo, hash) pairs under a list name; returns how many were new. Importing a list again
        refreshes it. Commits in batches so a huge list never holds the lock for long."""
        added, chunk = 0, []
        stamp = _utc_iso()

        def flush():
            nonlocal added, chunk
            if not chunk:
                return
            with self._lock:
                before = self._db.total_changes
                self._db.executemany("INSERT OR IGNORE INTO known_good (hash, algo, source, added_at) VALUES (?,?,?,?)",
                                     chunk)
                self._db.commit()
                added += self._db.total_changes - before
            chunk = []

        for algo, digest in hashes:
            if cancel is not None and cancel():
                break
            chunk.append((digest, algo, source, stamp))
            if len(chunk) >= batch:
                flush()
        flush()
        return added

    def known_good_match(self, hashes, algos=None):
        """First list name that contains any of the given hashes ({"md5","sha1","sha256"} dict), else None.
        `algos` limits which hash types are looked up (e.g. ("sha256",))."""
        wanted = [(v.lower(), k) for k, v in (hashes or {}).items()
                  if isinstance(v, str) and v and (algos is None or k in algos)]
        with self._lock:
            for digest, algo in wanted:
                row = self._db.execute("SELECT source FROM known_good WHERE hash = ? AND algo = ? LIMIT 1",
                                       (digest, algo)).fetchone()
                if row:
                    return row["source"]
        return None

    def known_good_sources(self):
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT source, COUNT(*) AS hashes, MIN(added_at) AS added_at FROM known_good "
                "GROUP BY source ORDER BY added_at DESC").fetchall()]

    def remove_known_good_source(self, source):
        """Delete a list and every file it auto-trusted. Returns the number of hashes removed."""
        with self._lock:
            cur = self._db.execute("DELETE FROM known_good WHERE source = ?", (source,))
            self._db.execute("DELETE FROM trusted WHERE note = ?", (KNOWN_GOOD_NOTE + source,))
            self._db.commit()
            return cur.rowcount

    # ---- files waiting to be scanned (hold-on-arrival journal) ---------------
    def add_arrival(self, original_path, stored_path):
        with self._lock:
            cur = self._db.execute("INSERT INTO arrivals (original_path, stored_path, started_at) VALUES (?,?,?)",
                                   (original_path, stored_path, _utc_iso()))
            self._db.commit()
            return cur.lastrowid

    def remove_arrival(self, arrival_id):
        with self._lock:
            self._db.execute("DELETE FROM arrivals WHERE id = ?", (arrival_id,))
            self._db.commit()

    def arrivals_list(self):
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT * FROM arrivals ORDER BY id").fetchall()]

    # ---- quarantine records ------------------------------------------------
    def add_quarantine(self, sha256, filename, original_path, stored_path, verdict, score, held=False, when=None):
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO quarantine (sha256, filename, original_path, stored_path, verdict, score, quarantined_at, held) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (sha256, filename, original_path, stored_path, verdict, score, _utc_iso(when), 1 if held else 0))
            self._db.execute("DELETE FROM restored WHERE sha256 = ?", (sha256,))      # the user decided
            self._db.commit()
            return cur.lastrowid

    def quarantine_list(self):
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT * FROM quarantine ORDER BY id DESC").fetchall()]

    def held_list(self):
        """Files real-time protection moved to the vault that still wait for the user's decision, newest first."""
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT * FROM quarantine WHERE held = 1 ORDER BY id DESC").fetchall()]

    def set_held(self, qid, held):
        with self._lock:
            self._db.execute("UPDATE quarantine SET held = ? WHERE id = ?", (1 if held else 0, qid))
            self._db.commit()

    def latest_scan_id(self, sha256):
        with self._lock:
            row = self._db.execute("SELECT id FROM scans WHERE sha256 = ? ORDER BY id DESC LIMIT 1", (sha256,)).fetchone()
        return row["id"] if row else None

    def mark_removed(self, sha256, filename="", how="deleted"):
        """Remember that the user deleted this file, so it stops appearing under Needs attention."""
        if not sha256:
            return
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO removed (sha256, filename, removed_at, how) VALUES (?,?,?,?)",
                             (sha256, filename, _utc_iso(), how))
            self._db.execute("DELETE FROM restored WHERE sha256 = ?", (sha256,))      # the user decided
            self._db.commit()

    def get_quarantine(self, qid):
        with self._lock:
            row = self._db.execute("SELECT * FROM quarantine WHERE id = ?", (qid,)).fetchone()
        return dict(row) if row else None

    def remove_quarantine(self, qid):
        with self._lock:
            self._db.execute("DELETE FROM quarantine WHERE id = ?", (qid,))
            self._db.commit()

    # ---- files the user took back out of the vault ---------------------------
    def mark_restored(self, sha256):
        """A restored file stays under Needs attention (and real-time protection leaves it alone) until the user
        trusts, quarantines or deletes it."""
        if sha256:
            with self._lock:
                self._db.execute("INSERT OR REPLACE INTO restored (sha256, restored_at) VALUES (?,?)", (sha256, _utc_iso()))
                self._db.commit()

    def is_restored(self, sha256):
        if not sha256:
            return False
        with self._lock:
            return self._db.execute("SELECT 1 FROM restored WHERE sha256 = ?", (sha256,)).fetchone() is not None

    # ---- banners shown in the sidebar (vault reminders and expiry notices) ----
    def set_notice(self, kind, text, sig=""):
        """Show a banner. The same kind with the same signature keeps its dismissed state, so a dismissed reminder
        does not come back until something about it changes."""
        with self._lock:
            row = self._db.execute("SELECT id, sig, dismissed FROM notices WHERE kind = ? ORDER BY id DESC LIMIT 1",
                                   (kind,)).fetchone()
            if row and row["sig"] == sig and kind == "reminder":
                self._db.execute("UPDATE notices SET text = ? WHERE id = ?", (text, row["id"]))
            else:
                if kind == "reminder":
                    self._db.execute("DELETE FROM notices WHERE kind = 'reminder'")
                self._db.execute("INSERT INTO notices (kind, text, sig, created_at) VALUES (?,?,?,?)",
                                 (kind, text, sig, _utc_iso()))
            self._db.commit()

    def clear_notices(self, kind):
        with self._lock:
            self._db.execute("DELETE FROM notices WHERE kind = ?", (kind,))
            self._db.commit()

    def notices(self):
        """Banners that have not been dismissed, oldest first."""
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT * FROM notices WHERE dismissed = 0 ORDER BY id").fetchall()]

    def dismiss_notice(self, notice_id):
        with self._lock:
            self._db.execute("UPDATE notices SET dismissed = 1 WHERE id = ?", (notice_id,))
            self._db.commit()

    # ---- VirusTotal usage (lookups made by this app) -----------------------
    def record_vt_lookup(self, day=None, n=1):
        day = (day or datetime.date.today()).isoformat()
        with self._lock:
            self._db.execute("INSERT INTO vt_usage (day, count) VALUES (?, ?) "
                             "ON CONFLICT(day) DO UPDATE SET count = count + excluded.count", (day, n))
            self._db.commit()

    def vt_today(self, day=None):
        day = (day or datetime.date.today()).isoformat()
        with self._lock:
            row = self._db.execute("SELECT count FROM vt_usage WHERE day = ?", (day,)).fetchone()
        return row["count"] if row else 0

    def close(self):
        with self._lock:
            self._db.close()
            self._closed = True

    @property
    def closed(self):
        return self._closed
