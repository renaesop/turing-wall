import json
import sqlite3
from contextlib import contextmanager


class State:
    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with self.connect() as db:
            db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,ts INTEGER,payload TEXT,status TEXT);
            CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
            CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY,action TEXT,created INTEGER,
              expires INTEGER,host TEXT,expression TEXT UNIQUE,hits INTEGER DEFAULT 0,last_hit INTEGER);
            CREATE TABLE IF NOT EXISTS overrides(host TEXT,ja4 TEXT,asn INTEGER,benign INTEGER,
              PRIMARY KEY(host,ja4,asn));
            CREATE TABLE IF NOT EXISTS audit(ts INTEGER,operation TEXT,target TEXT);
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def get(self, key, default=None):
        with self.connect() as db:
            row = db.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
            return json.loads(row[0]) if row else default

    def set(self, key, value):
        with self.connect() as db:
            db.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", (key, json.dumps(value)))

    def rows(self, sql, *params):
        with self.connect() as db:
            return [dict(r) for r in db.execute(sql, params)]

    def audit(self, now, op, target):
        with self.connect() as db:
            db.execute("INSERT INTO audit VALUES(?,?,?)", (now, op, target))

    def event(self, id):
        rows = self.rows("SELECT * FROM events WHERE id=?", id)
        if not rows:
            raise ValueError("事件不存在")
        item = rows[0]
        return dict(json.loads(item["payload"]), status=item["status"])

    def events(self):
        return [
            dict(json.loads(r["payload"]), status=r["status"])
            for r in self.rows("SELECT * FROM events ORDER BY ts DESC,rowid DESC LIMIT 100")
        ]

    def rules(self):
        return self.rows("SELECT * FROM rules ORDER BY expires")

    def overrides(self):
        return self.rows("SELECT * FROM overrides ORDER BY host,ja4,asn")
