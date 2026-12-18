"""Cache local SQLite pour les résultats d'enrichissement."""
import json
import sqlite3
import time


class Cache:
    def __init__(self, path=".pyhunter_cache.sqlite", ttl=7 * 86400):
        self.ttl = ttl
        self.conn = sqlite3.connect(str(path))
        self.conn.execute("CREATE TABLE IF NOT EXISTS ioc (key TEXT PRIMARY KEY, ts REAL, data TEXT)")
        self.conn.commit()

    def get(self, key):
        row = self.conn.execute("SELECT ts, data FROM ioc WHERE key=?", (key,)).fetchone()
        if not row or time.time() - row[0] > self.ttl:
            return None
        return json.loads(row[1])

    def set(self, key, data):
        self.conn.execute("INSERT OR REPLACE INTO ioc VALUES (?,?,?)", (key, time.time(), json.dumps(data)))
        self.conn.commit()

    def close(self):
        self.conn.close()
