"""Mezipaměť výsledků skenování.

U souboru, který se od posledního skenu nezměnil (stejná velikost a čas změny), se
uloží jeho otisk SHA-256. Při dalším skenu se soubor nečte – otisk se jen znovu
porovná s (možná aktualizovanou) databází signatur. YARA a heuristika se znovu
spouštějí jen tehdy, když se změnila pravidla nebo nastavení („generace“).
Ukládají se jen čisté výsledky.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

MAX_ENTRIES = 2_000_000
BATCH = 500


class ScanCache:
    def __init__(self, path: Path):
        self.path = path
        self._local = threading.local()
        self._lock = threading.Lock()
        self._pending: list[tuple] = []
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._conn()
        conn.execute("CREATE TABLE IF NOT EXISTS clean (path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, "
                     "gen TEXT, sha TEXT)")
        conn.commit()

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return conn

    @staticmethod
    def _key(path: str) -> str:
        return os.path.normcase(os.path.abspath(path))

    def lookup(self, path: str, st: os.stat_result, generation: str) -> str | None:
        """Otisk SHA-256 nezměněného čistého souboru, jinak None."""
        row = self._conn().execute("SELECT size, mtime, gen, sha FROM clean WHERE path = ?",
                                   (self._key(path),)).fetchone()
        if row and row[0] == st.st_size and row[1] == st.st_mtime_ns and row[2] == generation:
            return row[3]
        return None

    def mark_clean(self, path: str, st: os.stat_result, generation: str, sha: str) -> None:
        with self._lock:
            self._pending.append((self._key(path), st.st_size, st.st_mtime_ns, generation, sha))
            if len(self._pending) >= BATCH:
                self._flush_locked()

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        if not self._pending:
            return
        conn = self._conn()
        conn.executemany("INSERT OR REPLACE INTO clean VALUES (?, ?, ?, ?, ?)", self._pending)
        conn.commit()
        self._pending.clear()

    def forget(self, path: str) -> None:
        conn = self._conn()
        conn.execute("DELETE FROM clean WHERE path = ?", (self._key(path),))
        conn.commit()

    def count(self) -> int:
        self.flush()
        return self._conn().execute("SELECT COUNT(*) FROM clean").fetchone()[0]

    def clear(self) -> None:
        with self._lock:
            self._pending.clear()
            conn = self._conn()
            conn.execute("DELETE FROM clean")
            conn.commit()

    def prune(self, generation: str) -> None:
        """Smaže záznamy jiné generace pravidel a hlídá velikost."""
        self.flush()
        conn = self._conn()
        conn.execute("DELETE FROM clean WHERE gen != ?", (generation,))
        conn.commit()
        if self.count() > MAX_ENTRIES:
            self.clear()
