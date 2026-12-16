"""Databáze otisků (SHA-256) známého malwaru, uložená v SQLite."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Iterable

# SHA-256 standardního testovacího souboru EICAR (neškodný, slouží k ověření funkce).
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

BUILTIN_SIGNATURES = {
    EICAR_SHA256: "EICAR-Test-File (testovací soubor, není nebezpečný)",
}


class SignatureDB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._local = threading.local()
        self._write_lock = threading.Lock()
        conn = self._conn()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sha256 (
                hash BLOB PRIMARY KEY,
                name TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            """
        )
        self.add_many(BUILTIN_SIGNATURES.items())

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return conn

    @staticmethod
    def _key(sha256_hex: str) -> bytes:
        return bytes.fromhex(sha256_hex)

    def lookup(self, sha256_hex: str) -> str | None:
        row = self._conn().execute(
            "SELECT name FROM sha256 WHERE hash = ?", (self._key(sha256_hex),)
        ).fetchone()
        return row[0] if row else None

    def add_many(self, items: Iterable[tuple[str, str]], batch: int = 50_000) -> int:
        """Vloží dvojice (sha256_hex, název). Vrací počet nově přidaných."""
        conn = self._conn()
        added = 0
        buf: list[tuple[bytes, str]] = []
        with self._write_lock:
            before = self.count()
            for sha, name in items:
                sha = sha.strip().lower()
                if len(sha) != 64:
                    continue
                try:
                    buf.append((self._key(sha), name))
                except ValueError:
                    continue
                if len(buf) >= batch:
                    conn.executemany("INSERT OR IGNORE INTO sha256 VALUES (?, ?)", buf)
                    conn.commit()
                    buf.clear()
            if buf:
                conn.executemany("INSERT OR IGNORE INTO sha256 VALUES (?, ?)", buf)
                conn.commit()
            added = self.count() - before
        return added

    def count(self) -> int:
        return self._conn().execute("SELECT COUNT(*) FROM sha256").fetchone()[0]

    def get_meta(self, key: str) -> str | None:
        row = self._conn().execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        conn = self._conn()
        conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
        conn.commit()
