"""Karanténa: zneškodněné (zakódované) soubory, které lze obnovit nebo smazat."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

KEY = 0xA5
_TABLE = bytes(b ^ KEY for b in range(256))
CHUNK = 1024 * 1024


def _transcode(src: Path, dst: Path) -> None:
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            chunk = fin.read(CHUNK)
            if not chunk:
                break
            fout.write(chunk.translate(_TABLE))


class Quarantine:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def add(self, path: str, detection: str, sha256: str | None = None) -> str:
        """Přesune soubor do karantény. Vrací ID položky."""
        src = Path(path)
        item_id = uuid.uuid4().hex
        blob = self.dir / f"{item_id}.bin"
        meta = self.dir / f"{item_id}.json"
        _transcode(src, blob)
        try:
            os.remove(src)
        except OSError:
            blob.unlink(missing_ok=True)
            raise
        meta.write_text(
            json.dumps(
                {
                    "id": item_id,
                    "original_path": str(src),
                    "detection": detection,
                    "sha256": sha256,
                    "size": blob.stat().st_size,
                    "date": time.strftime("%Y-%m-%d %H:%M:%S"),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        return item_id

    def list(self) -> list[dict]:
        items = []
        for meta in self.dir.glob("*.json"):
            try:
                items.append(json.loads(meta.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        items.sort(key=lambda i: i.get("date", ""), reverse=True)
        return items

    def _get(self, item_id: str) -> dict:
        return json.loads((self.dir / f"{item_id}.json").read_text(encoding="utf-8"))

    def restore(self, item_id: str, target: str | None = None) -> str:
        info = self._get(item_id)
        dst = Path(target or info["original_path"])
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            stem, suffix, n = dst.stem, dst.suffix, 1
            while dst.exists():
                dst = dst.with_name(f"{stem} (obnoveno {n}){suffix}")
                n += 1
        _transcode(self.dir / f"{item_id}.bin", dst)
        self.delete(item_id)
        return str(dst)

    def delete(self, item_id: str) -> None:
        (self.dir / f"{item_id}.bin").unlink(missing_ok=True)
        (self.dir / f"{item_id}.json").unlink(missing_ok=True)
