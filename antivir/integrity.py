"""Kontrola vlastních souborů: nezměnil někdo program Antivir nebo jeho pravidla?

Při sestavení se ke každému souboru instalace uloží otisk SHA-256 (manifest.json). Antivir
po spuštění a pak jednou denně ověří, že soubory sedí a že do jeho složky nikdo nepřidal
knihovnu nebo program (podvržená DLL by se načetla do Antiviru). Manifest by šlo podvrhnout
spolu se soubory, ale jen s právy správce – i tak kontrola zachytí běžné pokusy o vyřazení ochrany.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

MANIFEST = "manifest.json"
CODE_EXT = {".exe", ".dll", ".pyd", ".sys", ".ocx", ".cpl", ".yar", ".yara"}
IGNORED_PREFIXES = ("unins",)  # odinstalátor Inno Setup (unins000.exe, unins000.dat)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ignored(rel: str) -> bool:
    name = rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name == MANIFEST or name.startswith(IGNORED_PREFIXES) or "__pycache__" in rel


def build(root: Path, version: str = "") -> dict:
    files = {}
    for path in sorted(Path(root).rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if not _ignored(rel):
            files[rel] = sha256(path)
    return {"version": version, "files": files}


@dataclass
class Report:
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    checked: int = 0

    @property
    def ok(self) -> bool:
        return not (self.modified or self.missing or self.added)

    def summary(self, limit: int = 6) -> str:
        parts = []
        for label, items in (("změněné", self.modified), ("chybějící", self.missing), ("přidané", self.added)):
            if items:
                more = f" a další ({len(items) - limit})" if len(items) > limit else ""
                parts.append(f"{label}: " + ", ".join(items[:limit]) + more)
        return "; ".join(parts)


def verify(root: Path, manifest: dict) -> Report:
    root = Path(root)
    expected: dict = manifest.get("files") or {}
    rep = Report()
    for rel, digest in expected.items():
        path = root / rel
        try:
            actual = sha256(path)
        except FileNotFoundError:
            rep.missing.append(rel)
            continue
        except OSError:
            continue  # soubor je právě zamčený – zkusí se příště
        rep.checked += 1
        if actual != digest:
            rep.modified.append(rel)
    known = {k.lower() for k in expected}
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in CODE_EXT:
            continue
        rel = path.relative_to(root).as_posix()
        if rel.lower() not in known and not _ignored(rel):
            rep.added.append(rel)
    return rep


def install_root() -> Path | None:
    """Složka nainstalovaného programu (jen u sestaveného Antivir.exe)."""
    if not getattr(sys, "frozen", False):
        return None
    return Path(sys.executable).resolve().parent


def manifest_path(root: Path) -> Path:
    from .config import resource_dir

    candidate = resource_dir() / MANIFEST
    return candidate if candidate.exists() else root / "_internal" / "antivir" / MANIFEST


def check_installation() -> Report | None:
    """None = nelze ověřit (spuštěno ze zdrojových kódů nebo chybí manifest)."""
    root = install_root()
    if root is None:
        return None
    path = manifest_path(root)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        log.warning("Kontrola souborů: chybí %s", path)
        return Report(missing=[os.path.relpath(path, root)])
    except (OSError, ValueError) as exc:
        log.warning("Kontrola souborů: manifest nelze načíst: %s", exc)
        return Report(modified=[os.path.relpath(path, root)])
    rep = verify(root, manifest)
    if rep.ok:
        log.info("Kontrola souborů Antiviru: v pořádku (%d souborů)", rep.checked)
    else:
        log.warning("Kontrola souborů Antiviru: %s", rep.summary())
    return rep


def main(argv: list[str] | None = None) -> int:
    """python -m antivir.integrity <složka> [verze] – vytvoří manifest (používá build)."""
    args = argv if argv is not None else sys.argv[1:]
    root = Path(args[0])
    version = args[1] if len(args) > 1 else ""
    data = build(root, version)
    target = root / "_internal" / "antivir" / MANIFEST
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=0, sort_keys=True), encoding="utf-8")
    print(f"Manifest: {len(data['files'])} files -> {target}")  # ASCII – konzole CI je cp1252
    return 0


if __name__ == "__main__":
    sys.exit(main())
