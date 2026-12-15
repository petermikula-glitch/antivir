"""Detekce pomocí YARA pravidel (volitelné – vyžaduje balíček yara-python)."""

from __future__ import annotations

import logging
from pathlib import Path

from .heuristics import MALWARE, SUSPICIOUS, Finding

log = logging.getLogger(__name__)

try:
    import yara  # type: ignore
except Exception:  # pragma: no cover - závisí na instalaci
    yara = None


class YaraEngine:
    def __init__(self, rule_dirs: list[Path]):
        self.rules = None
        self.rule_files: list[str] = []
        self.error: str | None = None
        if yara is None:
            self.error = "balíček yara-python není nainstalován"
            return
        self.reload(rule_dirs)

    @property
    def available(self) -> bool:
        return self.rules is not None

    def reload(self, rule_dirs: list[Path]) -> None:
        if yara is None:
            return
        sources: dict[str, str] = {}
        for directory in rule_dirs:
            if not directory.is_dir():
                continue
            for f in sorted(directory.iterdir()):
                if f.suffix.lower() in (".yar", ".yara"):
                    # Každé pravidlo zkompilujeme zvlášť, aby jedno vadné nerozbilo ostatní.
                    try:
                        yara.compile(filepath=str(f))
                    except Exception as exc:
                        log.warning("Pravidlo %s nelze načíst: %s", f, exc)
                        continue
                    sources[f"ns{len(sources)}"] = str(f)
        self.rule_files = list(sources.values())
        if not sources:
            self.rules = None
            self.error = "žádná YARA pravidla"
            return
        try:
            self.rules = yara.compile(filepaths=sources)
            self.error = None
        except Exception as exc:
            self.rules = None
            self.error = str(exc)
            log.error("Kompilace YARA pravidel selhala: %s", exc)

    def match(self, data: bytes) -> list[Finding]:
        if self.rules is None:
            return []
        try:
            matches = self.rules.match(data=data, timeout=30)
        except Exception as exc:
            log.debug("YARA chyba: %s", exc)
            return []
        findings = []
        for m in matches:
            severity = MALWARE if str(m.meta.get("severity", "")).lower() == "malware" else SUSPICIOUS
            desc = m.meta.get("description") or m.rule
            findings.append(Finding(severity, "yara", f"{m.rule} – {desc}" if desc != m.rule else m.rule))
        return findings
