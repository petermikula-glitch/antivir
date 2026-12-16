"""Detekce pomocí YARA pravidel (volitelné – vyžaduje balíček yara-python)."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

from .heuristics import MALWARE, SUSPICIOUS, Finding

log = logging.getLogger(__name__)

try:
    import yara  # type: ignore
except Exception:  # pragma: no cover - závisí na instalaci
    yara = None


TOOL_MARKERS = ("HKTL", "HACKTOOL", "PUA", "INDICATOR", "SUSP", "GEN_", "GENERIC")


def severity_for(rule: str, meta: dict) -> str:
    """Rozhodne závažnost nálezu podle metadat pravidla.

    Vlastní pravidla: meta severity = "malware". Pravidla YARA Forge mají skóre 0–100;
    jako škodlivé bereme jen skóre ≥ 85 u pravidel na konkrétní malware, ostatní (nástroje,
    obecné indikátory) jsou jen podezřelé a do karantény se automaticky nepřesouvají.
    """
    if str(meta.get("severity", "")).lower() == "malware":
        return MALWARE
    try:
        score = int(meta.get("score", 0))
    except (TypeError, ValueError):
        score = 0
    upper = rule.upper()
    if score >= 85 and not any(m in upper for m in TOOL_MARKERS):
        return MALWARE
    return SUSPICIOUS


class YaraEngine:
    def __init__(self, rule_dirs: list[Path], cache_path: Path | None = None):
        self.rules = None
        self.rule_files: list[str] = []
        self.error: str | None = None
        self.cache_path = cache_path
        self.fingerprint = ""
        if yara is None:
            self.error = "balíček yara-python není nainstalován"
            return
        self.reload(rule_dirs)

    @property
    def available(self) -> bool:
        return self.rules is not None

    @staticmethod
    def _fingerprint(files: list[Path]) -> str:
        parts = [getattr(yara, "__version__", "")]
        for f in files:
            try:
                st = f.stat()
            except OSError:
                continue
            parts.append(f"{f}|{st.st_size}|{st.st_mtime_ns}")
        return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()

    def _load_cache(self, fingerprint: str, files: list[Path]) -> bool:
        if not self.cache_path:
            return False
        meta = self.cache_path.with_suffix(".json")
        try:
            stored = json.loads(meta.read_text(encoding="utf-8"))
            if stored.get("fingerprint") != fingerprint:
                return False
            self.rules = yara.load(str(self.cache_path))
            self.rule_files = stored.get("files", [])
            self.error = None
            return True
        except Exception:
            return False

    def _save_cache(self, fingerprint: str) -> None:
        if not self.cache_path or self.rules is None:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.rules.save(str(self.cache_path))
            self.cache_path.with_suffix(".json").write_text(
                json.dumps({"fingerprint": fingerprint, "files": self.rule_files}), encoding="utf-8")
        except Exception as exc:
            log.debug("Mezipaměť YARA nelze uložit: %s", exc)

    def reload(self, rule_dirs: list[Path]) -> None:
        if yara is None:
            return
        files = [f for d in rule_dirs if d.is_dir() for f in sorted(d.iterdir())
                 if f.suffix.lower() in (".yar", ".yara")]
        fingerprint = self._fingerprint(files)
        self.fingerprint = fingerprint[:16]
        if self._load_cache(fingerprint, files):
            return
        sources: dict[str, str] = {}
        for f in files:
            # Každý soubor zkompilujeme zvlášť, aby jeden vadný nerozbil ostatní.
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
            return
        self._save_cache(fingerprint)

    def match_process(self, pid: int, timeout: int = 20) -> list[Finding]:
        """Prohledá paměť běžícího procesu (malware, který žije jen v paměti). Nálezy jsou vždy jen
        „podezřelé“ – v paměti bývají i cizí data (stažené stránky, texty)."""
        if self.rules is None:
            return []
        try:
            matches = self.rules.match(pid=int(pid), timeout=timeout)
        except Exception as exc:  # proces skončil, je chráněný nebo vypršel čas
            log.debug("YARA (paměť PID %s): %s", pid, exc)
            return []
        findings = []
        for m in matches:
            desc = m.meta.get("description") or m.rule
            text = f"{m.rule} – {desc}" if desc != m.rule else m.rule
            findings.append(Finding(SUSPICIOUS, "paměť", f"V paměti procesu: {text}"))
        return findings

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
            severity = severity_for(m.rule, m.meta)
            desc = m.meta.get("description") or m.rule
            findings.append(Finding(severity, "yara", f"{m.rule} – {desc}" if desc != m.rule else m.rule))
        return findings
