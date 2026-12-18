"""Detekce pomocí YARA pravidel (volitelné – vyžaduje balíček yara-python)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import threading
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


RULE_SUFFIXES = (".yar", ".yara", ".yar.gz")


def _read_rule_text(path: Path) -> str:
    """Text pravidel; YARA Forge je uložený komprimovaný (viz yara_forge.RULE_FILE)."""
    if path.name.lower().endswith(".gz"):
        data = gzip.decompress(path.read_bytes())
    else:
        data = path.read_bytes()
    return data.decode("utf-8", "replace")


_LOAD_LOCK = threading.Lock()  # načítání na pozadí a ruční znovunačtení se nesmí překrývat
LOAD_WAIT = 120  # jak dlouho nejvýš čeká kontrola souboru na pravidla načítaná na pozadí (s)


class YaraEngine:
    loading = False  # pravidla se načítají na pozadí

    def __init__(self, rule_dirs: list[Path], cache_path: Path | None = None, background: bool = False):
        """`background=True`: pravidla se načtou ve vlákně (rychlejší start programu); otisk pravidel
        je známý hned, kontroly souborů na načtení počkají."""
        self.rules = None
        self.rule_files: list[str] = []
        self.error: str | None = None
        self.cache_path = cache_path
        self.fingerprint = ""
        self.loading = False
        self._ready = threading.Event()
        if yara is None:
            self.error = "balíček yara-python není nainstalován"
            self._ready.set()
            return
        if background:
            self.loading = True
            self.fingerprint = self._fingerprint(self._rule_files(rule_dirs))[:16]
            threading.Thread(target=self.reload, args=(rule_dirs,), daemon=True, name="yara-load").start()
        else:
            self.reload(rule_dirs)

    @property
    def available(self) -> bool:
        """Pravidla jsou načtená, nebo se právě načítají (kontrola souboru na ně počká)."""
        return self.rules is not None or self.loading

    def wait_ready(self, timeout: float = LOAD_WAIT) -> bool:
        return self._ready.wait(timeout)

    @staticmethod
    def _rule_files(rule_dirs: list[Path]) -> list[Path]:
        return [f for d in rule_dirs if d.is_dir() for f in sorted(d.iterdir())
                if f.name.lower().endswith(RULE_SUFFIXES)]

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
            self.rules = yara.load(file=io.BytesIO(gzip.decompress(self.cache_path.read_bytes())))
            self.rule_files = stored.get("files", [])
            self.error = None
            return True
        except Exception:
            return False

    def _save_cache(self, fingerprint: str, rules) -> None:
        """Uloží zkompilovaná pravidla. Musí proběhnout dřív, než se pravidla začnou používat:
        ukládání pravidel, se kterými jiné vlákno právě kontroluje soubor, shodí libyara (segfault)."""
        if not self.cache_path or rules is None:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            buf = io.BytesIO()
            rules.save(file=buf)
            # komprimovaně: zkompilovaná pravidla obsahují hledané úryvky škodlivého kódu
            self.cache_path.write_bytes(gzip.compress(buf.getvalue(), compresslevel=1, mtime=0))
            self.cache_path.with_suffix(".json").write_text(
                json.dumps({"fingerprint": fingerprint, "files": self.rule_files}), encoding="utf-8")
        except Exception as exc:
            log.debug("Mezipaměť YARA nelze uložit: %s", exc)

    def reload(self, rule_dirs: list[Path]) -> None:
        if yara is None:
            return
        try:
            with _LOAD_LOCK:
                self._reload(rule_dirs)
        except Exception as exc:
            self.error = str(exc)
            log.error("Načtení YARA pravidel selhalo: %s", exc)
        finally:
            self.loading = False
            self._ready.set()

    def _reload(self, rule_dirs: list[Path]) -> None:
        files = self._rule_files(rule_dirs)
        fingerprint = self._fingerprint(files)
        self.fingerprint = fingerprint[:16]
        if self._load_cache(fingerprint, files):
            return
        sources: dict[str, str] = {}
        names: list[str] = []
        for f in files:
            # Každý soubor zkompilujeme zvlášť, aby jeden vadný nerozbil ostatní.
            try:
                text = _read_rule_text(f)
                yara.compile(source=text)
            except Exception as exc:
                log.warning("Pravidlo %s nelze načíst: %s", f, exc)
                continue
            sources[f"ns{len(sources)}"] = text
            names.append(str(f))
        self.rule_files = names
        if not sources:
            self.rules = None
            self.error = "žádná YARA pravidla"
            return
        try:
            rules = yara.compile(sources=sources)
        except Exception as exc:
            self.rules = None
            self.error = str(exc)
            log.error("Kompilace YARA pravidel selhala: %s", exc)
            return
        self._save_cache(fingerprint, rules)  # nejdřív uložit, teprve pak dát k použití
        self.rules = rules
        self.error = None

    def match_process(self, pid: int, timeout: int = 20) -> list[Finding]:
        """Prohledá paměť běžícího procesu (malware, který žije jen v paměti). Nálezy jsou vždy jen
        „podezřelé“ – v paměti bývají i cizí data (stažené stránky, texty)."""
        if self.loading:
            self.wait_ready()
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
        if self.loading:
            self.wait_ready()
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
