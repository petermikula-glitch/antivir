"""Kontrola běžících procesů."""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass, field
from typing import Callable

from . import winutil
from .heuristics import Finding
from .scanner import ScanResult, Scanner

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None


@dataclass
class ProcessInfo:
    pid: int
    name: str
    exe: str
    result: ScanResult | None = None
    signature: str = ""
    memory: list[Finding] = field(default_factory=list)  # nálezy YARA v paměti procesu

    @property
    def is_threat(self) -> bool:
        return bool(self.memory) or (self.result is not None and self.result.is_threat)

    @property
    def description(self) -> str:
        parts = [self.result.description] if self.result is not None and self.result.is_threat else []
        parts += [f.name for f in self.memory[:3]]
        return "; ".join(p for p in parts if p)


MEMORY_MAX = 15        # nejvýš tolik procesů na jednu kontrolu
MEMORY_TIMEOUT = 20    # s na proces


def memory_candidates(procs: list[ProcessInfo], sigs: dict, own_pid: int | None = None) -> list[ProcessInfo]:
    """Procesy, jejichž paměť má smysl prohledat: nepodepsané (nebo s neplatným podpisem) mimo složku
    Windows. Podepsané programy (prohlížeče, Office…) mají v paměti spoustu cizích dat a dávaly by plané
    poplachy; prohledání všech by trvalo desítky minut."""
    own = os.getpid() if own_pid is None else own_pid
    windir = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")).rstrip("\\/") + os.sep
    seen, out = set(), []
    for p in procs:
        key = os.path.normcase(p.exe)
        status = (sigs.get(key) or ("", ""))[0]
        if p.pid == own or status == "Valid" or key.startswith(windir) or not p.exe:
            continue
        if key in seen:  # stejný program jen jednou (např. více oken)
            continue
        seen.add(key)
        out.append(p)
    return out[:MEMORY_MAX]


def scan_memory(procs: list[ProcessInfo], yara_engine, cancel: threading.Event | None = None,
                progress: Callable[[int, int, str], None] | None = None) -> int:
    """Prohledá paměť vybraných procesů pravidly YARA; vrátí počet procesů s nálezem."""
    if yara_engine is None or not getattr(yara_engine, "available", False):
        return 0
    hits = 0
    for i, p in enumerate(procs):
        if cancel is not None and cancel.is_set():
            break
        if progress:
            progress(i + 1, len(procs), f"paměť: {p.name}")
        p.memory = yara_engine.match_process(p.pid, MEMORY_TIMEOUT)
        if p.memory:
            hits += 1
            log.warning("YARA v paměti %s (PID %d): %s", p.name, p.pid, "; ".join(f.name for f in p.memory[:3]))
    return hits


def list_processes() -> list[ProcessInfo]:
    if psutil is None:
        return []
    procs = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        info = p.info
        exe = info.get("exe") or ""
        if not exe:
            continue
        procs.append(ProcessInfo(info["pid"], info.get("name") or "", exe))
    procs.sort(key=lambda x: x.name.lower())
    return procs


def scan_processes(
    scanner: Scanner,
    progress: Callable[[int, int, str], None] | None = None,
    cancel: threading.Event | None = None,
    with_signatures: bool = True,
    yara_engine=None,
) -> list[ProcessInfo]:
    """Zkontroluje spustitelné soubory všech běžících procesů."""
    procs = list_processes()
    by_exe: dict[str, ScanResult] = {}
    unique = list(dict.fromkeys(os.path.normcase(p.exe) for p in procs))
    for i, exe in enumerate(unique):
        if cancel is not None and cancel.is_set():
            break
        if progress:
            progress(i + 1, len(unique), exe)
        by_exe[exe] = scanner.scan_file(exe)
    sigs = winutil.get_signatures(unique) if with_signatures else {}
    for p in procs:
        key = os.path.normcase(p.exe)
        p.result = by_exe.get(key)
        p.signature = winutil.signature_label(sigs.get(key))
    if yara_engine is not None and with_signatures and winutil.IS_WINDOWS:
        scan_memory(memory_candidates(procs, sigs), yara_engine, cancel, progress)
    return procs


def terminate(pid: int) -> bool:
    if psutil is None:
        return False
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except psutil.TimeoutExpired:
            proc.kill()
        return True
    except (psutil.Error, OSError) as exc:
        log.error("Proces %d nelze ukončit: %s", pid, exc)
        return False
