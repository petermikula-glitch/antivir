"""Hlídač systému: v reálném čase upozorní na změny, které malware dělá skoro vždy.

- nový program po spuštění (registr Run/RunOnce, složka Po spuštění),
- nová služba Windows a nová naplánovaná úloha,
- změna souboru hosts (přesměrování webů), zapnutí proxy a ručně nastavené DNS servery.

Registr se nesleduje dotazováním, ale oznámením Windows o změně (RegNotifyChangeKeyValue).
Složka Po spuštění a soubor hosts se kontrolují každých pár sekund (jen čas změny),
naplánované úlohy (dražší dotaz) jednou za 10 minut. Známé položky se ukládají, takže
i změna provedená v době, kdy Antivir neběžel, se ohlásí po jeho spuštění."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import autoruns, clickfix, hijack
from .config import IS_WINDOWS, data_dir, startup_folders

log = logging.getLogger(__name__)

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
TCPIP_KEYS = (r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
              r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces")
# Services a Internet Settings jen bez podklíčů: Windows do jejich stromu zapisuje velmi často
# (např. bam\State při každém ukončení procesu), nová služba ale vždy vytvoří podklíč přímo v Services.
WATCH_KEYS = [(hive, key, False) for hive, key in autoruns.RUN_KEYS] + [
    ("HKLM", SERVICES_KEY, False), ("HKCU", hijack.INET_KEY, False), *[("HKLM", k, True) for k in TCPIP_KEYS],
    ("HKCU", clickfix.RUNMRU_KEY, False)]
EXT_INTERVAL = 300.0  # rozšíření prohlížečů
TASK_INTERVAL = 600.0
SERVICE_INTERVAL = 120.0  # změna programu u existující služby (bez oznámení registru)
POLL_INTERVAL = 5.0
ERROR_PAUSE = 5.0  # s – po neočekávané chybě kontroly


@dataclass
class SysAlert:
    kind: str          # autorun / service / task / hosts / proxy / dns / runcmd / extension
    title: str
    detail: str
    entry: autoruns.AutorunEntry | None = None
    path: str | None = None
    data: dict = field(default_factory=dict)


# --------------------------------------------------------------- snímky stavu
def snapshot_autoruns() -> dict[str, dict]:
    """Registr Run/RunOnce a složky Po spuštění (bez rozbalování zástupců – rychlé)."""
    out = {}
    for e in autoruns.list_registry():
        out[e.id] = {"kind": e.kind, "location": e.location, "name": e.name, "command": e.command}
    for folder in startup_folders():
        try:
            names = [f for f in os.listdir(folder) if f.lower() != "desktop.ini"]
        except OSError:
            continue
        for name in names:
            full = os.path.join(folder, name)
            if os.path.isfile(full):
                e = autoruns.AutorunEntry("startup", str(folder), name, full)
                out[e.id] = {"kind": "startup", "location": str(folder), "name": name, "command": full}
    return out


def snapshot_services() -> dict[str, dict]:
    """Služby a ovladače (název → program) z registru – čte se bez práv správce."""
    if not IS_WINDOWS:
        return {}
    import winreg

    out = {}
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                with winreg.OpenKey(root, name) as k:
                    image = str(winreg.QueryValueEx(k, "ImagePath")[0])
                    try:
                        stype = int(winreg.QueryValueEx(k, "Type")[0])
                    except OSError:
                        stype = 0
            except OSError:
                continue
            out[name] = {"command": image, "type": stype}
    return out


def snapshot_tasks() -> dict[str, dict]:
    out = {}
    for e in autoruns.list_tasks():
        out[e.id] = {"kind": "task", "location": e.location, "name": e.name, "command": e.command}
    return out


def static_dns() -> list[str]:
    """Ručně nastavené DNS servery síťových adaptérů (hodnota NameServer)."""
    if not IS_WINDOWS:
        return []
    import winreg

    servers: list[str] = []
    for key in TCPIP_KEYS:
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        value = str(winreg.QueryValueEx(k, "NameServer")[0] or "")
                except OSError:
                    continue
                servers += [s for s in value.replace(",", " ").split() if s]
    return sorted(set(servers))


def _mtime(path: str) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


def diff_new(old: dict, new: dict) -> list[str]:
    """Klíče, které přibyly nebo u kterých se změnil spouštěný příkaz."""
    return [k for k, v in new.items() if k not in old or old[k].get("command") != v.get("command")]


# ------------------------------------------------------------------- hlídač
class SystemGuard:
    def __init__(self, settings, on_alert: Callable[[SysAlert], None] | None = None,
                 store: Path | None = None, sources: dict | None = None):
        self.settings = settings
        self.on_alert = on_alert
        self.store = store or (data_dir() / "sysguard.json")
        src = {"autoruns": snapshot_autoruns, "services": snapshot_services, "tasks": snapshot_tasks,
               "proxy": hijack._read_proxy, "runmru": clickfix.read_runmru, "extensions": snapshot_extensions, "dns": static_dns, "hosts": hijack.check_hosts,
               "hosts_mtime": lambda: _mtime(hijack.hosts_path()),
               "startup_mtime": lambda: tuple(_mtime(str(f)) for f in startup_folders())}
        src.update(sources or {})
        self.src = src
        self.known: dict = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------- stav
    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _load(self) -> dict:
        try:
            data = json.loads(self.store.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        try:
            tmp = self.store.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.known, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.store)
        except OSError as exc:
            log.debug("Hlídač systému: stav nelze uložit: %s", exc)

    def accept(self, kind: str, key: str, value: dict | None) -> None:
        """Uživatel změnu schválil (nebo ji vrátil) – zapamatovat aktuální stav."""
        with self._lock:
            section = self.known.setdefault(kind, {})
            if value is None:
                section.pop(key, None)
            else:
                section[key] = value
            self._save()

    # ----------------------------------------------------------- kontrola
    def _emit(self, alerts: list[SysAlert]) -> None:
        for a in alerts:
            log.warning("Hlídač systému: %s – %s", a.title, a.detail)
            if self.on_alert:
                try:
                    self.on_alert(a)
                except Exception:
                    log.exception("Chyba v obsluze hlídače systému")

    def check_items(self, kind: str) -> list[SysAlert]:
        """Porovná autoruns / services / tasks se známým stavem."""
        try:
            current = self.src[kind]()
        except Exception as exc:
            log.debug("Hlídač systému (%s): %s", kind, exc)
            return []
        with self._lock:
            old = self.known.get(kind)
            self.known[kind] = current
            self._save()
        if old is None:
            return []  # první spuštění – jen zapamatovat
        alerts = []
        for key in diff_new(old, current):
            v = current[key]
            if kind == "services":
                if int(v.get("type") or 0) not in (0x10, 0x20, 0x1, 0x2):  # program/sdílená služba, ovladač
                    continue
                path = autoruns.resolve_path(_service_command(v["command"]))
                what = "ovladač" if int(v.get("type") or 0) in (0x1, 0x2) else "služba"
                alerts.append(SysAlert("service", f"Nová {what} Windows: {key}",
                                       f"Spouští: {v['command'][:300]}", None, path, {"key": key, "value": v}))
                continue
            if _is_own(v):
                continue
            entry = autoruns.AutorunEntry(v["kind"], v["location"], v["name"], v["command"])
            entry.path = autoruns.resolve_path(entry.command)
            where = autoruns.KIND_LABELS.get(v["kind"], v["kind"])
            label = "Nová naplánovaná úloha" if kind == "tasks" else "Nový program po spuštění"
            alerts.append(SysAlert("task" if kind == "tasks" else "autorun", f"{label}: {v['name']}",
                                   f"{where}: {v['command'][:300]}", entry, entry.path, {"key": key, "value": v}))
        return alerts

    def check_network(self) -> list[SysAlert]:
        alerts = []
        try:
            proxy = self.src["proxy"]()
        except Exception:
            proxy = None
        if proxy is not None:
            old = self.known.get("proxy")
            item = hijack.check_proxy_values(proxy)
            self.known["proxy"] = proxy
            if old is not None and proxy != old and item.status != hijack.OK:
                alerts.append(SysAlert("proxy", "Zapnut proxy server", item.detail, data={"value": proxy}))
        try:
            dns = self.src["dns"]()
        except Exception:
            dns = None
        if dns is not None:
            old = self.known.get("dns")
            self.known["dns"] = dns
            new = [s for s in dns if s not in (old or []) and hijack.classify_dns(s) == "unknown"]
            if old is not None and new:
                alerts.append(SysAlert("dns", "Změněny DNS servery",
                                       f"Byly nastaveny neznámé DNS servery {', '.join(new[:4])}. Podvržený DNS "
                                       "server může přesměrovat weby (i banku) na podvodné stránky.",
                                       data={"value": dns}))
        with self._lock:
            self._save()
        return alerts

    def check_hosts(self) -> list[SysAlert]:
        item = self.src["hosts"]()
        old = self.known.get("hosts")
        signature = f"{item.status}|{item.detail}"
        self.known["hosts"] = signature
        with self._lock:
            self._save()
        if old is not None and signature != old and item.status not in (hijack.OK, hijack.UNKNOWN):
            return [SysAlert("hosts", "Změněn soubor hosts", item.detail)]
        return []

    def check_runmru(self) -> list[SysAlert]:
        """Nový nebezpečný příkaz v historii okna Spustit (Win+R) – podvod ClickFix."""
        if not self.settings.get("clickfix_guard"):
            return []
        try:
            current = list(self.src["runmru"]())
        except Exception as exc:
            log.debug("Hlídač systému (RunMRU): %s", exc)
            return []
        with self._lock:
            old = self.known.get("runmru")
            self.known["runmru"] = current
            self._save()
        if old is None:
            return []
        alerts = []
        for cmd in current:
            if cmd in old:
                continue
            verdict = clickfix.analyze_command(cmd)
            if verdict is not None:
                alerts.append(SysAlert("runcmd", "Do okna Spustit byl vložen nebezpečný příkaz",
                                       f"Příkaz {verdict.text}:\n{cmd[:400]}", data={"command": cmd,
                                                                                      "severity": verdict.severity}))
        return alerts

    def check_extensions(self) -> list[SysAlert]:
        """Nové rozšíření prohlížeče, nebo rozšíření, které při aktualizaci získalo nová riziková oprávnění."""
        if not self.settings.get("extension_watch"):
            return []
        try:
            current = self.src["extensions"]()
        except Exception as exc:
            log.debug("Hlídač systému (rozšíření): %s", exc)
            return []
        with self._lock:
            old = self.known.get("extensions")
            self.known["extensions"] = current
            self._save()
        if old is None:
            return []
        alerts = []
        for key, v in current.items():
            perms = ", ".join(v.get("perms") or []) or "žádná riziková"
            if key not in old:
                detail = f"{v['browser']} ({v['profile']}): {v['name']} {v.get('version', '')}\nOprávnění: {perms}"
                if v.get("reasons"):
                    detail += "\nPozor: " + ", ".join(v["reasons"])
                title = ("Škodlivé rozšíření v prohlížeči" if v.get("listed") == "malicious"
                         else "Nové rozšíření v prohlížeči")
                alerts.append(SysAlert("extension", f"{title} {v['browser']}: {v['name']}",
                                       detail, path=v.get("path"), data={"key": key, "value": v, "new": True}))
                continue
            gained = sorted(set(v.get("perms") or []) - set(old[key].get("perms") or []))
            if gained:
                alerts.append(SysAlert(
                    "extension", f"Rozšíření {v['name']} získalo nová oprávnění",
                    f"{v['browser']} ({v['profile']}): {v['name']} se aktualizovalo na verzi {v.get('version', '')} "
                    f"a nově smí: {', '.join(gained)}.\nTakto útočníci zneužívají oblíbená rozšíření, která "
                    "koupí – nová verze pak krade hesla nebo podvrhuje stránky.",
                    path=v.get("path"), data={"key": key, "value": v, "new": False, "gained": gained}))
        return alerts

    def check_all(self, tasks: bool = True) -> list[SysAlert]:
        alerts = self.check_items("autoruns") + self.check_items("services")
        if tasks:
            alerts += self.check_items("tasks") + self.check_extensions()
        alerts += self.check_network() + self.check_hosts() + self.check_runmru()
        return alerts

    # ------------------------------------------------------------- vlákno
    def start(self) -> None:
        if self.running or not IS_WINDOWS:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="sysguard", daemon=True)
        self._thread.start()
        log.info("Hlídač systému spuštěn")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None

    def _loop(self) -> None:
        self.known = self._load()
        try:
            self._emit(self.check_all())  # změny z doby, kdy Antivir neběžel
        except Exception:
            log.exception("Hlídač systému: úvodní kontrola selhala")
        self._watcher = None
        try:
            from .winutil import RegistryWatcher

            self._watcher = RegistryWatcher(WATCH_KEYS)
        except Exception as exc:
            log.info("Hlídač systému: oznámení registru nejsou k dispozici (%s), kontroluji každých %g s",
                     exc, POLL_INTERVAL)
        now = time.monotonic()
        self._last = {"poll": now, "tasks": now, "services": now, "ext": now}
        self._marks = (self.src["hosts_mtime"](), self.src["startup_mtime"]())
        try:
            while not self._stop.is_set():
                try:
                    self._round()
                except Exception:  # jedna chyba (registr, soubor) nesmí hlídač vypnout
                    log.exception("Hlídač systému: chyba kontroly")
                    self._stop.wait(ERROR_PAUSE)
        finally:
            if self._watcher is not None:
                self._watcher.close()
                self._watcher = None

    def _round(self) -> None:
        """Jedno kolo hlídání (zhruba sekunda)."""
        changed = False
        if self._watcher is not None:
            try:
                changed = self._watcher.wait(1.0)
            except OSError:
                self._watcher.close()
                self._watcher = None
        elif self._stop.wait(1.0):
            return
        now = time.monotonic()
        last = self._last
        if changed:
            self._stop.wait(1.0)  # instalátory zapisují víc hodnot najednou
            self._emit(self.check_items("autoruns") + self.check_items("services") + self.check_network()
                       + self.check_runmru())
        if now - last["poll"] >= POLL_INTERVAL:
            last["poll"] = now
            new_marks = (self.src["hosts_mtime"](), self.src["startup_mtime"]())
            if new_marks[0] != self._marks[0]:
                self._emit(self.check_hosts())
            if new_marks[1] != self._marks[1]:
                self._emit(self.check_items("autoruns"))
            if self._watcher is None:
                self._emit(self.check_items("autoruns") + self.check_items("services") + self.check_network())
            self._marks = new_marks
        if now - last["ext"] >= EXT_INTERVAL:
            last["ext"] = now
            self._emit(self.check_extensions())
        if now - last["services"] >= SERVICE_INTERVAL:
            last["services"] = now
            self._emit(self.check_items("services"))
        if now - last["tasks"] >= TASK_INTERVAL:
            last["tasks"] = now
            self._emit(self.check_items("tasks"))


def snapshot_extensions() -> dict[str, dict]:
    out = {}
    for e in hijack.list_extensions():
        out[f"{e.browser}|{e.profile}|{e.id}"] = {
            "browser": e.browser, "profile": e.profile, "id": e.id, "name": e.name, "version": e.version,
            "perms": sorted(e.permissions), "risk": e.risk, "reasons": list(e.reasons), "source": e.source,
            "path": e.path, "listed": getattr(e, "listed", "")}
    return out


def _is_own(v: dict) -> bool:
    """Položka patří Antiviru (spuštění po přihlášení, hlídací úloha)."""
    import sys

    if (v.get("name") or "").lower().split("\\")[-1].startswith("antivir"):
        return True
    exe = sys.executable if getattr(sys, "frozen", False) else ""
    return bool(exe) and exe.lower() in (v.get("command") or "").lower()


def _service_command(image: str) -> str:
    r"""ImagePath služby: \SystemRoot\…, \??\C:\…, system32\drivers\… → normální cesta."""
    cmd = os.path.expandvars(image.strip())
    root = os.environ.get("SystemRoot", r"C:\Windows")
    low = cmd.lower()
    if low.startswith("\\systemroot\\"):
        cmd = root + cmd[11:]
    elif low.startswith("\\??\\"):
        cmd = cmd[4:]
    elif low.startswith("system32\\"):
        cmd = os.path.join(root, cmd)
    return cmd
