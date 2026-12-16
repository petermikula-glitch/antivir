"""Nativní oznámení Windows 10/11 (toast) s tlačítky.

Tlačítko v oznámení spustí adresu „antivir:…“ – Windows tím spustí Antivir
s parametrem --uri, ten ji předá běžící instanci (ipc) a ta akci provede.
Akce, které něco mění (karanténa, ukončení programu), mají náhodný jednorázový
identifikátor platný jen pro běžící instanci, takže je nemůže vyvolat cizí
odkaz na webové stránce."""

from __future__ import annotations

import logging
import re
import secrets
import sys
import threading
from typing import Callable
from xml.sax.saxutils import escape, quoteattr

from . import APP_NAME, winutil
from .config import IS_WINDOWS, data_dir

log = logging.getLogger(__name__)

AUMID = "Antivir.Desktop"
SCHEME = "antivir"
SAFE_PAGES = ("overview", "scan", "protection", "quarantine", "update", "tools", "system", "settings",
              "cleaner", "browser", "defender", "security", "log")
_URI_RE = re.compile(r"^antivir:(show|page/[a-z]+|act/[A-Za-z0-9_-]{8,64}|scan/quick|update)/?$")


def build_xml(title: str, message: str, actions: list[tuple[str, str]] | None = None,
              important: bool = False, launch: str = "antivir:show") -> str:
    """XML oznámení (ToastGeneric) – texty jsou escapované."""
    actions = (actions or [])[:5]
    scenario = ' scenario="reminder"' if important and actions else ""
    parts = [f'<toast activationType="protocol" launch={quoteattr(launch)}{scenario}>',
             '<visual><binding template="ToastGeneric">',
             f"<text>{escape(title[:120])}</text>",
             f"<text>{escape(message[:400])}</text>",
             "</binding></visual>"]
    if actions:
        parts.append("<actions>")
        for label, uri in actions:
            parts.append(f'<action content={quoteattr(label[:40])} activationType="protocol" '
                         f"arguments={quoteattr(uri)}/>")
        parts.append("</actions>")
    parts.append("</toast>")
    return "".join(parts)


def parse_uri(uri: str) -> tuple[str, str] | None:
    """„antivir:page/quarantine“ → ("page", "quarantine"); neznámé adresy → None."""
    uri = (uri or "").strip().strip('"')
    m = _URI_RE.match(uri)
    if not m:
        return None
    kind, _, arg = m.group(1).partition("/")
    if kind == "page" and arg not in SAFE_PAGES:
        return None
    return kind, arg


def _launch_target() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    pythonw = sys.executable.replace("python.exe", "pythonw.exe")
    return f'"{pythonw}" -m antivir'


def register() -> bool:
    """Zaregistruje jméno a ikonu pro oznámení a adresu antivir: (jen pro aktuálního uživatele)."""
    if not IS_WINDOWS:
        return False
    import winreg

    try:
        icon = data_dir() / "antivir-toast.png"
        if not icon.exists():
            img = winutil.shield_image(128)
            if img is not None:
                img.save(icon)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{AUMID}") as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
            if icon.exists():
                winreg.SetValueEx(k, "IconUri", 0, winreg.REG_SZ, str(icon))
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{SCHEME}") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, f"URL:{APP_NAME}")
            winreg.SetValueEx(k, "URL Protocol", 0, winreg.REG_SZ, "")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{SCHEME}\shell\open\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, f'{_launch_target()} --uri "%1"')
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(AUMID)
        except Exception:
            pass
        return True
    except OSError as exc:
        log.info("Oznámení Windows nelze zaregistrovat: %s", exc)
        return False


SHOW_SCRIPT = """
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$doc = New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml({xml})
$toast = New-Object Windows.UI.Notifications.ToastNotification $doc
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier({aumid}).Show($toast)
"""


def show(title: str, message: str, actions: list[tuple[str, str]] | None = None, important: bool = False,
         fallback: Callable[[], None] | None = None, runner=None) -> None:
    """Zobrazí oznámení na pozadí; když se nepovede, zavolá `fallback` (bublina u ikony)."""
    xml = build_xml(title, message, actions, important)
    script = SHOW_SCRIPT.format(xml=winutil.ps_quote(xml), aumid=winutil.ps_quote(AUMID))
    run = runner or winutil.run_powershell

    def work():
        try:
            rc, _ = run(script, 30)
        except Exception as exc:  # pragma: no cover
            log.debug("Oznámení: %s", exc)
            rc = 1
        if rc != 0:
            log.debug("Oznámení Windows selhalo (kód %s) – používám bublinu", rc)
            if fallback:
                fallback()

    threading.Thread(target=work, name="toast", daemon=True).start()


class ActionRegistry:
    """Jednorázové akce pro tlačítka oznámení: id → funkce."""

    def __init__(self, limit: int = 50):
        self.limit = limit
        self._actions: dict[str, Callable[[], None]] = {}
        self._lock = threading.Lock()

    def add(self, label: str, fn: Callable[[], None]) -> tuple[str, str]:
        token = secrets.token_urlsafe(12)
        with self._lock:
            self._actions[token] = fn
            while len(self._actions) > self.limit:
                self._actions.pop(next(iter(self._actions)))
        return label, f"{SCHEME}:act/{token}"

    def pop(self, token: str) -> Callable[[], None] | None:
        with self._lock:
            return self._actions.pop(token, None)
