"""Průvodce prvním spuštěním: Auth-Key pro abuse.ch, klíč VirusTotal a doporučené nastavení."""

from __future__ import annotations

import re
import tkinter as tk
from tkinter import ttk
from typing import TYPE_CHECKING

from .. import APP_NAME, winutil
from .common import CARD, FG, FONT, GRAY, GREEN, ORANGE, RED, dark_title_bar, px

if TYPE_CHECKING:
    from .app import App

AUTH_URL = "https://auth.abuse.ch/"
VT_URL = "https://www.virustotal.com/gui/join-us"


def valid_auth_key(key: str) -> bool:
    """Auth-Key je dlouhý řetězec písmen a číslic (bez mezer)."""
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{20,128}", key or ""))


class SetupWizard:
    STEPS = 3

    def __init__(self, app: "App"):
        self.app = app
        s = app.settings
        top = tk.Toplevel(app.root)
        self.top = top
        top.title(f"{APP_NAME} – průvodce nastavením")
        top.configure(bg=CARD)
        top.resizable(False, False)
        top.transient(app.root)
        dark_title_bar(top)
        self.step = 0
        self.key_var = tk.StringVar(value=s.get("abusech_auth_key") or "")
        self.vt_var = tk.StringVar(value="")
        self.opts = {
            "autostart": tk.BooleanVar(value=winutil.get_autostart() if winutil.autostart_supported() else False),
            "context": tk.BooleanVar(value=winutil.get_context_menu() if winutil.autostart_supported() else False),
            "weekly_report": tk.BooleanVar(value=bool(s.get("weekly_report"))),
            "auto_app_updates": tk.BooleanVar(value=bool(s.get("auto_app_updates"))),
        }
        head = tk.Frame(top, bg=GREEN)
        head.pack(fill="x")
        self.head = tk.Label(head, text="", bg=GREEN, fg="white", font=(FONT, 14, "bold"), anchor="w")
        self.head.pack(fill="x", padx=18, pady=10)
        self.body = tk.Frame(top, bg=CARD, width=px(600), height=px(300))
        self.body.pack(fill="both", expand=True, padx=18, pady=14)
        self.body.pack_propagate(False)
        nav = tk.Frame(top, bg=CARD)
        nav.pack(fill="x", padx=18, pady=(0, 14))
        self.progress = tk.Label(nav, text="", bg=CARD, fg=GRAY, font=(FONT, 9))
        self.progress.pack(side="left")
        self.next_btn = ttk.Button(nav, text="Další", style="Big.TButton", command=self.next)
        self.next_btn.pack(side="right")
        self.back_btn = ttk.Button(nav, text="Zpět", command=self.back)
        self.back_btn.pack(side="right", padx=6)
        ttk.Button(nav, text="Přeskočit průvodce", command=self.skip).pack(side="right", padx=6)
        top.protocol("WM_DELETE_WINDOW", self.skip)
        self.show()
        top.update_idletasks()
        sw, sh = top.winfo_screenwidth(), top.winfo_screenheight()
        top.geometry(f"+{(sw - top.winfo_reqwidth()) // 2}+{(sh - top.winfo_reqheight()) // 3}")
        top.lift()

    # --------------------------------------------------------------- kroky
    def _text(self, text: str, **kw) -> tk.Label:
        lbl = tk.Label(self.body, text=text, bg=CARD, fg=kw.pop("fg", FG), justify="left", anchor="w",
                       wraplength=px(580), font=kw.pop("font", (FONT, 10)))
        lbl.pack(fill="x", **kw)
        return lbl

    def show(self) -> None:
        for w in self.body.winfo_children():
            w.destroy()
        self.progress.configure(text=f"Krok {self.step + 1} z {self.STEPS}")
        self.back_btn.configure(state="normal" if self.step else "disabled")
        self.next_btn.configure(text="Dokončit" if self.step == self.STEPS - 1 else "Další")
        getattr(self, f"_step{self.step}")()

    def _step0(self) -> None:
        self.head.configure(text="1. Databáze virů – bezplatný Auth-Key")
        self._text("Antivir stahuje otisky malwaru a seznamy nebezpečných adres z projektu abuse.ch. Jejich "
                   "služby vyžadují bezplatný klíč (Auth-Key). Bez něj se databáze virů neaktualizuje.")
        self._text("Jak ho získat:\n  1. Klikněte na „Otevřít auth.abuse.ch“ a zdarma se přihlaste.\n"
                   "  2. V profilu zkopírujte svůj Auth-Key.\n  3. Vložte ho sem dolů.", pady=(10, 6))
        ttk.Button(self.body, text="Otevřít auth.abuse.ch", command=lambda: winutil.open_uri(AUTH_URL)).pack(
            anchor="w", pady=4)
        row = tk.Frame(self.body, bg=CARD)
        row.pack(fill="x", pady=6)
        tk.Label(row, text="Auth-Key:", bg=CARD, fg=FG, font=(FONT, 10)).pack(side="left")
        ttk.Entry(row, textvariable=self.key_var, width=56).pack(side="left", padx=6)
        self.key_msg = self._text("", fg=GRAY, font=(FONT, 9))

    def _step1(self) -> None:
        self.head.configure(text="2. VirusTotal (nepovinné)")
        self._text("S bezplatným klíčem VirusTotal Antivir ověří podezřelé a nově stažené programy u ~70 "
                   "antivirů. Odesílá se jen otisk souboru, nikdy soubor samotný. Bezplatný klíč je jen pro "
                   "osobní nekomerční použití (4 dotazy za minutu, 500 denně).")
        self._text("Klíč najdete po registraci na virustotal.com v profilu pod „API key“. Krok můžete přeskočit "
                   "a klíč zadat později v Nastavení.", pady=(10, 6))
        ttk.Button(self.body, text="Otevřít virustotal.com", command=lambda: winutil.open_uri(VT_URL)).pack(
            anchor="w", pady=4)
        row = tk.Frame(self.body, bg=CARD)
        row.pack(fill="x", pady=6)
        tk.Label(row, text="API klíč:", bg=CARD, fg=FG, font=(FONT, 10)).pack(side="left")
        ttk.Entry(row, textvariable=self.vt_var, width=56, show="•").pack(side="left", padx=6)
        self.vt_msg = self._text("Klíč je už uložen." if self.app.settings.get("vt_api_key") else "",
                                 fg=GRAY, font=(FONT, 9))

    def _step2(self) -> None:
        self.head.configure(text="3. Doporučené nastavení")
        self._text("Zkontrolujte, co má Antivir dělat. Vše lze později změnit v Nastavení.", pady=(0, 8))
        labels = []
        if winutil.autostart_supported():
            labels += [("autostart", "Spouštět Antivir po přihlášení do Windows (bez toho štíty nechrání)"),
                       ("context", "„Skenovat Antivirem“ v nabídce pravého tlačítka myši")]
        labels += [("weekly_report", "Každý týden vytvořit zprávu o zabezpečení"),
                   ("auto_app_updates", "Jednou týdně automaticky aktualizovat aplikace (winget)")]
        for key, text in labels:
            ttk.Checkbutton(self.body, text=text, variable=self.opts[key], style="Card.TCheckbutton").pack(
                anchor="w", pady=3)
        self._text("Po dokončení se stáhne databáze virů a spustí se kontrola zabezpečení.", fg=GRAY,
                   font=(FONT, 9), pady=(12, 0))

    # ----------------------------------------------------------- navigace
    def _validate(self) -> bool:
        if self.step == 0:
            key = self.key_var.get().strip()
            if key and not valid_auth_key(key):
                self.key_msg.configure(text="Tohle nevypadá jako Auth-Key – zkontrolujte, že jste zkopírovali "
                                            "celý klíč (bez mezer).", fg=RED)
                return False
            if not key:
                self.key_msg.configure(text="Bez klíče se databáze virů neaktualizuje. Můžete ho zadat i později "
                                            "(Aktualizace → Databáze virů). Klikněte znovu na Další.", fg=ORANGE)
                if not getattr(self, "_warned", False):
                    self._warned = True
                    return False
        if self.step == 1:
            key = self.vt_var.get().strip()
            if key and not re.fullmatch(r"[0-9a-fA-F]{64}", key):
                self.vt_msg.configure(text="API klíč VirusTotal má 64 znaků (0–9, a–f).", fg=RED)
                return False
        return True

    def next(self) -> None:
        if not self._validate():
            return
        if self.step < self.STEPS - 1:
            self.step += 1
            self.show()
            return
        self.finish()

    def back(self) -> None:
        if self.step:
            self.step -= 1
            self.show()

    def skip(self) -> None:
        self.app.settings.set("wizard_done", True)
        self.top.destroy()

    def finish(self) -> None:
        s = self.app.settings
        key = self.key_var.get().strip()
        if key:
            s.set("abusech_auth_key", key)
        vt = self.vt_var.get().strip()
        if vt:
            s.set("vt_api_key", winutil.protect_secret(vt))
        if winutil.autostart_supported():
            for opt, fn in (("autostart", winutil.set_autostart), ("context", winutil.set_context_menu)):
                try:
                    fn(self.opts[opt].get())
                except OSError:
                    pass
        s.set("weekly_report", self.opts["weekly_report"].get())
        s.set("auto_app_updates", self.opts["auto_app_updates"].get())
        s.set("wizard_done", True)
        self.top.destroy()
        app = self.app
        app.pages["update"].refresh()
        if key:
            app.update_all()
        app.root.after(2000, lambda: app.pages["security"].run())
