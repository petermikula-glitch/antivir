"""Stránky Nástroje, Aktualizace, Nastavení a Protokol."""

from __future__ import annotations

import datetime
import logging
import re
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .. import APP_NAME, __version__, defender, selfprotect, software_updater, tools, winutil
from ..config import user_rules_dir
from .common import BORDER, FONT, GRAY, GREEN, ORANGE, RED, Page, make_tree

log = logging.getLogger(__name__)

DAYS = ["Pondělí", "Úterý", "Středa", "Čtvrtek", "Pátek", "Sobota", "Neděle"]
MODES = [("off", "Vypnuto"), ("daily", "Denně"), ("weekly", "Týdně")]
THEMES = [("system", "Podle Windows"), ("light", "Světlý"), ("dark", "Tmavý")]


class ToolsPage(Page):
    title = "Nástroje"

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.updates: list[software_updater.AppUpdate] | None = None
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(8, 0))
        self.nb = nb

        # ------------------------------------------------ aktualizace aplikací
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Aktualizace aplikací")
        ttk.Label(tab, style="Sub.TLabel", wraplength=800, text=(
            "Zastaralé programy (prohlížeče, PDF čtečky, Java…) jsou nejčastější cestou, jak se malware dostane "
            "do počítače. Antivir je najde a aktualizuje pomocí Správce balíčků Windows (winget).")).pack(anchor="w")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=8)
        self.find_btn = ttk.Button(bar, text="Vyhledat aktualizace", style="Big.TButton", command=self.find_updates)
        self.find_btn.pack(side="left")
        self.upd_status = ttk.Label(bar, text="")
        self.upd_status.pack(side="left", padx=10)
        self.upd_tree = make_tree(tab, [("name", "Aplikace", 340), ("ver", "Nainstalováno", 130),
                                        ("new", "Nová verze", 130), ("id", "ID", 280)])
        acts = ttk.Frame(tab)
        acts.pack(fill="x")
        ttk.Button(acts, text="Aktualizovat vybrané", command=lambda: self._upgrade(False)).pack(side="left")
        ttk.Button(acts, text="Aktualizovat vše", command=lambda: self._upgrade(True)).pack(side="left", padx=6)
        ttk.Button(acts, text="S průvodcem instalátoru",
                   command=lambda: self._upgrade(False, interactive=True)).pack(side="left")
        ttk.Button(acts, text="Vynechat / zahrnout", command=self._toggle_exclude).pack(side="left", padx=6)
        self.auto_var = tk.BooleanVar(value=bool(app.settings.get("auto_app_updates")))
        ttk.Checkbutton(tab, variable=self.auto_var, command=self._toggle_auto, text=(
            "Jednou týdně aktualizovat aplikace automaticky na pozadí (tiše, bez oken)")).pack(anchor="w", pady=(8, 0))
        ttk.Label(tab, style="Sub.TLabel", wraplength=800, text=(
            "Vynechané aplikace se neaktualizují automaticky ani tlačítkem „Aktualizovat vše“; automaticky se "
            "neaktualizují ani aplikace s neznámou verzí. Když se instalace aplikace v tichém režimu zasekne "
            "(některé velké instalátory čekají na odpověď), použijte „S průvodcem instalátoru“ – instalátor pak "
            "ukáže své okno. Aplikace, jejíž tichá instalace se zasekne při automatické aktualizaci, se vynechá "
            "sama. Instalátory, které potřebují práva správce, si o ně Windows řekne.")).pack(anchor="w")

        # ---------------------------------------------------------- skartovač
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Skartovač souborů")
        ttk.Label(tab, wraplength=800, justify="left", text=(
            "Běžné smazání soubor jen „odhodí“ – dá se obnovit speciálními programy. Skartovač nejdřív přepíše "
            "obsah souboru náhodnými daty a teprve pak ho smaže.\n\n"
            "Upozornění: na SSD discích a flash discích nelze kvůli jejich konstrukci přepsání 100% zaručit. "
            "Pro nejvyšší bezpečnost používejte šifrování disku BitLocker.")).pack(anchor="w")
        row = ttk.Frame(tab)
        row.pack(anchor="w", pady=10)
        ttk.Label(row, text="Počet přepisů:").pack(side="left")
        self.passes = tk.IntVar(value=int(app.settings.get("shred_passes") or 1))
        ttk.Spinbox(row, from_=1, to=7, width=4, textvariable=self.passes).pack(side="left", padx=6)
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        ttk.Button(row, text="Skartovat soubory…", style="Big.TButton",
                   command=lambda: self._shred(False)).pack(side="left")
        ttk.Button(row, text="Skartovat složku…", style="Big.TButton",
                   command=lambda: self._shred(True)).pack(side="left", padx=6)
        self.shred_status = ttk.Label(tab, text="", wraplength=800)
        self.shred_status.pack(anchor="w", pady=10)

        # ------------------------------------------------------- kontrola hesla
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Kontrola hesla")
        ttk.Label(tab, wraplength=800, justify="left", text=(
            "Zjistěte, zda se vaše heslo neobjevilo v uniklých databázích hackerů (služba Have I Been Pwned, "
            "přes 900 milionů uniklých hesel).\n\nHeslo z počítače NIKDY neodchází: odešle se jen prvních "
            "5 znaků jeho otisku SHA-1 a porovnání proběhne u vás.")).pack(anchor="w")
        row = ttk.Frame(tab)
        row.pack(anchor="w", pady=12)
        self.pwd = tk.StringVar()
        entry = ttk.Entry(row, textvariable=self.pwd, show="•", width=40, font=(FONT, 11))
        entry.pack(side="left")
        entry.bind("<Return>", lambda e: self._check_pwd())
        ttk.Button(row, text="Zkontrolovat", command=self._check_pwd).pack(side="left", padx=6)
        self.pwd_result = tk.Label(tab, text="", font=(FONT, 11, "bold"), wraplength=800, justify="left", anchor="w")
        self.pwd_result.pack(anchor="w", fill="x")

        # --------------------------------------------------- izolované spuštění
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Izolované spuštění")
        ttk.Label(tab, wraplength=800, justify="left", text=(
            "Nevíte, jestli je stažený program bezpečný? Spusťte ho v izolovaném prostředí Windows Sandbox. "
            "Je to jednorázový „počítač v počítači“: program v něm nevidí vaše soubory, nemá internet a po "
            "zavření okna se vše, co udělal, nenávratně smaže.\n\n"
            "Windows Sandbox je součástí Windows 10/11 Pro, Enterprise a Education (ve verzi Home není).")
        ).pack(anchor="w")
        self.sb_status = ttk.Label(tab, text="", wraplength=800, justify="left")
        self.sb_status.pack(anchor="w", pady=10)
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        self.sb_run = ttk.Button(row, text="Vybrat soubor a spustit…", style="Big.TButton", command=self._sandbox_pick)
        self.sb_run.pack(side="left")
        self.sb_enable = ttk.Button(row, text="Zapnout Windows Sandbox", command=app.enable_sandbox)
        self.sb_enable.pack(side="left", padx=6)

        # ------------------------------------------------------ týdenní zpráva
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Týdenní zpráva")
        ttk.Label(tab, wraplength=800, justify="left", text=(
            "Přehled za posledních 7 dní: zachycené hrozby, upozornění štítů, čištění, stav ochrany a "
            "doporučení. Zpráva se otevře v prohlížeči a uloží se do složky Antiviru (posledních 12 zpráv). "
            "Automatické vytváření jednou týdně zapnete v Nastavení.")).pack(anchor="w")
        row = ttk.Frame(tab)
        row.pack(anchor="w", pady=10)
        ttk.Button(row, text="Vytvořit zprávu", style="Big.TButton",
                   command=lambda: app.make_report(open_it=True)).pack(side="left")
        ttk.Button(row, text="Otevřít složku se zprávami", command=self._open_reports).pack(side="left", padx=6)
        nb.bind("<<NotebookTabChanged>>", self._tab_changed)

    def _tab_changed(self, _e=None) -> None:
        if self.nb.index("current") == 3:
            from .. import sandbox

            state, text = sandbox.status()
            self.sb_status.configure(text=text, foreground=GREEN if state == "ready" else ORANGE)
            self.sb_run.configure(state="normal" if state == "ready" else "disabled")
            self.sb_enable.configure(state="normal" if state == "disabled" else "disabled")

    def _sandbox_pick(self) -> None:
        path = filedialog.askopenfilename(title="Vyberte soubor ke spuštění v izolaci")
        if path:
            self.app.run_in_sandbox(path)

    def _open_reports(self) -> None:
        from ..config import data_dir

        folder = data_dir() / "reports"
        folder.mkdir(parents=True, exist_ok=True)
        winutil.open_file(str(folder))

    # ---------------------------------------------------------- aktualizace
    def find_updates(self) -> None:
        if not software_updater.winget_path():
            self.upd_status.configure(text="Správce balíčků winget není k dispozici (nainstalujte „Instalační "
                                           "služba aplikace“ z Microsoft Store).", foreground=RED)
            return
        self.find_btn.configure(state="disabled")
        self.upd_status.configure(text="Hledám… (může trvat i minutu)", foreground="")

        def done(updates):
            self.find_btn.configure(state="normal")
            self.set_updates(updates)

        def error(exc):
            self.find_btn.configure(state="normal")
            self.upd_status.configure(text=f"Chyba: {exc}", foreground=RED)

        self.app.run_bg(software_updater.list_updates, done, error)

    def set_updates(self, updates: list[software_updater.AppUpdate]) -> None:
        self.updates = updates
        self.upd_tree.delete(*self.upd_tree.get_children())
        excluded = {e.lower() for e in self.app.settings.get("auto_app_exclude")}
        for i, u in enumerate(updates):
            name = u.name + ("  (vynecháno)" if u.id.lower() in excluded else "")
            self.upd_tree.insert("", "end", iid=str(i), values=(name, u.version, u.available, u.id))
        self.upd_status.configure(text=f"K aktualizaci: {len(updates)} aplikací" if updates else
                                  "Všechny aplikace jsou aktuální.", foreground=ORANGE if updates else GREEN)

    def _upgrade(self, all_: bool, interactive: bool = False) -> None:
        if not software_updater.winget_path():
            return
        ids = None
        if all_:
            ids = software_updater.upgrade_all_targets(self.updates or [], self.app.settings.get("auto_app_exclude"))
            if ids == []:
                messagebox.showinfo(APP_NAME, "Všechny nalezené aplikace jsou vynechané.")
                return
        else:
            sel = [self.updates[int(i)] for i in self.upd_tree.selection()] if self.updates else []
            if not sel:
                messagebox.showinfo(APP_NAME, "Vyberte aplikace v seznamu.")
                return
            if any(not u.id_complete for u in sel):
                messagebox.showinfo(APP_NAME, "U některých aplikací je ID zkrácené – použijte „Aktualizovat vše“.")
                return
            ids = sel
        software_updater.upgrade(ids, interactive=interactive)
        text = "Aktualizace běží v samostatném okně."
        if interactive:
            text += " Instalátor ukáže svého průvodce – postupujte podle něj."
        self.upd_status.configure(text=text + " Po dokončení klikněte na „Vyhledat aktualizace“.", foreground=GRAY)

    def _toggle_auto(self) -> None:
        self.app.settings.set("auto_app_updates", bool(self.auto_var.get()))
        if self.auto_var.get():
            self.app.settings.set("last_auto_app_update", None)  # první běh zhruba za den

    def _toggle_exclude(self) -> None:
        sel = [self.updates[int(i)] for i in self.upd_tree.selection()] if self.updates else []
        if not sel:
            messagebox.showinfo(APP_NAME, "Vyberte aplikace v seznamu.")
            return
        excluded = self.app.settings.get("auto_app_exclude")
        low = [e.lower() for e in excluded]
        for u in sel:
            if u.id.lower() in low:
                excluded = [e for e in excluded if e.lower() != u.id.lower()]
            else:
                excluded.append(u.id)
        self.app.settings.set("auto_app_exclude", excluded)
        self.set_updates(self.updates)

    # ----------------------------------------------------------- skartovač
    def _shred(self, folder: bool) -> None:
        if folder:
            d = filedialog.askdirectory(title="Vyberte složku ke skartování")
            paths = [d] if d else []
        else:
            paths = list(filedialog.askopenfilenames(title="Vyberte soubory ke skartování"))
        if not paths:
            return
        what = paths[0] if len(paths) == 1 else f"{len(paths)} souborů"
        if not messagebox.askyesno(APP_NAME, f"Nevratně skartovat {what}?\n\nTuto akci NELZE vrátit.",
                                   icon="warning"):
            return
        try:
            passes = max(1, min(7, int(self.passes.get())))
        except (tk.TclError, ValueError):
            passes = 1
        self.app.settings.set("shred_passes", passes)
        self.shred_status.configure(text="Skartuji…", foreground="")

        def done(result):
            n, errors = result
            text = f"Skartováno souborů: {n}."
            if errors:
                text += " Nepodařilo se: " + "; ".join(errors[:5])
            self.shred_status.configure(text=text, foreground=RED if errors else GREEN)

        self.app.run_bg(lambda: tools.shred_paths(paths, passes), done)

    # --------------------------------------------------------- heslo
    def _check_pwd(self) -> None:
        pwd = self.pwd.get()
        if not pwd:
            return
        self.pwd.set("")
        self.pwd_result.configure(text="Ověřuji…", fg=GRAY)

        def done(count):
            if count:
                self.pwd_result.configure(fg=RED, text=(
                    f"✖ Toto heslo se objevilo v únicích dat {count:,}×.\n".replace(",", " ")
                    + "Nepoužívejte ho! Změňte ho všude, kde ho máte, a používejte správce hesel."))
            else:
                self.pwd_result.configure(fg=GREEN, text="✔ Heslo nebylo nalezeno v žádném známém úniku.")

        def error(exc):
            self.pwd_result.configure(fg=RED, text=f"Ověření se nepodařilo: {exc}")

        self.app.run_bg(lambda: tools.pwned_count(pwd), done, error)


class UpdatePage(Page):
    title = "Aktualizace"
    subtitle = ("Databáze virů (MalwareBazaar) a seznamy nebezpečných adres (Feodo Tracker, ThreatFox, URLhaus) "
                "z projektu abuse.ch a nové verze samotného programu z GitHubu.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(4, 0))
        db = ttk.Frame(nb, padding=12)
        nb.add(db, text="Databáze virů")
        ap = ttk.Frame(nb, padding=12)
        nb.add(ap, text="Aktualizace programu")
        self.info = ttk.Label(db, text="", font=(FONT, 10), justify="left")
        self.info.pack(anchor="w")
        row = ttk.Frame(db)
        row.pack(anchor="w", pady=10)
        self.btn = ttk.Button(row, text="Aktualizovat", style="Big.TButton", command=lambda: app.update_all())
        self.btn.pack(side="left")
        self.full_btn = ttk.Button(row, text="Úplná aktualizace", style="Big.TButton",
                                   command=lambda: app.update_all(full=True))
        self.full_btn.pack(side="left", padx=6)
        self.progress = ttk.Label(db, text="", wraplength=780)
        self.progress.pack(anchor="w")
        self.auto_var = tk.BooleanVar(value=bool(app.settings.get("auto_update")))
        ttk.Checkbutton(db, text="Aktualizovat automaticky (každých 12 hodin)", variable=self.auto_var,
                        command=lambda: app.settings.set("auto_update", self.auto_var.get())).pack(anchor="w", pady=8)
        ttk.Label(db, text="Auth-Key pro abuse.ch (povinný, zdarma na auth.abuse.ch – bez něj se databáze "
                  "virů neaktualizuje):", wraplength=780).pack(anchor="w", pady=(10, 2))
        key_row = ttk.Frame(db)
        key_row.pack(anchor="w")
        self.key_var = tk.StringVar(value=app.settings.get("abusech_auth_key") or "")
        ttk.Entry(key_row, textvariable=self.key_var, width=60, show="•").pack(side="left")
        ttk.Button(key_row, text="Uložit", command=lambda: app.settings.set(
            "abusech_auth_key", self.key_var.get().strip())).pack(side="left", padx=6)
        ttk.Separator(db).pack(fill="x", pady=12)
        self.engines = ttk.Label(db, text="", justify="left")
        self.engines.pack(anchor="w")
        ttk.Button(db, text="Znovu načíst YARA pravidla", command=self._reload).pack(anchor="w", pady=6)

        ttk.Label(ap, text=f"Aktualizace programu (nainstalovaná verze {__version__})",
                  font=(FONT, 11, "bold")).pack(anchor="w")
        row = ttk.Frame(ap)
        row.pack(anchor="w", pady=6)
        ttk.Button(row, text="Zkontrolovat novou verzi", command=lambda: app.check_app_update(True)).pack(side="left")
        self.install_btn = ttk.Button(row, text="Nainstalovat", state="disabled",
                                      command=lambda: app.install_app_update(True))
        self.install_btn.pack(side="left", padx=6)
        self.skip_btn = ttk.Button(row, text="Tuto verzi přeskočit", state="disabled", command=self._skip)
        self.skip_btn.pack(side="left")
        self.app_status = ttk.Label(ap, text="", wraplength=780)
        self.app_status.pack(anchor="w")
        self.app_auto = tk.BooleanVar(value=bool(app.settings.get("app_auto_update")))
        ttk.Checkbutton(ap, text="Automaticky instalovat nové verze z GitHubu (kontrola každých 12 hodin)",
                        variable=self.app_auto,
                        command=lambda: app.settings.set("app_auto_update", self.app_auto.get())).pack(anchor="w",
                                                                                                    pady=(6, 2))
        tok_row = ttk.Frame(ap)
        tok_row.pack(anchor="w", pady=2)
        ttk.Label(tok_row, text="Token GitHubu (jen pro soukromý repozitář):").pack(side="left")
        self.token_var = tk.StringVar(value="••••••••" if app.settings.get("github_token") else "")
        ttk.Entry(tok_row, textvariable=self.token_var, width=36, show="•").pack(side="left", padx=6)
        ttk.Button(tok_row, text="Uložit", command=self._save_token).pack(side="left")
        ttk.Label(ap, style="Sub.TLabel", wraplength=780, text=(
            f"Zdroj: github.com/{app.settings.get('update_repo')} (vydání „Releases“). Instalátor se před spuštěním "
            "ověří kontrolním součtem SHA-256. Token vytvořte na GitHubu (Settings → Developer settings → "
            "Fine-grained tokens) jen s oprávněním Contents: Read-only pro tento repozitář; ukládá se "
            "zašifrovaně.")).pack(anchor="w")

    def on_show(self):
        self.refresh()

    def refresh(self) -> None:
        e = self.app.engine
        bl = e.blocklist
        self.info.configure(text=(
            f"Signatur virů: {e.sigdb.count():,}   •   Aktualizováno: {e.sigdb.get_meta('last_update') or 'nikdy'}\n"
            f"Nebezpečných IP adres: {len(bl.ips):,}   •   Domén: {len(bl.domains):,}   •   "
            f"Aktualizováno: {bl.updated or 'nikdy'}").replace(",", " "))
        y = e.yara
        from .. import yara_forge

        fi = yara_forge.info() if self.app.settings.get("yara_forge_enabled") else {}
        forge = (f"YARA Forge: {fi.get('rules', '?')} pravidel z {fi.get('date', '?')}\n" if fi else
                 "YARA Forge: " + ("zatím nestaženo – klikněte na Aktualizovat\n"
                                   if self.app.settings.get("yara_forge_enabled") else "vypnuto\n"))
        self.engines.configure(text=(
            f"YARA pravidla: {yara_state(y)}\n"
            + forge +
            f"Vlastní pravidla vkládejte do: {user_rules_dir()}\n"
            f"Microsoft Defender (druhý názor): {'dostupný' if defender.available() else 'nenalezen'}"))

    def set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.btn.configure(state=state)
        self.full_btn.configure(state=state)

    def set_progress(self, text: str) -> None:
        self.progress.configure(text=text)

    def set_app_status(self, text: str, info=None, error: bool = False) -> None:
        color = RED if error else (ORANGE if info is not None else "")
        if info is not None:
            notes = (info.notes or "").strip().splitlines()
            if notes:
                text += "\nNovinky: " + " ".join(n.strip("-* ") for n in notes[:4])[:300]
        self.app_status.configure(text=text, foreground=color)
        pending = self.app.pending_update is not None
        self.install_btn.configure(state="normal" if pending else "disabled")
        self.skip_btn.configure(state="normal" if pending else "disabled")

    def _skip(self) -> None:
        info = self.app.pending_update
        if info is not None:
            self.app.settings.set("skipped_version", info.version_text)
            self.app.pending_update = None
            self.set_app_status(f"Verze {info.version_text} bude při automatické kontrole přeskočena.")

    def _save_token(self) -> None:
        value = self.token_var.get().strip()
        if value == "••••••••":
            return
        self.app.settings.set("github_token", winutil.protect_secret(value) if value else "")
        self.token_var.set("••••••••" if value else "")
        messagebox.showinfo(APP_NAME, "Token uložen." if value else "Token odstraněn.")

    def _reload(self):
        self.app.engine.reload_rules()
        self.refresh()
        log.info("YARA pravidla znovu načtena (%d souborů)", len(self.app.engine.yara.rule_files))


class SettingsPage(Page):
    title = "Nastavení"

    def __init__(self, parent, app):
        super().__init__(parent, app)
        s = app.settings
        self.vars: dict[str, tk.Variable] = {}

        def check(parent, key, text, after=None):
            var = tk.BooleanVar(value=bool(s.get(key)))
            self.vars[key] = var

            def changed():
                s.set(key, var.get())
                if after:
                    after(var.get())
            ttk.Checkbutton(parent, text=text, variable=var, command=changed).pack(anchor="w", pady=2)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(8, 0))
        self.nb = nb
        left = ttk.Frame(nb, padding=14)
        nb.add(left, text="Detekce")
        right = ttk.Frame(nb, padding=14)
        nb.add(right, text="Plánování, VirusTotal a další")
        adv = ttk.Frame(nb, padding=14)
        nb.add(adv, text="Rozšířená ochrana")
        extra = ttk.Frame(nb, padding=14)
        nb.add(extra, text="Záloha a průvodce")

        ttk.Label(left, text="Detekce", font=(FONT, 11, "bold")).pack(anchor="w", pady=(0, 4))
        check(left, "auto_quarantine", "Škodlivé soubory automaticky přesunout do karantény")
        check(left, "use_heuristics", "Heuristická analýza (podvodné názvy, podezřelé skripty)")
        check(left, "use_yara", "Detekce pomocí YARA pravidel")
        check(left, "scan_archives", "Kontrolovat obsah archivů a obrazů disku (ZIP, 7z, RAR, ISO, IMG)")
        check(left, "scan_macros", "Rozebírat makra v dokumentech Office (Word, Excel, PowerPoint)")
        check(left, "scan_only_risky", "Skenovat jen rizikové typy souborů (rychlejší)")
        check(left, "defender_realtime", "Souborový štít ověřuje programy i Microsoft Defenderem")
        check(left, "defender_on_scan", "Skenování ověřuje programy i Defenderem (pomalé)")
        check(left, "yara_forge_enabled", "Komunitní pravidla YARA Forge (přes 5 000 pravidel, týdenní aktualizace)",
              self._toggle_forge)
        check(left, "trust_microsoft_signed", "Nehlásit podezření u souborů platně podepsaných Microsoftem")
        check(left, "scan_cache", "Rychlé opakované skeny (nezměněné soubory ověřit jen podle otisku)")
        check(left, "motw_check", "Přísněji kontrolovat programy stažené z internetu (Defender, podpis, VirusTotal)")
        check(left, "watch_email_attachments", "Hlídat otevřené přílohy e-mailů (Outlook, Pošta)",
              lambda _on: app.restart_shield("realtime"))
        row = ttk.Frame(left)
        row.pack(anchor="w", pady=6)
        ttk.Label(row, text="Max. velikost kontrolovaného souboru (MB):").pack(side="left")
        self.size_var = tk.IntVar(value=int(s.get("max_file_size_mb")))
        sp = ttk.Spinbox(row, from_=1, to=2000, width=6, textvariable=self.size_var, command=self._save_size)
        sp.pack(side="left", padx=6)
        sp.bind("<FocusOut>", lambda e: self._save_size())

        ttk.Label(left, text="Výjimky (nekontrolované složky a soubory):", font=(FONT, 11, "bold")).pack(
            anchor="w", pady=(12, 2))
        from .common import folder_list

        self.excl_lb = folder_list(left, s.get("exclusions"), lambda items: s.set("exclusions", items),
                                   add_title="Vyberte složku, která se nebude kontrolovat", height=4)

        ttk.Label(right, text="Plánované skenování", font=(FONT, 11, "bold")).pack(anchor="w", pady=(0, 4))
        row = ttk.Frame(right)
        row.pack(anchor="w")
        self.mode = ttk.Combobox(row, state="readonly", width=10, values=[m[1] for m in MODES])
        self.mode.current([m[0] for m in MODES].index(s.get("scheduled_scan") or "off"))
        self.mode.pack(side="left")
        self.day = ttk.Combobox(row, state="readonly", width=10, values=DAYS)
        self.day.current(int(s.get("scheduled_day")) % 7)
        self.day.pack(side="left", padx=6)
        ttk.Label(row, text="v").pack(side="left")
        self.time = tk.StringVar(value=s.get("scheduled_time"))
        ttk.Entry(row, textvariable=self.time, width=6).pack(side="left", padx=6)
        ttk.Button(row, text="Uložit", command=self._save_schedule).pack(side="left")
        ttk.Label(right, text="Spustí rychlý sken. Počítač musí být zapnutý a Antivir spuštěný.",
                  style="Sub.TLabel", wraplength=760).pack(anchor="w")
        check(right, "power_saver", "Šetrný režim: na baterii a při práci odložit náročné úlohy")
        ttk.Label(right, style="Sub.TLabel", wraplength=760, text=(
            "Plánovaný sken počká, až notebook připojíte k nabíječce (nejdéle den) a až se počítač 3 minuty "
            "nepoužívá (nejdéle 2 hodiny). Automatická údržba a aktualizace aplikací na baterii neběží. "
            "Ochrana v reálném čase běží vždy.")).pack(anchor="w")

        ttk.Label(right, text="VirusTotal", font=(FONT, 11, "bold")).pack(anchor="w", pady=(16, 4))
        row = ttk.Frame(right)
        row.pack(anchor="w")
        ttk.Label(row, text="API klíč:").pack(side="left")
        self.vt_var = tk.StringVar(value="••••••••" if s.get("vt_api_key") else "")
        ttk.Entry(row, textvariable=self.vt_var, width=30, show="•").pack(side="left", padx=6)
        ttk.Button(row, text="Uložit", command=self._save_vt).pack(side="left")
        check(right, "vt_auto", "Podezřelé soubory automaticky ověřit na VirusTotal")
        ttk.Label(right, style="Sub.TLabel", wraplength=760, text=(
            "Bezplatný klíč získáte po registraci na virustotal.com (profil → API key); jen pro osobní, "
            "nekomerční použití, max. 4 dotazy za minutu a 500 denně. Odesílá se jen otisk souboru, nikdy "
            "soubor samotný.")).pack(anchor="w")

        ttk.Label(right, text="Ostatní", font=(FONT, 11, "bold")).pack(anchor="w", pady=(16, 4))
        check(right, "weekly_report", "Každý týden vytvořit zprávu o zabezpečení (Nástroje → Týdenní zpráva)")
        if winutil.IS_WINDOWS:
            check(right, "native_toasts", "Oznámení Windows s tlačítky (jinak jednoduché bubliny u ikony)")
        row = ttk.Frame(right)
        row.pack(anchor="w", pady=2)
        ttk.Label(row, text="Vzhled:").pack(side="left")
        self.theme = ttk.Combobox(row, state="readonly", width=22, values=[t[1] for t in THEMES])
        self.theme.current([t[0] for t in THEMES].index(s.get("theme") if s.get("theme") in
                                                         [t[0] for t in THEMES] else "system"))
        self.theme.pack(side="left", padx=6)
        self.theme.bind("<<ComboboxSelected>>", self._theme_changed)
        check(right, "dnd_mode", "Režim nerušit (hry, filmy, prezentace)")
        ttk.Label(right, text="Při aplikaci na celou obrazovku se běžná oznámení nezobrazí. "
                  "Vážné hrozby se ukážou vždy.", style="Sub.TLabel", wraplength=760).pack(anchor="w")
        if winutil.autostart_supported():
            self.autostart_var = tk.BooleanVar(value=winutil.get_autostart())
            ttk.Checkbutton(right, text="Spouštět Antivir po přihlášení do Windows", variable=self.autostart_var,
                            command=self._toggle_autostart).pack(anchor="w", pady=2)
            self.ctx_var = tk.BooleanVar(value=winutil.get_context_menu())
            ttk.Checkbutton(right, text="„Skenovat Antivirem“ v nabídce pravého tlačítka myši",
                            variable=self.ctx_var, command=self._toggle_ctx).pack(anchor="w", pady=2)

        ttk.Label(adv, text="Ochrana proti podvodům a zlodějům hesel", font=(FONT, 11, "bold")).pack(
            anchor="w", pady=(0, 4))
        check(adv, "clickfix_guard", "Varovat před vložením nebezpečného příkazu (podvod ClickFix, „falešná CAPTCHA“)",
              lambda on: setattr(app.engine.clipboard.guard, "check_commands", on))
        check(adv, "credential_guard", "Chránit hesla a přihlášení v prohlížečích před neznámými programy")
        check(adv, "extension_watch", "Hlásit nová rozšíření prohlížečů a rozšíření s novými oprávněními")
        check(adv, "usb_trap_fix", "Na flash discích hledat past se zástupci (skryté složky nahrazené zástupci)")
        check(adv, "scan_memory", "Při kontrole procesů prohledat i paměť nepodepsaných programů (YARA)")
        ttk.Label(adv, style="Sub.TLabel", wraplength=760, text=(
            "Ochrana hesel a příkazy z okna Spustit jsou součástí štítu chování, příkazy ve schránce ochrany "
            "schránky a rozšíření hlídače systému – ty musí být zapnuté.")).pack(anchor="w", pady=(2, 0))
        if winutil.IS_WINDOWS:
            from .. import hardening

            ttk.Label(adv, text="Zpevnění Windows proti podvodům", font=(FONT, 11, "bold")).pack(
                anchor="w", pady=(16, 4))
            self.scripts_var = tk.BooleanVar(value=hardening.scripts_protected() is True)
            ttk.Checkbutton(adv, text="Skripty (.hta, .js, .vbs, .wsf) po dvojkliku jen otevřít v Poznámkovém "
                            "bloku, nespouštět", variable=self.scripts_var,
                            command=self._toggle_scripts).pack(anchor="w", pady=2)
            self.norun_var = tk.BooleanVar(value=hardening.run_dialog_disabled())
            ttk.Checkbutton(adv, text="Vypnout okno Spustit (Win+R)", variable=self.norun_var,
                            command=self._toggle_norun).pack(anchor="w", pady=2)
            self.autoplay_var = tk.BooleanVar(value=hardening.autoplay_disabled() is True)
            ttk.Checkbutton(adv, text="Vypnout automatické přehrávání (AutoPlay) flash disků a telefonů",
                            variable=self.autoplay_var, command=self._toggle_autoplay).pack(anchor="w", pady=2)
            ttk.Label(adv, style="Sub.TLabel", wraplength=760, text=(
                "Podvod ClickFix („ověřte, že nejste robot“, falešná aktualizace Windows) navádí stisknout Win+R a "
                "vložit příkaz. Bez okna Spustit to nejde; programy dál spustíte z nabídky Start. Změny platí jen "
                "pro váš účet a jdou kdykoli vrátit.")).pack(anchor="w", pady=(2, 0))
        ttk.Label(adv, text="Samooprava", font=(FONT, 11, "bold")).pack(anchor="w", pady=(16, 4))
        check(adv, "self_protect", "Znovu spustit Antivir, když ho něco ukončí (naplánovaná úloha každých 5 minut)",
              lambda on: app.run_bg(lambda: selfprotect.ensure_task(on), lambda _r: None,
                                    lambda exc: messagebox.showerror(APP_NAME, str(exc))))
        check(adv, "integrity_check", "Kontrolovat, zda nikdo nezměnil soubory Antiviru (po spuštění a denně)")
        ttk.Label(adv, style="Sub.TLabel", wraplength=760, text=(
            "Spadlé štíty se znovu spouštějí vždy. Když Antivir ukončíte sami (Ukončit v oznamovací oblasti), "
            "hlídací úloha ho znovu nespustí.")).pack(anchor="w", pady=(2, 0))

        ttk.Label(extra, text="Záloha nastavení", font=(FONT, 11, "bold")).pack(anchor="w", pady=(0, 4))
        ttk.Label(extra, style="Sub.TLabel", wraplength=760, text=(
            "Uloží nastavení, výjimky, důvěryhodné programy a zařízení do souboru JSON – hodí se při přeinstalaci "
            "Windows nebo pro další počítač. Karanténa ani historie se nezálohují.")).pack(anchor="w")
        row = ttk.Frame(extra)
        row.pack(anchor="w", pady=8)
        ttk.Button(row, text="Zálohovat nastavení…", command=self._backup).pack(side="left")
        ttk.Button(row, text="Obnovit nastavení…", command=self._restore).pack(side="left", padx=6)
        ttk.Label(extra, text="Průvodce nastavením", font=(FONT, 11, "bold")).pack(anchor="w", pady=(16, 4))
        ttk.Label(extra, style="Sub.TLabel", wraplength=760, text=(
            "Provede zadáním klíče pro databázi virů, klíče VirusTotal a doporučeného nastavení.")).pack(anchor="w")
        ttk.Button(extra, text="Spustit průvodce nastavením…", command=app.open_wizard).pack(anchor="w", pady=8)

    def _backup(self) -> None:
        from .. import settings_backup

        secrets = messagebox.askyesnocancel(
            APP_NAME, "Přidat do zálohy i klíče (Auth-Key, VirusTotal, token GitHubu)?\n\n"
                      "Klíče budou v souboru čitelné – zálohu pak uchovávejte v bezpečí a nikomu neposílejte.")
        if secrets is None:
            return
        path = filedialog.asksaveasfilename(title="Uložit zálohu nastavení", defaultextension=".json",
                                            initialfile=f"antivir-nastaveni-{datetime.date.today():%Y-%m-%d}.json",
                                            filetypes=[("Záloha nastavení", "*.json")])
        if not path:
            return
        try:
            count = settings_backup.save(self.app.settings, Path(path), include_secrets=secrets)
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Zálohu nelze uložit: {exc}")
            return
        messagebox.showinfo(APP_NAME, f"Uloženo {count} položek nastavení do\n{path}")

    def _restore(self) -> None:
        from .. import settings_backup

        path = filedialog.askopenfilename(title="Obnovit nastavení ze zálohy",
                                          filetypes=[("Záloha nastavení", "*.json"), ("Všechny soubory", "*.*")])
        if not path:
            return
        try:
            changed, skipped = settings_backup.restore(self.app.settings, Path(path))
        except (OSError, ValueError) as exc:
            messagebox.showerror(APP_NAME, f"Nastavení nelze obnovit: {exc}")
            return
        self.app.apply_restored_settings(changed)
        msg = f"Obnoveno {len(changed)} změněných položek." if changed else "Nastavení je stejné jako v záloze."
        if skipped:
            msg += f"\nPřeskočeno {len(skipped)} neznámých nebo neplatných položek."
        messagebox.showinfo(APP_NAME, msg + "\n\nNěkteré změny (např. vzhled) se projeví po novém spuštění.")

    def _save_size(self) -> None:
        try:
            value = max(1, int(self.size_var.get()))
        except (tk.TclError, ValueError):
            return
        self.app.settings.set("max_file_size_mb", value)

    def _save_schedule(self) -> None:
        t = self.time.get().strip()
        if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", t):
            messagebox.showerror(APP_NAME, "Zadejte čas ve tvaru HH:MM, např. 12:00.")
            return
        s = self.app.settings
        s.set("scheduled_scan", MODES[self.mode.current()][0])
        s.set("scheduled_day", self.day.current())
        s.set("scheduled_time", t)
        import time as _t

        s.set("last_scheduled_scan", _t.time())  # nový plán platí od teď
        self.app.pages["overview"].refresh()
        messagebox.showinfo(APP_NAME, "Plán skenování uložen.")

    def _theme_changed(self, _e=None) -> None:
        self.app.settings.set("theme", THEMES[self.theme.current()][0])
        messagebox.showinfo(APP_NAME, "Vzhled se změní po novém spuštění Antiviru.")

    def _toggle_ctx(self) -> None:
        try:
            winutil.set_context_menu(self.ctx_var.get())
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nabídku nelze změnit: {exc}")

    def _save_vt(self) -> None:
        value = self.vt_var.get().strip()
        if value == "••••••••":
            return
        if value and not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            messagebox.showerror(APP_NAME, "API klíč VirusTotal má 64 znaků (0–9, a–f).")
            return
        self.app.settings.set("vt_api_key", winutil.protect_secret(value) if value else "")
        self.vt_var.set("••••••••" if value else "")
        messagebox.showinfo(APP_NAME, "Klíč uložen." if value else "Klíč odstraněn.")

    def _toggle_forge(self, enabled: bool) -> None:
        from .. import yara_forge

        if enabled and not (yara_forge.forge_dir() / yara_forge.RULE_FILE).exists():
            self.app.update_all()
        else:
            self.app.run_bg(self.app.engine.reload_rules, lambda _: self.app.pages["update"].refresh())

    def _toggle_scripts(self) -> None:
        from .. import hardening

        on = self.scripts_var.get()
        try:
            hardening.protect_scripts() if on else hardening.unprotect_scripts()
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nastavení se nepodařilo změnit: {exc}")
        self.scripts_var.set(hardening.scripts_protected() is True)

    def _toggle_norun(self) -> None:
        from .. import hardening

        on = self.norun_var.get()
        if on and not messagebox.askyesno(APP_NAME, (
                "Vypnout okno Spustit (Win+R)?\n\nKlávesová zkratka Win+R a položka Spustit v nabídce "
                "pravého tlačítka na Start přestanou fungovat. Vrátit to můžete tady v Nastavení.")):
            self.norun_var.set(False)
            return
        try:
            hardening.set_run_dialog_disabled(on)
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nastavení se nepodařilo změnit: {exc}")
        self.norun_var.set(hardening.run_dialog_disabled())

    def _toggle_autoplay(self) -> None:
        from .. import hardening

        try:
            hardening.set_autoplay_disabled(self.autoplay_var.get())
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nastavení se nepodařilo změnit: {exc}")
        self.autoplay_var.set(hardening.autoplay_disabled() is True)

    def _toggle_autostart(self) -> None:
        try:
            winutil.set_autostart(self.autostart_var.get())
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nelze změnit automatické spuštění: {exc}")


def yara_state(y) -> str:
    if getattr(y, "loading", False):
        return "načítají se…"
    return f"aktivní ({len(y.rule_files)} souborů)" if y.available else f"nedostupná – {y.error}"


class LogPage(Page):
    title = "Protokol"

    def __init__(self, parent, app):
        super().__init__(parent, app)
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="Uložit diagnostiku…", command=app.save_diagnostics).pack(side="left")
        ttk.Label(bar, style="Sub.TLabel", wraplength=560, justify="left", text=(
            "Uloží protokol, historii událostí a nastavení (bez hesel a klíčů) do jednoho souboru ZIP, "
            "který můžete poslat při řešení potíží.")).pack(side="left", padx=10)
        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True, pady=(8, 0))
        self.text = tk.Text(frame, state="disabled", wrap="none", font=("Consolas", 9), relief="flat",
                            borderwidth=0, highlightthickness=1, highlightbackground=BORDER)
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set)
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def append(self, line: str) -> None:
        self.text.configure(state="normal")
        self.text.insert("end", line + "\n")
        if int(self.text.index("end-1c").split(".")[0]) > 3000:
            self.text.delete("1.0", "1000.0")
        self.text.see("end")
        self.text.configure(state="disabled")
