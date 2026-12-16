"""Stránka Ochrana: nastavení štítů a přehled událostí."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import messagebox, ttk

from .. import APP_NAME, history, privacy, security_check
from ..config import IS_WINDOWS
from .common import BORDER, GRAY, GREEN, RED, Page, folder_list, make_tree

EVENT_LEVELS = [("all", "Vše"), ("threats", "Hrozby"), ("warnings", "Upozornění"), ("info", "Informace")]
EVENT_PERIODS = [(1, "Dnes"), (7, "Posledních 7 dní"), (30, "Posledních 30 dní"), (None, "Celá historie")]
MAX_EVENT_ROWS = 2000


class ProtectionPage(Page):
    title = "Ochrana"
    subtitle = "Štíty běží na pozadí a chrání počítač, i když je okno Antiviru zavřené."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        s = app.settings
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        self.nb = nb
        self.vars: dict[str, tk.BooleanVar] = {}
        self.state_lbls: dict[str, ttk.Label] = {}

        def shield_header(tab, key, text):
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=(0, 8))
            var = tk.BooleanVar(value=app.shield_running(key))
            ttk.Checkbutton(row, text=text, variable=var,
                            command=lambda: app.set_shield(key, var.get())).pack(side="left")
            lbl = ttk.Label(row, text="")
            lbl.pack(side="right")
            self.vars[key] = var
            self.state_lbls[key] = lbl

        # --------------------------------------------------- souborový štít
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Soubory")
        shield_header(tab, "realtime", "Zapnout souborový štít (kontrola nových a změněných souborů)")
        ttk.Label(tab, text="Sledované složky (nové soubory se v nich okamžitě kontrolují):").pack(anchor="w")
        self.watch_lb = folder_list(tab, s.get("watch_folders"), self._set_watch)
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, text=(
            "Škodlivé soubory se automaticky přesunou do karantény (lze vypnout v Nastavení). "
            "Podezřelé soubory se jen nahlásí.")).pack(anchor="w")

        # ------------------------------------------------------- ransomware
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Ransomware")
        shield_header(tab, "ransomware", "Zapnout ochranu proti ransomwaru")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, text=(
            "Antivir hlídá chráněné složky. Když nějaký program začne hromadně šifrovat nebo přejmenovávat "
            "soubory nebo sáhne na skryté návnadové soubory, Antivir ho okamžitě pozastaví a zeptá se vás, "
            "co s ním.")).pack(anchor="w", pady=(0, 8))
        self.canary_var = tk.BooleanVar(value=bool(s.get("ransomware_canaries")))
        ttk.Checkbutton(tab, text="Vytvořit skryté návnadové soubory (doporučeno)", variable=self.canary_var,
                        command=self._toggle_canaries).pack(anchor="w")
        ttk.Label(tab, text="Chráněné složky:").pack(anchor="w", pady=(8, 0))
        self.rw_lb = folder_list(tab, s.get("ransomware_folders"), self._set_rw_folders, height=4)
        ttk.Label(tab, text="Důvěryhodné programy (smí měnit chráněné soubory):").pack(anchor="w")
        self.trusted_lb = folder_list(tab, s.get("ransomware_trusted"), self._set_trusted,
                                      add_title="Vyberte program", add_file=True, height=3)
        ttk.Button(tab, text="Zapnout navíc „Řízený přístup ke složkám“ v Microsoft Defenderu…",
                   command=self._enable_cfa).pack(anchor="w", pady=4)

        # --------------------------------------------------------- síťový štít
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Síť")
        shield_header(tab, "netshield", "Zapnout síťový štít")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, text=(
            "Každých pár sekund kontroluje síťová spojení všech programů a navštívené domény. Když se "
            "nějaký program připojí ke známému řídicímu serveru malwaru (botnetu), Antivir vás upozorní a "
            "nabídne program ukončit nebo adresu zablokovat ve firewallu.")).pack(anchor="w", pady=(0, 8))
        self.net_info = ttk.Label(tab, text="")
        self.net_info.pack(anchor="w")
        ttk.Button(tab, text="Aktualizovat seznamy", command=lambda: app.update_all()).pack(anchor="w", pady=8)

        # ------------------------------------------------------------- USB
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="USB")
        shield_header(tab, "usb", "Automaticky kontrolovat připojené flash disky a paměťové karty")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, text=(
            "Po připojení vyměnitelného disku se spustí jeho kontrola, včetně odhalení škodlivých souborů "
            "autorun.inf.")).pack(anchor="w")

        # ---------------------------------------------------------- chování
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Chování")
        shield_header(tab, "behavior", "Sledovat chování nově spuštěných programů")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "Zachytí typické kroky útoků: dokument Office nebo PDF spouští příkazový řádek či PowerShell "
            "(škodlivé makro), zamaskovaný PowerShell stahuje kód z internetu, zneužití systémových nástrojů "
            "(certutil, mshta, regsvr32, rundll32, bitsadmin) a příprava ransomwaru – mazání stínových kopií "
            "a záloh nebo vypínání Defenderu, příkaz vložený do okna Spustit (podvod ClickFix) a krádež "
            "přihlášení přes ladicí přístup k prohlížeči. Neznámé programy, které sáhnou na uložená hesla, cookies "
            "nebo peněženky kryptoměn, se zastaví (ochrana hesel). Nejnebezpečnější programy se okamžitě "
            "pozastaví a Antivir se zeptá, co s nimi.")).pack(anchor="w", pady=(0, 8))
        ttk.Label(tab, text="Povolené programy a příkazy (nebudou hlášeny):").pack(anchor="w")
        self.beh_lb = tk.Listbox(tab, height=5, relief="flat", borderwidth=0, highlightthickness=1,
                                 highlightbackground=BORDER)
        self.beh_lb.pack(fill="x", pady=(2, 4))
        for t in s.get("behavior_trusted"):
            self.beh_lb.insert("end", t)
        ttk.Button(tab, text="Odebrat vybrané", command=self._remove_beh).pack(anchor="w")

        # ------------------------------------------------ kamera a mikrofon
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Kamera")
        shield_header(tab, "devices", "Upozornit, když neznámá aplikace zapne kameru nebo mikrofon")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "Antivir sleduje záznamy Windows o použití kamery a mikrofonu. Když je zapne aplikace, kterou "
            "neznáte (ne běžný prohlížeč nebo aplikace pro videohovory), hned vás upozorní a nabídne ji "
            "ukončit. Zařízení můžete také úplně zakázat všem aplikacím.")).pack(anchor="w", pady=(0, 6))
        row = ttk.Frame(tab)
        row.pack(fill="x")
        self.block_vars: dict[str, tk.BooleanVar] = {}
        for dev, label in (("webcam", "Zakázat kameru všem aplikacím"),
                           ("microphone", "Zakázat mikrofon všem aplikacím")):
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(row, text=label, variable=var,
                            command=lambda d=dev, v=var: self._set_block(d, v.get())).pack(side="left", padx=(0, 18))
            self.block_vars[dev] = var
        ttk.Button(row, text="Obnovit", command=self.refresh_devices).pack(side="right")
        self.dev_tree = make_tree(tab, [("dev", "Zařízení", 90), ("app", "Aplikace", 220),
                                        ("last", "Naposledy", 140), ("state", "Stav", 110),
                                        ("path", "Umístění", 360)], height=7, selectmode="browse")
        self._dev_loaded = False

        # --------------------------------------------------- hlídač systému
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Systém")
        shield_header(tab, "sysguard", "Hlídat změny, které dělá malware (spouštění, služby, hosts, DNS, proxy)")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "Malware se skoro vždy zapíše do automatického spuštění, aby přežil restart, a často přesměruje "
            "weby přes soubor hosts, DNS nebo proxy. Antivir na takovou změnu reaguje hned: nový program po "
            "spuštění (registr, složka Po spuštění), novou službu nebo ovladač zkontroluje, ověří podpis a "
            "nabídne spouštění vypnout. Naplánované úlohy kontroluje každých 10 minut. Změny provedené, když "
            "Antivir neběžel, ohlásí po jeho spuštění. Programy podepsané známým vydavatelem jen zaznamená. "
            "Hlídá také nebezpečné příkazy v historii okna Spustit (Win+R) a nová rozšíření prohlížečů nebo "
            "rozšíření, která při aktualizaci získala nová oprávnění.")
            ).pack(anchor="w", pady=(0, 8))

        # ------------------------------------------------- ochrana schránky
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Schránka")
        shield_header(tab, "clipboard", "Chránit schránku (podvržené účty a adresy, nebezpečné odkazy)")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "Některý malware hlídá schránku a zkopírované číslo účtu, IBAN nebo adresu kryptoměnové peněženky "
            "okamžitě nahradí svou – peníze pak pošlete útočníkovi. Antivir pozná, když se zkopírovaná adresa "
            "hned změní na jinou, upozorní vás a nabídne vrátit původní. Zkopírované odkazy porovná se seznamem "
            "nebezpečných webů. Varuje i před podvodem ClickFix: když podvodná stránka („ověřte, že nejste "
            "robot“) vloží do schránky příkaz, který stahuje a spouští program, nabídne schránku vymazat. "
            "Obsah schránky se nikam neodesílá a neukládá.")).pack(anchor="w", pady=(0, 8))

        # ---------------------------------------------------------- události
        tab = ttk.Frame(nb, padding=14)
        nb.add(tab, text="Události")
        self.events_tab = tab
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        # tlačítka vpravo se balí první, aby je úzké okno neschovalo
        ttk.Button(bar, text="Vymazat historii", command=self._clear_history).pack(side="right")
        ttk.Button(bar, text="Exportovat…", command=self._export_events).pack(side="right", padx=6)
        ttk.Label(bar, text="Zobrazit:").pack(side="left")
        self.ev_level = ttk.Combobox(bar, state="readonly", width=12, values=[x[1] for x in EVENT_LEVELS])
        self.ev_level.current(0)
        self.ev_level.pack(side="left", padx=(4, 8))
        self.ev_period = ttk.Combobox(bar, state="readonly", width=14, values=[x[1] for x in EVENT_PERIODS])
        self.ev_period.current(len(EVENT_PERIODS) - 1)
        self.ev_period.pack(side="left", padx=(0, 8))
        ttk.Label(bar, text="Hledat:").pack(side="left")
        self.ev_query = tk.StringVar()
        ttk.Entry(bar, textvariable=self.ev_query, width=18).pack(side="left", padx=4, fill="x", expand=True)
        for combo in (self.ev_level, self.ev_period):
            combo.bind("<<ComboboxSelected>>", lambda e: self.reload_events())
        self._ev_after = None
        self.ev_query.trace_add("write", lambda *_: self._schedule_reload())
        self.events = make_tree(tab, [("time", "Čas", 120), ("shield", "Štít", 120), ("obj", "Objekt", 250),
                                      ("action", "Akce", 100), ("detail", "Podrobnosti", 330)])
        self.ev_count = ttk.Label(tab, style="Sub.TLabel", text="")
        self.ev_count.pack(anchor="w")
        self._shown: list = []
        self.reload_events()

    def on_show(self):
        self.refresh()
        if not self._dev_loaded:
            self._dev_loaded = True
            self.refresh_devices()

    def refresh_devices(self) -> None:
        def work():
            return privacy.read_usage(), {d: privacy.get_blocked(d) for d in privacy.DEVICES}

        def done(res):
            uses, blocked = res
            for d, var in self.block_vars.items():
                var.set(blocked.get(d, False))
            self.dev_tree.delete(*self.dev_tree.get_children())
            uses.sort(key=lambda u: (not u.active, -(u.start.timestamp() if u.start else 0)))
            for u in uses[:200]:
                last = u.start.astimezone().strftime("%d.%m.%Y %H:%M") if u.start else "—"
                state = "● právě používá" if u.active else ("zakázáno" if u.allowed.lower() == "deny" else "")
                tag = "suspicious" if u.active and not u.known else ("info" if u.active else "")
                self.dev_tree.insert("", "end", values=(privacy.DEVICES[u.device], u.name, last, state,
                                                        u.path or "aplikace z Microsoft Store"), tags=(tag,))
            if not uses and not IS_WINDOWS:
                self.dev_tree.insert("", "end", values=("", "Funguje jen ve Windows", "", "", ""))

        self.app.run_bg(work, done)

    def _set_block(self, device: str, blocked: bool) -> None:
        try:
            privacy.set_blocked(device, blocked)
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nastavení se nepodařilo změnit: {exc}")
        self.refresh_devices()

    def refresh(self) -> None:
        for key, var in self.vars.items():
            running = self.app.shield_running(key)
            var.set(running)
            self.state_lbls[key].configure(text="● Zapnuto" if running else "● Vypnuto",
                                           foreground=GREEN if running else RED)
        bl = self.app.engine.blocklist
        self.net_info.configure(text=(
            f"Nebezpečných IP adres: {len(bl.ips):,}   •   Nebezpečných domén: {len(bl.domains):,}   •   "
            f"Aktualizováno: {bl.updated or 'nikdy'}").replace(",", " "),
            foreground=GRAY if bl.ips else RED)

    def reload_lists(self) -> None:
        self.beh_lb.delete(0, "end")
        for t in self.app.settings.get("behavior_trusted"):
            self.beh_lb.insert("end", t)
        self.trusted_lb.delete(0, "end")
        for t in self.app.settings.get("ransomware_trusted"):
            self.trusted_lb.insert("end", t)

    # ------------------------------------------------------------- události
    def _filtered(self, events: list) -> list:
        level = EVENT_LEVELS[max(0, self.ev_level.current())][0]
        days = EVENT_PERIODS[max(0, self.ev_period.current())][0]
        since = None
        if days is not None:
            start = time.localtime()
            midnight = time.mktime((start.tm_year, start.tm_mon, start.tm_mday, 0, 0, 0, 0, 0, -1))
            since = midnight - (days - 1) * 86400
        return history.filter_events(events, level, since, self.ev_query.get())

    def show_events(self, days: int | None = None, level: str = "all") -> None:
        """Přepne na kartu Události s daným filtrem (z grafu v Přehledu)."""
        self.nb.select(self.events_tab)
        self.ev_period.current([p[0] for p in EVENT_PERIODS].index(days))
        self.ev_level.current([x[0] for x in EVENT_LEVELS].index(level))
        self.ev_query.set("")
        self.reload_events()

    def _schedule_reload(self) -> None:
        if self._ev_after is not None:
            self.after_cancel(self._ev_after)
        self._ev_after = self.after(250, self.reload_events)

    def reload_events(self) -> None:
        self._ev_after = None
        events = self._filtered(self.app.history.recent(history.KEEP_LINES))
        events.reverse()  # nejnovější nahoře
        self._shown = events
        self.events.delete(*self.events.get_children())
        for ev in events[:MAX_EVENT_ROWS]:
            self._insert_event(ev, top=False)
        self._update_count()

    def _insert_event(self, ev, top: bool = True) -> None:
        when = time.strftime("%d.%m.%Y %H:%M", time.localtime(ev.time))
        self.events.insert("", 0 if top else "end", values=(when, ev.source, ev.obj, ev.action, ev.text),
                           tags=(ev.level,))

    def _update_count(self) -> None:
        n = len(self._shown)
        more = f" (zobrazeno posledních {MAX_EVENT_ROWS})" if n > MAX_EVENT_ROWS else ""
        self.ev_count.configure(text=f"Událostí: {n}{more}. Historie se ukládá a zůstává i po restartu počítače.")

    def add_event(self, ev, top: bool = True) -> None:
        """Nová událost (n-tice z App.add_event) – zobrazí se, pokud odpovídá filtru."""
        _t, shield, obj, action, detail, tag = ev
        event = history.Event(time.time(), tag, shield, detail, obj, action)
        if self._filtered([event]):
            self._shown.insert(0, event)
            self._insert_event(event)
            self._update_count()

    def _export_events(self) -> None:
        from tkinter import filedialog

        if not self._shown:
            messagebox.showinfo(APP_NAME, "Žádné události k exportu (zkontrolujte filtr).")
            return
        path = filedialog.asksaveasfilename(title="Exportovat události", defaultextension=".csv",
                                            initialfile=f"antivir-udalosti-{time.strftime('%Y-%m-%d')}.csv",
                                            filetypes=[("CSV (Excel)", "*.csv")])
        if not path:
            return
        try:
            n = history.export_csv(list(reversed(self._shown)), path)
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Export se nepodařil: {exc}")
            return
        messagebox.showinfo(APP_NAME, f"Uloženo {n} událostí do souboru\n{path}")

    def _remove_beh(self) -> None:
        for idx in reversed(self.beh_lb.curselection()):
            self.beh_lb.delete(idx)
        self.app.settings.set("behavior_trusted", list(self.beh_lb.get(0, "end")))

    def _clear_history(self) -> None:
        if messagebox.askyesno(APP_NAME, "Smazat celou historii událostí?"):
            self.app.history.clear()
            self.app.events.clear()
            self.reload_events()

    # -------------------------------------------------------------- změny
    def _set_watch(self, folders):
        self.app.settings.set("watch_folders", folders)
        self.app.restart_shield("realtime")

    def _set_rw_folders(self, folders):
        old = self.app.settings.get("ransomware_folders")
        self.app.engine.ransomware.remove_canaries(old)
        self.app.settings.set("ransomware_folders", folders)
        self.app.restart_shield("ransomware")

    def _set_trusted(self, items):
        self.app.settings.set("ransomware_trusted", items)

    def _toggle_canaries(self):
        enabled = self.canary_var.get()
        self.app.settings.set("ransomware_canaries", enabled)
        if not enabled:
            self.app.engine.ransomware.remove_canaries(self.app.settings.get("ransomware_folders"))
        self.app.restart_shield("ransomware")

    def _enable_cfa(self):
        if not messagebox.askyesno(APP_NAME, (
                "Řízený přístup ke složkám je ochrana přímo v Microsoft Defenderu (funguje jen, když je Defender "
                "hlavním antivirem). Zabrání neznámým programům měnit soubory v Dokumentech, Obrázcích apod.\n\n"
                "Některé programy (např. starší hry nebo editory) pak bude potřeba povolit ručně v Zabezpečení "
                "Windows.\n\nZapnout? Windows se zeptá na oprávnění správce.")):
            return
        self.app.run_bg(lambda: security_check.fix("cfa"),
                        lambda ok: messagebox.showinfo(APP_NAME, "Zapnuto." if ok else
                                                       "Nepodařilo se zapnout (zrušeno, nebo Defender není aktivní)."))
