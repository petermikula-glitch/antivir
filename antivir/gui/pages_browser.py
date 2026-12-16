"""Stránka Prohlížeče a síť: únosy nastavení, rozšíření prohlížečů, domácí síť, bezpečné DNS."""

from __future__ import annotations

import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

from .. import APP_NAME, hijack, lan, securedns, winutil
from ..config import IS_WINDOWS
from ..security_check import STATUS_ICONS
from .common import GRAY, GREEN, ORANGE, RED, Page, make_tree

RISK_LABELS = {"bad": "✖ nebezpečné", "warn": "⚠ prověřte", "info": "ℹ široká oprávnění", "ok": "✔ v pořádku"}
RISK_TAGS = {"bad": "bad", "warn": "warn", "info": "info", "ok": "ok"}
LAN_LABELS = {"bad": "✖ riziko", "warn": "⚠ prověřte", "info": "ℹ tip", "ok": "✔"}


class BrowserPage(Page):
    title = "Prohlížeče a síť"
    subtitle = ("Kontrola „únosu“ prohlížeče a připojení (hosts, proxy, DNS, zásady, vyhledávač, zástupci), "
                "rozšíření prohlížečů, zařízení v domácí síti a bezpečné DNS.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.items: dict[str, hijack.Item] = {}
        self.extensions: list[hijack.Extension] = []
        self._loaded = False
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(4, 0))
        self.nb = nb

        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Nastavení a únosy")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.run_btn = ttk.Button(bar, text="Zkontrolovat", style="Big.TButton", command=self.run)
        self.run_btn.pack(side="left")
        self.fix_btn = ttk.Button(bar, text="Opravit", command=self._fix, state="disabled")
        self.fix_btn.pack(side="left", padx=6)
        self.status = ttk.Label(bar, text="")
        self.status.pack(side="left", padx=10)
        self.tree = make_tree(tab, [("st", "", 40), ("area", "Oblast", 100), ("title", "Kontrola", 300),
                                    ("detail", "Výsledek", 480)], selectmode="browse")
        self.tree.column("st", anchor="center", stretch=False)
        self.tree.bind("<<TreeviewSelect>>", self._select)
        self.detail = ttk.Label(tab, text="", wraplength=860, justify="left")
        self.detail.pack(anchor="w", pady=(4, 0))

        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Rozšíření prohlížečů")
        self.ext_tab = tab
        ttk.Label(tab, style="Sub.TLabel", wraplength=860, text=(
            "Škodlivá rozšíření čtou vše, co na webu děláte, mění výsledky vyhledávání nebo kradou hesla. "
            "Prověřte hlavně rozšíření nainstalovaná mimo obchod a ta, která neznáte. Odebrat je můžete "
            "v prohlížeči (Nastavení → Rozšíření).")).pack(anchor="w")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Načíst rozšíření", command=self.load_extensions).pack(side="left")
        self.ext_status = ttk.Label(bar, text="")
        self.ext_status.pack(side="left", padx=10)
        self.ext_tree = make_tree(tab, [("risk", "Hodnocení", 130), ("browser", "Prohlížeč", 140),
                                        ("name", "Rozšíření", 260), ("source", "Zdroj", 90),
                                        ("why", "Důvod / oprávnění", 320)], selectmode="browse")
        self.ext_tree.bind("<<TreeviewSelect>>", self._ext_select)
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Button(row, text="Otevřít složku rozšíření", command=self._ext_open).pack(side="left")
        ttk.Button(row, text="Otevřít správu rozšíření v prohlížeči",
                   command=self._ext_manage).pack(side="left", padx=6)
        self.ext_detail = ttk.Label(tab, text="", wraplength=860, justify="left", style="Sub.TLabel")
        self.ext_detail.pack(anchor="w", pady=(4, 0))
        self.ext_db = ttk.Label(tab, text="", justify="left", style="Sub.TLabel")
        self.ext_db.pack(anchor="w", side="bottom", pady=(6, 0))
        tab.bind("<Configure>", lambda e: self.ext_db.configure(wraplength=max(e.width - 40, 200)), add="+")

        # ------------------------------------------------------ domácí síť
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Domácí síť")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "Najde zařízení připojená k vaší síti (router, telefony, tiskárny, kamery, chytrá zařízení) a "
            "upozorní na nebezpečně otevřené služby, např. Telnet nebo vzdálenou správu. Prohledává se jen "
            "vaše místní síť. Používejte jen v síti, kterou spravujete (doma, ve vlastní firmě).")).pack(anchor="w")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=6)
        self.lan_btn = ttk.Button(bar, text="Prohledat síť", style="Big.TButton", command=self.scan_lan)
        self.lan_btn.pack(side="left")
        self.lan_status = ttk.Label(bar, text="")
        self.lan_status.pack(side="left", padx=10)
        self.lan_progress = ttk.Progressbar(bar, mode="determinate", length=200)
        self.lan_tree = make_tree(tab, [("risk", "Hodnocení", 90), ("ip", "IP adresa", 110),
                                        ("kind", "Typ", 120), ("name", "Název", 150), ("mac", "MAC", 140),
                                        ("ports", "Otevřené služby", 250)], selectmode="browse")
        self.lan_tree.bind("<<TreeviewSelect>>", self._lan_select)
        self.lan_detail = ttk.Label(tab, text="", wraplength=780, justify="left")
        self.lan_detail.pack(anchor="w", pady=(4, 0))
        self.devices: list[lan.Device] = []
        self._lan_cancel = threading.Event()

        # ---------------------------------------------------- bezpečné DNS
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Bezpečné DNS")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "DNS server překládá názvy webů na adresy. Bezpečný DNS server odmítne přeložit známé škodlivé "
            "a podvodné domény – ochrání tak všechny programy, nejen prohlížeč. Ve Windows 11 se navíc "
            "dotazy šifrují (DNS over HTTPS), takže je nikdo po cestě nepřečte ani nezmění. Ve Windows 10 "
            "šifrování systém neumí, blokování ale funguje.")).pack(anchor="w")
        self.dns_now = ttk.Label(tab, text="Zjišťuji…", font=("", 10, "bold"))
        self.dns_now.pack(anchor="w", pady=(10, 2))
        self.dns_detail = ttk.Label(tab, text="", style="Sub.TLabel", wraplength=780, justify="left")
        self.dns_detail.pack(anchor="w")
        box = ttk.LabelFrame(tab, text="Poskytovatel", padding=10)
        box.pack(fill="x", pady=10)
        self.dns_var = tk.StringVar(value=app.settings.get("dns_provider") or "quad9")
        for pid, p in securedns.PROVIDERS.items():
            ttk.Radiobutton(box, text=f"{p.name} – {p.description}", value=pid,
                            variable=self.dns_var).pack(anchor="w", pady=1)
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.dns_apply = ttk.Button(bar, text="Zapnout bezpečné DNS", style="Accent.TButton", command=self._dns_apply)
        self.dns_apply.pack(side="left")
        self.dns_revert = ttk.Button(bar, text="Vrátit původní nastavení", command=self._dns_revert)
        self.dns_revert.pack(side="left", padx=6)
        ttk.Button(bar, text="Obnovit", command=self.load_dns).pack(side="left")
        ttk.Label(tab, style="Sub.TLabel", wraplength=780, justify="left", text=(
            "Změna vyžaduje oprávnění správce. Pokud vám po změně nepůjde internet (např. firemní síť nebo "
            "hotelová Wi-Fi s přihlašovací stránkou), použijte „Vrátit původní nastavení“.")).pack(anchor="w", pady=8)
        self._dns_loaded = False

    def on_show(self):
        if not self._loaded:
            self._loaded = True
            self.run()
            self.load_extensions()
            self.load_dns()

    # ----------------------------------------------------------- únosy
    def run(self) -> None:
        self.run_btn.configure(state="disabled")
        self.status.configure(text="Kontroluji…", foreground=GRAY)

        def done(items):
            self.run_btn.configure(state="normal")
            self.set_items(items)

        def error(exc):
            self.run_btn.configure(state="normal")
            self.status.configure(text=f"Chyba: {exc}", foreground=RED)

        self.app.run_bg(hijack.run_all, done, error)

    def set_items(self, items: list[hijack.Item]) -> None:
        self.items = {}
        self.tree.delete(*self.tree.get_children())
        for n, it in enumerate(items):
            iid = str(n)
            self.items[iid] = it
            self.tree.insert("", "end", iid=iid, values=(STATUS_ICONS.get(it.status, ""), it.area, it.title,
                                                         it.detail), tags=(it.status,))
        bad = [i for i in items if i.status in ("bad", "warn")]
        self.status.configure(text=f"Nalezeno problémů: {len(bad)}" if bad else "Vše v pořádku.",
                              foreground=RED if any(i.status == "bad" for i in bad) else (ORANGE if bad else GREEN))
        for i in bad:
            if i.status == "bad":
                self.app.add_history("warn", "Prohlížeče", f"{i.title}: {i.detail[:200]}")

    def _selected(self) -> hijack.Item | None:
        sel = self.tree.selection()
        return self.items.get(sel[0]) if sel else None

    def _select(self, _e=None) -> None:
        it = self._selected()
        if it:
            self.detail.configure(text=f"{it.title}: {it.detail}")
            self.fix_btn.configure(text=it.fix_label or "Opravit", state="normal" if it.fix_label else "disabled")

    def _fix(self) -> None:
        it = self._selected()
        if not it or not it.fix_label:
            return
        if it.fix_label == "Otevřít nastavení":
            page = hijack.SETTINGS_PAGES.get(it.data.get("browser", ""), "chrome://settings/search")
            messagebox.showinfo(APP_NAME, f"Otevřete prohlížeč {it.data.get('browser', '')} a do adresního řádku "
                                f"zadejte:\n\n{page}\n\nTam nastavte vyhledávač a stránky po spuštění.")
            return
        if it.id.startswith("policy:") and not messagebox.askyesno(
                APP_NAME, "Odstranit zásady prohlížeče?\n\nPokud je počítač spravován zaměstnavatelem nebo školou, "
                "zásady nastavil správce – v tom případě je neodstraňujte.", icon="warning"):
            return
        if it.id == "hosts" and not messagebox.askyesno(
                APP_NAME, "Obnovit výchozí soubor hosts? Současný obsah se zazálohuje do složky Antiviru."):
            return
        self.fix_btn.configure(state="disabled")
        self.status.configure(text=f"Opravuji: {it.title}…", foreground=GRAY)

        def done(ok):
            self.status.configure(text="Opraveno." if ok else "Oprava se neprovedla (zrušeno nebo selhalo).",
                                  foreground=GREEN if ok else RED)
            if ok:
                self.app.add_history("info", "Prohlížeče", f"Opraveno: {it.title}")
                self.app.root.after(1000, self.run)

        self.app.run_bg(lambda: hijack.fix(it), done)

    # ------------------------------------------------------- rozšíření
    def show_extensions_tab(self) -> None:
        self.nb.select(self.ext_tab)

    def extensions_changed(self) -> None:
        """Databáze škodlivých rozšíření se změnila – načíst seznam znovu (jen když už je zobrazený)."""
        if self._loaded:
            self.load_extensions()

    def _update_db_label(self) -> None:
        from .. import extlist

        elist = self.app.engine.extlist
        if len(elist):
            when = time.strftime("%d.%m.%Y", time.localtime(elist.updated)) if elist.updated else "?"
            text = (f"Databáze škodlivých rozšíření: {len(elist)} rozšíření Chrome a Edge, aktualizováno {when}. "
                    f"Zdroj: {extlist.SOURCE_LABEL}.")
        else:
            text = ("Databáze škodlivých rozšíření se stáhne při nejbližší aktualizaci (Aktualizace → "
                    "Aktualizovat vše).")
        self.ext_db.configure(text=text)

    def load_extensions(self) -> None:
        self.ext_status.configure(text="Načítám…")
        self._update_db_label()

        def done(exts):
            self.extensions = exts
            self.ext_tree.delete(*self.ext_tree.get_children())
            for n, e in enumerate(exts):
                why = "; ".join(e.reasons) or (", ".join(e.permissions[:4]) if e.permissions else "")
                name = e.name + ("" if e.enabled else " (vypnuto)")
                label = RISK_LABELS.get(e.risk, e.risk)
                if getattr(e, "listed", "") == "malicious":
                    label = "✖ škodlivé"
                elif getattr(e, "listed", ""):
                    label = "✖ podezřelé"
                self.ext_tree.insert("", "end", iid=str(n), values=(
                    label, f"{e.browser} – {e.profile}", name, e.source, why),
                    tags=(RISK_TAGS.get(e.risk, ""),))
            risky = sum(1 for e in exts if e.risk in ("bad", "warn"))
            listed = sum(1 for e in exts if getattr(e, "listed", ""))
            text = f"Rozšíření: {len(exts)}, k prověření: {risky}"
            if listed:
                text += f", na seznamu škodlivých: {listed} – odeberte je v prohlížeči"
            self.ext_status.configure(text=text, foreground=RED if listed else (ORANGE if risky else ""))

        self.app.run_bg(hijack.list_extensions, done,
                        lambda exc: self.ext_status.configure(text=f"Chyba: {exc}", foreground=RED))

    def _ext_selected(self) -> hijack.Extension | None:
        sel = self.ext_tree.selection()
        return self.extensions[int(sel[0])] if sel else None

    def _ext_select(self, _e=None) -> None:
        e = self._ext_selected()
        if e:
            self.ext_detail.configure(text=(
                f"{e.name} {e.version}  •  ID: {e.id}\nOprávnění: {', '.join(e.permissions) or 'běžná'}\n"
                + ("Důvod: " + "; ".join(e.reasons) if e.reasons else "")))

    def _ext_manage(self) -> None:
        e = self._ext_selected()
        if e and not hijack.open_extensions_page(e.browser, e.id):
            messagebox.showinfo(APP_NAME, f"Otevřete v prohlížeči {e.browser} nabídku Nastavení → Rozšíření "
                                          f"a rozšíření „{e.name}“ odeberte.")

    def _ext_open(self) -> None:
        e = self._ext_selected()
        if e and e.path:
            winutil.open_location(e.path)


    # ------------------------------------------------------ domácí síť
    def scan_lan(self) -> None:
        if str(self.lan_btn["text"]) == "Zastavit":
            self._lan_cancel.set()
            return
        self._lan_cancel.clear()
        self.lan_btn.configure(text="Zastavit")
        self.lan_status.configure(text="Hledám zařízení…", foreground=GRAY)
        self.lan_progress.configure(value=0)
        self.lan_progress.pack(side="left", padx=6)

        def progress(done, total):
            self.app.post(lambda: self.lan_progress.configure(maximum=total, value=done))

        def finish():
            self.lan_btn.configure(text="Prohledat síť")
            self.lan_progress.pack_forget()

        def done(devices):
            finish()
            self.set_devices(devices)

        def error(exc):
            finish()
            self.lan_status.configure(text=f"Chyba: {exc}", foreground=RED)

        self.app.run_bg(lambda: lan.scan(progress, self._lan_cancel), done, error)

    def set_devices(self, devices: list[lan.Device]) -> None:
        self.devices = devices
        self.lan_tree.delete(*self.lan_tree.get_children())
        if not devices:
            self.lan_status.configure(text="Nenalezena žádná místní síť (nejste připojeni, nebo jen přes VPN).",
                                      foreground=ORANGE)
            return
        for n, d in enumerate(devices):
            ports = ", ".join(f"{lan.PORT_NAMES.get(p, p)} ({p})" for p in d.ports) or "—"
            kind = d.kind or ("zařízení s náhodnou MAC" if d.random_mac else "neznámé zařízení")
            self.lan_tree.insert("", "end", iid=str(n), values=(
                LAN_LABELS.get(d.risk, d.risk), d.ip, kind, d.name, d.mac, ports), tags=(RISK_TAGS.get(d.risk, ""),))
        risky = [d for d in devices if d.risk in ("bad", "warn")]
        self.lan_status.configure(text=f"Zařízení: {len(devices)}, k prověření: {len(risky)}",
                                  foreground=RED if any(d.risk == "bad" for d in risky) else (ORANGE if risky else GREEN))
        for d in risky:
            if d.risk == "bad":
                self.app.add_history("warn", "Domácí síť", f"{d.ip} ({d.kind or 'zařízení'}): {d.notes[0]}")

    def _lan_select(self, _e=None) -> None:
        sel = self.lan_tree.selection()
        if not sel:
            return
        d = self.devices[int(sel[0])]
        text = "\n".join(d.notes) or "Žádná riziková služba nenalezena."
        if d.is_gateway:
            text += f"\nSpráva routeru: http://{d.ip}"
        self.lan_detail.configure(text=text)

    # ---------------------------------------------------- bezpečné DNS
    def load_dns(self) -> None:
        if not IS_WINDOWS:
            self.dns_now.configure(text="Funguje jen ve Windows.")
            return
        self.dns_now.configure(text="Zjišťuji…", foreground="")

        def done(status):
            self.show_dns(status)

        self.app.run_bg(securedns.get_status, done,
                        lambda exc: self.dns_now.configure(text=f"Chyba: {exc}", foreground=RED))

    def show_dns(self, status: dict) -> None:
        pid = securedns.active_provider(status)
        adapters = status.get("adapters") or []
        lines = [f"{a.get('name')}: {', '.join(a.get('v4') or []) or 'automaticky'}" for a in adapters]
        if pid:
            p = securedns.PROVIDERS[pid]
            enc = securedns.encrypted(status, pid) and not status.get("nodoh")
            self.dns_now.configure(text=f"✔ Používáte bezpečné DNS: {p.name}"
                                   + (" (šifrované)" if enc else " (bez šifrování)"), foreground=GREEN)
            self.dns_var.set(pid)
        else:
            self.dns_now.configure(text="⚠ Bezpečné DNS není zapnuté", foreground=ORANGE)
        self.dns_detail.configure(text="Aktuální DNS servery – " + ("; ".join(lines) or "nenalezen aktivní adaptér"))
        self.dns_revert.configure(state="normal" if securedns.has_snapshot() or pid else "disabled")

    def _dns_apply(self) -> None:
        pid = self.dns_var.get()
        p = securedns.PROVIDERS[pid]
        if not messagebox.askyesno(APP_NAME, f"Nastavit DNS server {p.name} na všech aktivních síťových adaptérech?"
                                   "\n\nWindows se zeptá na oprávnění správce."):
            return
        self.dns_now.configure(text="Nastavuji…", foreground=GRAY)

        def done(ok):
            if ok:
                self.app.settings.set("dns_provider", pid)
                self.app.add_history("info", "Bezpečné DNS", f"Zapnuto: {p.name}")
            else:
                messagebox.showwarning(APP_NAME, "DNS se nepodařilo nastavit (zrušeno nebo chybí oprávnění).")
            self.load_dns()

        self.app.run_bg(lambda: securedns.apply(pid), done,
                        lambda exc: (messagebox.showerror(APP_NAME, str(exc)), self.load_dns()))

    def _dns_revert(self) -> None:
        if not messagebox.askyesno(APP_NAME, "Vrátit původní nastavení DNS?"):
            return

        def done(ok):
            if ok:
                self.app.settings.set("dns_provider", "")
                self.app.add_history("info", "Bezpečné DNS", "Obnoveno původní nastavení DNS")
            self.load_dns()

        self.app.run_bg(securedns.revert, done, lambda exc: messagebox.showerror(APP_NAME, str(exc)))
