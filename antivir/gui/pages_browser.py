"""Stránka Prohlížeče a síť: únosy nastavení, rozšíření prohlížečů."""

from __future__ import annotations

from tkinter import messagebox, ttk

from .. import APP_NAME, hijack, winutil
from ..security_check import STATUS_ICONS
from .common import GRAY, GREEN, ORANGE, RED, Page, make_tree

RISK_LABELS = {"bad": "✖ nebezpečné", "warn": "⚠ prověřte", "info": "ℹ široká oprávnění", "ok": "✔ v pořádku"}
RISK_TAGS = {"bad": "bad", "warn": "warn", "info": "info", "ok": "ok"}


class BrowserPage(Page):
    title = "Prohlížeče a síť"
    subtitle = ("Kontrola „únosu“ prohlížeče a připojení: soubor hosts, proxy, DNS servery, nastavení vnucená "
                "zásadami, vyhledávač a domovská stránka, upravení zástupci a rozšíření prohlížečů.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.items: dict[str, hijack.Item] = {}
        self.extensions: list[hijack.Extension] = []
        self._loaded = False
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(4, 0))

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
        self.ext_detail = ttk.Label(tab, text="", wraplength=860, justify="left", style="Sub.TLabel")
        self.ext_detail.pack(anchor="w", pady=(4, 0))

    def on_show(self):
        if not self._loaded:
            self._loaded = True
            self.run()
            self.load_extensions()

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
    def load_extensions(self) -> None:
        self.ext_status.configure(text="Načítám…")

        def done(exts):
            self.extensions = exts
            self.ext_tree.delete(*self.ext_tree.get_children())
            for n, e in enumerate(exts):
                why = "; ".join(e.reasons) or (", ".join(e.permissions[:4]) if e.permissions else "")
                name = e.name + ("" if e.enabled else " (vypnuto)")
                self.ext_tree.insert("", "end", iid=str(n), values=(
                    RISK_LABELS.get(e.risk, e.risk), f"{e.browser} – {e.profile}", name, e.source, why),
                    tags=(RISK_TAGS.get(e.risk, ""),))
            risky = sum(1 for e in exts if e.risk in ("bad", "warn"))
            self.ext_status.configure(text=f"Rozšíření: {len(exts)}, k prověření: {risky}",
                                      foreground=ORANGE if risky else "")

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

    def _ext_open(self) -> None:
        e = self._ext_selected()
        if e and e.path:
            winutil.open_location(e.path)

