"""Stránka Microsoft Defender: stav, zpřísnění ochrany, pravidla ASR, skeny a historie."""

from __future__ import annotations

import logging
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .. import APP_NAME, defender, defender_ctl as dc
from ..config import IS_WINDOWS
from .common import BORDER, CARD, FONT, GRAY, GREEN, ORANGE, RED, Page, make_tree

log = logging.getLogger(__name__)


class DefenderPage(Page):
    title = "Microsoft Defender"
    subtitle = ("Antivir doplňuje Defender a pomáhá ho nastavit naplno. Zpřísnění zapne ochranu před nechtěnými "
                "programy, síťovou ochranu, vyšší úroveň cloudové ochrany a pravidla ASR, která blokují "
                "nejčastější triky malwaru. Původní nastavení se uloží a lze ho kdykoli vrátit.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.status: dc.DefenderStatus | None = None
        self._loaded = False
        self._busy = False
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(4, 0))

        # -------------------------------------------------------------- stav
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Stav a zpřísnění")
        card = tk.Frame(tab, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x")
        self.headline = tk.Label(card, text="Zjišťuji stav Defenderu…", bg=CARD, font=(FONT, 13, "bold"),
                                 anchor="w")
        self.headline.pack(fill="x", padx=14, pady=(12, 4))
        self.details = tk.Label(card, text="", bg=CARD, font=(FONT, 10), justify="left", anchor="w")
        self.details.pack(fill="x", padx=14, pady=(0, 12))

        ttk.Label(tab, text="Úroveň ochrany", font=(FONT, 11, "bold")).pack(anchor="w", pady=(14, 4))
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        self.btn_rec = ttk.Button(row, text="Doporučená ochrana", style="Big.TButton",
                                  command=lambda: self._apply("recommended"))
        self.btn_rec.pack(side="left")
        self.btn_max = ttk.Button(row, text="Maximální ochrana", style="Big.TButton",
                                  command=lambda: self._apply("max"))
        self.btn_max.pack(side="left", padx=6)
        self.btn_revert = ttk.Button(row, text="Vrátit původní nastavení", command=self._revert)
        self.btn_revert.pack(side="left", padx=6)
        ttk.Label(tab, style="Sub.TLabel", wraplength=820, justify="left", text=(
            "Doporučená: blokuje nechtěné programy (PUA), nebezpečné weby (síťová ochrana), zapne vysokou "
            "cloudovou ochranu a 13 pravidel ASR (makra Office, skripty, krádež hesel, programy z USB…).\n"
            "Maximální: navíc chráněné složky proti ransomwaru, velmi vysokou cloudovou ochranu a blokování "
            "neznámých programů – může občas zablokovat i legitimní software (lze povolit níže).\n"
            "Vyžaduje oprávnění správce. Pokud je Defender spravován organizací nebo zapnutá ochrana "
            "proti falšování blokuje změnu, ukáže se chyba.")).pack(anchor="w", pady=(6, 0))

        ttk.Label(tab, text="Skenování Defenderem", font=(FONT, 11, "bold")).pack(anchor="w", pady=(14, 4))
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        self.scan_btns = [
            ttk.Button(row, text="Rychlý sken", command=lambda: self._scan("quick")),
            ttk.Button(row, text="Úplný sken", command=lambda: self._scan("full")),
            ttk.Button(row, text="Offline sken (restart)", command=self._offline),
            ttk.Button(row, text="Aktualizovat Defender", command=self._update_sigs),
            ttk.Button(row, text="Obnovit stav", command=self.load),
        ]
        for i, b in enumerate(self.scan_btns):
            b.pack(side="left", padx=(0 if i == 0 else 6, 0))
        self.msg = ttk.Label(tab, text="", wraplength=820)
        self.msg.pack(anchor="w", pady=8)

        # -------------------------------------------------------------- ASR
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Pravidla ASR")
        ttk.Label(tab, style="Sub.TLabel", wraplength=820, text=(
            "Pravidla omezení možností útoku (ASR) zastaví chování typické pro malware. Režim „Jen zaznamenat“ "
            "nic neblokuje – hodí se k vyzkoušení, zda pravidlo neomezí vaše programy.")).pack(anchor="w")
        self.asr_tree = make_tree(tab, [("name", "Pravidlo", 390), ("level", "Profil", 100),
                                        ("state", "Stav", 120), ("note", "Poznámka", 260)])
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        ttk.Label(row, text="Nastavit vybrané:").pack(side="left")
        for action in (1, 6, 2, 0):
            ttk.Button(row, text=dc.ASR_ACTIONS[action],
                       command=lambda a=action: self._set_rules(a)).pack(side="left", padx=4)
        row = ttk.Frame(tab)
        row.pack(anchor="w", pady=8)
        ttk.Button(row, text="Povolit program, který pravidla nebo chráněné složky blokují…",
                   command=self._allow).pack(side="left")
        if defender.app_exe():
            ttk.Button(row, text="Povolit Antivir v chráněných složkách",
                       command=self._allow_self).pack(side="left", padx=6)

        # ------------------------------------------------------- historie
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Historie detekcí")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        ttk.Button(bar, text="Načíst historii", command=self._load_history).pack(side="left")
        self.hist_status = ttk.Label(bar, text="")
        self.hist_status.pack(side="left", padx=10)
        self.hist_tree = make_tree(tab, [("time", "Čas", 130), ("name", "Hrozba", 250), ("sev", "Závažnost", 90),
                                         ("state", "Stav", 110), ("res", "Soubor", 380)])

    # ----------------------------------------------------------------- stav
    def on_show(self):
        if not self._loaded:
            self.load()

    def load(self) -> None:
        self._loaded = True
        if not IS_WINDOWS:
            self.headline.configure(text="Microsoft Defender je dostupný jen ve Windows.", fg=GRAY)
            return
        self.headline.configure(text="Zjišťuji stav Defenderu…", fg=GRAY)
        self.app.run_bg(dc.get_status, self._show_status,
                        lambda exc: self.headline.configure(text=f"Stav nelze zjistit: {exc}", fg=RED))

    def _show_status(self, st: dc.DefenderStatus) -> None:
        self.status = st
        raw = st.raw
        if not st.available:
            self.headline.configure(fg=RED, text="Microsoft Defender není dostupný – " + str(
                raw.get("error") or "pravděpodobně je vypnutý nebo ho nahrazuje jiný antivirus."))
            self.details.configure(text="")
            self._fill_asr({})
            return
        level = st.level()
        if not st.active:
            color, head = ORANGE, f"Defender běží v režimu „{raw.get('mode')}“ – hlavním antivirem je jiný program"
        elif not raw.get("rtp"):
            color, head = RED, "Ochrana v reálném čase je VYPNUTÁ"
        elif level in ("recommended", "max"):
            color, head = GREEN, f"Defender je aktivní – úroveň ochrany: {dc.PROFILE_LABELS[level]}"
        else:
            color, head = ORANGE, (f"Defender je aktivní, ale ochrana není zpřísněná "
                                   f"({dc.PROFILE_LABELS[level].lower()})")
        self.headline.configure(text=head, fg=color)
        yes = lambda v: "zapnuto" if v else "vypnuto"  # noqa: E731
        sigage = raw.get("sigage")
        self.details.configure(text=(
            f"Ochrana v reálném čase: {yes(raw.get('rtp'))}   •   Sledování chování: {yes(raw.get('behavior'))}   •   "
            f"Ochrana proti falšování: {yes(raw.get('tamper'))}\n"
            f"Nechtěné programy (PUA): {yes(raw.get('pua') == 1)}   •   Síťová ochrana: {yes(raw.get('np') == 1)}   •   "
            f"Chráněné složky: {yes(raw.get('cfa') == 1)}\n"
            f"Cloudová ochrana: {dc.CLOUD_LABELS.get(raw.get('cloud') or 0, raw.get('cloud'))}   •   "
            f"Pravidla ASR aktivní: {sum(1 for a in st.asr().values() if a == 1)} z {len(dc.ASR_RULES)}\n"
            f"Signatury: {raw.get('sigver', '?')} (stáří {sigage if sigage is not None else '?'} dní)   •   "
            f"Poslední rychlý sken: {raw.get('quick') or 'nikdy'}   •   Úplný: {raw.get('full') or 'nikdy'}"))
        self.btn_revert.configure(state="normal" if dc.has_snapshot() else "disabled")
        self._fill_asr(st.asr())
        if raw.get("rtp") is False or (sigage or 0) > 3:
            self.app.add_history("warn", "Defender", head if not raw.get("rtp") else
                                 f"Signatury Defenderu jsou staré {sigage} dní")

    def _fill_asr(self, asr: dict[str, int]) -> None:
        self.asr_tree.delete(*self.asr_tree.get_children())
        for guid, (name, lvl, note) in dc.ASR_RULES.items():
            action = asr.get(guid, 0)
            tag = "ok" if action == 1 else ("warn" if action in (2, 6) else "")
            self.asr_tree.insert("", "end", iid=guid, values=(
                name, "doporučené" if lvl == "recommended" else "maximální", dc.ASR_ACTIONS.get(action, action), note),
                tags=(tag,))

    # --------------------------------------------------------------- akce
    def _admin(self, label: str, work, after_ok: str) -> None:
        if self._busy:
            return
        self._busy = True
        self.msg.configure(text=f"{label}… (potvrďte dotaz na oprávnění správce)", foreground=GRAY)

        def done(result):
            self._busy = False
            ok, errors = result
            if ok and not errors:
                self.msg.configure(text=after_ok, foreground=GREEN)
                self.app.add_history("info", "Defender", after_ok)
            elif ok:
                self.msg.configure(text="Hotovo s chybami: " + "; ".join(errors[:4]), foreground=ORANGE)
                log.warning("Defender – chyby: %s", "; ".join(errors))
            else:
                self.msg.configure(text="Nepodařilo se: " + "; ".join(errors[:4]), foreground=RED)
            self.load()

        def error(exc):
            self._busy = False
            self.msg.configure(text=f"Chyba: {exc}", foreground=RED)

        self.app.run_bg(work, done, error)

    def _apply(self, profile: str) -> None:
        if self.status is None or not self.status.active:
            messagebox.showinfo(APP_NAME, "Microsoft Defender není aktivní, zpřísnění nelze použít.")
            return
        extra = ("\n\nMaximální ochrana zapne i chráněné složky – programy, které do nich ukládají (např. "
                 "některé hry nebo editory), může Defender blokovat. Povolíte je tlačítkem na kartě Pravidla ASR."
                 if profile == "max" else "")
        if not messagebox.askyesno(APP_NAME, f"Použít úroveň „{dc.PROFILE_LABELS[profile]}“?{extra}"):
            return
        st = self.status
        self._admin("Nastavuji Defender", lambda: dc.apply_profile(profile, st),
                    f"Nastavena úroveň ochrany: {dc.PROFILE_LABELS[profile]}.")

    def _revert(self) -> None:
        if messagebox.askyesno(APP_NAME, "Vrátit nastavení Defenderu do stavu před zpřísněním?"):
            self._admin("Obnovuji původní nastavení", dc.revert, "Původní nastavení Defenderu bylo obnoveno.")

    def _set_rules(self, action: int) -> None:
        sel = self.asr_tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Vyberte pravidla v seznamu.")
            return

        def work():
            errors, ok_all = [], True
            for guid in sel:
                ok, err = dc.set_rule(guid, action)
                ok_all &= ok
                errors += err
                if not ok:
                    break
            return ok_all, errors

        self._admin("Měním pravidla", work, f"Pravidla nastavena na „{dc.ASR_ACTIONS[action]}“.")

    def _allow(self) -> None:
        path = filedialog.askopenfilename(title="Vyberte program, který má Defender povolit",
                                          filetypes=[("Programy", "*.exe"), ("Vše", "*.*")])
        if path:
            self._admin("Povoluji program", lambda: dc.allow_program(path), f"Program {path} byl povolen.")

    def _allow_self(self) -> None:
        self._admin("Povoluji Antivir", dc.allow_self,
                    "Antivir smí měnit složky chráněné řízeným přístupem (návnady, karanténa).")

    def _scan(self, kind: str) -> None:
        self.msg.configure(text=f"{'Rychlý' if kind == 'quick' else 'Úplný'} sken Defenderem běží na pozadí…",
                           foreground=GRAY)

        def done(result):
            rc, out = result
            if rc is None:
                self.msg.configure(text=f"Sken nelze spustit: {out}", foreground=RED)
            elif rc == 2:
                self.msg.configure(text="Defender našel hrozby – podrobnosti na kartě Historie detekcí.", foreground=RED)
                self.app.add_history("threat", "Defender", "Sken Defenderem našel hrozby")
                self.app.notify("Defender našel hrozby", "Podrobnosti najdete v Antiviru → Defender.", True)
            else:
                self.msg.configure(text="Sken Defenderem dokončen – nic nenalezeno.", foreground=GREEN)
                self.app.add_history("info", "Defender", "Sken Defenderem dokončen bez nálezu")
            self.load()

        self.app.run_bg(lambda: dc.run_scan(kind), done)

    def _offline(self) -> None:
        if not messagebox.askyesno(APP_NAME, "Offline sken restartuje počítač a zkontroluje ho ještě před "
                                   "spuštěním Windows (asi 15 minut). Uložte si rozdělanou práci.\n\nPokračovat?",
                                   icon="warning"):
            return
        self._admin("Plánuji offline sken", dc.start_offline_scan, "Offline sken naplánován – počítač se restartuje.")

    def _update_sigs(self) -> None:
        self.msg.configure(text="Aktualizuji Defender…", foreground=GRAY)

        def done(ok):
            self.msg.configure(text="Defender aktualizován." if ok else "Aktualizace Defenderu selhala.",
                               foreground=GREEN if ok else RED)
            self.load()

        self.app.run_bg(dc.update_signatures, done)

    def _load_history(self) -> None:
        self.hist_status.configure(text="Načítám…")

        def done(result):
            items, err = result
            self.hist_tree.delete(*self.hist_tree.get_children())
            if err:
                self.hist_status.configure(text=f"Chyba: {err}", foreground=RED)
                return
            for d in items:
                self.hist_tree.insert("", "end", values=(d.get("time"), d.get("name") or d.get("id"),
                                                         d.get("severity"), d.get("state"), d.get("res")),
                                      tags=("malware" if d.get("sev", 0) >= 4 else "suspicious",))
            self.hist_status.configure(text=f"Detekcí: {len(items)}" if items else "Defender zatím nic nenašel.",
                                       foreground="")

        self.app.run_bg(dc.threat_history, done)
