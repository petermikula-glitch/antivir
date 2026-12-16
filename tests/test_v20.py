"""Testy verze 2.0: databáze škodlivých rozšíření, automatické přehrávání, průběh skenu s odhadem času,
souhrn „Zatímco jste byli pryč“ a rychlejší start (YARA na pozadí, stránky až při použití)."""

from __future__ import annotations

import io
import sys
import time
from pathlib import Path

import pytest

from antivir import extlist, hardening, hijack, history, security_check
from antivir.scanner import format_remaining, scan_progress, short_path

win = pytest.mark.skipif(sys.platform != "win32", reason="jen ve Windows")

# Řádky ve formátu seznamu chrome-mal-ids (data/current-list.txt)
SAMPLE = """# chrome-mal-ids – generated 2026-12-02
aaaabbbbccccddddeeeeffffgggghhhh  # Super PDF Converter [credential-theft] [data-theft]
bbbbccccddddeeeeffffgggghhhhiiii # Video Downloader Pro [adware]
ccccddddeeeeffffgggghhhhiiiijjjj  # Sporné rozšíření [divergent] [browser-hijack]
ddddeeeeffffgggghhhhiiiijjjjkkkk
neplatny-radek
qqqqbbbbccccddddeeeeffffgggghhhh  # mimo abecedu a-p
"""


def _ext(ext_id, name="Rozšíření", browser="Google Chrome"):
    return hijack.Extension(browser, "Default", ext_id, name, "1.0", True, "obchod", [], "ok", [], "")


def _filled_list(tmp_path, count=1200):
    elist = extlist.ExtensionList(tmp_path / "ext.json")
    body = SAMPLE + "".join(f"{'abcdefghijklmnop'[i % 16] * 28}{i:04d}".translate(str.maketrans("0123456789",
                                                                                                  "abcdefghij"))
                            + "  # Výplň\n" for i in range(count))

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    seen = {}

    def opener(req, timeout=0):
        seen["url"] = req.full_url
        return Resp(body.encode("utf-8"))

    n = elist.update(opener=opener)
    return elist, n, seen


# ------------------------------------------------------------- rozšíření
def test_parse_list_format():
    ids = extlist.parse(SAMPLE)
    assert set(ids) == {"aaaabbbbccccddddeeeeffffgggghhhh", "bbbbccccddddeeeeffffgggghhhhiiii",
                        "ccccddddeeeeffffgggghhhhiiiijjjj", "ddddeeeeffffgggghhhhiiiijjjjkkkk"}
    assert ids["aaaabbbbccccddddeeeeffffgggghhhh"] == ["malicious", "Super PDF Converter",
                                                       ["credential-theft", "data-theft"]]
    assert ids["ccccddddeeeeffffgggghhhhiiiijjjj"][0] == "disputed"
    assert ids["ccccddddeeeeffffgggghhhhiiiijjjj"][2] == ["browser-hijack"]
    assert ids["ddddeeeeffffgggghhhhiiiijjjjkkkk"] == ["malicious", "", []]


def test_update_save_load_and_lookup(tmp_path):
    elist, n, seen = _filled_list(tmp_path)
    assert seen["url"] == extlist.SOURCE_URL
    assert n == len(elist) >= 1200
    assert not elist.due()
    assert elist.due(now=time.time() + extlist.UPDATE_DAYS * 86400 + 10)
    again = extlist.ExtensionList(tmp_path / "ext.json")
    assert len(again) == n
    assert again.lookup("AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH") == ("malicious", "Super PDF Converter",
                                                                ("credential-theft", "data-theft"))
    assert again.lookup("zzzz") is None


def test_update_rejects_incomplete_list(tmp_path):
    elist = extlist.ExtensionList(tmp_path / "ext.json")

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    with pytest.raises(ValueError):
        elist.update(opener=lambda req, timeout=0: Resp(SAMPLE.encode()))
    assert len(elist) == 0 and elist.due()


def test_check_and_mark_extensions(tmp_path):
    elist, _n, _ = _filled_list(tmp_path)
    exts = [_ext("aaaabbbbccccddddeeeeffffgggghhhh", "PDF"), _ext("ccccddddeeeeffffgggghhhhiiiijjjj", "Sporné"),
            _ext("ppppoooonnnnmmmmllllkkkkjjjjiiii", "Čisté")]
    hits = extlist.check_extensions(elist, exts)
    assert [h.name for h in hits] == ["PDF", "Sporné"]
    assert hits[0].label == "je na seznamu škodlivých rozšíření – krade hesla, krade data"
    assert "podezřelých" in hits[1].label and "unáší prohlížeč" in hits[1].label
    assert extlist.mark(elist, exts) == 2
    assert exts[0].risk == "bad" and exts[0].listed == "malicious" and exts[0].reasons[0] == hits[0].label
    assert exts[1].listed == "disputed"
    assert exts[2].risk == "ok" and not exts[2].listed
    extlist.mark(elist, exts)  # podruhé se důvod neopakuje
    assert exts[0].reasons.count(hits[0].label) == 1


def test_list_extensions_uses_database(tmp_path, monkeypatch):
    elist, _n, _ = _filled_list(tmp_path)
    monkeypatch.setattr(extlist, "_shared", elist)
    prof = tmp_path / "Chrome" / "Default"
    prof.mkdir(parents=True)
    (prof / "Preferences").write_text(
        '{"extensions": {"settings": {"aaaabbbbccccddddeeeeffffgggghhhh": {"location": 1, "from_webstore": true,'
        ' "manifest": {"name": "PDF", "version": "2.0"}}, "ppppoooonnnnmmmmllllkkkkjjjjiiii": {"location": 1,'
        ' "from_webstore": true, "manifest": {"name": "Čisté", "version": "1.0"}}}}}', encoding="utf-8")
    monkeypatch.setattr(hijack, "chromium_profiles", lambda: [("Google Chrome", "Default", str(prof))])
    monkeypatch.setenv("APPDATA", str(tmp_path / "nic"))
    exts = hijack.list_extensions()
    assert [e.name for e in exts] == ["PDF", "Čisté"]
    assert exts[0].listed == "malicious" and exts[0].risk == "bad"
    assert [h.name for h in extlist.check_installed(elist)] == ["PDF"]


def test_security_check_extensions_and_autoplay():
    bad = [{"name": "PDF", "browser": "Google Chrome", "id": "x", "category": "malicious", "label": "…"}]
    checks = {c.id: c for c in security_check.evaluate({"bad_extensions": bad, "autoplay": False})}
    assert checks["bad_extensions"].status == security_check.BAD
    assert checks["bad_extensions"].fix_label == "Zobrazit rozšíření"
    assert checks["autoplay"].status == security_check.INFO and checks["autoplay"].fix_label
    disputed = [dict(bad[0], category="disputed")]
    checks = {c.id: c for c in security_check.evaluate({"bad_extensions": disputed, "autoplay": True})}
    assert checks["bad_extensions"].status == security_check.WARN
    assert checks["autoplay"].status == security_check.OK
    checks = {c.id: c for c in security_check.evaluate({"bad_extensions": [], "autoplay": None})}
    assert checks["bad_extensions"].status == security_check.OK and "autoplay" not in checks
    assert "bad_extensions" not in {c.id for c in security_check.evaluate({"bad_extensions": None})}


# ------------------------------------------------------------- AutoPlay
def test_autoplay_logic():
    assert hardening.autoplay_off(1, None, None)
    assert not hardening.autoplay_off(0, None, None)
    assert not hardening.autoplay_off(None, 0x91, None)  # výchozí hodnota Windows
    assert hardening.autoplay_off(None, None, 0xB5)      # zásada „Vypnout automatické přehrávání“
    assert hardening.autoplay_off(0, 0xFF, None)
    if sys.platform != "win32":
        assert hardening.autoplay_disabled() is None


@win
def test_autoplay_toggle():
    import winreg

    def raw():
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, hardening.AUTOPLAY) as k:
                return winreg.QueryValueEx(k, "DisableAutoplay")[0]
        except OSError:
            return None

    before = raw()
    try:
        hardening.set_autoplay_disabled(True)
        assert hardening.autoplay_disabled() is True
        assert security_check.fix("autoplay") is True
    finally:
        if before is None:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, hardening.AUTOPLAY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, "DisableAutoplay")
        else:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, hardening.AUTOPLAY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "DisableAutoplay", 0, winreg.REG_DWORD, before)
    assert raw() == before


# ------------------------------------------------------------- průběh skenu
def test_scan_progress_and_eta():
    p = scan_progress(0, None, 0)
    assert p.percent is None and p.remaining is None
    p = scan_progress(500, None, 10)
    assert p.percent is None and p.rate == 50
    p = scan_progress(250, 1000, 10)
    assert p.percent == 25 and p.rate == 25 and p.remaining == pytest.approx(30)
    assert scan_progress(10, 1000, 1).remaining is None          # na odhad je brzy
    assert scan_progress(1000, 1000, 10).percent == 99            # 100 % až po dokončení
    assert scan_progress(1200, 1000, 10).percent == 99            # soubory během skenu přibyly
    assert format_remaining(None) == ""
    assert format_remaining(20) == "zbývá méně než minuta"
    assert format_remaining(150) == "zbývá asi 2 min"
    assert format_remaining(3 * 3600 + 4 * 60) == "zbývá asi 3 h"
    assert format_remaining(3600 + 26 * 60) == "zbývá asi 1 h 30 min"
    long = "C:\\Users\\uzivatel\\" + "slozka\\" * 30 + "soubor.exe"
    short = short_path(long, 60)
    assert len(short) == 60 and short.startswith("C:\\Users") and short.endswith("soubor.exe") and "…" in short
    assert short_path("C:\\krátká", 60) == "C:\\krátká"


# ------------------------------------------------------- zatímco jste byli pryč
def test_away_summary(tmp_path):
    h = history.EventHistory(tmp_path / "events.jsonl")
    now = time.time()
    h.add("malware", "Souborový štít", "Trojan", obj="C:\\virus.exe", when=now - 7200)
    h.add("info", "Aktualizace", "aktualizováno", when=now - 3000)
    h.add("malware", "Souborový štít", "Trojan", obj="C:\\stary.exe", when=now - 90000)
    h.add("suspicious", "Hlídač systému", "nový program po spuštění", when=now - 600)
    h.add("warn", "Samooprava", "štít restartován", when=now - 60)
    events = h.recent(history.KEEP_LINES)
    s = history.away_summary(events, now - 86400)
    assert s["threats"] == 1 and s["warnings"] == 2
    assert [e.source for e in s["latest"]] == ["Samooprava", "Hlídač systému", "Souborový štít"]
    assert history.away_summary(events, now - 30) is None
    assert history.away_summary([e for e in events if e.level == "info"], 0) is None


# ------------------------------------------------------------- rychlý start
def test_yara_background_load(tmp_path):
    from antivir import yara_engine

    if yara_engine.yara is None:
        pytest.skip("yara-python není nainstalováno")
    rules = Path(yara_engine.__file__).parent / "rules"
    sync = yara_engine.YaraEngine([rules], tmp_path / "a.yarc")
    bg = yara_engine.YaraEngine([rules], tmp_path / "b.yarc", background=True)
    assert bg.fingerprint == sync.fingerprint and bg.available  # otisk je známý hned (mezipaměť skenu)
    assert bg.match(b"neskodna data") == []
    assert bg.wait_ready(5) and not bg.loading and bg.rules is not None
    assert bg.rule_files == sync.rule_files


def test_lazy_pages():
    pytest.importorskip("tkinter")
    from antivir.gui.app import LazyPages

    made = []
    pages = LazyPages({"a": object, "b": object}, lambda k: made.append(k) or f"stránka {k}")
    assert "a" in pages and "x" not in pages
    assert pages.get("a") is None and made == []      # get() stránku nevytváří
    assert pages["b"] == "stránka b" and pages["b"] == "stránka b"
    assert made == ["b"] and pages.missing() == ["a"]
    with pytest.raises(KeyError):
        pages["x"]
