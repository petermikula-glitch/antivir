"""Testy verze 2.0: databáze škodlivých rozšíření, automatické přehrávání, průběh skenu s odhadem času,
souhrn „Zatímco jste byli pryč“ a rychlejší start (YARA na pozadí, stránky až při použití)."""

from __future__ import annotations

import io
import os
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


def test_count_files_does_not_read_content(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir.config import Settings
    from antivir.scanner import Scanner

    d = tmp_path / "data"
    d.mkdir()
    (d / "a.exe").write_bytes(b"MZ" + b"\0" * 60)
    (d / "b.txt").write_text("text")
    (d / "c.dat").write_bytes(b"MZ\0\0")  # spustitelný soubor bez „nebezpečné“ přípony
    (d / "sub").mkdir()
    (d / "sub" / "d.jpg").write_bytes(b"\xff\xd8\xff")
    scanner = Scanner(Settings(tmp_path / "s.json"), None, None)
    opened = []
    real_open = open

    def spy(path, *a, **k):
        opened.append(str(path))
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", spy)
    assert scanner.count_files([str(d)]) == 4
    assert opened == []  # jen názvy, žádné čtení souborů
    assert scanner.count_files([str(d)], cancel=lambda: True) == 4  # přerušení se kontroluje po 500 souborech
    monkeypatch.setattr("builtins.open", real_open)
    seen = [0]
    wanted = sorted(os.path.basename(p) for p in scanner.iter_files([str(d)], seen))
    assert wanted == ["a.exe", "c.dat"] and seen == [4]


def test_yara_reload_while_matching(tmp_path):
    """Nová pravidla (aktualizace YARA Forge) se ukládají do mezipaměti dřív, než je začnou používat
    ostatní vlákna – ukládání používaných pravidel shazovalo libyara (segfault)."""
    import threading

    from antivir import yara_engine

    if yara_engine.yara is None:
        pytest.skip("yara-python není nainstalováno")
    rules = Path(yara_engine.__file__).parent / "rules"
    cache = tmp_path / "y.yarc"
    y = yara_engine.YaraEngine([rules], cache)
    data = [os.urandom(200_000), b"MZ" + os.urandom(300_000), b"powershell -enc " * 5000]
    stop = threading.Event()

    def worker():
        i = 0
        while not stop.is_set():
            y.match(data[i % len(data)])
            i += 1

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for t in threads:
        t.start()
    try:
        for _ in range(8):
            cache.with_suffix(".json").unlink(missing_ok=True)  # vynutí kompilaci a uložení
            y.reload([rules])
    finally:
        stop.set()
        for t in threads:
            t.join()
    assert y.rules is not None and cache.exists()


# ------------------------------------------------------- instalace aktualizace (2.0.2)
def test_install_script_and_result(tmp_path, monkeypatch):
    from antivir import selfupdate

    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    setup = Path("C:/Users/Petr O'Žák/Setup.exe")
    script = selfupdate.install_script(setup, 4321, "C:/Program/Antivir.exe", "9.9.9")
    assert "$pidToWait = 4321" in script
    assert "'" + str(setup).replace("'", "''") + "'" in script     # apostrof v cestě je zdvojený
    assert "O''Žák" in script
    assert "/CLOSEAPPLICATIONS" in script and "WaitForExit" in script and "-Wait " not in script
    assert "TryOpenExisting('Local\\AntivirSingleInstance'" in script
    assert "__" not in script.replace("__init__", "")             # žádný nenahrazený zástupný text

    (tmp_path / "home").mkdir(exist_ok=True)
    assert selfupdate.take_install_result() is None
    (tmp_path / "home" / selfupdate.RESULT_FILE).write_text('{"version": "9.9.9", "exit_code": 2, "error": ""}')
    result = selfupdate.take_install_result()
    assert result["exit_code"] == 2 and selfupdate.take_install_result() is None  # jen jednou
    ok, text = selfupdate.describe_install_result(result)
    assert not ok and "9.9.9" in text and "Antivir ještě běžel" in text
    ok, text = selfupdate.describe_install_result({"version": selfupdate.__version__, "exit_code": 0})
    assert ok and selfupdate.__version__ in text
    ok, text = selfupdate.describe_install_result({"version": "9.9.9", "exit_code": 0})
    assert not ok and "verze se nezměnila" in text
    ok, text = selfupdate.describe_install_result({"version": "9.9.9", "exit_code": -1, "error": "blokováno"})
    assert not ok and "blokováno" in text


@win
def test_install_script_runs(tmp_path, monkeypatch):
    """Pomocný skript ve skutečném PowerShellu: počká na proces, spustí „instalátor“, zapíše výsledek
    a po neúspěchu spustí původní program."""
    import json
    import subprocess

    from antivir import selfupdate

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("ANTIVIR_HOME", str(home))
    fake_setup = tmp_path / "Setup.bat"
    fake_setup.write_text(f'@echo %* TEMP=%TEMP% > "{tmp_path / "args.txt"}"\r\n@exit /b 7\r\n')
    fake_app = tmp_path / "App.bat"
    fake_app.write_text(f'@echo started %* > "{tmp_path / "app.txt"}"\r\n@exit /b 0\r\n')
    waited = subprocess.Popen(["cmd.exe", "/c", "exit 0"])
    waited.wait()
    ps1 = tmp_path / "install.ps1"
    ps1.write_text(selfupdate.install_script(fake_setup, waited.pid, str(fake_app), "9.9.9"), encoding="utf-8-sig")
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                    str(ps1)], timeout=120, check=True)
    result = json.loads((home / selfupdate.RESULT_FILE).read_text(encoding="utf-8-sig"))
    assert result["exit_code"] == 7 and result["version"] == "9.9.9"
    args = (tmp_path / "args.txt").read_text()
    assert "/VERYSILENT" in args and '/MERGETASKS="!desktopicon"' in args
    assert f"TEMP={tmp_path / 'tmp'}" in args  # instalátor se rozbaluje vedle sebe, ne do %TEMP%
    for _ in range(50):  # původní program se spouští bez čekání
        if (tmp_path / "app.txt").exists():
            break
        time.sleep(0.2)
    assert "--minimized" in (tmp_path / "app.txt").read_text()


def test_upgrade_command_quoting(monkeypatch):
    """Příkaz pro cmd.exe nesmí obsahovat \\" (cmd.exe ho bere doslova: „'\\"…winget.EXE\\"' is not recognized“)."""
    from antivir import software_updater as su
    exe = r"C:\Users\x y\AppData\Local\Microsoft\WindowsApps\winget.EXE"
    line = su.upgrade_command(exe, [su.AppUpdate("Chrome", "Google.Chrome", "1", "2", "winget"),
                                    "Mozilla.Firefox", "zlé&id", "Dlouhé.ID…"])
    assert '\\"' not in line
    assert line.startswith('cmd.exe /s /c "title ') and line.endswith('& pause"')
    assert f'"{exe}" upgrade --id "Google.Chrome" --exact --source winget' in line
    assert '--id "Mozilla.Firefox"' in line
    assert "zlé" not in line and "Dlouhé" not in line
    assert "--all" in su.upgrade_command(exe)
    calls = []
    monkeypatch.setattr(su, "winget_path", lambda: exe)
    monkeypatch.setattr(su.subprocess, "Popen", lambda cmd, **kw: calls.append(cmd))
    su.upgrade(["Mozilla.Firefox"])
    assert isinstance(calls[0], str) and calls[0] == su.upgrade_command(exe, ["Mozilla.Firefox"])


@win
def test_upgrade_command_runs_in_cmd(tmp_path):
    """Skutečný cmd.exe: falešný winget ve složce s mezerou se musí spustit s očekávanými argumenty."""
    import subprocess
    from antivir import software_updater as su
    d = tmp_path / "Windows Apps"
    d.mkdir()
    out = tmp_path / "args.txt"
    fake = d / "winget.bat"
    fake.write_text(f'@echo %* >> "{out}"\r\n', encoding="ascii")
    subprocess.run(su.upgrade_command(str(fake), ["Google.Chrome", "Mozilla.Firefox"]),
                   input=b"\r\n\r\n", timeout=60, capture_output=True)
    text = out.read_text()
    assert 'upgrade --id "Google.Chrome" --exact' in text
    assert 'upgrade --id "Mozilla.Firefox" --exact' in text
