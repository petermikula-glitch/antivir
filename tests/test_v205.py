"""Verze 2.0.5: aktualizace aplikací – průvodce instalátoru, vynechané aplikace, zaseknuté instalátory."""

from __future__ import annotations

import subprocess
import sys
import time

import pytest

from antivir import software_updater as su


def _upd(name, pkg, src="winget"):
    return su.AppUpdate(name, pkg, "1.0", "2.0", src)


def test_upgrade_command_interactive():
    exe = r"C:\w\winget.exe"
    silent = su.upgrade_command(exe, ["Brother.iPrintScan"])
    guided = su.upgrade_command(exe, ["Brother.iPrintScan"], interactive=True)
    assert "--silent" in silent and "--interactive" not in silent
    assert "--interactive" in guided and "--silent" not in guided
    assert '--id "Brother.iPrintScan" --exact' in guided and '\\"' not in guided


def test_upgrade_all_targets_skips_excluded():
    ups = [_upd("Chrome", "Google.Chrome"), _upd("Brother", "Brother.iPrintScan"), _upd("Dlouhá", "Very.Long.Na…")]
    assert su.upgrade_all_targets(ups, []) is None  # nic vynecháno → winget upgrade --all
    assert su.upgrade_all_targets(ups, ["Other.App"]) is None
    assert [u.id for u in su.upgrade_all_targets(ups, ["brother.iprintscan"])] == ["Google.Chrome"]
    assert su.upgrade_all_targets(ups[1:2], ["Brother.iPrintScan"]) == []


@pytest.mark.skipif(sys.platform == "win32", reason="podproces přes sh")
def test_run_tree_kills_hung_installer(tmp_path):
    """Po vypršení času se ukončí i „instalátor“ spuštěný wingetem, ne jen winget."""
    import psutil

    pidfile = tmp_path / "child.pid"
    cmd = ["sh", "-c", f"sleep 60 & echo $! > {pidfile}; wait"]
    with pytest.raises(subprocess.TimeoutExpired):
        su.run_tree(cmd, timeout=1.5, stdin=subprocess.DEVNULL)
    child = int(pidfile.read_text())
    for _ in range(50):
        if not psutil.pid_exists(child) or psutil.Process(child).status() == psutil.STATUS_ZOMBIE:
            break
        time.sleep(0.1)
    else:
        pytest.fail("podproces běží dál")


def test_run_tree_returns_output():
    res = su.run_tree([sys.executable, "-c", "print('ahoj'); raise SystemExit(3)"], timeout=30,
                      capture_output=True, stdin=subprocess.DEVNULL)
    assert res.returncode == 3 and res.stdout.strip() == b"ahoj"


def test_quiet_timeout_text():
    def runner(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)

    (res,) = su.upgrade_quiet([_upd("Brother", "Brother.iPrintScan")], runner=runner, exe="winget.exe")
    assert res[1] is False and res[2] == su.TIMEOUT_TEXT


# ---------------------------------------------------------------- zastavení skenu
def _scanner(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir.config import Settings
    from antivir.scanner import Scanner

    return Scanner(Settings(tmp_path / "s.json"), None, None)


def test_cloud_only_files_skipped():
    from types import SimpleNamespace

    from antivir.scanner import is_cloud_only

    def entry(attrs):
        return SimpleNamespace(stat=lambda follow_symlinks=False: SimpleNamespace(st_file_attributes=attrs))

    assert is_cloud_only(entry(0x400000 | 0x20))  # OneDrive/iCloud „k dispozici online“
    assert is_cloud_only(entry(0x1000))           # offline
    assert not is_cloud_only(entry(0x20))         # běžný soubor
    assert not is_cloud_only(SimpleNamespace(stat=lambda follow_symlinks=False: SimpleNamespace()))  # Linux


def test_iter_files_stops_immediately(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path, monkeypatch)
    d = tmp_path / "data"
    d.mkdir()
    for i in range(50):
        (d / f"f{i}.txt").write_text("x")
    seen = [0]
    calls = {"n": 0}

    def cancel():
        calls["n"] += 1
        return calls["n"] > 10

    files = list(scanner.iter_files([str(d)], seen, check_content=False, cancel=cancel))
    assert len(files) < 12 and seen[0] < 12


def test_scan_cancel_does_not_wait_for_slow_file(tmp_path, monkeypatch):
    """Zastavení nečeká, až se dočte pomalý soubor (cloud, síťový disk) – dřív tlačítko Zastavit nereagovalo."""
    import threading

    scanner = _scanner(tmp_path, monkeypatch)
    d = tmp_path / "data"
    d.mkdir()
    for i in range(40):
        (d / f"f{i}.exe").write_bytes(b"MZ" + bytes([i]))
    release = threading.Event()
    started = threading.Event()

    def slow(path, cache, generation, use_defender):
        started.set()
        release.wait(20)
        return path, None

    monkeypatch.setattr(scanner, "_scan_one", slow)
    cancel = threading.Event()
    result = {}
    t = threading.Thread(target=lambda: result.setdefault("s", scanner.scan_paths([str(d)], cancel=cancel,
                                                                                    workers=3, use_cache=False)))
    t.start()
    assert started.wait(5)
    t0 = time.monotonic()
    cancel.set()
    t.join(5)
    elapsed = time.monotonic() - t0
    release.set()
    assert not t.is_alive() and elapsed < 3
    assert result["s"].cancelled


# ------------------------------------------------------------- plané poplachy
def test_html_export_app_with_fonts_is_not_smuggling():
    """Webová aplikace s exportem do PDF (pdfmake: Blob + createObjectURL + vložené písmo) není HTML smuggling."""
    from antivir import phishing

    font = b"AAEAAAASAQAABAAgR0RFRgBKAAQ" + b"QUJD" * 3000  # TrueType v base64
    app = (b"<html><body><script>var vfs={'Roboto-Regular.ttf':'" + font + b"'};"
           b"function pdf(){var b=new Blob([new Uint8Array(atob(x))]);var a=document.createElement('a');"
           b"a.href=URL.createObjectURL(b);a.download='rezim.pdf';a.click();}</script></body></html>")
    assert phishing.check_phishing("index.html", app) == []
    big = app.replace(b"<script>", b"<script>" + b"var y=1;" * (phishing.SMALL_HTML // 8 + 10), 1)
    assert phishing.check_phishing("index.html", big) == []
    # vložený program (MZ) nebo neznámý dlouhý blok se hlásí dál
    exe = app.replace(font, b"TVqQAAMAAAAEAAAA" + b"QUJD" * 3000)
    assert "smuggling" in phishing.check_phishing("index.html", exe)[0].name
    unknown = app.replace(font, b"x9Fk" + b"Qk1q" * 3000)
    assert "smuggling" in phishing.check_phishing("index.html", unknown)[0].name
    codes = app.replace(font, b"").replace(b"var vfs", b"var d=[77,90," + b"144," * 600 + b"0];var vfs")
    assert "smuggling" in phishing.check_phishing("index.html", codes)[0].name


def test_double_extension_false_positives():
    from antivir.heuristics import check_name

    assert check_name(r"C:\Program Files (x86)\Brother\iPrint&Scan\Aspose.Pdf.dll") == []
    assert check_name(r"C:\Users\p\AppData\Roaming\Microsoft\Windows\Recent\deploy-fixed.zip.lnk") == []
    assert check_name(r"C:\Users\p\Downloads\faktura.pdf.exe")  # skutečná past dál
    assert check_name(r"C:\Users\p\Desktop\foto.jpg.lnk")


def test_office_addin_macro_in_program_files(tmp_path, monkeypatch):
    from antivir import scanner as sc
    from antivir.heuristics import SUSPICIOUS, Finding

    from antivir.signatures import SignatureDB

    scanner = _scanner(tmp_path, monkeypatch)
    scanner.sigdb = SignatureDB(tmp_path / "sig.db")
    pf = tmp_path / "Program Files"
    office = pf / "Microsoft Office" / "root" / "Office16"
    office.mkdir(parents=True)
    users = tmp_path / "Users"
    users.mkdir()
    monkeypatch.setenv("ProgramFiles", str(pf))
    monkeypatch.setattr(sc, "check_macros",
                        lambda path, data: [Finding(SUSPICIOUS, "makro", "Makro spouští programy")])
    for folder in (office, users):
        (folder / "SOLVER.XLAM").write_bytes(b"PK\x03\x04 doplnek")
    assert scanner.scan_file(str(office / "SOLVER.XLAM")).verdict == sc.CLEAN
    assert scanner.scan_file(str(users / "SOLVER.XLAM")).verdict == sc.SUSPICIOUS
