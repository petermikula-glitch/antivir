"""Verze 2.0.4: Antivir se nemá chovat jako malware (Defender: Behavior:Win32/Execution.A!ml)."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from antivir import defender, defender_ctl, selfupdate, winutil

win = pytest.mark.skipif(sys.platform != "win32", reason="jen ve Windows")


def test_powershell_without_bypass_or_temp_script():
    args = winutil.powershell_command("Write-Output 'ahoj'")
    assert args == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Write-Output 'ahoj'"]
    params = winutil.elevated_parameters('Set-Content -Path "C:\\x y\\a.txt" -Value \'ř\'')
    for bad in ("Bypass", "-File", "-WindowStyle", "-EncodedCommand", ".ps1"):
        assert bad not in params
    assert params.startswith("-NoProfile -NonInteractive -Command ") and "$ErrorActionPreference = 'Stop'" in params


@win
def test_run_powershell_quotes_unicode_multiline():
    script = "\n".join([
        "$a = 'dvojité \"uvozovky\" a ''jednoduché'''",  # PowerShell: '' = apostrof v řetězci
        "try {",
        "  Write-Output ($a + ' – žluťoučký kůň')",
        "} catch { Write-Output 'chyba' }",
        'Write-Output "C:\\cesta\\\\"',  # zpětná lomítka před koncovou uvozovkou
        "exit 3"])
    rc, out = winutil.run_powershell(script)
    assert rc == 3
    lines = out.splitlines()
    assert lines[0] == 'dvojité "uvozovky" a \'jednoduché\' – žluťoučký kůň'
    assert lines[1] == "C:\\cesta\\\\"


@win
def test_run_powershell_long_script_via_stdin():
    filler = "\n".join(f"$x{i} = 'ř{i}'" for i in range(3000))  # delší než příkazový řádek
    assert len(filler) > winutil.MAX_COMMAND
    rc, out = winutil.run_powershell(filler + "\nWrite-Output ($x2999 + ' hotovo')\nexit 0")
    assert rc == 0 and out.strip() == "ř2999 hotovo"


def test_installer_command():
    cmd = selfupdate.installer_command(Path("C:/Users/a b/Antivir-Setup-9.9.9.exe"), Path("C:/x y/update.log"))
    assert cmd.startswith(f'"{Path("C:/Users/a b/Antivir-Setup-9.9.9.exe")}" /VERYSILENT /SUPPRESSMSGBOXES')
    assert '/MERGETASKS="!desktopicon"' in cmd and f'/LOG="{Path("C:/x y/update.log")}"' in cmd
    assert '\\"' not in cmd  # Inno Setup zpětná lomítka před uvozovkami nezná


def test_pending_update(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path))
    pending = tmp_path / selfupdate.PENDING_FILE
    assert selfupdate.check_pending_update() is None

    def write(version, when):
        pending.write_text(f'{{"version": "{version}", "time": {when}}}', encoding="utf-8")

    write(selfupdate.__version__, time.time())
    ok, text = selfupdate.check_pending_update()
    assert ok and selfupdate.__version__ in text and not pending.exists()
    write("99.0.0", time.time())
    assert selfupdate.check_pending_update() is None and pending.exists()  # instalace možná ještě běží
    log = tmp_path / selfupdate.INSTALL_LOG
    log.write_text("2026-12-18 17:41:00.000   Error: soubor nelze zapsat\n2026-12-18 17:41:01.000   Log closed.\n",
                   encoding="utf-8")
    ok, text = selfupdate.check_pending_update()
    assert not ok and "skončila chybou" in text and "soubor nelze zapsat" in text and not pending.exists()
    log.unlink()
    write("99.0.0", time.time() - selfupdate.PENDING_WAIT - 1)
    ok, text = selfupdate.check_pending_update()
    assert not ok and "nespustil" in text


def test_reputation_rule_warns():
    assert defender_ctl.rule_action(defender.REPUTATION_RULE) == "Warn"
    assert all(defender_ctl.rule_action(g) == "Enabled" for g in defender_ctl.profile_rules("max")
               if g != defender.REPUTATION_RULE)
    assert defender.REPUTATION_RULE in defender_ctl.profile_rules("max")


def test_no_bypass_anywhere_in_program():
    """Žádný modul nesmí spouštět PowerShell s obejitím zásad (kromě vzorů, které Antivir sám hledá)."""
    root = Path(__file__).resolve().parent.parent / "antivir"
    for path in root.rglob("*.py"):
        if path.name in ("clickfix.py", "behavior.py", "macros.py", "heuristics.py"):
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("#") or "„" in line:
                continue
            assert '"Bypass"' not in line and "Bypass'" not in line, f"{path.name}: {line}"
            assert "-WindowStyle" not in line, f"{path.name}: {line}"


@win
def test_installer_command_starts_process(tmp_path):
    """Příkazový řádek se předá beze změny (Popen s řetězcem) a instalátor dostane všechny parametry."""
    fake = tmp_path / "Setup s mezerou.bat"
    out = tmp_path / "args.txt"
    fake.write_text(f'@echo %* > "{out}"\r\n', encoding="ascii")
    subprocess.run(selfupdate.installer_command(fake, tmp_path / "u.log"), timeout=60, check=True)
    args = out.read_text()
    assert "/VERYSILENT" in args and '/MERGETASKS="!desktopicon"' in args and f'/LOG="{tmp_path / "u.log"}"' in args


@win
def test_run_elevated_powershell(tmp_path):
    """V CI (správce bez dotazu UAC) se skript s právy správce opravdu provede, i s uvozovkami a diakritikou."""
    target = tmp_path / "výsledek \"x\".txt".replace('"', "")
    ok = winutil.run_elevated_powershell(
        f"Set-Content -LiteralPath {winutil.ps_quote(str(target))} -Value 'ř \"ok\"' -Encoding UTF8", timeout=120)
    assert ok
    assert target.read_text(encoding="utf-8-sig").strip() == 'ř "ok"'
    assert not winutil.run_elevated_powershell("throw 'chyba'", timeout=120)  # chyba → False
