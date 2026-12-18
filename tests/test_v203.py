"""Verze 2.0.3: zpřísněný Defender (řízený přístup ke složkám, pravidlo reputace) a Antivir."""

from __future__ import annotations

import os

from antivir import defender, security_check
from antivir.config import Settings
from antivir.ransomware import CANARY_CONTENT, CANARY_NAMES, RansomwareGuard

POLICY, PREF = defender.CFA_KEYS


def reader_from(values: dict, denied: set = frozenset()):
    def read(key, value=None):
        if key in denied:
            raise PermissionError(5, "Přístup byl odepřen")
        if value is None:
            return values.get(key)
        return values.get((key, value))
    return read


def test_cfa_mode_reads_policy_first(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path))  # bez zapamatovaného stavu
    assert defender.cfa_mode(reader_from({(PREF, "EnableControlledFolderAccess"): 1})) == 1
    assert defender.cfa_mode(reader_from({(POLICY, "EnableControlledFolderAccess"): 0,
                                          (PREF, "EnableControlledFolderAccess"): 1})) == 0
    assert defender.cfa_mode(reader_from({})) == 0
    assert defender.cfa_mode(reader_from({}, denied={POLICY})) is None


def test_cfa_allowed_and_blocks(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path))
    exe = str(tmp_path / "Antivir" / "Antivir.exe")
    allowed_key = PREF + r"\AllowedApplications"
    assert defender.cfa_app_allowed(exe, reader_from({allowed_key: ["C:\\jiny.exe"]})) is False
    assert defender.cfa_app_allowed(exe, reader_from({allowed_key: [exe.upper() if os.name == "nt" else exe]}))
    assert defender.cfa_app_allowed(exe, reader_from({}, denied={allowed_key})) is None
    assert defender.cfa_blocks(exe, mode=1, allowed=None)       # nevíme → raději nesahat
    assert not defender.cfa_blocks(exe, mode=1, allowed=True)
    assert not defender.cfa_blocks(exe, mode=2, allowed=False)  # jen audit
    assert not defender.cfa_blocks(None, mode=1, allowed=False)  # vývojová verze
    assert not defender.self_allowed(exe)
    defender.mark_cfa_allowed(exe)
    assert defender.self_allowed(exe)
    assert defender.cfa_app_allowed(exe, reader_from({}, denied={allowed_key})) is True


def test_allow_self_steps(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "data"))
    exe = str(tmp_path / "prog" / "Antivir.exe")
    (cfa,) = defender.allow_self_steps(exe)  # 2.0.4: žádné výjimky z pravidel ASR
    assert cfa.startswith("Add-MpPreference -ControlledFolderAccessAllowedApplications ") and exe in cfa


def test_canaries_untouched_when_cfa_blocks(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    docs, pics = tmp_path / "Dokumenty", tmp_path / "Obrazky"
    docs.mkdir()
    pics.mkdir()
    (docs / CANARY_NAMES[0]).write_bytes(CANARY_CONTENT)  # z doby před zapnutím ochrany
    guard = RansomwareGuard(Settings())
    guard.cfa_check = lambda: True
    assert guard.deploy_canaries([str(docs), str(pics)]) == 1  # existující se hlídá
    assert guard.cfa_blocked
    assert not (docs / CANARY_NAMES[1]).exists() and not any(pics.iterdir())  # nic nového
    guard.remove_canaries([str(docs)])
    assert (docs / CANARY_NAMES[0]).exists()  # mazání by Defender zablokoval
    guard.cfa_check = lambda: False
    assert guard.deploy_canaries([str(docs), str(pics)]) == 4
    assert not guard.cfa_blocked
    guard.remove_canaries([str(docs), str(pics)])
    assert not any(docs.iterdir()) and not any(pics.iterdir())


def test_security_check_defender_self(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path))
    exe = str(tmp_path / "Antivir.exe")
    monkeypatch.setattr(defender, "app_exe", lambda: exe)
    base = {"av": [{"name": "Windows Defender", "state": 397568}],
            "mp": {"rtp": True, "am": True, "age": 0, "tamper": True}, "pua": 1}
    checks = {c.id: c for c in security_check.evaluate(dict(base, cfa=1, asr_rep=1))}
    c = checks["defender_self"]
    assert c.status == security_check.WARN and c.fix_label == "Povolit Antivir"
    assert checks["asr_reputation"].fix_label == "Přepnout na Varovat"
    assert "asr_reputation" not in {c.id for c in security_check.evaluate(dict(base, cfa=1, asr_rep=6))}
    assert "defender_self" not in {c.id for c in security_check.evaluate(dict(base, cfa=0, asr_rep=0))}
    defender.mark_cfa_allowed(exe)
    assert "defender_self" not in {c.id for c in security_check.evaluate(dict(base, cfa=1, asr_rep=1))}
    monkeypatch.setattr(defender, "app_exe", lambda: None)  # vývojová verze
    assert "defender_self" not in {c.id for c in security_check.evaluate(dict(base, cfa=1))}
