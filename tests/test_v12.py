"""Testy verze 1.2: čištění PC, aktualizace programu, historie událostí, Defender."""

import hashlib
import io
import json
import os
import sys
import time

import pytest


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


# ------------------------------------------------------------------- čištění
def _make(path, data=b"x" * 100, age_hours=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if age_hours:
        t = time.time() - age_hours * 3600
        os.utime(path, (t, t))
    return path


def test_expand_profiles(tmp_path, monkeypatch):
    from antivir import cleaner

    base = tmp_path / "Chrome" / "User Data"
    _make(base / "Default" / "Cache" / "a")
    _make(base / "Profile 1" / "Cache" / "b")
    _make(base / "System Profile" / "Cache" / "c")
    monkeypatch.setenv("TESTBASE", str(tmp_path))
    found = cleaner._expand("%TESTBASE%" + os.sep + "Chrome" + os.sep + "User Data" + os.sep + "{profile}"
                            + os.sep + "Cache")
    names = sorted(os.path.basename(os.path.dirname(p)) for p in found)
    assert names == ["Default", "Profile 1"]
    assert cleaner._expand("%NEEXISTUJICI_PROMENNA_XYZ%" + os.sep + "x") == []


def test_analyze_and_clean(tmp_path, monkeypatch):
    from antivir import cleaner

    junk = tmp_path / "junk"
    old = _make(junk / "old.tmp", b"o" * 1000, age_hours=48)
    new = _make(junk / "new.tmp", b"n" * 10)
    _make(junk / "sub" / "deep.tmp", b"d" * 500, age_hours=48)
    outside = _make(tmp_path / "keep" / "important.docx", b"k" * 50, age_hours=48)
    if hasattr(os, "symlink"):
        try:
            os.symlink(tmp_path / "keep", junk / "link")
        except OSError:
            pass
    monkeypatch.setenv("JUNKDIR", str(junk))
    cat = cleaner.JunkCategory("t", "Test", "", ["%JUNKDIR%"], min_age_hours=24)
    [res] = cleaner.analyze([cat])
    assert res.size == 1500
    assert str(outside) not in res.files and str(new) not in res.files
    freed, count, _ = cleaner.clean([res])
    assert freed == 1500 and count == 2
    assert not old.exists() and new.exists() and outside.exists()
    assert not (junk / "sub").exists()  # prázdná složka odstraněna


def test_clean_refuses_paths_outside_roots(tmp_path):
    from antivir import cleaner

    victim = _make(tmp_path / "victim.txt")
    root = tmp_path / "root"
    root.mkdir()
    res = cleaner.JunkResult(cleaner.JunkCategory("t", "T", "", []), size=1, files=[str(victim)], roots=[str(root)])
    cleaner.clean([res])
    assert victim.exists()


def test_categories_are_sane():
    from antivir import cleaner

    cats = cleaner.categories()
    ids = [c.id for c in cats]
    assert len(ids) == len(set(ids))
    for c in cats:
        if c.group == "Soukromí" or c.special == "recyclebin":
            assert not c.default, c.id  # mazání soukromých dat jen na přání
        for p in c.patterns:
            assert "places.sqlite" not in p and "Bookmarks" not in p and "Login Data" not in p


def test_large_and_duplicates(tmp_path):
    from antivir import cleaner

    data = os.urandom(2 * 1024 * 1024)
    a = _make(tmp_path / "a" / "film.mkv", data)
    b = _make(tmp_path / "b" / "film-kopie.mkv", data)
    _make(tmp_path / "c" / "jiny.mkv", data[:-1] + bytes([data[-1] ^ 0xFF]))  # vždy jiný poslední bajt
    _make(tmp_path / "AppData" / "skip.mkv", data)
    big = cleaner.find_large_files(str(tmp_path), min_mb=1)
    assert len(big) == 3
    groups = cleaner.find_duplicates(str(tmp_path))
    assert groups == [(len(data), sorted([str(a), str(b)]))]


def test_pup_and_shortcuts(tmp_path):
    from antivir import cleaner

    assert cleaner.is_pup("OneLaunch 5.2")
    assert cleaner.is_pup("Driver Booster 12")
    assert not cleaner.is_pup("Mozilla Firefox (x64 cs)")
    assert not cleaner.is_broken_target("")
    assert not cleaner.is_broken_target(r"\\server\share\app.exe")
    assert cleaner.human_size(1536) == "2 kB"
    assert cleaner.human_size(5 * 1024 ** 3) == "5,0 GB"


# ------------------------------------------------------- aktualizace programu
def _release(tag="v9.0.0", data=b"installer", digest=True, sha_asset=False, draft=False):
    assets = [{"name": f"Antivir-Setup-{tag[1:]}.exe", "url": "https://api.github.com/assets/1", "size": len(data)},
              {"name": "Antivir-portable.zip", "url": "https://api.github.com/assets/2", "size": 1}]
    if digest:
        assets[0]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
    if sha_asset:
        assets.append({"name": assets[0]["name"] + ".sha256", "url": "https://api.github.com/assets/3"})
    return {"tag_name": tag, "name": tag, "body": "- novinka", "html_url": "https://github.com/x/y/releases/1",
            "draft": draft, "assets": assets}


class FakeOpener:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        body = self.routes[req.full_url]
        if isinstance(body, Exception):
            raise body
        return io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())


def test_version_parsing():
    from antivir import selfupdate

    assert selfupdate.parse_version("v1.2.3") == (1, 2, 3)
    assert selfupdate.parse_version("1.2") == (1, 2, 0)
    assert selfupdate.parse_version("v1.2.3-beta") is None
    assert selfupdate.parse_version("nightly") is None
    assert selfupdate.current_version() >= (1, 2, 0)


def test_release_from_json_and_is_newer():
    from antivir import selfupdate

    info = selfupdate.release_from_json(_release())
    assert info.version == (9, 0, 0) and info.asset_digest == hashlib.sha256(b"installer").hexdigest()
    assert selfupdate.is_newer(info)
    assert not selfupdate.is_newer(info, skipped="9.0.0")
    assert not selfupdate.is_newer(selfupdate.release_from_json(_release("v0.9.0")))
    assert selfupdate.release_from_json(_release(draft=True)) is None
    no_installer = _release()
    no_installer["assets"] = no_installer["assets"][1:]
    assert selfupdate.release_from_json(no_installer) is None


def test_latest_release_sends_token_only_to_api():
    from antivir import selfupdate

    opener = FakeOpener({"https://api.github.com/repos/o/r/releases/latest": _release()})
    info = selfupdate.latest_release("o/r", token="secret", opener=opener)
    assert info.tag == "v9.0.0"
    req = opener.requests[0]
    assert req.unredirected_hdrs.get("Authorization") == "Bearer secret"
    assert "Authorization" not in req.headers  # při přesměrování se neposílá
    with pytest.raises(selfupdate.UpdateError):
        selfupdate.latest_release("spatny repozitar", opener=opener)


def test_download_verifies_hash(home):
    from antivir import selfupdate

    data = b"MZ fake installer " * 1000
    info = selfupdate.release_from_json(_release(data=data))
    path = selfupdate.download(info, opener=FakeOpener({info.asset_api_url: data}))
    assert path.read_bytes() == data
    with pytest.raises(selfupdate.UpdateError):
        selfupdate.download(info, opener=FakeOpener({info.asset_api_url: data + b"zmena"}))
    assert not path.with_suffix(".part").exists()


def test_download_uses_sha_file_and_requires_checksum(home):
    from antivir import selfupdate

    data = b"installer-bytes"
    info = selfupdate.release_from_json(_release(data=data, digest=False, sha_asset=True))
    sha_line = f"{hashlib.sha256(data).hexdigest()} *{info.asset_name}".encode()
    path = selfupdate.download(info, opener=FakeOpener({info.asset_api_url: data, info.sha_api_url: sha_line}))
    assert path.exists()
    bare = selfupdate.release_from_json(_release(data=data, digest=False))
    with pytest.raises(selfupdate.UpdateError, match="SHA-256"):
        selfupdate.download(bare, opener=FakeOpener({bare.asset_api_url: data}))


def test_check_due():
    from antivir import selfupdate

    assert selfupdate.check_due(None)
    assert not selfupdate.check_due(1000, now=1000 + 3600)
    assert selfupdate.check_due(1000, now=1000 + 13 * 3600)


def test_secret_roundtrip():
    from antivir import winutil

    secret = winutil.protect_secret("github_pat_test")
    if sys.platform == "win32":
        assert secret.startswith("dpapi:") and "github_pat_test" not in secret
    assert winutil.unprotect_secret(secret) == "github_pat_test"
    assert winutil.unprotect_secret("") == ""


# ------------------------------------------------------------------ historie
def test_history(tmp_path, monkeypatch):
    from antivir import history

    h = history.EventHistory(tmp_path / "ev.jsonl")
    h.add("malware", "Souborový štít", "Trojan", obj="C:/x.exe", action="Karanténa", when=100)
    h.add("info", "Čištění PC", "uvolněno 1 GB", when=200)
    (tmp_path / "ev.jsonl").open("a", encoding="utf-8").write("poškozený řádek\n")
    events = h.recent()
    assert [e.source for e in events] == ["Souborový štít", "Čištění PC"]
    assert events[0].obj == "C:/x.exe"
    assert h.summary(since=150) == {"info": 1}
    monkeypatch.setattr(history, "MAX_BYTES", 500)
    monkeypatch.setattr(history, "KEEP_LINES", 3)
    for i in range(10):
        h.add("info", "t", f"událost {i}")
    assert len(h.recent()) <= 3
    h.clear()
    assert h.recent() == []


# ------------------------------------------------------------------ Defender
def test_defender_profiles():
    from antivir import defender_ctl as dc

    assert len(dc.profile_rules("recommended")) == 13
    assert len(dc.profile_rules("max")) == 18
    for guid in dc.ASR_RULES:
        assert len(guid) == 36 and guid == guid.lower()
    raw = {"rtp": True, "mode": "Normal", "pua": 1, "np": 1, "cloud": 2, "maps": 2, "cfa": 0,
           "asr_ids": [g.upper() for g in dc.profile_rules("recommended")],
           "asr_actions": [1] * 13}
    st = dc.DefenderStatus(raw)
    assert st.active and st.level() == "recommended"
    raw.update(cloud=4, cfa=1, asr_ids=dc.profile_rules("max"), asr_actions=[1] * 18)
    assert dc.DefenderStatus(raw).level() == "max"
    assert dc.DefenderStatus({"rtp": True, "mode": "Normal", "np": 0, "cloud": 0}).level() == "default"
    assert not dc.DefenderStatus({"rtp": False, "mode": "Passive Mode"}).active
    assert dc.DefenderStatus({}).available is False


def test_blocklist_partial_and_total_failure(tmp_path):
    import urllib.error

    from antivir import netshield

    bl = netshield.Blocklist(tmp_path / "bl.json")

    def fail_all(url, dest):
        raise urllib.error.URLError("Tunnel connection failed: 403 Forbidden")

    with pytest.raises(RuntimeError, match=r"feodo, threatfox, urlhaus: přístup odmítnut \(403\)"):
        bl.update(fail_all, auth_key="k")

    def partial(url, dest):
        if url == netshield.FEODO_URL:
            dest.write_text("# komentář\n203.0.113.5\n", encoding="utf-8")
        else:
            raise urllib.error.HTTPError(url, 500, "err", {}, None)

    assert bl.update(partial, auth_key="k") == 1
    assert bl.match_ip("203.0.113.5")
