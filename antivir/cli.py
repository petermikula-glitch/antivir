"""Příkazová řádka: python -m antivir scan|update|quarantine|gui"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .config import full_scan_targets, quick_scan_targets
from .scanner import VERDICT_LABELS


def _engine():
    from .engine import Engine, setup_logging

    setup_logging()
    return Engine()


def cmd_scan(args) -> int:
    engine = _engine()
    if args.quick:
        targets = quick_scan_targets()
    elif args.full:
        targets = full_scan_targets()
    else:
        targets = args.paths
    if not targets:
        print("Zadejte cestu, --quick nebo --full.")
        return 2

    def progress(n, path):
        if path:
            print(f"\r{n} souborů…", end="", flush=True)

    def threat(result):
        print(f"\r[{VERDICT_LABELS[result.verdict]}] {result.path}\n    {result.description}")

    summary = engine.scanner.scan_paths(targets, progress, threat, use_defender=args.defender)
    print(f"\rZkontrolováno souborů: {summary.files_scanned}, hrozeb: {len(summary.threats)}, "
          f"chyb: {summary.errors}, čas: {summary.duration:.1f} s")
    if args.quarantine:
        for r in summary.threats:
            if r.verdict == "malware":
                try:
                    engine.quarantine.add(r.path, r.description, r.sha256)
                    print(f"Do karantény: {r.path}")
                except OSError as exc:
                    print(f"Nelze přesunout {r.path}: {exc}")
    return 1 if summary.threats else 0


def cmd_update(args) -> int:
    from .updater import update_signatures

    engine = _engine()
    try:
        added = update_signatures(
            engine.sigdb, full=args.full, auth_key=engine.settings.get("abusech_auth_key"),
            progress=lambda m: print(m),
        )
    except Exception as exc:
        print(f"Aktualizace selhala: {exc}")
        return 1
    print(f"Přidáno {added} signatur, celkem {engine.sigdb.count()}.")
    return 0


def cmd_quarantine(args) -> int:
    engine = _engine()
    q = engine.quarantine
    if args.action == "list":
        for item in q.list():
            print(f"{item['id']}  {item['date']}  {item['original_path']}\n    {item['detection']}")
    elif args.action == "restore":
        print("Obnoveno do:", q.restore(args.id))
    elif args.action == "delete":
        q.delete(args.id)
        print("Smazáno.")
    return 0


SELFTEST_MODULES = ("yara", "watchdog.observers", "psutil", "PIL.Image", "pystray", "send2trash", "truststore",
                    "py7zr", "pycdlib", "oletools.olevba", "PIL.ImageFont")


def cmd_selftest(args) -> int:
    """Kontrola sestaveného programu: načtou se všechny volitelné knihovny a projde ukázkový archiv 7z."""
    import importlib
    import io

    lines, ok = [], True
    for name in SELFTEST_MODULES:
        if name == "pystray" and sys.platform != "win32":
            continue
        try:
            importlib.import_module(name)
            lines.append(f"OK   {name}")
        except Exception as exc:  # noqa: BLE001 – hlásíme cokoli
            ok = False
            lines.append(f"FAIL {name}: {exc!r}")
    try:
        import py7zr

        from . import archives

        buf = io.BytesIO()
        with py7zr.SevenZipFile(buf, "w") as zf:
            zf.writestr(b"selftest", "a.txt")
        got = [(m.name, m.data) for m in archives.members("7z", buf.getvalue(), "selftest.7z", 1 << 20)]
        assert got == [("a.txt", b"selftest")], got
        lines.append("OK   7z round-trip")
    except Exception as exc:  # noqa: BLE001
        ok = False
        lines.append(f"FAIL 7z round-trip: {exc!r}")
    if sys.platform == "win32":
        try:
            from . import authenticode

            system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            embedded = authenticode.verify_file(os.path.join(system, "ntoskrnl.exe"))
            catalog = authenticode.verify_file(os.path.join(system, "kernel32.dll"))
            assert embedded[0] == "Valid" and "Microsoft" in embedded[1], embedded
            assert catalog[0] == "Valid" and "Microsoft" in catalog[1], catalog
            lines.append(f"OK   podpisy ({embedded[1]})")
        except Exception as exc:  # noqa: BLE001
            ok = False
            lines.append(f"FAIL podpisy: {exc!r}")
        try:
            from .gui.common import NAV_ICONS, icon_font_path, icon_image

            font = icon_font_path()
            assert font, "pismo ikon chybi"
            missing = [k for k, ch in NAV_ICONS.items() if icon_image(ch, 32, "#000000", font) is None]
            assert not missing, missing
            lines.append(f"OK   ikony ({os.path.basename(font)})")
        except Exception as exc:  # noqa: BLE001
            ok = False
            lines.append(f"FAIL ikony: {exc!r}")
    if getattr(sys, "frozen", False):
        from . import integrity

        rep = integrity.check_installation()
        if rep is None or not rep.ok or rep.checked == 0:
            ok = False
            lines.append(f"FAIL integrity: {rep.summary() if rep else 'nelze ověřit'}")
        else:
            lines.append(f"OK   integrity ({rep.checked} souborů)")
    text = "\n".join(lines) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    elif sys.stdout is not None:
        print(text, end="")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    from .macros import ensure_std_streams

    ensure_std_streams()  # Antivir.exe bez konzole – knihovny pak nespadnou na zápisu do sys.stdout
    # Konzole ve Windows nemusí umět češtinu – neznámé znaky nahradíme.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass
    parser = argparse.ArgumentParser(prog="antivir", description="Antivir – antivirový skener")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--minimized", action="store_true", help="spustit skryté v oznamovací oblasti")
    parser.add_argument("--scan", nargs="+", metavar="CESTA", dest="shell_scan",
                        help="zkontrolovat soubory v grafickém rozhraní (nabídka Průzkumníka)")
    parser.add_argument("--uri", help=argparse.SUPPRESS)  # tlačítko v oznámení Windows (antivir:…)
    parser.add_argument("--watchdog", action="store_true", help=argparse.SUPPRESS)  # hlídací naplánovaná úloha
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("scan", help="skenovat soubory a složky")
    p.add_argument("paths", nargs="*")
    p.add_argument("--quick", action="store_true", help="rychlý sken")
    p.add_argument("--full", action="store_true", help="úplný sken všech disků")
    p.add_argument("--defender", action="store_true", help="ověřovat i Microsoft Defenderem")
    p.add_argument("--quarantine", action="store_true", help="škodlivé soubory přesunout do karantény")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("update", help="aktualizovat databázi signatur")
    p.add_argument("--full", action="store_true", help="stáhnout celou databázi")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("quarantine", help="správa karantény")
    p.add_argument("action", choices=["list", "restore", "delete"])
    p.add_argument("id", nargs="?")
    p.set_defaults(func=cmd_quarantine)

    sub.add_parser("gui", help="spustit grafické rozhraní")

    p = sub.add_parser("selftest", help=argparse.SUPPRESS)
    p.add_argument("output", nargs="?")
    p.set_defaults(func=cmd_selftest)

    args = parser.parse_args(argv)
    if args.command in (None, "gui"):
        from .gui import run_gui

        return run_gui(minimized=args.minimized or args.watchdog, scan_paths=args.shell_scan, uri=args.uri,
                       watchdog=args.watchdog)
    if args.command == "quarantine" and args.action != "list" and not args.id:
        parser.error("chybí ID položky")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
