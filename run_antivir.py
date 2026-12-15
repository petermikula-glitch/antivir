"""Vstupní bod pro PyInstaller (Antivir.exe)."""

import sys

from antivir.cli import main

if __name__ == "__main__":
    sys.exit(main())
