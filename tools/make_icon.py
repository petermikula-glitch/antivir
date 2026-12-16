"""Vytvoří ikonu programu (antivir.ico) pro sestavení .exe a instalátoru."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from antivir.winutil import shield_image  # noqa: E402

out = Path(sys.argv[1] if len(sys.argv) > 1 else "build/antivir.ico")
out.parent.mkdir(parents=True, exist_ok=True)
shield_image(256).save(out, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print(f"Ikona uložena: {out}")
