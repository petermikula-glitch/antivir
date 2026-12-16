"""Týdenní zpráva o zabezpečení (HTML soubor otevřený v prohlížeči)."""

from __future__ import annotations

import html
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .config import data_dir

WEEK = 7 * 86400


@dataclass
class WeeklyStats:
    since: float
    until: float
    threats: int = 0
    warnings: int = 0
    by_source: Counter = field(default_factory=Counter)
    top: list[tuple[str, str, str]] = field(default_factory=list)  # (čas, zdroj, text)
    freed_bytes: int = 0
    infos: list[str] = field(default_factory=list)


def collect(history, now: float | None = None) -> WeeklyStats:
    now = time.time() if now is None else now
    st = WeeklyStats(now - WEEK, now)
    for ev in history.recent(5000, since=st.since):
        if ev.level == "malware":
            st.threats += 1
            st.top.append((time.strftime("%d.%m. %H:%M", time.localtime(ev.time)), ev.source,
                           f"{ev.obj} – {ev.text}" if ev.obj else ev.text))
        elif ev.level in ("suspicious", "warn"):
            st.warnings += 1
        st.by_source[ev.source] += 1
        if ev.source == "Čištění PC" and "uvoln" in ev.text.lower():
            st.infos.append(ev.text)
    st.top = st.top[-15:][::-1]
    return st


def due(last: float | None, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return bool(last) and now - float(last) >= WEEK


def render(st: WeeklyStats, status: dict) -> str:
    """status: {'protection': text, 'color': hex, 'signatures': n, 'last_scan': text, 'defender': text,
    'checks': [(ikonka, název, detail)], 'blocked_total': n}"""
    e = html.escape
    d1 = time.strftime("%d.%m.%Y", time.localtime(st.since))
    d2 = time.strftime("%d.%m.%Y", time.localtime(st.until))
    rows = "".join(f"<tr><td>{e(t)}</td><td>{e(s)}</td><td>{e(x)}</td></tr>" for t, s, x in st.top) or \
        '<tr><td colspan="3">Žádné hrozby – výborně.</td></tr>'
    sources = "".join(f"<li>{e(k)}: {v}</li>" for k, v in st.by_source.most_common()) or "<li>žádné</li>"
    checks = "".join(f"<li>{e(i)} <b>{e(n)}</b> – {e(dt)}</li>" for i, n, dt in status.get("checks", [])) or \
        "<li>Bez problémů.</li>"
    clean = "".join(f"<li>{e(x)}</li>" for x in st.infos) or "<li>Tento týden se nečistilo.</li>"
    color = status.get("color", "#2e9d4f")
    sigs = f"{int(status.get('signatures', 0)):,}".replace(",", " ")
    return f"""<!DOCTYPE html>
<html lang="cs"><head><meta charset="utf-8"><title>Antivir – týdenní zpráva {d1}–{d2}</title>
<style>
body{{font-family:"Segoe UI",system-ui,sans-serif;background:#f4f6f9;color:#1f2937;margin:0;padding:32px}}
main{{max-width:860px;margin:auto}}
.card{{background:#fff;border:1px solid #e3e7ee;border-radius:10px;padding:20px 24px;margin-bottom:16px}}
h1{{margin:0 0 4px}} h2{{margin:0 0 10px;font-size:18px}}
.status{{border-left:6px solid {color}}} .big{{font-size:22px;font-weight:600;color:{color}}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}}
.num{{font-size:28px;font-weight:700}} .lbl{{color:#6b7280;font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:14px}} td{{padding:6px 8px;border-top:1px solid #eef1f5}}
.sub{{color:#6b7280}}
</style></head><body><main>
<h1>Týdenní zpráva o zabezpečení</h1><p class="sub">{d1} – {d2} • Antivir {e(__version__)}</p>
<div class="card status"><div class="big">{e(status.get("protection", ""))}</div>
<p class="sub">Signatur virů: {sigs} • Poslední sken: {e(status.get("last_scan") or "neproběhl")}
 • Microsoft Defender: {e(status.get("defender", "?"))}</p></div>
<div class="card grid">
<div><div class="num">{st.threats}</div><div class="lbl">zachycených hrozeb</div></div>
<div><div class="num">{st.warnings}</div><div class="lbl">upozornění</div></div>
<div><div class="num">{status.get("blocked_total", 0)}</div><div class="lbl">hrozeb celkem od instalace</div></div>
<div><div class="num">{sum(st.by_source.values())}</div><div class="lbl">událostí celkem</div></div>
</div>
<div class="card"><h2>Zachycené hrozby</h2><table>{rows}</table></div>
<div class="card"><h2>Doporučení</h2><ul>{checks}</ul></div>
<div class="card"><h2>Činnost podle štítů</h2><ul>{sources}</ul></div>
<div class="card"><h2>Čištění</h2><ul>{clean}</ul></div>
</main></body></html>"""


def save(content: str, now: float | None = None) -> Path:
    now = time.time() if now is None else now
    folder = data_dir() / "reports"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"zprava-{time.strftime('%Y-%m-%d', time.localtime(now))}.html"
    path.write_text(content, encoding="utf-8")
    reports = sorted(folder.glob("zprava-*.html"))
    for old in reports[:-12]:  # ponecháme posledních 12 zpráv
        old.unlink(missing_ok=True)
    return path
