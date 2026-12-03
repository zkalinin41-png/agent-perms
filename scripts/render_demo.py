"""Render `agent-perms scan --demo` output as docs/demo.svg (a terminal screenshot for the README).

Usage: python scripts/render_demo.py
"""
from __future__ import annotations

import html
import io
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_perms import demo  # noqa: E402
from agent_perms.report import console  # noqa: E402
from agent_perms.rules import audit  # noqa: E402

FG = {"31": "#ff6b6b", "33": "#f2c94c", "36": "#56ccf2", "97": "#ffffff"}
BG = {"41": "#d63031"}
ANSI = re.compile(r"\033\[([0-9;]*)m")
CHAR_W, LINE_H, PAD = 8.4, 19, 18


def spans(line: str):
    state = {"fg": "#d6deeb", "bg": None, "bold": False, "dim": False}
    pos = 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            yield line[pos:m.start()], dict(state)
        for code in m.group(1).split(";"):
            if code in ("", "0"):
                state = {"fg": "#d6deeb", "bg": None, "bold": False, "dim": False}
            elif code == "1":
                state["bold"] = True
            elif code == "2":
                state["dim"] = True
            elif code in FG:
                state["fg"] = FG[code]
            elif code in BG:
                state["bg"] = BG[code]
        pos = m.end()
    if pos < len(line):
        yield line[pos:], dict(state)


def main() -> None:
    buf = io.StringIO()
    buf.write("$ agent-perms scan --demo\n")
    console(audit(demo.grants(), usage=demo.usage()), stream=buf, color=True)
    lines = buf.getvalue().rstrip("\n").split("\n")
    lines += ["", "Wrote agent-perms-report/report.html, report.md, report.json, revoke-google.sh, revoke-m365.ps1",
              "16 revoke commands generated for medium+ findings. Nothing was changed."]
    width = int(max(len(ANSI.sub("", l)) for l in lines) * CHAR_W + PAD * 2)
    height = int(len(lines) * LINE_H + PAD * 2 + 28)

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
           f'<rect width="{width}" height="{height}" rx="10" fill="#011627"/>',
           '<circle cx="20" cy="18" r="6" fill="#ff5f56"/><circle cx="40" cy="18" r="6" fill="#ffbd2e"/>'
           '<circle cx="60" cy="18" r="6" fill="#27c93f"/>',
           '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14">']
    for i, line in enumerate(lines):
        y = PAD + 28 + i * LINE_H
        x = PAD
        for text, st in spans(line):
            w = len(text) * CHAR_W
            if st["bg"]:
                out.append(f'<rect x="{x:.1f}" y="{y - 14}" width="{w:.1f}" height="{LINE_H}" fill="{st["bg"]}"/>')
            attrs = f'fill="{st["fg"]}"'
            if st["bold"]:
                attrs += ' font-weight="bold"'
            if st["dim"]:
                attrs += ' opacity="0.6"'
            if line.startswith("$"):
                attrs = 'fill="#addb67"'
            out.append(f'<text x="{x:.1f}" y="{y}" {attrs} xml:space="preserve">{html.escape(text)}</text>')
            x += w
    out.append("</g></svg>")
    path = os.path.join(os.path.dirname(__file__), "..", "docs", "demo.svg")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    print(f"wrote {os.path.normpath(path)}")


if __name__ == "__main__":
    main()
