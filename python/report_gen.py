#!/usr/bin/env python3
"""OTAUD: turns the log of a run into a report, as a web page, JSON or plain text.

Each line of the log is one finding: its level, the part of the run it belongs to, what was found and what to do,
with a tab between them.
"""

import argparse
import html
import json
from datetime import datetime

LEVELS = {"critical": "Critical", "warning": "Warning", "hand": "By hand", "info": "Information"}

STYLE = """
:root { --paper: #ffffff; --ink: #10161c; --soft: #47535f; --line: #d7dde3; --band: #1d2126; --on: #ffffff; --on-soft: #b1b9c1;
  --critical: #a8241b; --warning: #80580d; --hand: #1d5aa0; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink); font: 1rem/1.6 system-ui, 'Segoe UI', sans-serif; }
header { padding: 40px 24px 36px; background: var(--band); color: var(--on); }
header > * { max-width: 1040px; margin-inline: auto; }
h1 { margin: 0 auto; font-size: 1.875rem; line-height: 1.25; }
header p { margin-top: 8px; margin-bottom: 0; color: var(--on-soft); text-wrap: pretty; }
main { max-width: 1088px; margin-inline: auto; padding: 8px 24px 64px; }
h2 { margin: 40px 0 6px; font-size: 1.25rem; }
table { width: 100%; border-collapse: collapse; }
th { padding: 6px 16px 6px 0; border-bottom: 1px solid var(--soft); color: var(--soft); font-weight: 400; text-align: left; }
td { padding: 12px 16px 12px 0; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; text-wrap: pretty; }
th:first-child, td:first-child { width: 116px; }
th:last-child, td:last-child { width: 42%; padding-right: 0; color: var(--soft); }
.critical { color: var(--critical); font-weight: 600; }
.warning { color: var(--warning); font-weight: 600; }
.hand { color: var(--hand); font-weight: 600; }
.info { color: var(--soft); }
@media (max-width: 700px) {
  thead { display: none; }
  tr { display: block; padding: 12px 0; border-bottom: 1px solid var(--line); }
  td, td:first-child, td:last-child { display: block; width: auto; padding: 2px 0; border: 0; }
  td:empty { display: none; }
}
@media print { header { background: none; color: var(--ink); padding-top: 0; } header p { color: var(--soft); } tr { break-inside: avoid; } }
"""


def read_log(path):
    """The findings of a run, in the order they were written."""
    found = []
    with open(path, encoding="utf-8", errors="replace") as log:
        for line in log:
            fields = line.rstrip("\n").split("\t")
            if len(fields) == 4 and fields[0] in LEVELS:
                found.append(dict(zip(("level", "part", "text", "todo"), fields)))
    return found


def count(found):
    return {level: sum(f["level"] == level for f in found) for level in LEVELS}


def summary(found):
    n = count(found)
    return (f"{n['critical']} critical, {n['warning']} {'warning' if n['warning'] == 1 else 'warnings'} "
            f"and {n['hand']} to check by hand")


def parts(found):
    """The findings under the headings of the run, the worst first."""
    order = list(LEVELS)
    grouped = {}
    for f in found:
        grouped.setdefault(f["part"], []).append(f)
    return {part: sorted(rows, key=lambda f: order.index(f["level"])) for part, rows in grouped.items()}


def as_html(found, target, standard, when):
    # the text of a finding can hold what the device itself sent, so all of it is escaped
    e = html.escape
    asked = f" The questions to check by hand follow {e(NAMES[standard]).replace(' ', '&nbsp;')}." if standard in NAMES else ""
    page = [
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>OTAUD, {e(target)}</title>", f"<style>{STYLE}</style>", "</head>", "<body>",
        f"<header><h1>What OTAUD found at {e(target)}</h1>",
        f"<p>{summary(found)}, on {when.day} {when:%B %Y at %H:%M}.{asked}</p></header>", "<main>",
    ]
    for part, rows in parts(found).items():
        page.append(f"<h2>{e(part)}</h2>")
        page.append("<table><thead><tr><th>Level</th><th>Found</th><th>What to do</th></tr></thead><tbody>")
        for f in rows:
            page.append(f'<tr><td class="{f["level"]}">{LEVELS[f["level"]]}</td><td>{e(f["text"])}</td><td>{e(f["todo"])}</td></tr>')
        page.append("</tbody></table>")
    page += ["</main>", "</body>", "</html>", ""]
    return "\n".join(page)


NAMES = {"iec62443": "IEC 62443-3-3", "nist80082": "NIST SP 800-82", "nerccip": "NERC CIP", "iso27001": "ISO/IEC 27001",
         "all": "all four standards"}


def as_json(found, target, standard, when):
    return json.dumps({"tool": "OTAUD", "target": target, "standard": standard, "time": when.isoformat(timespec="seconds"),
                       "summary": count(found), "findings": found}, indent=2, ensure_ascii=False) + "\n"


def as_text(found, target, standard, when):
    lines = [f"What OTAUD found at {target}", f"{summary(found)}, on {when.day} {when:%B %Y at %H:%M}"]
    for part, rows in parts(found).items():
        lines += ["", part]
        for f in rows:
            lines.append(f"  {LEVELS[f['level']]:<12} {f['text']}")
            if f["todo"]:
                lines.append(f"  {'':<12} {f['todo']}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Turns the log of an OTAUD run into a report.")
    parser.add_argument("--log", "-l", required=True, help="the log of the run")
    parser.add_argument("--target", "-t", default="unknown", help="the address that was checked")
    parser.add_argument("--format", "-f", choices=["html", "json", "txt"], default="html")
    parser.add_argument("--output", "-o", required=True, help="the file to write")
    parser.add_argument("--standard", "-s", default="", help="the standard whose questions are in it")
    args = parser.parse_args()

    write = {"html": as_html, "json": as_json, "txt": as_text}[args.format]
    found = read_log(args.log)
    with open(args.output, "w", encoding="utf-8") as out:
        out.write(write(found, args.target, args.standard, datetime.now()))
    print(f"The report is in {args.output}")


if __name__ == "__main__":
    main()
