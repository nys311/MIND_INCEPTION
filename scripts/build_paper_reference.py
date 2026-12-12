#!/usr/bin/env python3
"""
Extract every table of the paper's LaTeX source into data/reference/paper_tables.json,
so the /experiments page can show "the paper's numbers" next to what the lab measures —
always in sync with the .tex, never hand-transcribed.

    python scripts/build_paper_reference.py HANG_ASIACCS2027_final.tex

The paper is under review, so the output is PRIVATE like the paper itself: data/reference/
is git- and docker-ignored (the compose file mounts it read-only into the container).
Without it the page simply omits the "paper numbers" panels.

Output: {"source": "<file>", "tables": {"<label>": {"number", "caption", "section",
         "header": [[cell,...]], "rows": [[cell,...]]}}} where a cell is
         {"t": text, "b": bold?, "span": colspan?, "rowspan": n?}.
Table numbers follow the order of appearance, like LaTeX does.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "reference" / "paper_tables.json"

SYMBOLS = [(r"\Delta", "Δ"), (r"\pm", "±"), (r"\times", "×"), (r"\approx", "≈"), (r"\le", "≤"),
           (r"\ge", "≥"), (r"\%", "%"), (r"\&", "&"), (r"\_", "_"), ("~", " "), ("--", "–"),
           (r"\,", " "), (r"\;", " "), (r"\ ", " "), (r"\textasciitilde", "~")]


def strip_comments(tex):
    return "\n".join(re.sub(r"(?<!\\)%.*$", "", ln) for ln in tex.splitlines())


def balanced(s, i):
    """s[i] == '{' -> (inner, index after the matching '}')"""
    depth, j = 0, i
    while j < len(s):
        if s[j] == "\\":
            j += 2
            continue
        if s[j] == "{":
            depth += 1
        elif s[j] == "}":
            depth -= 1
            if depth == 0:
                return s[i + 1:j], j + 1
        j += 1
    return s[i + 1:], len(s)


def unwrap(s, cmd):
    """Replace \\cmd{X} by X (nested braces safe); returns (text, found)."""
    found = False
    pat = re.compile(r"\\" + cmd + r"\s*\{")
    while True:
        m = pat.search(s)
        if not m:
            return s, found
        inner, end = balanced(s, m.end() - 1)
        s = s[:m.start()] + inner + s[end:]
        found = True


def expand_macros(s):
    """The paper's own two-argument helpers: \\pw{a}{b} -> "a (b)" (Table 9) and the
    two-argument \\hd{a}{b} -> "a (b)" (Table 3). One-argument \\hd (Table 1) is left alone."""
    pat = re.compile(r"\\(pw|hd)\s*\{")
    pos = 0
    while True:
        m = pat.search(s, pos)
        if not m:
            return s
        a, end = balanced(s, m.end() - 1)
        rest = s[end:]
        k = len(rest) - len(rest.lstrip())
        if rest[k:k + 1] == "{":
            b, end2 = balanced(rest, k)
            s = s[:m.start()] + f"{a} ({b})" + rest[end2:]
            pos = m.start()
        else:
            pos = m.end()


def clean(cell):
    """LaTeX cell -> (plain text, bold?)."""
    s = expand_macros(cell.strip()).replace("{,}", ",")
    s, bold = unwrap(s, "textbf")
    s, b2 = unwrap(s, "mathbf")
    bold = bold or b2
    for cmd in ("textit", "emph", "texttt", "text", "mathrm", "hd", "scriptsize", "footnotesize", "small",
                "mathcal", "textsc", "textsf"):
        s, _ = unwrap(s, cmd)
    s = re.sub(r"\\cite[a-z]*\{[^}]*\}", "", s)
    s = re.sub(r"\\(?:ref|cref|Cref)\{[^}]*\}", "", s)
    s = re.sub(r"\\(?:rowcolor|cellcolor)(?:\[[^\]]*\])?\{[^}]*\}", "", s)
    for a, b in SYMBOLS:
        s = s.replace(a, b)
    s = s.replace("$-$", "−").replace("$+$", "+")
    s = re.sub(r"\$\s*-\s*\$", "−", s)
    s = s.replace("$", "")
    s = re.sub(r"\[-?\d+(?:\.\d+)?(?:pt|em|ex)\]", "", s)      # stray spacing arguments
    s = re.sub(r"\\(?:scriptsize|footnotesize|small|tiny|normalsize|centering|raggedright)\b", "", s)
    s = re.sub(r"\\[a-zA-Z]+\*?", "", s)           # any remaining command
    s = s.replace("{", "").replace("}", "").replace("\\", "")
    s = re.sub(r"\s+", " ", s).strip()
    return s, bold


def split_depth0(s, sep):
    """Split on `sep` ("&" or "\\\\") occurring at brace depth 0."""
    out, depth, cur, i = [], 0, [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and s.startswith("\\\\", i):
            if sep == "\\\\" and depth == 0:
                out.append("".join(cur)); cur = []
                i += 2
                m = re.match(r"\[[^\]]*\]", s[i:])          # \\[2pt]
                i += m.end() if m else 0
                continue
            cur.append(" ")
            i += 2
            continue
        if c == "\\":
            cur.append(s[i:i + 2]); i += 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        if c == sep and sep == "&" and depth == 0:
            out.append("".join(cur)); cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


RULE = "\x00RULE\x00"


def parse_cell(raw):
    raw = raw.strip()
    span, rspan = 1, 1
    m = re.match(r"\\multicolumn\s*\{(\d+)\}\s*\{[^}]*\}\s*\{", raw)
    if m:
        span = int(m.group(1))
        raw, _ = balanced(raw, m.end() - 1)
    m = re.match(r"\\multirow(?:\[[^\]]*\])?\s*\{(\d+)\}\s*(?:\[[^\]]*\])?\s*\{[^}]*\}\s*\{", raw)
    if m:
        rspan = int(m.group(1))
        raw, _ = balanced(raw, m.end() - 1)
    raw = re.sub(r"\\(?:makecell|shortstack|parbox)(?:\[[^\]]*\])?\s*\{", "{", raw)
    t, b = clean(raw)
    cell = {"t": t}
    if b:
        cell["b"] = True
    if span > 1:
        cell["span"] = span
    if rspan > 1:
        cell["rowspan"] = rspan
    return cell


def parse_tabular(body):
    body = strip_comments(body)
    body = re.sub(r"\\(cmidrule|cline)\s*(\([^)]*\))?\s*\{[^}]*\}", "", body)
    body = re.sub(r"\\(toprule|bottomrule|hline)\b", "", body)
    body = re.sub(r"\\midrule\b", RULE, body)
    rows, sep_pending = [], False
    for chunk in split_depth0(body, "\\\\"):
        sep_here = RULE in chunk
        chunk = chunk.replace(RULE, " ").strip()
        if sep_here and not chunk:
            sep_pending = True
            continue
        cells = [parse_cell(c) for c in split_depth0(chunk, "&")]
        if any(c["t"] for c in cells):
            rows.append((sep_pending or sep_here, cells))
        sep_pending = False
    first_sep = next((i for i, (sep, _) in enumerate(rows) if sep), None)
    if first_sep is None:                      # no \midrule at all: first row is the header
        header, rest = [rows[0][1]] if rows else [], rows[1:]
    else:
        header, rest = [c for _, c in rows[:first_sep]], rows[first_sep:]
    body_rows = []
    for k, (sep, cells) in enumerate(rest):
        row = {"cells": cells}
        if sep and k > 0:
            row["sep"] = True                  # a \midrule separated this row from the previous one
        body_rows.append(row)
    return header, body_rows


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    src = Path(sys.argv[1])
    tex = strip_comments(src.read_text(encoding="utf-8", errors="replace"))
    tables, tnum, sec = {}, 0, ""
    pos = 0
    pat = re.compile(r"\\begin\{(table\*?)\}(.*?)\\end\{\1\}|\\(section|subsection)\*?\{([^}]*)\}|(\\appendix\b)", re.S)
    sec_n = [0, 0]
    appendix = False
    for m in pat.finditer(tex):
        if m.group(5):                       # \appendix: sections are lettered from here (A, B, …)
            appendix, sec_n = True, [0, 0]
            continue
        if m.group(3):
            lvl, title = m.group(3), m.group(4)
            if lvl == "section":
                sec_n = [sec_n[0] + 1, 0]
            else:
                sec_n[1] += 1
            top = chr(64 + sec_n[0]) if appendix else str(sec_n[0])      # appendix → "App. C", body → "6"
            sec = (f"{'App. ' if appendix else ''}{top}.{sec_n[1]} {title}" if lvl == "subsection"
                   else f"{'App. ' if appendix else ''}{top} {title}")
            continue
        tnum += 1
        body = m.group(2)
        label = (re.search(r"\\label\{([^}]+)\}", body) or [None, f"table{tnum}"])[1]
        cap = re.search(r"\\caption\{", body)
        caption = ""
        if cap:
            inner, _ = balanced(body, cap.end() - 1)
            caption = clean(inner)[0]
        tab = re.search(r"\\begin\{(tabular\*?|tabularx)\}(.*?)\\end\{\1\}", body, re.S)
        if not tab:
            continue
        inner = tab.group(2).lstrip()
        for _ in range(2 if tab.group(1) in ("tabular*", "tabularx") else 1):   # {width} {colspec}
            inner = re.sub(r"^\[[^\]]*\]\s*", "", inner)
            if inner.startswith("{"):
                _, end = balanced(inner, 0)
                inner = inner[end:].lstrip()
        header, rows = parse_tabular(inner)
        tables[label] = {"number": tnum, "caption": caption[:400], "section": sec,
                         "header": header, "rows": rows}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"source": src.name, "tables": tables}, ensure_ascii=False, indent=1))
    print(f"wrote {OUT.relative_to(ROOT)}: {len(tables)} tables")
    for k, t in tables.items():
        print(f"  Table {t['number']:>2}  {k:34s} {len(t['header'])} header row(s), {len(t['rows'])} body row(s)")


if __name__ == "__main__":
    main()
