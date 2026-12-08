#!/usr/bin/env python3
"""Overlay table ("where X overlays Y") as a self-contained HTML page, from a JSON spec.

Style follows compiler-profile-overlay.html of 1 Dec 2026: one row per cycle step,
a reference column (the methodology / kit default) and one or two compared
columns whose cells are marked same / changed / new / switch / missing.
See ../SKILL.md for the spec format.

usage: overlay_html.py spec.json out.html
"""
import json
import sys

CSS = """
body{font-family:"DejaVu Sans",Arial,sans-serif;margin:0;padding:28px 34px;background:#fff;color:#1d1d1f;width:WIDTHpx}
h1{font-size:23px;margin:0 0 4px} .sub{color:#555;font-size:14px;margin-bottom:18px}
.g{display:grid;grid-template-columns:COLS;gap:7px 12px;align-items:stretch}
.h{font-weight:bold;font-size:14px;color:#444;padding:4px 2px}
.s{border:1.5px solid #c9c9c4;border-radius:8px;padding:7px 10px;font-size:14px;font-weight:bold;background:#fff}
.s.gate{border:2.5px solid #2f6fd6;background:#e6efff}
.s small{display:block;font-weight:normal;color:#555;font-size:12px}
.k{border:1px solid #d6d6d1;border-radius:8px;padding:7px 10px;font-size:13px;background:#f3f3f1}
.k.none{color:#999}
.c{border:1px solid #e3a33b;border-radius:8px;padding:7px 10px;font-size:13px;background:#fff4e0}
.c.new{border:2px solid #d9822b;background:#ffe9c7}
.c.ok{border:1px solid #6cbf7b;background:#eaf7ec}
.c.missing{border:1.5px dashed #dc3c3d;background:#fff;color:#a11f20}
.same{color:#888;font-size:13px;padding:7px 10px;font-style:italic}
code{font-family:"DejaVu Sans Mono",monospace;font-size:12px;background:rgba(0,0,0,.05);padding:0 3px;border-radius:3px}
.tag{display:inline-block;font-size:11px;font-weight:bold;color:#fff;background:#d9822b;border-radius:4px;padding:1px 5px;margin-right:4px}
.tag.sw{background:#7a5bd0} .tag.miss{background:#dc3c3d} .tag.ok{background:#2e9e44} .tag.part{background:#c98a00}
.band{margin-top:16px;display:grid;grid-template-columns:1fr 1fr;gap:12px}
.b{border-radius:8px;padding:9px 12px;font-size:13px}
.b.k{background:#f3f3f1;border:1px solid #d6d6d1} .b.c{background:#fff4e0;border:1px solid #e3a33b}
.b.missing{background:#fff;border:1.5px dashed #dc3c3d}
.fresh{position:relative;outline:3px solid #1f9d3a;outline-offset:2px}
.fresh::before{content:"+";position:absolute;left:-11px;top:-11px;width:20px;height:20px;border-radius:50%;background:#1f9d3a;color:#fff;font:bold 16px/20px "DejaVu Sans",Arial,sans-serif;text-align:center;border:2px solid #fff}
.sq.fresh{background:#fff;border:1px solid #c9c9c4}
.legend{margin-top:14px;font-size:13px;color:#444;line-height:1.9}
.sq{display:inline-block;width:26px;height:14px;border-radius:4px;vertical-align:middle;margin-right:6px}
"""

# cell kinds of a compared column: class, legend swatch style, default legend text
KINDS = {
    "same": (None, None, None),
    "ok": ("c ok", "background:#eaf7ec;border:1px solid #6cbf7b", "covered, same idea in its own form"),
    "changed": ("c", "background:#fff4e0;border:1px solid #e3a33b", "other executor, skills or form"),
    "new": ("c new", "background:#ffe9c7;border:2px solid #d9822b", "step added"),
    "missing": ("c missing", "background:#fff;border:1.5px dashed #dc3c3d", "missing"),
}
TAGS = {"NEW": "tag", "ON": "tag sw", "MISSING": "tag miss", "PARTLY": "tag part", "COVERED": "tag ok"}


def cell(c):
    html = _cell(c)
    if isinstance(c, dict) and c.get("fresh"):
        html = html.replace('class="', 'class="fresh ', 1)
    return html


def _cell(c):
    if c is None or c == "same":
        return '<div class="same">same</div>'
    if isinstance(c, str):
        return f'<div class="k">{c}</div>'
    kind = c.get("kind", "changed")
    if kind == "same":
        return f'<div class="same">{c.get("html", "same")}</div>'
    if kind == "base":
        cls = "k none" if c.get("none") else "k"
        return f'<div class="{cls}">{c["html"]}</div>'
    tag = c.get("tag")
    tag_html = f'<span class="{TAGS[tag]}">{tag}</span>' if tag else ""
    return f'<div class="{KINDS[kind][0]}">{tag_html}{c["html"]}</div>'


def main(spec_path, out_path):
    spec = json.load(open(spec_path, encoding="utf-8"))
    cols = spec.get("columns", ["Cycle step", "Reference", "Compared"])
    widths = spec.get("widths", ["250px", "330px"] + ["1fr"] * (len(cols) - 2))
    width = spec.get("width", 1240)
    css = CSS.replace("WIDTH", str(width)).replace("COLS", " ".join(widths))
    h = [f'<!doctype html><html><head><meta charset="utf-8"><title>{spec["title"]}</title><style>{css}</style></head><body>',
         f'<h1>{spec["title"]}</h1>']
    if spec.get("subtitle"):
        h.append(f'<div class="sub">{spec["subtitle"]}</div>')
    h.append('<div class="g">' + "".join(f'<div class="h">{c}</div>' for c in cols))
    used, tags_used = set(), set()
    for r in spec["rows"]:
        gate = " gate" if r.get("gate") else ""
        small = f'<small>{r["sub"]}</small>' if r.get("sub") else ""
        fresh = " fresh" if r.get("fresh") else ""
        cells = [f'<div class="s{gate}{fresh}">{r["step"]}{small}</div>']
        for c in r["cells"]:
            cells.append(cell(c))
            if isinstance(c, dict):
                used.add(c.get("kind", "changed"))
                if c.get("tag"):
                    tags_used.add(c["tag"])
        h.append("".join(cells))
    h.append("</div>")
    if spec.get("bands"):
        h.append('<div class="band">' + "".join(
            f'<div class="b {b.get("kind", "k")}">{b["html"]}</div>' for b in spec["bands"]) + "</div>")
    leg = spec.get("legend", {})
    items = []
    if any(r.get("gate") for r in spec["rows"]):
        items.append('<span class="sq" style="background:#e6efff;border:2px solid #2f6fd6"></span>' + leg.get("gate", "a person decides"))
    if "base" in used or any(isinstance(c, str) for r in spec["rows"] for c in r["cells"]):
        items.append('<span class="sq" style="background:#f3f3f1;border:1px solid #d6d6d1"></span>' + leg.get("base", "reference"))
    for kind in ("ok", "changed", "new", "missing"):
        if kind in used:
            items.append(f'<span class="sq" style="{KINDS[kind][1]}"></span>' + leg.get(kind, KINDS[kind][2]))
    for tag in ("ON", "NEW", "PARTLY", "MISSING", "COVERED"):
        if tag in tags_used and leg.get("tag_" + tag):
            items.append(f'<span class="{TAGS[tag]}">{tag}</span>' + leg["tag_" + tag])
    any_fresh = any(r.get("fresh") for r in spec["rows"]) or any(
        isinstance(c, dict) and c.get("fresh") for r in spec["rows"] for c in r["cells"])
    if any_fresh:
        items.append('<br><span class="sq fresh" style="margin-left:12px;margin-right:14px"></span>'
                     + spec.get("fresh_label", "added or changed in the last step"))
    h.append('<div class="legend">' + " &nbsp;&nbsp;\n".join(items) + "</div>")
    if spec.get("footnote"):
        h.append(f'<div class="sub" style="margin-top:10px">{spec["footnote"]}</div>')
    h.append("</body></html>\n")
    open(out_path, "w", encoding="utf-8").write("\n".join(h))


if __name__ == "__main__":
    main(*sys.argv[1:3])
