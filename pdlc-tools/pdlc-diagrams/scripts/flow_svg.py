#!/usr/bin/env python3
"""Flow diagram ("one task through the gates") as SVG, from a JSON spec.

Style follows the compiler-line diagrams of 1 Dec 2026 (releases/2026-12-01):
a centre column of steps, the record each step leaves on the right, return
loops on the left, between the columns, and a dashed "back to an earlier step"
bus on the far right. See ../SKILL.md for the spec format.

usage: flow_svg.py spec.json out.svg
"""
import json
import sys
from html import escape

W = 1320
STEP_X, STEP_W, STEP_H, PITCH = 300, 470, 62, 86
FILE_X, FILE_W, FILE_H = 840, 300, 54
TOP = 120
BUS_X = 1180

STEP_STYLE = {  # fill, stroke, stroke-width, dash
    "person": ("#e6efff", "#2f6fd6", 3, None),
    "plain": ("#fff", "#c9c9c4", 2, None),
    "added": ("#fff1dc", "#d9822b", 2.5, None),
    "extra": ("#f3edfc", "#7b4fc9", 2.5, None),
    "changed": ("#fff8ea", "#e3a33b", 2, None),
    "missing": ("#fff", "#dc3c3d", 2, "7 5"),
    "skipped": ("#f6f6f4", "#c9c9c4", 2, "7 5"),
}
LEGEND_TEXT = {
    "person": "a person decides (by an answer or a standing decision); everything else is done by agents",
    "added": "a step this line adds to the standard cycle",
    "extra": "an extra step this set adds; not a methodology step",
    "changed": "the step exists, done differently",
    "missing": "a step the methodology has and this set does not (yet)",
    "skipped": "a step some routes skip",
}
FILE_STYLE = {
    None: ("#eeeeec", "#c9c9c4", None, "#555"),
    "missing": ("#fff", "#dc3c3d", "6 4", "#a11f20"),
}
FRESH = "#1f9d3a"


def fresh_mark(x, y, w, h, rx):
    """Green outline and a "+" badge on the top-left corner: added or changed in the last step."""
    return (f'<rect x="{x - 4}" y="{y - 4}" width="{w + 8}" height="{h + 8}" rx="{rx + 3}" fill="none" stroke="{FRESH}" stroke-width="3"/>'
            f'<circle cx="{x + 1}" cy="{y + 1}" r="11" fill="{FRESH}" stroke="#fff" stroke-width="2"/>'
            f'<text x="{x + 1}" y="{y + 6.5}" font-size="17" font-weight="bold" fill="#fff" text-anchor="middle">+</text>')


LOOP_COLOR = {"blue": ("#2f6fd6", 2.5, "ab"), "grey": ("#b8b8b2", 2, "ar"),
              "orange": ("#d9822b", 2.5, "ao")}


def t(x, y, s, size=15, **kw):
    attrs = "".join(f' {k.replace("_", "-")}="{v}"' for k, v in kw.items())
    return f'<text x="{x}" y="{y}" font-size="{size}"{attrs}>{escape(s)}</text>'


def main(spec_path, out_path):
    spec = json.load(open(spec_path, encoding="utf-8"))
    steps = spec["steps"]
    pos = {s["id"]: i for i, s in enumerate(steps)}
    cy = lambda sid: TOP + pos[sid] * PITCH + STEP_H / 2  # noqa: E731
    out = []
    add = out.append

    prev_bottom = None
    for s in steps:
        i = pos[s["id"]]
        y = TOP + i * PITCH
        if s.get("kind") == "gap":  # an empty row, to line up with another flow
            continue
        fill, stroke, sw, dash = STEP_STYLE[s.get("kind", "plain")]
        d = f' stroke-dasharray="{dash}"' if dash else ""
        add(f'<rect x="{STEP_X}" y="{y}" width="{STEP_W}" height="{STEP_H}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')
        mid = STEP_X + STEP_W / 2
        tc = "#a11f20" if s.get("kind") == "missing" else "#1d1d1f"
        add(t(mid, y + 27, s["title"], 19, font_weight="bold", text_anchor="middle", fill=tc))
        if s.get("sub"):
            add(t(mid, y + 50, s["sub"], 15, fill="#444", text_anchor="middle"))
        if s.get("fresh"):
            add(fresh_mark(STEP_X, y, STEP_W, STEP_H, 10))
        f = s.get("file")
        if f:
            ff, fs, fd, nc = FILE_STYLE[f.get("kind")]
            fy = y + (STEP_H - FILE_H) / 2
            d = f' stroke-dasharray="{fd}"' if fd else ""
            add(f'<line x1="{STEP_X + STEP_W}" y1="{y + STEP_H / 2}" x2="{FILE_X}" y2="{y + STEP_H / 2}" stroke="#e2e2dd" stroke-width="2"/>')
            add(f'<rect x="{FILE_X}" y="{fy}" width="{FILE_W}" height="{FILE_H}" rx="8" fill="{ff}" stroke="{fs}"{d}/>')
            add(t(FILE_X + FILE_W / 2, fy + 23, f["name"], 16, text_anchor="middle"))
            if f.get("note"):
                add(t(FILE_X + FILE_W / 2, fy + 43, f["note"], 13.5, fill=nc, text_anchor="middle"))
            if f.get("fresh"):
                add(fresh_mark(FILE_X, fy, FILE_W, FILE_H, 8))
        if prev_bottom is not None:
            add(f'<line x1="{mid}" y1="{prev_bottom}" x2="{mid}" y2="{y - 2}" stroke="#b8b8b2" stroke-width="2" marker-end="url(#ar)"/>')
        prev_bottom = y + STEP_H

    # loops: side "left" (nested outward) or "inner" (between the step and file columns)
    left_n = 0
    spans = [sorted((pos[lp["from"]], pos[lp["to"]])) for lp in spec.get("loops", []) if lp.get("side", "left") == "left"]
    for i, a in enumerate(spans):
        for b in spans[i + 1:]:
            if a[0] < b[1] and b[0] < a[1]:
                print(f"warning: left loops over steps {a} and {b} overlap; their labels will collide."
                      " Put one on side \"inner\" with a one-line label.", file=sys.stderr)
    for lp in spec.get("loops", []):
        color, sw, mk = LOOP_COLOR[lp.get("color", "grey")]
        dash = ' stroke-dasharray="5 4"' if lp.get("dashed") else ""
        y1, y2 = cy(lp["from"]), cy(lp["to"])
        lines = lp.get("label", "").split("\n") if lp.get("label") else []
        if lp.get("side", "left") == "left":
            x = 250 - 40 * left_n
            left_n += 1
            add(f'<path d="M{STEP_X},{y1} H{x} V{y2} H{STEP_X - 3}" fill="none" stroke="{color}" stroke-width="{sw}"{dash} marker-end="url(#{mk})"/>')
            ym = (y1 + y2) / 2 - 10 * (len(lines) - 1)
            for k, ln in enumerate(lines):
                add(t(x - 8, ym + 20 * k, ln, 15, text_anchor="end"))
        else:
            x = 800 + 12 * lp.get("offset", 0)
            y1, y2 = y1 + (14 if y1 > y2 else -14), y2 + (-14 if y1 > y2 else 14)
            add(f'<path d="M{STEP_X + STEP_W},{y1} H{x} V{y2} H{STEP_X + STEP_W + 3}" fill="none" stroke="{color}" stroke-width="{sw}"{dash} marker-end="url(#{mk})"/>')
            ym = min(y1, y2) + 61  # in the gap below the upper step, clear of the record boxes
            for k, ln in enumerate(lines):
                add(t(x + 6, ym + 18 * k, ln, 14, fill="#555"))

    # returns bus: from the records of the "from" steps back to the records of the "to" steps
    rb = spec.get("returns")
    if rb:
        ys_from = [cy(s) for s in rb["from"]]
        ys_to = [cy(s) for s in rb["to"]]
        dash = 'stroke="#c9c9c4" stroke-width="2" stroke-dasharray="6 5"'
        for y in ys_from:
            add(f'<line x1="{FILE_X + FILE_W}" y1="{y}" x2="{BUS_X}" y2="{y}" {dash}/>')
        allys = ys_from + ys_to
        add(f'<line x1="{BUS_X}" y1="{min(allys)}" x2="{BUS_X}" y2="{max(allys)}" {dash}/>')
        for y in ys_to:
            add(f'<line x1="{BUS_X}" y1="{y}" x2="{FILE_X + FILE_W + 3}" y2="{y}" {dash} marker-end="url(#ar)"/>')
        if rb.get("label"):
            add(t(BUS_X + 6, min(allys) - 39, rb["label"], 14, text_anchor="end"))

    # legend: the kinds used, in a fixed order, then free lines
    y = TOP + len(steps) * PITCH + 28
    used = {s.get("kind", "plain") for s in steps}
    custom = spec.get("legend", {})
    for kind in ("person", "extra", "added", "changed", "skipped", "missing"):
        if kind in used:
            fill, stroke, sw, dash = STEP_STYLE[kind]
            d = f' stroke-dasharray="{dash}"' if dash else ""
            add(f'<rect x="40" y="{y}" width="50" height="26" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>'
                + t(105, y + 19, custom.get(kind, LEGEND_TEXT[kind]), 15))
            y += 40
    has_fresh = any(s.get("fresh") or (s.get("file") or {}).get("fresh") for s in steps) or any(
        isinstance(n, dict) and n.get("fresh") for n in spec.get("notes", []))
    if has_fresh:
        add('<rect x="44" y="{0}" width="42" height="20" rx="5" fill="#fff" stroke="#c9c9c4"/>'.format(y + 3)
            + fresh_mark(44, y + 3, 42, 20, 5)
            + t(105, y + 19, spec.get("fresh_label", "added or changed in the last step"), 15))
        y += 40
    for note in spec.get("notes", []):
        text = note["text"] if isinstance(note, dict) else note
        if isinstance(note, dict) and note.get("fresh"):
            add(f'<circle cx="51" cy="{y + 14}" r="10" fill="{FRESH}"/>'
                f'<text x="51" y="{y + 19.5}" font-size="16" font-weight="bold" fill="#fff" text-anchor="middle">+</text>'
                + t(68, y + 19, text, 15, fill="#333"))
        else:
            add(t(40, y + 19, text, 15, fill="#333"))
        y += 26
    H = int(y + 30)

    head = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="DejaVu Sans, Arial, sans-serif">',
        '<defs>' + "".join(
            f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
            for mid, c in (("ar", "#b8b8b2"), ("ab", "#2f6fd6"), ("ao", "#d9822b"))) + '</defs>',
        f'<rect width="{W}" height="{H}" fill="#fff"/>',
        t(40, 48, spec["title"], 25, font_weight="bold"),
    ]
    if spec.get("subtitle"):
        head.append(t(40, 80, spec["subtitle"], 16, fill="#555"))
    open(out_path, "w", encoding="utf-8").write("\n".join(head + out + ["</svg>", ""]))


if __name__ == "__main__":
    main(*sys.argv[1:3])
