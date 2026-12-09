"""Build the PDLC diagrams of one agent set from one source file.

usage: python3 cycle_build.py <date>-<tag>-cycle.json [--png] [--svg-map]

Writes, next to the source:
  <date>-pdlc-generic-flow.json/.svg   the methodology's cycle, generic roles and records
  <date>-<tag>-flow.json/.svg           the set's flow: the same numbered steps, same names,
                                        extra steps marked "+", gaps on the generic side
  <date>-<tag>-methodology.json/.html   the map: one row per aspect, by step, then across
  <date>-<tag>-review.html              the two flows side by side, the map below
With --png, also writes PNGs (Chrome or Chromium). With --svg-map, also
writes a vector map (Chrome or Chromium and Poppler).

It refuses a source in which the set's flow, the generic flow and the map do not match:
every step in both flows and in the map, in order; the map's "across" rows are the notes.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MARK = {
    "ok": lambda h: {"kind": "ok", "html": h},
    "partly": lambda h: {"kind": "changed", "tag": "PARTLY", "html": h},
    "other": lambda h: {"kind": "changed", "html": h},
    "missing": lambda h: {"kind": "missing", "tag": "MISSING", "html": h},
}


def fail(msg):
    sys.exit(f"cycle_build: {msg}")


def fmt(text, src):
    s = src["set"]
    return text.format(name=s["name"], where=s["where"], where_plain=s.get("where_plain", ""), commit=s["commit"])


def check(src):
    ids = [s["id"] for s in src["steps"]]
    if [s["n"] for s in src["steps"]] != list(range(1, len(ids) + 1)):
        fail("steps must be numbered 1, 2, 3 … in order")
    for side in ("generic", "set_flow"):
        missing = set(ids) - set(src[side]["steps"])
        if missing:
            fail(f"{side} has no entry for step(s) {sorted(missing)}: every methodology step appears, also when missing")
    extra = {x["id"] for x in src["set_flow"].get("extra", [])}
    unknown = set(src["set_flow"]["steps"]) - set(ids) - extra
    if unknown:
        fail(f"set_flow has entries that are neither steps nor extras: {sorted(unknown)}")
    for x in src["set_flow"].get("extra", []):
        if x["after"] not in ids:
            fail(f"extra step {x['id']} comes after unknown step {x['after']}")
        if x["id"] not in src["set_flow"]["steps"]:
            fail(f"extra step {x['id']} has no entry in set_flow.steps")
    labels = [n["label"] for n in src["notes"]]
    keys = [r["key"] for r in src["map"]["rows"]]
    order = {i: k for k, i in enumerate(ids)}
    step_rows = [k for k in keys if k in order]
    across = [k for k in keys if k not in order]
    if [order[k] for k in step_rows] != sorted(order[k] for k in step_rows):
        fail("map rows must follow the step order")
    if set(step_rows) != set(ids):
        fail(f"map has no row for step(s) {sorted(set(ids) - set(step_rows))}")
    if keys[: len(step_rows)] != step_rows:
        fail("map rows: the steps first, then the across rows")
    if set(across) != set(labels) or sorted(dict.fromkeys(across), key=labels.index) != list(dict.fromkeys(across)):
        fail(f"map across rows must be the notes, in their order: {labels}")
    for r in src["map"]["rows"]:
        if r["mark"] not in MARK:
            fail(f"map row {r['key']}: mark must be one of {sorted(MARK)}")


def row_order(src):
    out = []
    for s in src["steps"]:
        out.append(s["id"])
        out += [x["id"] for x in src["set_flow"].get("extra", []) if x["after"] == s["id"]]
    return out


def step_box(sid, title, e):
    box = {"id": sid, "title": title, "sub": e.get("sub", ""), "file": {"name": e["record"], "note": e.get("note", "")}}
    if e.get("kind"):
        box["kind"] = e["kind"]
    if e.get("record_kind"):
        box["file"]["kind"] = e["record_kind"]
    if e.get("fresh"):
        box["fresh"] = True
    if e.get("record_fresh"):
        box["file"]["fresh"] = True
    return box


def generic_flow(src):
    g = src["generic"]
    titles = {s["id"]: f"{s['n']} · {s['title']}" for s in src["steps"]}
    steps = []
    for sid in row_order(src):
        if sid in titles:
            steps.append(step_box(sid, titles[sid], g["steps"][sid]))
        else:
            steps.append({"id": sid, "title": "", "kind": "gap"})
    return {
        "title": g["title"], "subtitle": g["subtitle"], "steps": steps,
        "loops": g.get("loops", []), "returns": g.get("returns"), "legend": g.get("legend", {}),
        "notes": [fmt("empty rows: where the {name} adds a step (to line up with its flow)", src)]
        + [f"{n['label']}: {n['generic']}" for n in src["notes"]],
    }


def set_flow(src):
    f = src["set_flow"]
    titles = {s["id"]: f"{s['n']} · {s['title']}" for s in src["steps"]}
    titles.update({x["id"]: f"+ {x['title']}" for x in f.get("extra", [])})
    notes = ["plain numbered boxes: covered in the team's own form"]
    for n in src["notes"]:
        line = f"{n['label']}: {n['set']}"
        notes.append({"text": line, "fresh": True} if n.get("fresh") else line)
    spec = {
        "title": fmt(f["title"], src), "subtitle": fmt(f["subtitle"], src),
        "steps": [step_box(sid, titles[sid], f["steps"][sid]) for sid in row_order(src)],
        "loops": f.get("loops", []), "returns": f.get("returns"), "legend": f.get("legend", {}), "notes": notes,
    }
    if src.get("fresh_label"):
        spec["fresh_label"] = src["fresh_label"]
    return spec


def methodology_map(src):
    m = src["map"]
    titles = {s["id"]: f"{s['n']} · {s['title']}" for s in src["steps"]}
    decisions = set(src.get("decisions", []))
    rows = []
    for r in m["rows"]:
        k = r["key"]
        row = {"step": titles.get(k, f"across · {k}"), "sub": r["aspect"], "cells": [r["asks"], MARK[r["mark"]](r["html"])]}
        if k in decisions:
            row["gate"] = True
        if r.get("fresh"):
            row["fresh"] = True
        rows.append(row)
    date, tag = src["date"], src["set"]["file_tag"]
    spec = {
        "title": fmt(m["title"], src),
        "subtitle": fmt(m.get("subtitle", f"Rows: the {len(src['steps'])} steps of the flow <code>{date}-{tag}-flow</code>, "
                               "same numbers and names, one row per aspect the methodology asks for; then what runs across "
                               "the cycle, under the flow's note labels. Compared: {name}, {where} at <code>{commit}</code>."), src),
        "columns": ["Step", "What the methodology asks", fmt(m["set_column"], src)],
        "widths": ["250px", "350px", "1fr"], "rows": rows, "bands": m.get("bands", []),
        "legend": {"base": "methodology", "ok": "covered, in the team's own form", "changed": "other form, or only partly",
                   "missing": "not there yet", "tag_PARTLY": "part of it is missing"},
        "footnote": fmt(m["footnote"], src),
    }
    if src.get("fresh_label"):
        spec["fresh_label"] = src["fresh_label"]
    return spec


REVIEW = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PDLC: the methodology's cycle next to the {name}</title>
<style>
 body{{font-family:system-ui,sans-serif;margin:16px;background:#fafaf8;color:#1d1d1f}}
 h1{{font-size:20px;margin:0 0 4px}} p{{margin:0 0 14px;color:#555;font-size:14px}}
 .row{{display:grid;grid-template-columns:1fr 1fr;gap:16px;align-items:start}}
 figure{{margin:0;background:#fff;border:1px solid #ddd;border-radius:8px;padding:8px}}
 figcaption{{font-weight:600;font-size:15px;margin:2px 4px 8px}}
 img{{width:100%;height:auto;display:block}}
</style></head><body>
<h1>PDLC: the methodology's cycle next to the {name}</h1>
<p>Both flows have the same numbered steps with the same names, row for row. Right: violet "+" boxes are extra steps
of this set (an empty row on the left); orange = partly or another form; red dashed = missing. Each opens full size on
click. Below: the map, by the same step numbers and names.</p>
<div class="row">
 <figure><figcaption>Generic: the methodology</figcaption><a href="{generic}.svg"><img src="{generic}.svg" alt="generic flow"></a></figure>
 <figure><figcaption>{name}</figcaption><a href="{flow}.svg"><img src="{flow}.svg" alt="the set's flow"></a></figure>
</div>
<figure style="margin-top:16px"><figcaption>The map, step by step</figcaption>
<iframe src="{map}.html" style="width:100%;height:5600px;border:0"></iframe></figure>
</body></html>
"""


def main():
    if len(sys.argv) < 2:
        fail(__doc__)
    path = Path(sys.argv[1]).resolve()
    src = json.loads(path.read_text(encoding="utf-8"))
    check(src)
    out, date, tag = path.parent, src["date"], src["set"]["file_tag"]
    names = {"generic": f"{date}-pdlc-generic-flow", "flow": f"{date}-{tag}-flow", "map": f"{date}-{tag}-methodology"}
    specs = {"generic": generic_flow(src), "flow": set_flow(src), "map": methodology_map(src)}
    for k, spec in specs.items():
        (out / f"{names[k]}.json").write_text(json.dumps(spec, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for k in ("generic", "flow"):
        subprocess.run([sys.executable, str(HERE / "flow_svg.py"), str(out / f"{names[k]}.json"), str(out / f"{names[k]}.svg")], check=True)
    subprocess.run([sys.executable, str(HERE / "overlay_html.py"), str(out / f"{names['map']}.json"), str(out / f"{names['map']}.html")], check=True)
    review = out / f"{date}-{tag}-review.html"
    review.write_text(REVIEW.format(name=src["set"]["name"], **names), encoding="utf-8")
    made = [f"{names['generic']}.svg", f"{names['flow']}.svg", f"{names['map']}.html", review.name]
    if "--png" in sys.argv[2:]:
        for src_file in made[:3]:
            png = src_file.rsplit(".", 1)[0] + ".png"
            subprocess.run(["bash", str(HERE / "render_png.sh"), str(out / src_file), str(out / png)], check=True,
                           stdout=subprocess.DEVNULL)
            made.append(png)
    if "--svg-map" in sys.argv[2:]:
        svg = f"{names['map']}.svg"
        subprocess.run(["bash", str(HERE / "render_map_svg.sh"), str(out / f"{names['map']}.html"),
                        str(out / svg), str(specs["map"].get("width", 1240) + 70)], check=True)
        made.append(svg)
    print("\n".join(str(out / m) for m in made))


if __name__ == "__main__":
    main()
