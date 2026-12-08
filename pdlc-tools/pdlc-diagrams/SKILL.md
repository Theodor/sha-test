---
name: pdlc-diagrams
description: Draw the two PDLC diagrams for an agent set (here, the compiler team in aij) against the whole PDLC methodology — a flow of the full cycle (every step from task to gate 3 and learning, who does it, the record it leaves, loops back; covered / partly / skipped by some routes / missing) as SVG/PNG, and a methodology map (one row per section, what it asks, what the set does) as HTML/PNG — with the last step's changes marked in green. Use after any change to the team's process (a step, gate, record, route or agent role), and whenever someone asks where the agent set stands against the PDLC methodology.
---

# PDLC diagrams: the full-cycle flow and the methodology map

Two diagrams describe where an agent set stands against the PDLC
methodology (version 1.1, chapters 3–13), the whole of it, not only one
task's path to a merge:

- **Flow** — the full cycle as steps, top to bottom: the task and its
  result, what is known, the route, research, agreeing the result, parts
  and joints, gate 1, build, review, test, the whole change, evidence,
  provenance, gate 2, report and merge, release where it is used, seeing
  it work, gate 3, learning. Each box says **who** does it and its chapter;
  the **record** it leaves is on the right; loops back for corrections and
  rework; what runs across the whole cycle (standing decisions, hard
  limits, data sent outside, waiting, stop rules, several streams,
  adoption) is in the notes under the legend.
- **Methodology map** — a table, one row per section of the methodology:
  what it asks, and what this agent set does, marked covered, partly,
  other form or missing.

The two must agree: a step the flow shows as missing is not "covered" in
the map, and the other way round. Every methodology step appears in the
flow, also when the set does not have it (a red dashed box): the gaps are
the point.

Both are generated from JSON specs by the scripts in this skill's
directory (Python 3 standard library; PNGs need headless Chrome or
Chromium). The latest specs are in `current/`; `examples/` holds the specs
of the two original diagrams of 1 December 2026 (the style reference:
regenerating them must look like the originals). Earlier diagrams also
compared one task's cycle with the three-gate-cycle kit's compiler line;
they are not made any more.

**Paths.** `scripts/`, `current/` and `examples/` are relative to this
skill's base directory: OpenCode and Claude Code print it when the skill
loads ("Base directory for this skill: …"); call it `$SKILL` below. Never
write into it (under aij it is part of the read-only harness): put new
specs and pictures in an output directory of your own, e.g.
`$PROJ_HOME/reports/pdlc-diagrams/` (call it `$OUT`).

## When to make them

- After a change to the process: a step, gate, record, route or agent role
  added, removed, reordered or changed. Regenerate both and mark what
  changed.
- When asked where the agent set stands against the methodology.
- If a change alters neither diagram (tooling, docs, refactoring), say the
  last ones still hold instead of making new ones.

## Steps

1. **Read the current state; never draw from memory.**
   - The methodology text (PDLC methodology 1.1,
     `pdlc-methodology-1.1-en.docx`, or the version the owner names; ask
     where it is if you do not have it). The map's "What it asks" column
     and the flow's steps are a short reading of it; check against the
     text before you change a mark, and add steps and rows when it adds
     sections.
   - In the aij repository: agent cards `components/agent_*/agent.md`;
     `components/skill_proj-workflow/SKILL.md`, its Records table and
     `references/`; `components/skill_proj-routes/SKILL.md` (routes,
     floors, stop rules); the records check
     `components/mcp_proj/projtools/records.py`; the profiles
     (`components/profile_*/profile.yaml`) and the ADRs (`docs/adr/`,
     ADR-011 for the workflow); `git log` since the commit named in the
     last diagrams' title.
   - Use the team's own names everywhere (`taskmaster`, `plan.md`,
     `worklog.md`, `postmortem.md`, `lessons_learned.md`, …).
2. **Start from the latest specs.** The newest pair in `$OUT` if there is
   one, else `$SKILL/current/`. Copy both JSON files into `$OUT` under
   today's date (`YYYY-MM-DD-aij-flow.json`, `…-aij-methodology.json`; add
   a letter for a second set on one day: `2026-12-08b-…`). Keep the old
   pair: it shows the previous state.
3. **Edit only what changed.**
   - Update the commit in the flow `title` and the map `subtitle` and
     `footnote`.
   - Remove every old `"fresh": true` (marks belong to one step only).
   - Change steps, records, notes, rows, cells for this step and set
     `"fresh": true` on each (see "Mark what changed"). A step the set
     gains moves from `missing` or `changed` to plain (flow) and to `ok`
     (map).
   - Set `"fresh_label"` at the top of each spec to one short line:
     `"changed in the last step: <what> (<commit>)"`. Long labels are cut
     off in the legend; keep it under ~80 characters.
   - The map's "What it asks" column does not change with the agent set;
     leave it unless the methodology changed.
4. **Generate and render** (in `$OUT`):
   ```sh
   python3 "$SKILL/scripts/flow_svg.py"     <date>-aij-flow.json        <date>-aij-flow.svg
   python3 "$SKILL/scripts/overlay_html.py" <date>-aij-methodology.json <date>-aij-methodology.html
   bash "$SKILL/scripts/render_png.sh" <date>-aij-flow.svg         <date>-aij-flow.png
   bash "$SKILL/scripts/render_png.sh" <date>-aij-methodology.html <date>-aij-methodology.png
   ```
   `render_png.sh` uses `$CHROME`, else `google-chrome`, `chromium` or
   `chromium-browser`. Without a browser, skip the PNGs: the SVG and HTML
   are the diagrams.
5. **Look at both PNGs before handing them over** (open the image). Check:
   no label on top of a box or line; nothing cut off at the right or the
   bottom (long notes and the legend line of the green mark are the usual
   victims); loops point from the later step back to the earlier one;
   text fits its box (a record `note` longer than ~45 characters spills
   over). Fix the spec and render again.
6. **Hand over** the SVG and HTML (sharp in a browser) and the PNGs, with
   two or three lines on what changed. Keep the specs with them so the
   next agent can continue. Diagrams of team-internal work stay inside the
   team unless the owner says otherwise.

## Mark what changed

Every new pair marks the last step's own additions and changes, and nothing
older: a green outline with a green "+" badge, and a legend line.

- Flow: `"fresh": true` on a step, on a step's `file`, or on a note written
  as `{"text": "…", "fresh": true}`.
- Map: `"fresh": true` on a row (marks its step cell) and/or on a cell
  object.
- Top level of each: `"fresh_label": "changed in the last step: …"`.

## Flow spec (`scripts/flow_svg.py`)

```json
{
  "title": "…", "subtitle": "each box says who does the step · right: the record it leaves",
  "steps": [
    {"id": "gate1", "title": "Gate 1: your approval", "sub": "before any code",
     "kind": "person", "file": {"name": "worklog.md", "note": "USER-APPROVED — your words"}}
  ],
  "loops": [
    {"from": "gate1", "to": "brief", "label": "changes:\nfix the\nplan", "color": "blue"},
    {"from": "test", "to": "build", "label": "problem:\nback to\ndeveloper"},
    {"from": "test", "to": "build", "side": "inner", "dashed": true, "label": "next subtask"}
  ],
  "returns": {"from": ["gate1", "gate2"], "to": ["brief"], "label": "3rd rejection at a gate: back to the plan"},
  "legend": {"added": "override text for a kind"},
  "notes": ["a free line under the legend", {"text": "a marked line", "fresh": true}],
  "fresh_label": "changed in the last step: …"
}
```

- Step `kind`: `person` (blue: a person decides), `plain` (default),
  `added` (orange: a step this set adds to the standard cycle), `changed`
  (light orange: exists, done differently), `skipped` (grey dashed: some
  routes skip it — say which in `sub`), `missing` (red dashed: the
  methodology has it, this set not yet). The legend shows only kinds used.
- `file.kind: "missing"` draws a red dashed record box.
- In the full-cycle flow, `changed` means "there, but partly or in another
  form" (set that text in `legend.changed`, and say in `sub` what is
  missing); plain boxes are covered. A missing step gets `kind: "missing"`
  and its record `file.kind: "missing"` with what the record would hold.
- Loops: `side` `left` (default; each further left loop nests further out)
  or `inner` (between the columns); `color` `blue` (a person's correction),
  `grey` (rework), `orange` (a stop rule); `dashed` for "repeat for the
  next part". `\n` breaks a label; left labels ≤ ~12 characters a line.
- `returns`: one dashed bus on the far right from the `from` steps' records
  back to the `to` steps' records.
- Nested left loops collide (the script warns): put the inner one on
  `side: "inner"` with a one-line label and move the rest to `notes`.
- Keep `title` and `sub` short (the box is 470 px, ~45 characters of `sub`).
  Notes are plain text: no Markdown backticks.

## Map spec (`scripts/overlay_html.py`)

```json
{
  "title": "…", "subtitle": "… (HTML allowed: <code>)",
  "columns": ["Cycle step", "Reference", "This agent set"],
  "widths": ["240px", "330px", "1fr"],
  "rows": [
    {"step": "Gate 1 · what we do", "sub": "gate-1.md / worklog.md", "gate": true,
     "cells": ["reference text (a string = grey reference cell)",
               {"kind": "ok", "html": "…"}]}
  ],
  "bands": [{"kind": "k", "html": "<b>Kept:</b> …"}, {"kind": "c", "html": "<b>Different by decision:</b> …"}],
  "legend": {"base": "reference", "ok": "covered, in its own form", "changed": "other form, or only partly",
             "missing": "not there yet", "tag_PARTLY": "part of it is missing"},
  "footnote": "whose reading this is, and what was not measured",
  "fresh_label": "changed in the last step: …"
}
```

- A cell is a string (grey reference cell), `"same"`, or an object with
  `kind`: `base` (grey; `"none": true` greys the text), `same`, `ok`
  (green: covered in its own form), `changed` (orange: other executor or
  form, or partly), `new` (strong orange: a step added), `missing` (red
  dashed: not there yet).
- `tag`: `ON` (a switch turned on), `NEW`, `PARTLY`, `MISSING`, `COVERED`;
  a tag appears in the legend only if `legend` has `tag_<TAG>`.
- `gate: true` draws the step cell as a gate (blue).
- Bands: `k` grey, `c` orange, `missing` red dashed; two per row.
- For the methodology map: columns `Methodology section`, `What it asks`,
  the agent set; `sub` gives the chapter (`ch. 7`); `gate: true` on the
  rows of the three decisions; the cells are `ok`, `changed` (with `tag:
  "PARTLY"` when part is missing) or `missing` (`tag: "MISSING"`). Its
  bands say what is covered well and what is missing or thin. (The script
  is called overlay because it first drew the kit overlay.)

## Style rules

- One idea per colour: blue = a person decides; orange = this set differs
  or adds; grey = reference or record; red dashed = missing; green = the
  last step's change.
- Every step box says **who** does it; every record box names the **file**.
- Plain words, the team's names, no internal jargon in labels; the legend
  explains the colours. English, one language per file.
- Say in the overlay's footnote whose reading it is and that it is not a
  measurement (e.g. "reading of the cards and skills at <commit>; not
  measured on the team's model").

## Installing the skill

The skill is this directory (`SKILL.md` with its front matter, `scripts/`,
`examples/`, `current/`). Keep the directory name `pdlc-diagrams`: it must
match the `name` in the front matter.

- **OpenCode**: put or link the directory at
  `.opencode/skills/pdlc-diagrams/` in a project (checked with 2.4.3: the
  agent sees it in the `skill` tool's list, loads it by id `pdlc-diagrams`,
  and is told its base directory). A global skills directory should work
  too; it was not tried.
- **Claude Code**: `~/.claude/skills/pdlc-diagrams/` (or `.claude/skills/`
  in a project).
- **aij**: the directory sits in aij's repository (`pdlc-tools/`) but is
  not a component, so aij's agents do not get it. Use it from a separate
  session outside the team's profile, or add it to a profile as a
  `skill_` component if the team decides so. The agent needs to run
  `python3` and `bash` on the scripts (and Chrome for PNGs); with aij's
  permissions that may ask first.
