---
name: pdlc-diagrams
description: Draw the PDLC diagrams of an agent set (here, the JDK team in aij) against the whole PDLC methodology, from one source file — the methodology's cycle as a generic flow, the set's flow with the same numbered steps and names (extra steps marked +, missing ones red dashed), and a map with one row per aspect by the same steps; SVG/HTML/PNG and a side-by-side review page, the last step's changes marked in green. Use after any change to the team's process (a step, gate, record, route or agent role), and whenever someone asks where the agent set stands against the PDLC methodology.
---

# PDLC diagrams: the methodology's cycle, the set's flow, the map

Three diagrams, built from **one source file**, describe where an agent set
stands against the PDLC methodology (version 1.1, chapters 3–13), the whole
of it:

- **Generic flow** — the methodology's cycle as numbered steps (16 in 1.1),
  from the request to decision 3 and learning, with generic roles (lead,
  author, checker, integrator, releaser, …) and generic records.
- **The set's flow** — the same numbered steps with **exactly the same
  names**, in the same order, each box naming who does it in this set and
  the record it leaves. Extra steps of the set are violet with a "+" (an
  empty row on the generic side keeps the rows aligned); steps the set
  does only partly or in another form are orange; missing steps are red
  dashed. No methodology step is ever left out.
- **Map** — a table, one row per aspect the methodology asks for, by the
  same step numbers and names; then the rows that run across the cycle,
  under the same labels as the flows' notes.

A review page puts the two flows side by side with the map below.

`scripts/cycle_build.py` writes all of them from the source
(`<date>-<tag>-cycle.json`) and **refuses** a source in which they would not
match: a step missing from a flow or from the map, rows out of step order,
map "across" rows that are not the notes. Edit the source, never the
generated specs.

The latest set is in `current/`: the source, the specs, SVG/HTML and PNG,
and the review page (`…-review.html`; open it in a browser). `examples/`
holds the specs of the two original diagrams of 1 December 2026 (the style
reference).

**Paths.** `scripts/`, `current/` and `examples/` are relative to this
skill's base directory: OpenCode and Claude Code print it when the skill
loads ("Base directory for this skill: …"); call it `$SKILL` below. Never
write into it (under aij it is part of the read-only harness): put new
files in an output directory of your own, e.g.
`$PROJ_HOME/reports/pdlc-diagrams/` (call it `$OUT`).

## When to make them

- After a change to the process: a step, gate, record, route or agent role
  added, removed, reordered or changed. Rebuild and mark what changed.
- When asked where the agent set stands against the methodology.
- If a change alters none of the diagrams (tooling, docs, refactoring),
  say the last ones still hold instead of making new ones.

## Steps

1. **Read the current state; never draw from memory.**
   - The methodology text (PDLC methodology 1.1,
     `pdlc-methodology-1.1-en.docx`, or the version the owner names; ask
     where it is if you do not have it). The steps, the generic entries,
     the notes and the map's "asks" column are a short reading of it;
     check against the text before you change one.
   - In the aij repository: agent cards `components/agent_*/agent.md`;
     `components/skill_proj-workflow/SKILL.md`, its Records table and
     `references/`; `components/skill_proj-routes/SKILL.md` (routes,
     floors, stop rules); the records check
     `components/mcp_proj/projtools/records.py`; the profiles
     (`components/profile_*/profile.yaml`) and the ADRs (`docs/adr/`,
     ADR-011 for the workflow); `git log` since the commit in the source's
     `set.commit`.
   - Use the team's own names in the set's entries (`taskmaster`,
     `plan.md`, `worklog.md`, …); the step titles stay the methodology's.
2. **Start from the latest source.** The newest `…-cycle.json` in `$OUT`
   if there is one, else `$SKILL/current/`. Copy it into `$OUT` under
   today's date (`YYYY-MM-DD-aij-cycle.json`; a letter for a second set on
   one day: `2026-12-08b-…`) and set `"date"` inside to the same. Keep the
   old files: they show the previous state.
3. **Edit only what changed**, in the source:
   - `set.commit`: the commit you read.
   - Remove every old `"fresh": true` (marks belong to one step only).
   - The set's entries (`set_flow.steps`, `set_flow.extra`, the notes'
     `set` texts, the map rows' `mark` and `html`) for what changed, each
     with `"fresh": true` (see "Mark what changed"). A step the set gains
     moves from `missing` or `changed` to plain in `set_flow.steps` and to
     `ok` in its map rows; keep the two in agreement.
   - `"fresh_label"` at the top: one short line,
     `"changed in the last step: <what> (<commit>)"`, under ~80 characters.
   - The methodology side (`steps`, `generic`, the notes' `generic` texts,
     the map's `asks`) changes only when the methodology does. A new
     methodology step needs an entry in `generic.steps`, `set_flow.steps`
     and at least one map row.
4. **Build** (in `$OUT`):
   ```sh
   python3 "$SKILL/scripts/cycle_build.py" <date>-aij-cycle.json --png
   ```
   Add `--svg-map` for a standalone vector map. This export needs Chrome
   or Chromium and Poppler (`pdftocairo` and `pdfinfo`). The HTML map
   remains the searchable version.

   It prints the files it wrote. If it refuses, fix the source as it says.
   `--png` needs Chrome or Chromium (`$CHROME`, `google-chrome`,
   `chromium`, `chromium-browser`); without one, leave it off: the SVG and
   HTML are the diagrams.
5. **Look at the PNGs and the review page before handing them over.**
   Check: no label on top of a box or line; nothing cut off at the right
   or the bottom (long notes and the legend are the usual victims); loops
   point from the later step back to the earlier one; text fits its box
   (a record `note` longer than ~45 characters, a `sub` longer than ~50
   spill over); the two flows line up row by row. Fix the source and build
   again.
6. **Hand over** the review page, the SVG/HTML and the PNGs, with two or
   three lines on what changed; keep the source with them so the next agent
   can continue. Diagrams of team-internal work stay inside the team unless
   the owner says otherwise.

## The source file (`…-cycle.json`)

```json
{
 "date": "2026-12-08c",
 "set": {"name": "JDK team in aij", "file_tag": "aij", "where": "branch <code>pdlc</code>",
         "where_plain": "pdlc", "commit": "1464d1d"},
 "decisions": ["d1", "d2", "d3"],
 "steps": [{"id": "req", "n": 1, "title": "Request: an observable result"}, …],
 "generic": {"title": "…", "subtitle": "…",
   "steps": {"req": {"kind": "person", "sub": "the owner or user · ch. 1, 4",
                     "record": "task record", "note": "the result, in the owner's words"}, …},
   "loops": […], "returns": {…}, "legend": {…}},
 "set_flow": {"title": "{name} ({where_plain}, {commit}): the same cycle, step by step", "subtitle": "…",
   "extra": [{"id": "x_dreview", "title": "Design review", "after": "joint"}, …],
   "steps": {"req": {"kind": "person", "sub": "you, or a Jira ticket", "record": "plan.md", "note": "…"},
             "release": {"kind": "missing", "sub": "not there: …", "record": "release record",
                         "note": "…", "record_kind": "missing"}, …},
   "loops": […], "returns": {…}, "legend": {…}},
 "notes": [{"label": "roles", "generic": "not people: …", "set": "other form: …"}, …],
 "map": {"title": "Where the {name} stands against methodology 1.1, step by step",
   "set_column": "{name} ({where_plain})",
   "rows": [{"key": "research", "aspect": "measuring an effect · ch. 6", "asks": "…",
             "mark": "ok", "html": "<code>perf-analyst</code>: …"},
            {"key": "hard limits", "aspect": "ch. 9", "asks": "…", "mark": "partly", "html": "…"}, …],
   "bands": […], "footnote": "My reading … at {commit}; not measured on the team's model."},
 "fresh_label": "changed in the last step: … (<commit>)"
}
```

- `steps`: the methodology's steps, numbered from 1 in order; their titles
  are used verbatim on both flows and in the map.
- Kinds in `generic.steps`: `person` (a decision or the requester),
  `skipped` (only on some paths or for some work), none (every work).
- Kinds in `set_flow.steps`: `person`, none (covered), `changed` (partly
  or in another form: say what is missing in `sub`), `missing` (with
  `record_kind: "missing"`), `extra` (only for `extra` entries).
- `{name}`, `{where}`, `{where_plain}`, `{commit}` in titles, subtitles and
  the footnote are filled from `set`.
- Loops and returns use step ids, as in the flow spec below; give the set's
  flow the loops that exist in the set (extra steps may be loop ends).
- `notes`: what runs across the cycle; same labels, same order, on both
  flows and as the map's last rows (`key` = the label).
- Map `mark`: `ok` (green), `partly` (orange with PARTLY), `other` (orange:
  another form), `missing` (red dashed with MISSING). Rows by step order,
  one per aspect, every step at least once; then the across rows.
- `fresh: true` on a `set_flow.steps` entry (`record_fresh` for its
  record), a note (marks the set's note line) or a map row.

## Mark what changed

Every new set marks the last step's own additions and changes, and nothing
older: a green outline with a green "+" badge, and a legend line with
`fresh_label`. Only the set's side is marked; the generic flow changes only
with the methodology.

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

- These are the specs `cycle_build.py` writes; read them to change a
  script, not to edit by hand.
- Step `kind`: `person` (blue: a person decides), `plain` (default),
  `added` (orange: a step this set adds to the standard cycle), `changed`
  (light orange: exists, done differently), `skipped` (grey dashed: some
  routes skip it — say which in `sub`), `missing` (red dashed: the
  methodology has it, this set not yet), `extra` (violet: a step this set
  adds, not a methodology step), `gap` (an empty row, to line up with
  another flow). The legend shows only kinds used.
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

Also written by `cycle_build.py`; for reading, not for hand edits.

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

- One idea per colour: blue = a person decides; violet = an extra step of
  the set; orange = partly or in another form; grey = reference or record;
  red dashed = missing; green = the last step's change.
- Step names are the methodology's, never reworded for a set.
- Every step box says **who** does it; every record box names the **file**.
- Plain words, the team's names, no internal jargon in labels; the legend
  explains the colours. English, one language per file.
- Say in the map's footnote whose reading it is and that it is not a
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
