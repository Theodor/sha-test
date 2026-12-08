# pdlc-tools

Tools for working on the agent set's process against the PDLC methodology.
Not part of aij: nothing here is a component, nothing is rendered into the
agents' configuration, and aij's checks and tests do not cover it.

- [`pdlc-diagrams/`](pdlc-diagrams/SKILL.md) — two diagrams of the
  compiler team's process against the whole PDLC methodology: the flow of
  the full cycle and a map, section by section:
  instructions (usable as an agent skill), scripts, the original style
  examples, and the latest specs in `current/`.

To use `pdlc-diagrams` as a skill, copy or link the folder into the agent's
skills directory (e.g. `~/.claude/skills/` for Claude Code, or an OpenCode
skills directory). Its `SKILL.md` has the usual front matter.
