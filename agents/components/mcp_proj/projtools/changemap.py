"""Change map: the actual diff of a subtask, read from git, against the route's limits.

For each ``repo:base..head`` range it lists the changed files with their
lines, the lines outside tests against ``quick_max_lines``, the path floor
the files hit (``standard_paths`` / ``strict_paths``), whether the change
crosses repositories, and the rules of the registry PROJ_HOME/invariants.md
whose paths it touches. The records check reads its summary lines.
"""

import hashlib
import re
import subprocess
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path, PurePosixPath
from typing import cast

__all__: list[str] = []

_RANGE = re.compile(r"^([\w.\-]+)(?:@([^:]+))?:([^.\s]+)\.\.([^.\s]*)$")
_RULE = re.compile(r"^##\s+(INV-\d+)\s*[:.\-]?\s*(.*)$")
_FIELD = re.compile(r"^\s*[-*]\s+(\w+):\s*(.*)$")
_TEST = re.compile(r"(^|/)(tests?|testing|jtreg|unittests?)(/|$)|(^|/)test_[^/]*$|_test\.\w+$")


@dataclass(frozen=True)
class Range:
    """A commit range in one repository."""

    repo: str
    branch: str | None
    base: str
    head: str


@dataclass(frozen=True)
class File:
    repo: str
    path: str
    added: int
    deleted: int
    test: bool

    @property
    def lines(self) -> int:
        return self.added + self.deleted


@dataclass
class Rule:
    """One section of the registry: ``## INV-1: <rule>`` and its fields."""

    id: str
    text: str
    level: str = "important"
    paths: list[str] = field(default_factory=lambda: list[str]())
    check: str = ""
    owner: str = ""
    status: str = "active"


def parse_range(text: str) -> Range:
    """``jcomp:e564af4..HEAD`` or ``llvm@feature/x:abc..def``; an empty head means HEAD."""
    m = _RANGE.match(text.strip())
    if not m:
        raise ValueError(f"bad range {text!r}: write <repo>[@<branch>]:<base>..<head>")
    return Range(m.group(1), m.group(2), m.group(3), m.group(4) or "HEAD")


def rules(proj_home: Path) -> list[Rule]:
    reg = proj_home / "invariants.md"
    if not reg.is_file():
        return []
    found: list[Rule] = []
    for text in reg.read_text(encoding="utf-8", errors="replace").splitlines():
        if m := _RULE.match(text):
            found.append(Rule(m.group(1).upper(), m.group(2).strip()))
        elif found and (f := _FIELD.match(text)):
            key, value = f.group(1).lower(), f.group(2).strip()
            if key == "level":
                found[-1].level = value.lower().split()[0] if value else "important"
            elif key == "paths":
                found[-1].paths = [p.strip() for p in value.split(",") if p.strip()]
            elif key == "check":
                found[-1].check = value
            elif key == "owner":
                found[-1].owner = value
            elif key == "status":
                found[-1].status = value
    return [r for r in found if not r.status.lower().startswith(("replaced", "retired"))]


def validate_paths(source: str, paths: list[str], repos: set[str]) -> None:
    for pattern in paths:
        parts = pattern.rstrip("/").split("/")
        if parts[0] not in repos or any(part in ("", ".", "..") for part in parts):
            raise ValueError(
                f"{source}: {pattern!r} must start with a configured repository key"
                f" ({', '.join(sorted(repos))}) and use paths from its Git root"
            )


def matches(path: str, globs: list[str]) -> list[str]:
    p = PurePosixPath(path)
    return [g for g in globs if p.full_match(g) or p.full_match(g.rstrip("/") + "/**")]


def git(home: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(home), *args], capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        raise ValueError(f"git {' '.join(args)} in {home}: {done.stderr.strip()}")
    return done.stdout


def numstat(home: Path, base: str, head: str) -> tuple[list[tuple[int, int, str]], int]:
    """Read the file statistics and commit count between two resolved commits."""
    rows: list[tuple[int, int, str]] = []
    for line in git(home, "diff", "--numstat", "-M", f"{base}..{head}").splitlines():
        added, deleted, name = line.split("\t", 2)
        if " => " in name:
            name = re.sub(r"\{[^{}]* => ([^{}]*)\}", r"\1", name)
            name = name.split(" => ")[-1]
        rows.append(
            (int(added) if added != "-" else 0, int(deleted) if deleted != "-" else 0, name)
        )
    commits = len(git(home, "rev-list", f"{base}..{head}").split())
    return rows, commits


@dataclass
class Map:
    """The change map and its summary lines."""

    files: list[File]
    ranges: list[str]
    commits: dict[str, int]
    floor: str
    floor_why: list[str]
    outside_tests: int
    quick_max: int
    repos: list[str]
    touched: list[tuple[Rule, list[str]]]

    def render(self, title: str, today: date) -> str:
        spec = " ".join(sorted(self.ranges))
        revision = hashlib.sha256(spec.encode()).hexdigest()
        lines = [
            f"# Change map — {title}",
            "",
            f"Generated by proj_change_map on {today} from: {spec}",
            f"Revision: {revision}",
            "",
            f"Floor: {self.floor}" + (" — " + "; ".join(self.floor_why) if self.floor_why else ""),
            "Quick route: "
            + (
                f"fits — {self.outside_tests} lines outside tests, limit {self.quick_max}"
                if self.outside_tests <= self.quick_max
                else f"exceeds — {self.outside_tests} lines outside tests, limit {self.quick_max}"
            ),
            "Crosses repositories: "
            + (f"yes — {', '.join(self.repos)}" if len(self.repos) > 1 else "no"),
            "Rules touched: "
            + (", ".join(r.id for r, _ in self.touched) if self.touched else "none"),
            "",
            "## Size",
            "",
            "| Repo | File | + | - | Test |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {f.repo} | `{f.path}` | {f.added} | {f.deleted} | {'yes' if f.test else ''} |"
            for f in self.files
        ]
        total = sum(f.lines for f in self.files)
        commits = ", ".join(f"{k} {v}" for k, v in self.commits.items())
        lines += [
            "",
            f"{len(self.files)} files, {total} lines changed, {self.outside_tests} outside tests;"
            f" commits: {commits}.",
        ]
        if self.touched:
            lines += ["", "## Rules touched (PROJ_HOME/invariants.md)", ""]
            for r, files in self.touched:
                lines.append(
                    f"- {r.id} ({r.level}): {r.text} — check: {r.check or 'none recorded'};"
                    f" owner: {r.owner or 'none recorded'}; files: {', '.join(files)}"
                )
            lines += [
                "",
                "Each rule needs `Rule INV-n: kept — <evidence>` before the final report"
                " (the tester runs its check; otherwise the censor's review shows it).",
            ]
            if any(r.level == "critical" for r, _ in self.touched):
                lines.append(
                    "A critical rule is touched: not on the quick route; if behaviour there"
                    " changes, the route is strict."
                )
        if len(self.repos) > 1:
            lines += [
                "",
                "The change crosses repositories: not on the quick route; architecture.md needs"
                " its section `Contract between repositories`.",
            ]
        return "\n".join(lines) + "\n"


def build(
    proj_home: Path,
    homes: dict[str, Path],
    ranges: list[Range],
    process: dict[str, object],
    repos: set[str],
) -> Map:
    """Read the ranges from git and compare them with the floors and the registry."""
    if not ranges:
        raise ValueError("provide at least one commit range")
    resolved: list[str] = []
    files: list[File] = []
    commits: dict[str, int] = {}
    for r in ranges:
        home = homes[r.repo]
        base, head = (
            git(home, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
            for ref in (r.base, r.head)
        )
        target = f"{r.repo}@{r.branch}" if r.branch else r.repo
        resolved.append(f"{target}:{base}..{head}")
        rows, n = numstat(home, base, head)
        commits[r.repo] = commits.get(r.repo, 0) + n
        for added, deleted, name in rows:
            rel = f"{r.repo}/{name}"
            files.append(File(r.repo, rel, added, deleted, bool(_TEST.search(name))))

    def globs(key: str) -> list[str]:
        value: object = process.get(key)
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError(f"{key} must be a list of repository-prefixed globs")
        patterns = [str(g) for g in cast(list[object], value)]
        validate_paths(key, patterns, repos)
        return patterns

    floor, why = "none", []
    strict_paths = globs("strict_paths")
    standard_paths = globs("standard_paths")
    strict = [(f.path, g) for f in files for g in matches(f.path, strict_paths)]
    standard = [(f.path, g) for f in files for g in matches(f.path, standard_paths)]
    if strict:
        floor, why = "strict", [f"{p} matches {g}" for p, g in strict]
    elif standard:
        floor, why = "standard", [f"{p} matches {g}" for p, g in standard]
    touched: list[tuple[Rule, list[str]]] = []
    for rule in rules(proj_home):
        validate_paths(rule.id, rule.paths, repos)
        hit = [f.path for f in files if matches(f.path, rule.paths)]
        if hit:
            touched.append((rule, hit))
    if floor == "none" and any(r.level == "critical" for r, _ in touched):
        floor, why = "standard", ["a critical rule is touched"]
    try:
        quick_max = int(str(process.get("quick_max_lines", "40")))
    except ValueError:
        quick_max = 40
    return Map(
        files=files,
        ranges=resolved,
        commits=commits,
        floor=floor,
        floor_why=why,
        outside_tests=sum(f.lines for f in files if not f.test),
        quick_max=quick_max,
        repos=sorted({f.repo for f in files} or {r.repo for r in ranges}),
        touched=touched,
    )
