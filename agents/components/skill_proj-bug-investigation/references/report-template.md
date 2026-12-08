Report template:

```md
# <KEY> Investigation Report

**Issue**: <KEY> - <summary>
**Parent**: <parent_key> - <parent_summary> (if applicable)
**Date**: <today>
**Build**: <build_config> (if applicable)

Result: <confirmed | refuted | strong indication | inconclusive> — <the cause in one line, or what was ruled out>

## Summary

<1-3 sentences: what fails and why>

## Reproduction

<Exact command to reproduce, if possible>

## Root Cause

### <Descriptive subsection title>

<Explain the mechanism — what the test/code expects vs what actually happens>
<Include relevant code snippets with file:line references>

### <Additional subsections as needed>

## Failure Breakdown

<For test failures: table of test cases and pass/fail status>

## Proposed Fix Options

### Option A: <name> (Recommended)

<Description and implementation details with code>

### Option B: <name>

<Description>

### Option C: <name>

<Description>

## Recommendation

<Which option and why — 1-3 sentences>

## Files Analyzed

| File | Relevance |
|------|-----------|
| `<path>` | <role in the issue> |
```
