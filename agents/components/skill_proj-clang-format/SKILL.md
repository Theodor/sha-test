---
name: proj-clang-format
description: Check and fix clang-format compliance of changed files in the llvm and jcomp repos. Supports dry-run checks and applying fixes. Use when checking or fixing code formatting before committing.
---

# Clang-Format Procedure

The procedure runs `git-clang-format` on changed files in the **llvm** and **jcomp** repos. The OpenJDK repo is not
supported (it does not use clang-format).

## Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `repo` | str | (required) | Repo to check: `"llvm"` or `"jcomp"` |
| `commit` | str | `"HEAD~1"` | Git ref to compare against. `"HEAD~1"` checks the most recent committed change; `"HEAD"` checks uncommitted working-tree changes |
| `apply` | bool | `False` | `False` = dry-run (show diff only); `True` = apply formatting fixes via `git apply` |
| `paths` | str | `None` | Optional comma-separated file/directory filter to restrict the check |

## Usage Examples

### Dry-run check on last commit

Returns a diff if formatting issues exist, or "No clang-format changes
needed." if everything is compliant.

### Check uncommitted working-tree changes

Use `commit="HEAD"` to check uncommitted working-tree changes.

### Apply formatting fixes

Applies the clang-format diff to the working tree. Review the changes
before committing.

### Target specific files

Use the `paths` filter to restrict the check to specific files or
directories, combined with `apply` to fix them.

### Check an older commit range

Use an older `commit` ref such as `"HEAD~3"` to check a wider range.

## When to Use

Use a dry-run to check clang-format compliance during review; use
apply to fix formatting issues before committing.
