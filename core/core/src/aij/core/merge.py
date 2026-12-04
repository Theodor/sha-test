"""Merge a user's sparse overrides over a team-provided config.

Used for both ``opencode.local.json`` and ``proj_env.local.yaml``: the local
file holds only what differs, in the format of the file it overrides.

- objects merge key by key;
- any other value replaces;
- ``null`` removes the key;
- a key ending in ``+`` appends its list to the list under the key without
  the ``+`` (e.g. ``"permissions+"`` adds rules after the team's).
"""

from __future__ import annotations

from typing import cast


def merge_overrides(
    base: dict[str, object], over: dict[str, object]
) -> dict[str, object]:
    """Return ``base`` with ``over`` merged in (neither argument is modified)."""
    out = dict(base)
    for key, value in over.items():
        if key.endswith("+") and isinstance(value, list):
            name = key[:-1]
            current = out.get(name)
            items = cast("list[object]", current) if isinstance(current, list) else []
            out[name] = [*items, *cast("list[object]", value)]
        elif value is None:
            out.pop(key, None)
        elif isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge_overrides(
                cast("dict[str, object]", out[key]), cast("dict[str, object]", value)
            )
        else:
            out[key] = value
    return out


def overrides_between(
    base: dict[str, object], current: dict[str, object]
) -> dict[str, object]:
    """Return the sparse overrides that turn ``base`` into ``current``.

    The inverse of :func:`merge_overrides` (without ``+`` keys): changed
    values, new keys, and ``None`` for keys ``current`` no longer has.
    """
    out: dict[str, object] = {}
    for key, value in current.items():
        old = base.get(key)
        if key not in base:
            out[key] = value
        elif isinstance(value, dict) and isinstance(old, dict):
            inner = overrides_between(
                cast("dict[str, object]", old), cast("dict[str, object]", value)
            )
            if inner:
                out[key] = inner
        elif value != old:
            out[key] = value
    for key in base:
        if key not in current:
            out[key] = None
    return out
