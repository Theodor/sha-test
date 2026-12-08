from __future__ import annotations

from aij.core.merge import merge_overrides, overrides_between


def test_objects_merge_values_replace_null_removes() -> None:
    merged = merge_overrides(
        {"a": {"x": 1, "y": 2}, "b": 1, "c": [1, 2]},
        {"a": {"y": 3, "z": 4}, "b": None, "c": [9]},
    )
    assert merged == {"a": {"x": 1, "y": 3, "z": 4}, "c": [9]}


def test_plus_key_appends_and_creates() -> None:
    merged = merge_overrides({"r": [1]}, {"r+": [2], "s+": [3]})
    assert merged == {"r": [1, 2], "s": [3]}


def test_inputs_are_not_modified() -> None:
    base: dict[str, object] = {"a": {"x": 1}}
    merge_overrides(base, {"a": {"x": 2}})
    assert base == {"a": {"x": 1}}


def test_overrides_between_is_sparse_and_round_trips() -> None:
    base: dict[str, object] = {"a": {"x": 1, "y": 2}, "b": 1, "c": [1], "d": 0}
    current: dict[str, object] = {"a": {"x": 1, "y": 3}, "b": 1, "c": [2], "e": 5}
    over = overrides_between(base, current)
    assert over == {"a": {"y": 3}, "c": [2], "e": 5, "d": None}
    assert merge_overrides(base, over) == current


def test_overrides_between_identical_is_empty() -> None:
    assert overrides_between({"a": {"b": 1}}, {"a": {"b": 1}}) == {}
