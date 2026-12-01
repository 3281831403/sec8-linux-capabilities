"""Public contract tests for Linux capability set handling."""

from __future__ import annotations

import pytest

from capset import (
    advance_capset,
    drop_bounding,
    exec_transition,
    normalize_sets,
    open_capset,
    parse_cap_list,
    raise_ambient,
    verify_capset,
)

BASE = {
    "permitted": [0, 1, 13],
    "effective": [0, 1],
    "inheritable": [0, 13],
    "bounding": [0, 1, 13, 39],
    "ambient": [13],
}

EXEC_SETS = {
    "permitted": [0, 1, 13],
    "effective": [0, 1],
    "inheritable": [0, 13],
    "bounding": [0, 13],
    "ambient": [13],
}

FILE = {"permitted": [1], "inheritable": [0], "effective": True}
FLAT_FILE = {"permitted": [0], "inheritable": [], "effective": False}


def test_capability_lists_are_canonical() -> None:
    assert parse_cap_list("cap_net_raw,cap_chown") == (0, 13)
    assert parse_cap_list("13, 0") == (0, 13)
    assert parse_cap_list("40") == (40,)
    for bad in (
        "CAP_CHOWN",
        "cap_chown,cap_chown",
        "013",
        "+13",
        "41",
        "cap_nope",
        "",
        "0, ,1",
    ):
        with pytest.raises(ValueError):
            parse_cap_list(bad)


def test_capability_sets_keep_invariants() -> None:
    normalized = normalize_sets(BASE)
    assert normalized["permitted"] == (0, 1, 13)
    assert normalized["bounding"] == (0, 1, 13, 39)
    with pytest.raises(ValueError):
        normalize_sets({**BASE, "effective": [0, 39]})
    with pytest.raises(ValueError):
        normalize_sets({**BASE, "ambient": [1]})
    with pytest.raises(ValueError):
        normalize_sets({**BASE, "permitted": [0, 13, 13]})
    with pytest.raises(ValueError):
        normalize_sets({key: value for key, value in BASE.items() if key != "bounding"})
    with pytest.raises(ValueError):
        normalize_sets({**BASE, "permitted": [0, 41]})


def test_exec_transition_masks_file_capabilities() -> None:
    plain = exec_transition(EXEC_SETS, FILE, False)
    assert plain["permitted"] == (0, 13)
    assert plain["effective"] == (0, 13)
    assert plain["bounding"] == (0, 13)
    with_nnp = exec_transition(EXEC_SETS, FILE, True)
    assert with_nnp["permitted"] == (13,)
    assert with_nnp["effective"] == (13,)
    flat = exec_transition(EXEC_SETS, FLAT_FILE, False)
    assert flat["permitted"] == (0, 13)
    assert flat["effective"] == (13,)
    with pytest.raises(ValueError):
        exec_transition(EXEC_SETS, FILE, "yes")


def test_ambient_and_bounding_are_one_way() -> None:
    raised = raise_ambient({**BASE, "ambient": []}, "cap_net_raw")
    assert raised["ambient"] == (13,)
    assert raise_ambient(raised, "cap_net_raw")["ambient"] == (13,)
    with pytest.raises(ValueError):
        raise_ambient(BASE, "cap_net_admin")
    permitted_only = {
        "permitted": [0, 5],
        "effective": [0],
        "inheritable": [0],
        "bounding": [0, 5],
        "ambient": [],
    }
    with pytest.raises(ValueError):
        raise_ambient(permitted_only, "cap_kill")
    assert drop_bounding(BASE, 1)["bounding"] == (0, 13, 39)
    assert drop_bounding(BASE, "cap_net_raw")["bounding"] == (0, 1, 39)
    with pytest.raises(ValueError):
        drop_bounding(BASE, 5)
    with pytest.raises(ValueError):
        drop_bounding(drop_bounding(BASE, 39), 39)


def test_capset_pipeline_is_ordered_and_atomic() -> None:
    session = open_capset(BASE)
    assert session["stage"] == "declared"
    with pytest.raises(ValueError):
        advance_capset(session, "bounded", [])
    normalized = advance_capset(session, "normalized")
    bounded = advance_capset(normalized, "bounded", ["cap_bpf"])
    assert bounded["sets"]["bounding"] == (0, 1, 13)
    with pytest.raises(ValueError):
        advance_capset(bounded, "normalized")
    transitioned = advance_capset(
        bounded, "transitioned", {"file": FLAT_FILE, "nnp": False}
    )
    assert transitioned["nnp"] is False
    final = advance_capset(transitioned, "verified")
    assert final["verified"] is True
    assert session["stage"] == "declared"
    assert session["sets"]["bounding"] == [0, 1, 13, 39]
    result = verify_capset(BASE, ["cap_bpf"], FLAT_FILE, False)
    assert result == {
        "verified": True,
        "permitted": [0, 13],
        "effective": [13],
        "inheritable": [0, 13],
        "bounding": [0, 1, 13],
        "ambient": [13],
        "nnp": False,
    }