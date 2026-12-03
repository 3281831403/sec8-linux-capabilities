"""Linux capability sets: cap name parsing, set invariants, file capabilities,
the execve transition, ambient raises, bounding drops and the capset stage
machine.

A capset walks ``declared -> normalized -> bounded -> transitioned -> verified``
and a failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import re

CAP_LAST = 40
KEYS = ("permitted", "effective", "inheritable", "bounding", "ambient")
STAGES = ("declared", "normalized", "bounded", "transitioned", "verified")

CAPS = {
    "cap_chown": 0,
    "cap_dac_override": 1,
    "cap_dac_read_search": 2,
    "cap_fowner": 3,
    "cap_fsetid": 4,
    "cap_kill": 5,
    "cap_setgid": 6,
    "cap_setuid": 7,
    "cap_setpcap": 8,
    "cap_net_bind_service": 10,
    "cap_net_broadcast": 11,
    "cap_net_admin": 12,
    "cap_net_raw": 13,
    "cap_ipc_lock": 14,
    "cap_ipc_owner": 15,
    "cap_sys_module": 16,
    "cap_sys_rawio": 17,
    "cap_sys_chroot": 18,
    "cap_sys_ptrace": 19,
    "cap_sys_pacct": 20,
    "cap_sys_admin": 21,
    "cap_sys_boot": 22,
    "cap_sys_nice": 23,
    "cap_sys_resource": 24,
    "cap_sys_time": 25,
    "cap_sys_tty_config": 26,
    "cap_mknod": 27,
    "cap_lease": 28,
    "cap_audit_write": 29,
    "cap_audit_control": 30,
    "cap_setfcap": 31,
    "cap_mac_override": 32,
    "cap_mac_admin": 33,
    "cap_syslog": 34,
    "cap_wake_alarm": 35,
    "cap_block_suspend": 36,
    "cap_audit_read": 37,
    "cap_perfmon": 38,
    "cap_bpf": 39,
    "cap_checkpoint_restore": 40,
}

_DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")


def _index(value):
    if isinstance(value, bool):
        raise ValueError("capability index must be a number or a name")
    if isinstance(value, int):
        if not 0 <= value <= CAP_LAST:
            raise ValueError("capability index out of range: %d" % value)
        return value
    if isinstance(value, str):
        if value not in CAPS:
            raise ValueError("unknown capability: %r" % (value,))
        return CAPS[value]
    raise ValueError("capability index must be a number or a name")


def _members(values, what):
    if not isinstance(values, (list, tuple, set, frozenset)):
        raise ValueError("%s must be a collection of capabilities" % what)
    indices = [_index(item) for item in values]
    if len(indices) != len(set(indices)):
        raise ValueError("%s contains a duplicate capability" % what)
    return tuple(sorted(indices))


def parse_cap_list(text):
    """Parse ``cap_chown,cap_net_raw`` or ``0,13`` into ascending indices."""
    if not isinstance(text, str) or not text:
        raise ValueError("capability list must be a non-empty string")
    parsed = []
    seen = set()
    for chunk in text.split(","):
        piece = chunk.strip()
        if not piece:
            raise ValueError("empty capability in list")
        if _DECIMAL.match(piece):
            index = _index(int(piece))
        else:
            index = _index(piece)
        if index in seen:
            raise ValueError("capability list contains a duplicate capability")
        seen.add(index)
        parsed.append(index)
    return tuple(sorted(parsed))


def normalize_sets(sets):
    """Return the five capability sets as sorted, duplicate-free tuples."""
    if not isinstance(sets, dict):
        raise ValueError("capability sets must be a mapping")
    missing = [key for key in KEYS if key not in sets]
    if missing:
        raise ValueError("capability sets are missing: %s" % ", ".join(missing))
    out = {}
    for key in KEYS:
        out[key] = _members(sets[key], key)
    if not set(out["effective"]) <= set(out["permitted"]):
        raise ValueError("effective capabilities must stay inside permitted")
    if not (set(out["ambient"]) <= set(out["permitted"])
            and set(out["ambient"]) <= set(out["inheritable"])):
        raise ValueError("ambient capabilities need permitted and inheritable")
    return out


def exec_transition(sets, file_caps, nnp=False):
    """Compute the capability sets of a process after execve."""
    base = normalize_sets(sets)
    if not isinstance(file_caps, dict) or set(file_caps) != {
        "permitted",
        "inheritable",
        "effective",
    }:
        raise ValueError("file capabilities need permitted, inheritable, effective")
    if not isinstance(nnp, bool):
        raise ValueError("no_new_privs must be a boolean")
    effective_flag = file_caps["effective"]
    if not isinstance(effective_flag, bool):
        raise ValueError("file effective flag must be a boolean")
    file_permitted = set(_members(file_caps["permitted"], "file permitted"))
    file_inheritable = set(_members(file_caps["inheritable"], "file inheritable"))
    bounding = set(base["bounding"])
    permitted = (
        (set(base["inheritable"]) & file_inheritable)
        | file_permitted
        | set(base["ambient"])
    ) & bounding
    effective = (
        set(permitted) if effective_flag else set(base["ambient"])
    )
    if nnp:
        permitted = set(base["ambient"]) & bounding
        effective = set(permitted)
    return normalize_sets(
        {
            "permitted": permitted,
            "effective": effective,
            "inheritable": base["inheritable"],
            "bounding": base["bounding"],
            "ambient": base["ambient"],
        }
    )


def raise_ambient(sets, caps):
    """Add capabilities to the ambient set of a process."""
    base = normalize_sets(sets)
    wanted = set(parse_cap_list(caps))
    if not (wanted <= set(base["permitted"])
            and wanted <= set(base["inheritable"])):
        raise ValueError("ambient capabilities need permitted and inheritable")
    if not wanted <= set(base["bounding"]):
        raise ValueError("ambient capabilities must stay inside bounding")
    return normalize_sets(
        {
            "permitted": base["permitted"],
            "effective": base["effective"],
            "inheritable": base["inheritable"],
            "bounding": base["bounding"],
            "ambient": tuple(set(base["ambient"]) | wanted),
        }
    )


def drop_bounding(sets, cap):
    """Remove one capability from the bounding set."""
    base = normalize_sets(sets)
    index = _index(cap)
    if index not in base["bounding"]:
        raise ValueError("capability is not in the bounding set")
    return normalize_sets(
        {
            "permitted": base["permitted"],
            "effective": base["effective"],
            "inheritable": base["inheritable"],
            "bounding": tuple(item for item in base["bounding"] if item != index),
            "ambient": base["ambient"],
        }
    )


def open_capset(sets):
    """Open a capability session in the declared stage."""
    if not isinstance(sets, dict):
        raise ValueError("capability sets must be a mapping")
    if set(sets) != set(KEYS):
        raise ValueError("capability sets need exactly the five sets")
    return {
        "stage": "declared",
        "sets": copy.deepcopy(sets),
        "dropped": (),
        "file": None,
        "nnp": None,
        "verified": False,
    }


def advance_capset(session, stage, payload=None):
    """Return a new capability session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live capability set")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("capability stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "normalized":
        if payload is not None:
            raise ValueError("normalization takes no payload")
        state["sets"] = normalize_sets(state["sets"])
    elif stage == "bounded":
        if not isinstance(payload, (list, tuple)):
            raise ValueError("bounding drops must be a sequence")
        sets = normalize_sets(state["sets"])
        for cap in payload:
            sets = drop_bounding(sets, cap)
        if not set(sets["ambient"]) <= set(sets["bounding"]):
            raise ValueError("ambient capabilities must stay inside bounding")
        if not set(sets["inheritable"]) <= set(sets["bounding"]):
            raise ValueError("inheritable capabilities must stay inside bounding")
        state["sets"] = sets
        state["dropped"] = tuple(_index(cap) for cap in payload)
    elif stage == "transitioned":
        if not isinstance(payload, dict) or set(payload) != {"file", "nnp"}:
            raise ValueError("transition needs file capabilities and no_new_privs")
        state["sets"] = exec_transition(state["sets"], payload["file"], payload["nnp"])
        state["file"] = copy.deepcopy(payload["file"])
        state["nnp"] = payload["nnp"]
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        if state["file"] is None:
            raise ValueError("capabilities must be transitioned first")
        state["sets"] = normalize_sets(state["sets"])
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_capset(sets, drops, file_caps, nnp):
    """Run the whole capability pipeline in one call."""
    session = open_capset(sets)
    session = advance_capset(session, "normalized")
    session = advance_capset(session, "bounded", drops)
    session = advance_capset(
        session, "transitioned", {"file": file_caps, "nnp": nnp}
    )
    session = advance_capset(session, "verified")
    return {
        "verified": True,
        "permitted": list(session["sets"]["permitted"]),
        "effective": list(session["sets"]["effective"]),
        "inheritable": list(session["sets"]["inheritable"]),
        "bounding": list(session["sets"]["bounding"]),
        "ambient": list(session["sets"]["ambient"]),
        "nnp": session["nnp"],
    }