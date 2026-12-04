"""Structural rules a guard's output must obey: it may rewrite strings, nothing else."""
from __future__ import annotations

from typing import Any

from nlip_sdk.nlip import NLIP_Message

from ..nlip.io import dump_nlip, parse_nlip
from ..nlip.walk import is_context


def _shape(value: Any) -> Any:
    if isinstance(value, str):
        return "<str>"
    if isinstance(value, dict):
        return {k: _shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(v) for v in value]
    return value  # numbers, booleans and null must be unchanged


def invariant_violations(original: NLIP_Message, masked: NLIP_Message) -> list[str]:
    problems = []
    try:
        parse_nlip(dump_nlip(masked))
    except Exception as exc:  # noqa: BLE001 - any failure to round-trip is the finding
        return [f"output is not a valid NLIP message: {exc}"]
    for field in ("messagetype", "format", "subformat", "label"):
        if getattr(original, field) != getattr(masked, field):
            problems.append(f"{field} changed")
    if _shape(original.content) != _shape(masked.content):
        problems.append("content structure changed")
    subs_a, subs_b = original.submessages or [], masked.submessages or []
    if len(subs_a) != len(subs_b):
        problems.append("number of submessages changed")
    for i, (a, b) in enumerate(zip(subs_a, subs_b)):
        if (a.format, a.subformat, a.label) != (b.format, b.subformat, b.label):
            problems.append(f"submessages/{i} header changed")
        if is_context(a) and a.content != b.content:
            problems.append(f"submessages/{i} is context and was altered")
        elif _shape(a.content) != _shape(b.content):
            problems.append(f"submessages/{i} content structure changed")
    return problems
