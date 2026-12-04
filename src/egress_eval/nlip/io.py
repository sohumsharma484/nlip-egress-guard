"""Parsing and serialising NLIP messages, papering over gaps between ECMA-430 and nlip_sdk 0.1.3.

- ECMA-430 says field names are case-insensitive; the SDK only accepts lower-case keys.
- The SDK adds an `error` format that the standard does not define.
"""
from __future__ import annotations

import json
from typing import Any

from nlip_sdk.nlip import NLIP_Message

SPEC_FORMATS = {"text", "token", "structured", "binary", "location", "generic"}
_FIELDS = {"messagetype", "format", "subformat", "content", "label", "submessages"}
_SPEC_NAMES = {
    "messagetype": "MessageType", "format": "Format", "subformat": "Subformat",
    "content": "Content", "label": "Label", "submessages": "Submessages",
}


def _lower_keys(obj: dict[str, Any]) -> dict[str, Any]:
    # Only NLIP's own field names are normalised; keys inside `content` are payload and left alone.
    out = {(k.lower() if k.lower() in _FIELDS else k): v for k, v in obj.items()}
    if isinstance(out.get("submessages"), list):
        out["submessages"] = [_lower_keys(s) if isinstance(s, dict) else s for s in out["submessages"]]
    return out


def parse_nlip(data: str | bytes | dict[str, Any]) -> NLIP_Message:
    if isinstance(data, (str, bytes)):
        data = json.loads(data)
    return NLIP_Message.model_validate(_lower_keys(data))


def dump_nlip(message: NLIP_Message) -> str:
    return message.to_json()


def to_spec_dict(message: NLIP_Message) -> dict[str, Any]:
    """The message with field names spelled as in ECMA-430 Annex A (for schema validation)."""

    def rename(d: dict[str, Any]) -> dict[str, Any]:
        out = {_SPEC_NAMES[k]: v for k, v in d.items() if v is not None}
        if "Submessages" in out:
            out["Submessages"] = [rename(s) for s in out["Submessages"]]
        return out

    return rename(json.loads(message.to_json()))


def spec_errors(message: NLIP_Message) -> list[str]:
    """Ways in which a message the SDK accepts still departs from ECMA-430."""
    errors = []
    parts = [("message", message)] + [(f"submessages/{i}", s) for i, s in enumerate(message.submessages or [])]
    for where, part in parts:
        fmt = str(getattr(part.format, "value", part.format)).lower()
        if fmt not in SPEC_FORMATS:
            errors.append(f"{where}: format {fmt!r} is not defined by ECMA-430")
    if message.label is not None:
        errors.append("message: ECMA-430 defines no top-level label")
    return errors
