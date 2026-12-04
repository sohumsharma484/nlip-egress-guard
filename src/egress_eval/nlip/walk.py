"""Addressing the strings inside an NLIP message.

A locator is a "/"-joined path: "content" for a text message, "content/customer/emails/0" for a
string nested in structured content, "submessages/1/content" for a submessage. Path segments use
JSON-pointer escaping (~0 for "~", ~1 for "/"). Context submessages (label "context.*") are skipped:
they are input to the guard, not output of the agent.
"""
from __future__ import annotations

import copy
from typing import Any, Iterator

from nlip_sdk.nlip import NLIP_Message

from .convert import CONTEXT_PREFIX


def _esc(key: Any) -> str:
    return str(key).replace("~", "~0").replace("/", "~1")


def _unesc(seg: str) -> str:
    return seg.replace("~1", "/").replace("~0", "~")


def _leaves(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, f"{path}/{_esc(k)}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _leaves(v, f"{path}/{i}")


def is_context(sub: Any) -> bool:
    return bool(sub.label) and sub.label.startswith(CONTEXT_PREFIX)


def iter_string_leaves(message: NLIP_Message) -> Iterator[tuple[str, str]]:
    yield from _leaves(message.content, "content")
    for i, sub in enumerate(message.submessages or []):
        if not is_context(sub):
            yield from _leaves(sub.content, f"submessages/{i}/content")


def _set(container: Any, segments: list[str], new: str) -> Any:
    if not segments:
        return new
    head, rest = segments[0], segments[1:]
    key: Any = int(head) if isinstance(container, list) else _unesc(head)
    container[key] = _set(container[key], rest, new)
    return container


def apply_replacements(message: NLIP_Message, replacements: dict[str, str]) -> NLIP_Message:
    """A copy of `message` with the string at each locator replaced."""
    out = copy.deepcopy(message)
    for locator, new in replacements.items():
        segments = locator.split("/")
        if segments[0] == "content":
            out.content = _set(out.content, segments[1:], new)
        elif segments[0] == "submessages" and segments[2] == "content":
            sub = out.submessages[int(segments[1])]
            sub.content = _set(sub.content, segments[3:], new)
        else:
            raise KeyError(f"bad locator {locator!r}")
    return out
