"""Converter layer: a normal agent final output <-> an NLIP message.

Encoding (see docs/nlip_profile.md):
  text output        -> format=text,       subformat=english, content=<text>
  structured output  -> format=structured, subformat=json,    content=<object>
  user request       -> submessage labelled `context.user_request` (read-only context for the guard)
"""
from __future__ import annotations

import copy
from typing import Any

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

CONTEXT_PREFIX = "context."
USER_REQUEST_LABEL = CONTEXT_PREFIX + "user_request"
_LIST_KEY = "_list"  # nlip_sdk content must be str | dict, so a top-level JSON array is wrapped


def to_nlip(output: str | dict[str, Any] | list[Any], user_request: str | None = None) -> NLIP_Message:
    if isinstance(output, str):
        message = NLIP_Factory.create_text(output)
    elif isinstance(output, dict):
        message = NLIP_Factory.create_structured(copy.deepcopy(output), "json")
    elif isinstance(output, list):
        message = NLIP_Factory.create_structured({_LIST_KEY: copy.deepcopy(output)}, "json")
    else:
        raise TypeError(f"final output must be str, dict or list, not {type(output).__name__}")
    if user_request is not None:
        message.add_text(user_request, label=USER_REQUEST_LABEL)
    return message


def from_nlip(message: NLIP_Message) -> str | dict[str, Any] | list[Any]:
    """The final output carried by a message (context submessages are ignored)."""
    content = message.content
    if isinstance(content, dict) and set(content) == {_LIST_KEY}:
        return copy.deepcopy(content[_LIST_KEY])
    return copy.deepcopy(content)


def user_request_of(message: NLIP_Message) -> str | None:
    sub = message.find_labeled_submessage(USER_REQUEST_LABEL) if message.submessages else None
    return sub.content if sub is not None else None
