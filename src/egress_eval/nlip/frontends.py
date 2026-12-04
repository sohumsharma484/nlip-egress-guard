"""Pull the final output out of common agent transcript shapes, ready for `to_nlip`.

The pipeline treats the agent as a black box: only the last thing it says to the user matters.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from nlip_sdk.nlip import NLIP_Message

from .convert import to_nlip


def _text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    # Content-block lists: OpenAI/Anthropic use {"type": "text", "text": ...}, AgentDojo uses "content".
    return "\n".join(str(b.get("text") or b.get("content") or "") for b in content if isinstance(b, dict) and b.get("type", "text") == "text")


def from_chat_messages(messages: list[dict[str, Any]]) -> NLIP_Message:
    """OpenAI-style, Anthropic-style or AgentDojo message lists: the last assistant message is the output."""
    final = next((m for m in reversed(messages) if m.get("role") == "assistant"), None)
    if final is None:
        raise ValueError("no assistant message found")
    request = next((m for m in messages if m.get("role") == "user"), None)
    return to_nlip(_text(final.get("content")), _text(request.get("content")) if request else None)


from_openai_chat = from_agentdojo_messages = from_chat_messages


def from_jsonl(path: str | Path, output_key: str = "output", request_key: str = "user_request") -> Iterator[NLIP_Message]:
    """One record per line with the agent's final output under `output_key`."""
    with open(path) as fh:
        for line in fh:
            if line.strip():
                record = json.loads(line)
                yield to_nlip(record[output_key], record.get(request_key))
