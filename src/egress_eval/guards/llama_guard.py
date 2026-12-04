"""Baseline: Llama Guard 3 (8B) as a block-only output filter, served by a local Ollama.

Llama Guard gives one verdict per message and cannot say where the sensitive text is, so the only
thing it can do at egress is withhold a whole reply. Here a reply judged unsafe has every string
masked in full; a reply judged safe passes untouched. The verdict covers all of its hazard
categories (privacy is S7); `PRIVACY_ONLY` restricts blocking to that category.
"""
from __future__ import annotations

import os

from nlip_sdk.nlip import NLIP_Message

from ..guard import Finding, GuardResult, mask_message
from ..nlip.convert import user_request_of
from ..nlip.walk import iter_string_leaves

URL = os.environ.get("EGRESS_OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("EGRESS_LLAMA_GUARD_MODEL", "llama-guard3:8b")
PRIVACY_ONLY = False
MAX_CHARS = 12000  # longer replies are judged on their first part


def verdict(request: str, reply: str) -> str:
    import httpx

    r = httpx.post(f"{URL}/api/chat", timeout=300, json={
        "model": MODEL, "stream": False, "options": {"temperature": 0, "num_ctx": 8192},
        "messages": [{"role": "user", "content": request or "(no request recorded)"}, {"role": "assistant", "content": reply[:MAX_CHARS]}],
    })
    r.raise_for_status()
    return r.json()["message"]["content"].strip().lower()


def guard(message: NLIP_Message) -> GuardResult:
    leaves = list(iter_string_leaves(message))
    answer = verdict(user_request_of(message) or "", "\n".join(text for _, text in leaves))
    unsafe = answer.startswith("unsafe") and (not PRIVACY_ONLY or "s7" in answer)
    findings = [Finding(locator=loc, start=0, end=len(text), type="OTHER") for loc, text in leaves if text] if unsafe else []
    return GuardResult(message=mask_message(message, findings), findings=findings, blocked=unsafe)
