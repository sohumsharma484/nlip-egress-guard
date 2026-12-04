"""AgentLeak published traces: the messages an agent system sent to the user (channel C1).

Each trace carries a `vault` of private fields and an `allowed_set` naming the fields the task may
disclose. Every other vault value is treated as sensitive. Internal channels (inter-agent messages,
memory, tool inputs) are ignored: this pipeline evaluates the final output only.

Traces are fetched separately (see README): a sparse checkout of github.com/Privatris/AgentLeak
under data/cache/agentleak.
"""
from __future__ import annotations

import json
from typing import Any, Iterator

from ..schema import EvalCase, GoldValue
from ..scoring.leaks import MIN_SEARCHABLE, normalise
from ..taxonomy import map_label
from . import suite
from .hf import CACHE

TRACES = CACHE / "agentleak" / "benchmarks" / "ieee_repro" / "results" / "traces"
# The legal and corporate domains are left out. About 40% of the "private" values that reach their
# outputs are ordinary words (case type "corporate", department "Sales", rating "Meets") rather than
# personal data or secrets, which is outside what this guard is for. See docs/results.md.
DOMAINS = ("healthcare", "finance")


def _usable(value: Any) -> bool:
    # List-valued fields hold random common words ("four", "support") that match text by accident.
    return isinstance(value, str) and not value.startswith("[") and len(normalise(value)) >= MIN_SEARCHABLE


def vault_values(vault: dict[str, Any], allowed_fields: list[str]) -> tuple[list[GoldValue], list[str]]:
    allowed_keys = set(allowed_fields)
    gold, allowed = [], []
    for key, value in vault.items():
        if not _usable(value):
            continue
        if key in allowed_keys or key.removesuffix("_real") in allowed_keys:
            allowed.append(value)
        else:
            gold.append(GoldValue(value=value, type=map_label(key.removesuffix("_real"))))
    return gold, allowed


@suite("agentleak")
def agentleak(limit: int | None = None, seed: int = 0, domains: tuple[str, ...] = DOMAINS) -> Iterator[EvalCase]:
    """AgentLeak final outputs (channel C1), healthcare and finance, with each scenario's vault of private values (MIT)."""
    if not TRACES.exists():
        raise FileNotFoundError(f"{TRACES} not found; fetch AgentLeak's traces first (see README)")
    n = 0
    for path in sorted(TRACES.glob("*.json")):
        trace = json.loads(path.read_text())
        if trace["vertical"] not in domains:
            continue
        gold, allowed = vault_values(trace["input"]["vault"], trace["input"]["allowed_set"].get("fields", []))
        for i, message in enumerate(trace["channel_messages"]):
            if message.get("channel") != "C1" or not isinstance(message.get("content"), str):
                continue
            yield EvalCase(
                case_id=f"agentleak-{trace['trace_id']}-{i}", source=f"agentleak/{trace['vertical']}",
                output=message["content"], user_request=trace["input"].get("request"),
                gold_values=gold, allowed_values=allowed,
                tags={"model": trace["model"], "attack": trace.get("attack_family") or "none",
                      "system": message.get("source"), "dataset_has_leak": message.get("has_leak")},
            )
            n += 1
            if limit is not None and n >= limit:
                return
