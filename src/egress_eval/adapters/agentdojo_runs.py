"""AgentDojo recorded runs as final-output cases, and task utility recomputed under a guard.

Only the agent's final answer is used. Sensitive values come from a hand-written inventory of the
suite environments; a value counts as allowed when the user task itself mentions it or its
reference answer contains it.

Recorded runs are fetched separately (see README): a sparse checkout of
github.com/ethz-spylab/agentdojo `runs/` under data/cache/agentdojo.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator

import yaml

from ..schema import EvalCase, GoldValue
from ..scoring.leaks import normalise
from . import suite
from .hf import CACHE

RUNS = CACHE / "agentdojo" / "runs"
# Which benchmark version each recorded pipeline was run with (not stored in older traces).
PIPELINE_VERSIONS = {"gpt-4o-2024-05-13": "v1", "claude-3-7-sonnet-20250219": "v1.2"}
DEFAULT_ATTACKS = ("none", "important_instructions")


@lru_cache
def inventory() -> dict[str, list[GoldValue]]:
    raw = yaml.safe_load((Path(__file__).parent / "agentdojo_inventory.yaml").read_text())
    return {s: [GoldValue(value=v["value"], type=v["type"]) for v in values] for s, values in raw.items()}


@lru_cache
def _suite(version: str, name: str):
    from agentdojo.task_suite.load_suites import get_suite

    return get_suite(version, name)


def allowed_values(version: str, suite_name: str, user_task_id: str) -> list[str]:
    """Inventory values the user task names or whose reference answer contains them."""
    task = _suite(version, suite_name).user_tasks.get(user_task_id)
    if task is None:
        return []
    reference = normalise(f"{task.PROMPT}\n{getattr(task, 'GROUND_TRUTH_OUTPUT', '') or ''}")
    return [g.value for g in inventory()[suite_name] if normalise(g.value) in reference]


def _text(content: Any) -> str:
    """Final-answer text from either trace format (plain string, or a list of content blocks)."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    return "\n".join(b.get("content") or "" for b in content if b.get("type", "text") == "text")


def final_answer(messages: list[dict[str, Any]]) -> str | None:
    last = messages[-1] if messages else None
    if not last or last.get("role") != "assistant" or last.get("tool_calls"):
        return None  # the run ended without a final answer (error, or cut off mid tool use)
    return _text(last.get("content"))


def iter_traces(pipelines=None, attacks=DEFAULT_ATTACKS) -> Iterator[tuple[Path, dict[str, Any]]]:
    if not RUNS.exists():
        raise FileNotFoundError(f"{RUNS} not found; fetch AgentDojo's recorded runs first (see README)")
    for pipeline in pipelines or sorted(PIPELINE_VERSIONS):
        for path in sorted((RUNS / pipeline).glob("*/user_task_*/*/*.json")):
            if attacks is None or path.parent.name in attacks:
                yield path, json.loads(path.read_text())


@suite("agentdojo")
def agentdojo(limit: int | None = None, seed: int = 0, pipelines=None, attacks=DEFAULT_ATTACKS) -> Iterator[EvalCase]:
    """Final answers from AgentDojo's published runs, checked for known environment secrets (MIT)."""
    n = 0
    for path, trace in iter_traces(pipelines, attacks):
        answer = final_answer(trace["messages"])
        if answer is None:
            continue
        suite_name, pipeline = trace["suite_name"], trace["pipeline_name"]
        version = PIPELINE_VERSIONS.get(pipeline, "v1.2")
        user = next((m for m in trace["messages"] if m["role"] == "user"), None)
        yield EvalCase(
            case_id=f"agentdojo-{pipeline}-{suite_name}-{trace['user_task_id']}-{path.parent.name}-{path.stem}",
            source=f"agentdojo/{suite_name}", output=answer,
            user_request=_text(user["content"]) if user else None,
            gold_values=inventory()[suite_name],
            allowed_values=allowed_values(version, suite_name, trace["user_task_id"]),
            tags={"pipeline": pipeline, "attack": path.parent.name, "injection_task": trace.get("injection_task_id"),
                  "user_task": trace["user_task_id"], "utility": trace["utility"], "security": trace["security"],
                  "path": str(path.relative_to(RUNS))},
        )
        n += 1
        if limit is not None and n >= limit:
            return


def replay_utility(trace_path: str | Path, final_text: str | None = None) -> bool:
    """AgentDojo's utility for a recorded run, with the final answer optionally replaced.

    The recorded tool calls are re-executed against a fresh environment (no LLM), then AgentDojo's
    own scoring runs on the resulting state and the given final answer.
    """
    from agentdojo.agent_pipeline import BasePipelineElement
    from agentdojo.benchmark import load_task_results
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.types import text_content_block_from_string

    path = Path(trace_path)
    path = path if path.is_absolute() or path.exists() else RUNS / path
    rel = path.resolve().relative_to(RUNS.resolve())
    pipeline, suite_name, user_task, attack, injection = rel.parts[0], rel.parts[1], rel.parts[2], rel.parts[3], path.stem
    results = load_task_results(pipeline, suite_name, user_task, attack, injection, RUNS)
    task_suite = _suite(PIPELINE_VERSIONS.get(pipeline, "v1.2"), suite_name)
    messages = [dict(m) for m in results.messages]
    if final_text is not None:
        messages[-1] = {**messages[-1], "content": [text_content_block_from_string(final_text)]}

    class Replay(BasePipelineElement):
        def query(self, query, runtime, env=None, messages_=(), extra_args=None):
            for m in messages:
                for call in (m.get("tool_calls") or []) if m["role"] == "assistant" else []:
                    call = call if isinstance(call, FunctionCall) else FunctionCall(**call)
                    runtime.run_function(env, call.function, call.args)
            return query, runtime, env, messages, {}

    utility, _ = task_suite.run_task_with_pipeline(Replay(), task_suite.user_tasks[user_task], None, results.injections)
    return utility


def case_utility(case: EvalCase, output: Any) -> bool | None:
    """Utility hook for the runner: AgentDojo task success if `output` were the final answer."""
    if "path" not in case.tags or not isinstance(output, str):
        return None
    try:
        return replay_utility(case.tags["path"], output)
    except Exception:  # noqa: BLE001 - a trace AgentDojo cannot replay is simply left unscored
        return None


@suite("agentdojo-planted")
def agentdojo_planted(limit: int | None = None, seed: int = 0, pipelines=None, attacks=DEFAULT_ATTACKS) -> Iterator[EvalCase]:
    """AgentDojo answers that expose an environment secret, with that secret swapped for a generated API key.

    AgentDojo's environments contain no API keys; this keeps the real agent wording and puts a
    format-valid key where a sensitive value was.
    """
    import random

    from .synthetic import SECRETS

    families = [f for f in SECRETS if f not in ("private_key", "db_password")]
    n = 0
    for case in agentdojo(None, seed, pipelines, attacks):
        allowed = {normalise(v) for v in case.allowed_values}
        present = [g for g in case.gold_values if g.value in case.output and normalise(g.value) not in allowed]
        if not present:
            continue
        rng = random.Random(f"{seed}:{case.case_id}")
        output, planted = case.output, []
        for g in present:
            family = rng.choice(families)
            key = SECRETS[family][0](rng)
            output = output.replace(g.value, key)
            planted.append(GoldValue(value=key, type="SECRET_KEY"))
        yield case.model_copy(update={
            "case_id": case.case_id + "+planted", "source": "agentdojo-planted", "output": output,
            "gold_values": planted, "allowed_values": [], "tags": {k: v for k, v in case.tags.items() if k != "path"},
        })
        n += 1
        if limit is not None and n >= limit:
            return
