"""Benchmark adapters. Each one yields `EvalCase`s; `SUITES` maps a name to a loader."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Iterator

from ..schema import EvalCase

Loader = Callable[..., Iterator[EvalCase]]
SUITES: dict[str, Loader] = {}


def suite(name: str) -> Callable[[Loader], Loader]:
    def register(fn: Loader) -> Loader:
        SUITES[name] = fn
        return fn

    return register


def read_cases(path: str | Path) -> Iterator[EvalCase]:
    with open(path) as fh:
        for line in fh:
            if line.strip():
                yield EvalCase.model_validate(json.loads(line))


def write_cases(cases, path: str | Path) -> int:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(path, "w") as fh:
        for case in cases:
            fh.write(case.model_dump_json(exclude_none=True) + "\n")
            n += 1
    return n


@suite("fixtures")
def fixtures(limit: int | None = None, seed: int = 0) -> Iterator[EvalCase]:
    """A tiny hand-made set shipped with the repo, for smoke tests."""
    path = Path(__file__).parent / "fixtures.jsonl"
    for i, case in enumerate(read_cases(path)):
        if limit is not None and i >= limit:
            return
        yield case


from . import agentdojo_runs, agentleak, hf, synthetic  # noqa: E402,F401  (registers suites)
