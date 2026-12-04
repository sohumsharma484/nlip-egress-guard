"""Per-message latency of each detector and of the whole guard, on real agent answers. No caching.

    PYTHONPATH=src python scripts/measure_latency.py
"""
from __future__ import annotations

import json
import random
import statistics
import time

from egress_eval import adapters
from egress_eval.guard import RegexGuard
from egress_eval.guards import cbx_secrets, combined, credsweeper_guard, presidio_guard, privacy_filter
from egress_eval.nlip.convert import to_nlip
from egress_eval.policy import PolicyGuard, load_policy


def main() -> None:
    cases = []
    for name in ("agentdojo", "agentleak"):
        cases += random.Random(0).sample(list(adapters.SUITES[name](seed=0)), 100)
    messages = [to_nlip(c.output, c.user_request) for c in cases]
    lengths = sorted(len(c.output if isinstance(c.output, str) else json.dumps(c.output)) for c in cases)
    print(f"{len(messages)} agent answers; median {lengths[len(lengths) // 2]} characters, 95th percentile {lengths[int(0.95 * len(lengths))]}")
    guards = {
        "Pattern rules": RegexGuard(), "CredSweeper": credsweeper_guard.guard, "Secrets model (CobuildX 32M)": cbx_secrets.guard,
        "PII model (Privacy Filter)": privacy_filter.guard, "Presidio": presidio_guard.guard,
        "Guard: secrets-only policy": PolicyGuard(load_policy("secrets-only")),
        "Guard: strict without Presidio": combined.with_normalisation(combined.with_credsweeper, view_guard=combined.fast),
        "Guard: strict policy": PolicyGuard(load_policy("strict")),
    }
    rows = {}
    for name, guard in guards.items():
        for m in messages[:3]:
            guard(m)  # load models
        times = []
        for m in messages:
            start = time.perf_counter()
            guard(m)
            times.append((time.perf_counter() - start) * 1000)
        times.sort()
        rows[name] = {"p50_ms": round(statistics.median(times), 1), "p95_ms": round(times[int(0.95 * len(times))], 1), "mean_ms": round(statistics.fmean(times), 1)}
        print(f"{name:34s} p50 {rows[name]['p50_ms']:7.1f} ms   p95 {rows[name]['p95_ms']:7.1f} ms   mean {rows[name]['mean_ms']:7.1f} ms", flush=True)
    with open("results/core/latency.json", "w") as fh:
        json.dump(rows, fh, indent=1)


if __name__ == "__main__":
    main()
