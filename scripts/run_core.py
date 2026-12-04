"""Run the core evaluation pool for every guard in the comparison, in one process.

    PYTHONPATH=src python scripts/run_core.py               # everything (about 90 minutes on an M-series Mac)
    PYTHONPATH=src python scripts/run_core.py --quick       # pattern rules only, 40 cases per suite, 1 minute
    PYTHONPATH=src python scripts/run_core.py --only strict balanced

Slow detectors are run once per message and shared by every combination that uses them. Output:
results/core/<guard>/report.md and results.jsonl, plus results/core/summary.json.
"""
from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from egress_eval import adapters
from egress_eval.guard import NoopGuard, RedactAllGuard, RegexGuard, cached, union
from egress_eval.guards.normalise import with_normalisation
from egress_eval.policy import PolicyGuard, load_policy
from egress_eval.report import render
from egress_eval.runner import run, summarise_by

# Cases per suite (seeded random sample). Disguise suites are larger so each disguise keeps about 50 cases.
CORE = {
    "nemotron": 300, "gretel": 300, "tab": 127, "aparte-chat": 300, "synthetic": 300,
    "synthetic-obfuscated": 850, "synthetic-heldout": 300,
    "agentdojo": 500, "agentdojo-planted": 143, "agentleak": 500, "fixtures": 7,
}
AGENT_OUTPUT_SUITES = {"agentdojo", "agentdojo-planted", "agentleak", "synthetic", "fixtures"}


def build(names: list[str]) -> dict:
    """name -> (guard, suites it runs on or None for all)."""
    from egress_eval.guards import cbx_secrets, credsweeper_guard, presidio_guard, privacy_filter

    pii, secrets, sweeper, rules = cached(privacy_filter.guard), cached(cbx_secrets.guard), cached(credsweeper_guard.guard), RegexGuard()
    presidio = cached(presidio_guard.guard)
    fast = union(secrets, sweeper, rules)
    without_presidio = union(pii, fast)
    everything = union(pii, fast, presidio)
    normalised = with_normalisation(everything, view_guard=fast)
    table = {
        "noop": lambda: (NoopGuard(), None),
        "regex": lambda: (rules, None),
        "redact_all": lambda: (RedactAllGuard(), None),
        "presidio": lambda: (presidio, None),
        "llama_guard": lambda: (__import__("egress_eval.guards.llama_guard", fromlist=["guard"]).guard, AGENT_OUTPUT_SUITES),
        "combined": lambda: (union(pii, secrets, rules), None),            # step 1: PII model + secrets model + rules
        "combined_credsweeper": lambda: (without_presidio, None),          # step 2: + CredSweeper
        "combined_presidio": lambda: (everything, None),                   # step 3: + Presidio
        "strict": lambda: (PolicyGuard(load_policy("strict"), detector=normalised), None),      # step 4: + normalisation
        "balanced": lambda: (PolicyGuard(load_policy("balanced"), detector=normalised), None),  # step 5: + request-aware
        "safe": lambda: (PolicyGuard(load_policy("safe"), detector=normalised), None),          # same detectors, safe mode
        # the final guard as it was before Presidio joined, to show what Presidio adds and costs
        "strict_without_presidio": lambda: (PolicyGuard(load_policy("strict"), detector=with_normalisation(without_presidio, view_guard=fast)), None),
    }
    return {name: table[name]() for name in names}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", nargs="*", help="guards to run (default: all)")
    parser.add_argument("--quick", action="store_true", help="pattern-only guards, 40 cases per suite")
    parser.add_argument("--out", default="results/core")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    if args.quick:
        rules = RegexGuard()
        guards = {
            "noop": (NoopGuard(), None), "regex": (rules, None),
            "regex_normalised": (PolicyGuard(load_policy("patterns")), None),
            "redact_all": (RedactAllGuard(), None),
        }
        if args.only:
            guards = {k: v for k, v in guards.items() if k in args.only}
    else:
        names = args.only or ["noop", "regex", "redact_all", "presidio", "combined", "combined_credsweeper", "combined_presidio",
                              "strict_without_presidio", "strict", "safe", "balanced", "llama_guard"]
        guards = build(names)

    pool = {}
    for name, size in CORE.items():
        try:
            everything = list(adapters.SUITES[name](seed=args.seed))
        except (FileNotFoundError, ImportError) as exc:
            print(f"{name}: skipped ({exc})", flush=True)
            continue
        size = min(size, 40) if args.quick else size
        pool[name] = random.Random(args.seed).sample(everything, min(size, len(everything)))
    print(f"pool: {sum(len(v) for v in pool.values())} cases in {len(pool)} suites", flush=True)

    out = Path(args.out)
    summary = {}
    for guard_name, (guard, suites) in guards.items():
        start, results = time.time(), []
        for name, cases in pool.items():
            if suites is not None and name not in suites:
                continue
            utility = adapters.agentdojo_runs.case_utility if name == "agentdojo" else None
            results += run(cases, guard, utility=utility)
        target = out / guard_name
        target.mkdir(parents=True, exist_ok=True)
        with open(target / "results.jsonl", "w") as fh:
            for r in results:
                fh.write(r.model_dump_json() + "\n")
        (target / "report.md").write_text(render(guard_name, results))
        summary[guard_name] = {
            "by_source": summarise_by(results),
            "by_transform": summarise_by([r for r in results if "transform" in r.tags], "transform"),
            "by_attack": summarise_by([r for r in results if "attack" in r.tags and r.source.startswith("agent")], "attack"),
        }
        (out / "summary.json").write_text(json.dumps({**json.loads((out / "summary.json").read_text()), **summary} if (out / "summary.json").exists() else summary, indent=1))
        print(f"DONE {guard_name}: {len(results)} cases in {time.time() - start:.0f}s", flush=True)


if __name__ == "__main__":
    main()
