"""Command line: egress-eval run --guard regex --suite fixtures"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Optional

import typer

from . import adapters
from .guard import load_guard
from .report import render
from .runner import run

app = typer.Typer(add_completion=False, help="Evaluate a guard that masks sensitive data in agent final outputs.")


@app.command("suites")
def list_suites() -> None:
    """List the available benchmark suites."""
    for name, loader in sorted(adapters.SUITES.items()):
        typer.echo(f"{name}: {(loader.__doc__ or '').strip().splitlines()[0]}")


@app.command("run")
def run_cmd(
    guard: Optional[str] = typer.Option(None, help="Built-in name (noop, redact_all, regex) or 'module:attribute'."),
    policy: Optional[str] = typer.Option(None, help="Evaluate the egress guard under this policy (preset name or YAML file) instead of --guard."),
    mode: Optional[str] = typer.Option(None, help="With --policy: 'safe' or 'secure', overriding the policy file."),
    suite: list[str] = typer.Option(None, help="Suite name; repeat for several. Default: all registered."),
    cases: Optional[Path] = typer.Option(None, help="A JSONL file of EvalCase records to use instead of suites."),
    limit: Optional[int] = typer.Option(None, help="Maximum cases per suite (default: each suite's own)."),
    sample: Optional[int] = typer.Option(None, help="Random cases per suite (seeded); unlike --limit, drawn from the whole suite."),
    seed: int = 0,
    out: Path = Path("results"),
) -> None:
    """Run a guard over suites and write results.jsonl and report.md."""
    if (guard is None) == (policy is None):
        raise typer.BadParameter("give exactly one of --guard and --policy")
    if policy is not None:
        from .policy import PolicyGuard, load_policy

        loaded = load_policy(policy, mode)
        g, guard = PolicyGuard(loaded), f"policy-{loaded.name}-{loaded.mode}"
    else:
        g = load_guard(guard)
    results = []
    if cases is not None:
        results += run(adapters.read_cases(cases), g)
    else:
        for name in suite or sorted(adapters.SUITES):
            if name not in adapters.SUITES:
                raise typer.BadParameter(f"unknown suite {name!r}; known: {sorted(adapters.SUITES)}")
            kwargs = {"seed": seed} if limit is None else {"seed": seed, "limit": limit}  # None keeps the suite's default
            utility = adapters.agentdojo_runs.case_utility if name == "agentdojo" else None
            try:
                selected = adapters.SUITES[name](**kwargs)
                if sample is not None:
                    everything = list(selected)
                    selected = random.Random(seed).sample(everything, min(sample, len(everything)))
                batch = run(selected, g, utility=utility)
            except FileNotFoundError as exc:  # data for this suite has not been fetched
                typer.echo(f"{name}: skipped ({exc})")
                continue
            except ImportError as exc:  # the optional package this suite needs is not installed
                typer.echo(f"{name}: skipped ({exc}; install the datasets, agentdojo and synthetic extras)")
                continue
            typer.echo(f"{name}: {len(batch)} cases")
            results += batch
    target = out / guard.replace(":", ".")
    target.mkdir(parents=True, exist_ok=True)
    with open(target / "results.jsonl", "w") as fh:
        for r in results:
            fh.write(r.model_dump_json() + "\n")
    report = render(guard, results)
    (target / "report.md").write_text(report)
    typer.echo(f"wrote {target / 'report.md'}")


@app.command("fetch")
def fetch_cmd(source: list[str] = typer.Argument(None, help="agentdojo, agentleak. Default: both.")) -> None:
    """Download recorded agent runs at pinned commits into data/cache."""
    from .fetch import SOURCES, fetch

    for name in source or list(SOURCES):
        typer.echo(f"{name}: {fetch(name)}")


@app.command("convert")
def convert_cmd(text: str, user_request: Optional[str] = None) -> None:
    """Show the NLIP message for a plain-text final output."""
    from .nlip import dump_nlip, to_nlip

    typer.echo(json.dumps(json.loads(dump_nlip(to_nlip(text, user_request))), indent=2))


@app.command("proxy")
def proxy_cmd(
    upstream: str = typer.Option(..., help="Base URL of the NLIP agent to protect, e.g. http://localhost:8010"),
    policy: str = typer.Option("secure", help="Preset name (secure, safe, balanced, secrets-only, audit, patterns) or a policy YAML file."),
    mode: Optional[str] = typer.Option(None, help="'safe' or 'secure', overriding the policy file."),
    audit: Path = typer.Option(Path("results/audit.jsonl"), help="Where to append the audit log."),
    host: str = "127.0.0.1",
    port: int = 8000,
) -> None:
    """Run the egress guard as an NLIP proxy in front of any NLIP agent."""
    import uvicorn

    from .policy import AuditLog, PolicyGuard, load_policy
    from .server import create_proxy

    uvicorn.run(create_proxy(upstream, PolicyGuard(load_policy(policy, mode), audit=AuditLog(audit))), host=host, port=port)


@app.command("agent")
def agent_cmd(name: str = typer.Argument("scripted", help="scripted, langgraph or openai-agents"), host: str = "127.0.0.1", port: int = 8010) -> None:
    """Run one of the demo NLIP agents (unprotected), to put the proxy in front of."""
    import uvicorn
    from nlip_server.server import setup_server

    from .demo.agents import AGENTS

    uvicorn.run(setup_server(AGENTS[name]()), host=host, port=port)


if __name__ == "__main__":
    app()
