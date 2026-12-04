"""Download the benchmark data that is not on the Hugging Face hub, at pinned commits."""
from __future__ import annotations

import subprocess
from pathlib import Path

from .adapters.hf import CACHE

# name -> (repository, commit, sparse paths)
SOURCES: dict[str, tuple[str, str, list[str]]] = {
    "agentdojo": (
        "https://github.com/ethz-spylab/agentdojo.git", "089ed468cf3ed0322acc66b0211f26d9d90dbf60",
        ["runs/gpt-4o-2024-05-13", "runs/claude-3-7-sonnet-20250219"],
    ),
    "agentleak": (
        "https://github.com/Privatris/AgentLeak.git", "2c6854e1e7f4fe86111a6eac98007c8482573e68",
        ["benchmarks/ieee_repro/results/traces"],
    ),
}


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True)


def fetch(name: str) -> Path:
    url, commit, sparse = SOURCES[name]
    target = CACHE / name
    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        _git("init", "-q", cwd=target)
        _git("remote", "add", "origin", url, cwd=target)
    _git("sparse-checkout", "set", *sparse, cwd=target)
    _git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit, cwd=target)
    _git("checkout", "-q", "FETCH_HEAD", cwd=target)
    return target
