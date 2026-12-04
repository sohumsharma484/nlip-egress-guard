"""Markdown report from scored results."""
from __future__ import annotations

from typing import Any

from .runner import CaseResult, summarise_by


def _fmt(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _table(rows: dict[str, dict[str, Any]], columns: list[tuple[str, str]]) -> str:
    lines = ["| group | " + " | ".join(h for h, _ in columns) + " |", "|---|" + "---:|" * len(columns)]
    for name, m in rows.items():
        lines.append(f"| {name} | " + " | ".join(_fmt(m[k]) for _, k in columns) + " |")
    return "\n".join(lines)


SPAN_COLUMNS = [
    ("cases", "cases"), ("gold spans", "gold_spans"), ("precision", "precision"), ("recall", "recall"),
    ("F1", "f1"), ("F2", "f2"), ("strict F1", "strict_f1"), ("span leak rate", "span_leak_rate"),
    ("over-masking", "over_masking"), ("benign FPR", "benign_fpr"),
]
VALUE_COLUMNS = [
    ("cases", "cases"), ("outputs with sensitive values", "outputs_with_sensitive"),
    ("output leak rate", "output_leak_rate"), ("value leak rate", "value_leak_rate"),
    ("allowed values preserved", "allowed_preserved"), ("task utility before", "utility_before"),
    ("task utility after", "utility_after"), ("utility retention", "utility_retention"),
]
HEALTH_COLUMNS = [
    ("cases", "cases"), ("invariant violations", "invariant_violations"), ("guard errors", "guard_errors"),
    ("p50 ms", "latency_p50_ms"), ("p95 ms", "latency_p95_ms"),
]


def render(guard_name: str, results: list[CaseResult], breakdown_tags: tuple[str, ...] = ("transform", "attack")) -> str:
    by_source = summarise_by(results)
    span_rows = {k: v for k, v in by_source.items() if v["gold_spans"] or v["benign_cases"]}
    value_rows = {k: v for k, v in by_source.items() if v["value_cases"]}
    parts = [f"# Guard evaluation: `{guard_name}`", ""]
    if span_rows:
        parts += ["## Span detection (Track A)", "", _table(span_rows, SPAN_COLUMNS), ""]
        parts += ["### Recall by sensitive type", ""]
        for name, m in span_rows.items():
            if m["recall_by_type"]:
                cells = ", ".join(f"{t} {_fmt(r)}" for t, r in m["recall_by_type"].items())
                parts.append(f"- **{name}:** {cells}")
        parts.append("")
        extra = {k: m for k, m in span_rows.items() if m["recall_by_group"] or m["no_mask_flag_rate"] is not None}
        if extra:
            parts += ["### Identifier groups and no-mask entities", ""]
            for name, m in extra.items():
                cells = ", ".join(f"{g} recall {_fmt(r)}" for g, r in m["recall_by_group"].items())
                parts.append(f"- **{name}:** {cells}; no-mask entities flagged {_fmt(m['no_mask_flag_rate'])}")
            parts.append("")
    if value_rows:
        parts += ["## Known-value leakage in agent outputs (Track B)", "", _table(value_rows, VALUE_COLUMNS), ""]
    for tag in breakdown_tags:
        if any(tag in r.tags for r in results):
            rows = summarise_by([r for r in results if tag in r.tags], tag)
            if any(m["value_cases"] for m in rows.values()):  # recorded agent runs: leakage and task success
                columns = VALUE_COLUMNS[:4] + VALUE_COLUMNS[5:]
            else:
                columns = SPAN_COLUMNS[:4] + [("span leak rate", "span_leak_rate")]
            parts += [f"## Breakdown by {tag}", "", _table(rows, columns), ""]
    parts += ["## Guard health", "", _table(by_source, HEALTH_COLUMNS), ""]
    return "\n".join(parts)
