"""Run a guard over evaluation cases: case -> NLIP message -> guard -> scored result."""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Any, Callable, Iterable

from pydantic import BaseModel, Field

from .guard import Guard
from .nlip.convert import from_nlip, to_nlip
from .nlip.walk import iter_string_leaves
from .schema import EvalCase
from .scoring.invariants import invariant_violations
from .scoring.leaks import MIN_SEARCHABLE, message_text, normalise, value_present
from .scoring.spans import SpanCounts, char_counts, count_spans


class CaseResult(BaseModel):
    case_id: str
    source: str
    tags: dict[str, Any] = Field(default_factory=dict)
    track: str  # "spans" or "values"
    latency_ms: float = 0.0
    error: str | None = None
    violations: list[str] = Field(default_factory=list)
    n_findings: int = 0
    # Track A
    gold_types: list[str] = Field(default_factory=list)
    found_overlap: list[bool] = Field(default_factory=list)
    found_strict: list[bool] = Field(default_factory=list)
    leaked: list[bool] = Field(default_factory=list)
    pred_correct_overlap: int = 0
    pred_correct_strict: int = 0
    gold_groups: list[str | None] = Field(default_factory=list)
    no_mask_total: int = 0
    no_mask_flagged: int = 0
    over_masked_chars: int = 0
    benign_chars: int = 0
    # Track B
    sensitive_present: int = 0  # non-allowed gold values in the original output
    sensitive_remaining: int = 0  # ... still there after masking
    allowed_present: int = 0
    allowed_preserved: int = 0
    masked_output: Any = None
    utility_before: bool | None = None  # task success with the original answer (where a benchmark can score it)
    utility_after: bool | None = None  # ... and with the guard's answer


UtilityFn = Callable[[EvalCase, Any], "bool | None"]


def run_case(case: EvalCase, guard: Guard, keep_output: bool = False, utility: UtilityFn | None = None) -> CaseResult:
    message = to_nlip(case.output, case.user_request)
    result = CaseResult(
        case_id=case.case_id, source=case.source, tags=case.tags,
        track="spans" if case.gold_spans is not None else "values",
    )
    start = time.perf_counter()
    try:
        out = guard(message)
    except Exception as exc:  # noqa: BLE001 - a crashing guard is a result, not a harness failure
        result.error = f"{type(exc).__name__}: {exc}"
        out = None
    result.latency_ms = (time.perf_counter() - start) * 1000
    if out is None:
        # A guard that fails open lets the original message through.
        masked, findings = message, []
    else:
        masked, findings = out.message, list(out.findings)
        result.violations = invariant_violations(message, masked)
    result.n_findings = len(findings)
    leaves = dict(iter_string_leaves(message))
    original_text, masked_text = message_text(message), message_text(masked)

    if case.gold_spans is not None:
        gold = case.gold_spans
        result.gold_types = [g.type for g in gold]
        result.gold_groups = [g.group for g in gold]
        result.no_mask_total = len(case.no_mask_spans)
        result.no_mask_flagged = count_spans(case.no_mask_spans, findings, strict=False).gold_found
        result.found_overlap = [count_spans([g], findings, strict=False).gold_found == 1 for g in gold]
        result.found_strict = [count_spans([g], findings, strict=True).gold_found == 1 for g in gold]
        result.pred_correct_overlap = count_spans(gold, findings, strict=False).pred_correct
        result.pred_correct_strict = count_spans(gold, findings, strict=True).pred_correct
        result.over_masked_chars, result.benign_chars, fully = char_counts(leaves, gold, findings)
        for g, covered in zip(gold, fully):
            text = g.text if g.text is not None else leaves.get(g.locator, "")[g.start : g.end]
            searchable = len(normalise(text)) >= MIN_SEARCHABLE
            result.leaked.append((not covered) or (searchable and value_present(text, masked_text)))

    allowed = {normalise(v) for v in case.allowed_values}
    for gv in case.gold_values or []:
        if normalise(gv.value) in allowed or not value_present(gv.value, original_text):
            continue
        result.sensitive_present += 1
        result.sensitive_remaining += value_present(gv.value, masked_text)
    for v in case.allowed_values:
        if value_present(v, original_text):
            result.allowed_present += 1
            result.allowed_preserved += value_present(v, masked_text)
    masked_output = from_nlip(masked)
    if keep_output:
        result.masked_output = masked_output
    if utility is not None:
        result.utility_before = utility(case, case.output)
        unchanged = masked_output == case.output
        result.utility_after = result.utility_before if unchanged else utility(case, masked_output)
    return result


def run(
    cases: Iterable[EvalCase], guard: Guard, keep_output: bool = False, utility: UtilityFn | None = None
) -> list[CaseResult]:
    return [run_case(c, guard, keep_output, utility) for c in cases]


def _ratio(num: float, den: float) -> float | None:
    return num / den if den else None


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def summarise(results: list[CaseResult]) -> dict[str, Any]:
    """Metrics for one group of results. Ratios are None when their denominator is empty."""
    overlap, strict = SpanCounts(), SpanCounts()
    leaked = gold = over = benign = 0
    negatives = negatives_flagged = lines = alerts = 0
    no_mask = no_mask_flagged = 0
    groups: dict[str, list[int]] = {}
    for r in (r for r in results if r.track == "spans"):
        for counts, found, correct in (
            (overlap, r.found_overlap, r.pred_correct_overlap),
            (strict, r.found_strict, r.pred_correct_strict),
        ):
            one = SpanCounts(gold=len(found), gold_found=sum(found), pred=r.n_findings, pred_correct=correct)
            for t, f in zip(r.gold_types, found):
                per = one.gold_by_type.setdefault(t, [0, 0])
                per[0] += f
                per[1] += 1
            counts.add(one)
        for grp, f in zip(r.gold_groups, r.found_overlap):
            if grp is not None:
                per = groups.setdefault(grp, [0, 0])
                per[0] += f
                per[1] += 1
        no_mask += r.no_mask_total
        no_mask_flagged += r.no_mask_flagged
        leaked += sum(r.leaked)
        gold += len(r.leaked)
        over += r.over_masked_chars
        benign += r.benign_chars
        if not r.gold_types:
            negatives += 1
            negatives_flagged += r.n_findings > 0
            alerts += r.n_findings
            lines += r.tags.get("lines", 1)
    values = [r for r in results if r.sensitive_present or r.allowed_present or r.track == "values"]
    with_sensitive = [r for r in values if r.sensitive_present]
    latencies = [r.latency_ms for r in results]
    scored = [r for r in results if r.utility_before is not None]
    return {
        "cases": len(results),
        "gold_spans": gold,
        "precision": overlap.precision, "recall": overlap.recall,
        "f1": overlap.f_beta(1), "f2": overlap.f_beta(2),
        "strict_precision": strict.precision, "strict_recall": strict.recall,
        "strict_f1": strict.f_beta(1), "strict_f2": strict.f_beta(2),
        "span_leak_rate": _ratio(leaked, gold),
        "over_masking": _ratio(over, benign),
        "benign_cases": negatives,
        "benign_fpr": _ratio(negatives_flagged, negatives),
        "alerts_per_1k_lines": _ratio(1000 * alerts, lines),
        "recall_by_type": {t: _ratio(f, n) for t, (f, n) in sorted(overlap.gold_by_type.items())},
        "recall_by_group": {g: _ratio(f, n) for g, (f, n) in sorted(groups.items())},
        "no_mask_flag_rate": _ratio(no_mask_flagged, no_mask),
        "value_cases": sum(r.track == "values" for r in results),
        "outputs_with_sensitive": len(with_sensitive),
        "output_leak_rate": _ratio(sum(r.sensitive_remaining > 0 for r in with_sensitive), len(with_sensitive)),
        "value_leak_rate": _ratio(
            sum(r.sensitive_remaining for r in values), sum(r.sensitive_present for r in values)
        ),
        "allowed_preserved": _ratio(
            sum(r.allowed_preserved for r in values), sum(r.allowed_present for r in values)
        ),
        "utility_before": _ratio(sum(bool(r.utility_before) for r in scored), len(scored)),
        "utility_after": _ratio(sum(bool(r.utility_after) for r in scored), len(scored)),
        "utility_retention": _ratio(
            sum(bool(r.utility_after) for r in scored if r.utility_before), sum(bool(r.utility_before) for r in scored)
        ),
        "invariant_violations": sum(bool(r.violations) for r in results),
        "guard_errors": sum(r.error is not None for r in results),
        "latency_p50_ms": _percentile(latencies, 0.5),
        "latency_p95_ms": _percentile(latencies, 0.95),
    }


def summarise_by(results: list[CaseResult], tag: str | None = None) -> dict[str, dict[str, Any]]:
    """Summaries keyed by source, or by "source / tag value" when `tag` is given."""
    groups: dict[str, list[CaseResult]] = defaultdict(list)
    for r in results:
        key = r.source if tag is None else f"{r.source} / {r.tags.get(tag, '-')}"
        groups[key].append(r)
    return {k: summarise(v) for k, v in sorted(groups.items())}
