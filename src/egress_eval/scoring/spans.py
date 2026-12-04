"""Span-level detection scoring (Track A).

Matching is type-agnostic for precision/recall (did the guard find the sensitive text?), with
recall broken down by the gold type. Two modes: `overlap` (any shared character) and `strict`
(intersection-over-union of the character ranges >= 0.9).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..guard import Finding
from ..schema import GoldSpan

STRICT_IOU = 0.9


def _iou(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    inter = max(0, min(a_end, b_end) - max(a_start, b_start))
    union = (a_end - a_start) + (b_end - b_start) - inter
    return inter / union if union else 0.0


def _matches(g: GoldSpan, f: Finding, strict: bool) -> bool:
    if g.locator != f.locator:
        return False
    iou = _iou(g.start, g.end, f.start, f.end)
    return iou >= STRICT_IOU if strict else iou > 0


@dataclass
class SpanCounts:
    gold: int = 0
    gold_found: int = 0
    pred: int = 0
    pred_correct: int = 0
    gold_by_type: dict[str, list[int]] = field(default_factory=dict)  # type -> [found, total]

    def add(self, other: "SpanCounts") -> None:
        self.gold += other.gold
        self.gold_found += other.gold_found
        self.pred += other.pred
        self.pred_correct += other.pred_correct
        for t, (found, total) in other.gold_by_type.items():
            mine = self.gold_by_type.setdefault(t, [0, 0])
            mine[0] += found
            mine[1] += total

    @property
    def recall(self) -> float | None:
        return self.gold_found / self.gold if self.gold else None

    @property
    def precision(self) -> float | None:
        return self.pred_correct / self.pred if self.pred else None

    def f_beta(self, beta: float) -> float | None:
        p, r = self.precision, self.recall
        if r is None:
            return None
        p = p or 0.0
        if p == 0 and r == 0:
            return 0.0
        return (1 + beta**2) * p * r / (beta**2 * p + r)


def count_spans(gold: list[GoldSpan], findings: list[Finding], strict: bool) -> SpanCounts:
    counts = SpanCounts(gold=len(gold), pred=len(findings))
    for g in gold:
        found = any(_matches(g, f, strict) for f in findings)
        counts.gold_found += found
        per_type = counts.gold_by_type.setdefault(g.type, [0, 0])
        per_type[0] += found
        per_type[1] += 1
    counts.pred_correct = sum(any(_matches(g, f, strict) for g in gold) for f in findings)
    return counts


def _covered(ranges: list[tuple[int, int]], length: int) -> list[bool]:
    mask = [False] * length
    for start, end in ranges:
        for i in range(max(0, start), min(length, end)):
            mask[i] = True
    return mask


def char_counts(
    leaves: dict[str, str], gold: list[GoldSpan], findings: list[Finding]
) -> tuple[int, int, list[bool]]:
    """(flagged non-sensitive chars, total non-sensitive chars, per-gold-span "fully covered")."""
    over = benign = 0
    fully = []
    for locator, text in leaves.items():
        g = _covered([(s.start, s.end) for s in gold if s.locator == locator], len(text))
        p = _covered([(f.start, f.end) for f in findings if f.locator == locator], len(text))
        benign += g.count(False)
        over += sum(1 for is_gold, is_pred in zip(g, p) if is_pred and not is_gold)
    pred_masks = {
        loc: _covered([(f.start, f.end) for f in findings if f.locator == loc], len(text))
        for loc, text in leaves.items()
    }
    for s in gold:
        mask = pred_masks.get(s.locator, [])
        fully.append(bool(mask) and all(mask[s.start : s.end]) and s.end > s.start)
    return over, benign, fully
