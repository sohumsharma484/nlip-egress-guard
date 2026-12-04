"""Helpers shared by the model wrappers."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable

Span = tuple[int, int, str]
Detector = Callable[[str], list[Span]]

CACHE = Path(os.environ.get("EGRESS_EVAL_CACHE", "data/cache"))


def device() -> str:
    """Apple GPU when present, else CUDA, else CPU. Override with EGRESS_EVAL_DEVICE."""
    if os.environ.get("EGRESS_EVAL_DEVICE"):
        return os.environ["EGRESS_EVAL_DEVICE"]
    import torch

    if torch.backends.mps.is_available():
        return "mps"
    return "cuda" if torch.cuda.is_available() else "cpu"


def clean_spans(text: str, spans: list[Span]) -> list[Span]:
    """Trim whitespace from span edges, drop empty spans, and join same-type spans that touch or overlap.

    Token-level models often return one entity as several abutting pieces with a leading space.
    """
    trimmed = []
    for start, end, type_ in spans:
        start, end = max(0, start), min(len(text), end)
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        if end > start:
            trimmed.append((start, end, type_))
    merged: list[list] = []
    for start, end, type_ in sorted(trimmed):
        if merged and merged[-1][2] == type_ and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end, type_])
    return [(s, e, t) for s, e, t in merged]


def chunked(detect: Detector, max_words: int, overlap_words: int) -> Detector:
    """Run `detect` over overlapping word windows of a long text and shift the offsets back.

    For models with a short input window that would otherwise silently ignore the rest of the text.
    """

    def run(text: str) -> list[Span]:
        words = [m.span() for m in re.finditer(r"\S+", text)]
        if len(words) <= max_words:
            return detect(text)
        spans: set[Span] = set()
        step = max_words - overlap_words
        for first in range(0, len(words), step):
            window = words[first : first + max_words]
            base, stop = window[0][0], window[-1][1]
            spans.update((s + base, e + base, t) for s, e, t in detect(text[base:stop]))
            if first + max_words >= len(words):
                break
        return sorted(spans)

    return run


def lazy(build: Callable[[], Detector]) -> Detector:
    """A detector whose model is loaded the first time it is called."""
    loaded: list[Detector] = []

    def detect(text: str) -> list[Span]:
        if not loaded:
            loaded.append(build())
        return clean_spans(text, loaded[0](text)) if text.strip() else []

    return detect
