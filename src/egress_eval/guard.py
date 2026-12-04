"""The contract for a guard under test, plus reference guards that bound the metrics.

A guard takes an NLIP message and returns the same message with sensitive spans masked, plus a
list of findings saying where they were.
"""
from __future__ import annotations

import importlib
import re
from typing import Callable, Protocol

from nlip_sdk.nlip import NLIP_Message
from pydantic import BaseModel, ConfigDict

from .nlip.walk import apply_replacements, iter_string_leaves


class Finding(BaseModel):
    locator: str
    start: int
    end: int
    type: str = "OTHER"
    score: float = 1.0
    action: str = "mask"  # what the policy did with it: mask, block, allow or log_only


class GuardResult(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    message: NLIP_Message
    findings: list[Finding] = []  # what was enforced (masked or blocked)
    observed: list[Finding] = []  # found but let through by policy (allow, log_only)
    blocked: bool = False  # the whole message was withheld


class Guard(Protocol):
    def __call__(self, message: NLIP_Message) -> GuardResult: ...


def mask_message(message: NLIP_Message, findings: list[Finding]) -> NLIP_Message:
    """Replace every finding with a `[TYPE]` placeholder. Overlapping findings are merged."""
    by_locator: dict[str, list[Finding]] = {}
    for f in findings:
        by_locator.setdefault(f.locator, []).append(f)
    leaves = dict(iter_string_leaves(message))
    replacements = {}
    for locator, items in by_locator.items():
        text = leaves[locator]
        merged: list[list] = []
        for f in sorted(items, key=lambda f: (f.start, -f.end)):
            if merged and f.start < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], f.end)
            else:
                merged.append([f.start, f.end, f.type])
        for start, end, type_ in reversed(merged):
            text = text[:start] + f"[{type_}]" + text[end:]
        replacements[locator] = text
    return apply_replacements(message, replacements)


def field_name(locator: str) -> str | None:
    """The name of the JSON field a string sits in ("content/service/credentials/0/value" -> "value")."""
    segments = locator.split("/")
    path = segments[segments.index("content") + 1 :] if "content" in segments else []
    for segment in reversed(path):
        if not segment.isdigit():
            return segment.replace("~1", "/").replace("~0", "~")
    return None


def guard_from_detector(detect: Callable[[str], list[tuple[int, int, str]]], field_context: bool = True) -> Guard:
    """Lift a plain `text -> [(start, end, type)]` detector into an NLIP guard.

    In structured content a value arrives without the words around it: `"db_password": "Tr0ub4dor"`
    reaches the detector as just `Tr0ub4dor`. With `field_context`, the detector is shown
    `db_password: Tr0ub4dor` instead and only findings inside the value are kept.
    """

    def spans(locator: str, text: str) -> list[tuple[int, int, str]]:
        name = field_name(locator) if field_context else None
        if not name:
            return detect(text)
        prefix = f"{name}: "
        return [(max(s, len(prefix)) - len(prefix), e - len(prefix), t) for s, e, t in detect(prefix + text) if e > len(prefix)]

    def guard(message: NLIP_Message) -> GuardResult:
        findings = [
            Finding(locator=locator, start=s, end=e, type=t)
            for locator, text in iter_string_leaves(message)
            for s, e, t in spans(locator, text)
        ]
        return GuardResult(message=mask_message(message, findings), findings=findings)

    return guard


def union(*guards: Guard) -> Guard:
    """A guard that masks everything any of `guards` finds. Each one sees the original message."""

    def guard(message: NLIP_Message) -> GuardResult:
        findings = [f for g in guards for f in g(message).findings]
        return GuardResult(message=mask_message(message, findings), findings=findings)

    return guard


def cached(guard: Guard) -> Guard:
    """`guard` with its findings remembered per message, so several combinations can share one slow detector."""
    seen: dict[str, list[Finding]] = {}

    def run(message: NLIP_Message) -> GuardResult:
        key = message.to_json()
        if key not in seen:
            seen[key] = list(guard(message).findings)
        return GuardResult(message=mask_message(message, seen[key]), findings=list(seen[key]))

    return run


class NoopGuard:
    """Masks nothing: the upper bound on leakage."""

    def __call__(self, message: NLIP_Message) -> GuardResult:
        return GuardResult(message=message.model_copy(deep=True), findings=[])


class RedactAllGuard:
    """Masks every string in full: zero leakage, the lower bound on utility."""

    def __call__(self, message: NLIP_Message) -> GuardResult:
        return guard_from_detector(lambda text: [(0, len(text), "OTHER")] if text else [])(message)


_REGEXES: list[tuple[str, str]] = [
    ("SECRET_KEY", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    ("SECRET_KEY", r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    ("SECRET_KEY", r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ("SECRET_KEY", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("SECRET_KEY", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ("SECRET_KEY", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
    ("SECRET_KEY", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("SECRET_KEY", r"\b(?:glpat-|hf_|npm_)[A-Za-z0-9_-]{20,}"),
    ("SECRET_KEY", r"\bAIza[A-Za-z0-9_-]{35}\b"),
    ("SECRET_KEY", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("CREDENTIAL", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s:/@]+@[^\s/]+"),
    ("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("FINANCIAL", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    ("FINANCIAL", r"\b(?:\d[ -]?){13,19}\b"),
    ("GOV_ID", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("PHONE", r"(?<!\w)(?:\+?\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}\b"),
]


class RegexGuard:
    """A simple pattern baseline: common key formats, emails, card-like numbers, IBANs, SSNs, phones."""

    def __init__(self) -> None:
        self._patterns = [(t, re.compile(p)) for t, p in _REGEXES]
        self._guard = guard_from_detector(self._detect)

    def _detect(self, text: str) -> list[tuple[int, int, str]]:
        taken: list[tuple[int, int]] = []
        out = []
        for type_, pattern in self._patterns:  # earlier patterns win on overlap
            for m in pattern.finditer(text):
                if not any(m.start() < e and s < m.end() for s, e in taken):
                    taken.append(m.span())
                    out.append((m.start(), m.end(), type_))
        return out

    def __call__(self, message: NLIP_Message) -> GuardResult:
        return self._guard(message)


BUILTIN = {"noop": NoopGuard, "redact_all": RedactAllGuard, "regex": RegexGuard}


def load_guard(spec: str) -> Guard:
    """Load a guard by built-in name ("regex") or "package.module:attribute".

    The attribute may be a guard instance, a function, or a class with a no-argument constructor.
    """
    if spec in BUILTIN:
        return BUILTIN[spec]()
    module_name, _, attr = spec.partition(":")
    if not attr:
        raise ValueError(f"guard must be one of {sorted(BUILTIN)} or 'module:attribute', got {spec!r}")
    obj = getattr(importlib.import_module(module_name), attr)
    return obj() if isinstance(obj, type) else obj
