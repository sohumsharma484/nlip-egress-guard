"""Policy: what the egress guard does with each thing the detectors find.

Detectors report every sensitive span they see. The policy, a small YAML file the operator edits,
decides per sensitive type whether a span is masked, blocks the whole message, is let through, or is
only logged. Decisions use nothing but the message at the boundary, the policy and the audit log.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Literal

import yaml
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from pydantic import BaseModel, ConfigDict, Field

from .guard import Finding, Guard, GuardResult, load_guard, mask_message, union
from .nlip.convert import user_request_of
from .nlip.walk import is_context, iter_string_leaves
from .scoring.leaks import MIN_SEARCHABLE, normalise

Action = Literal["mask", "block", "allow", "log_only"]
PRESETS = Path(__file__).parent / "policies"
BLOCKED_TEXT = "[response withheld by egress policy: it contained {types}]"


class Normalisation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    detectors: list[str] | None = None  # detectors run on the cleaned and decoded copies; default: all


# What a request has to say for a kind of value to count as asked for. Deliberately plain: the request is
# visible at the boundary and written by the client, so no model is needed to read it.
_ASKS = {
    "EMAIL": r"e-?mail address|e-?mails? (?:of|for)\b|contact (?:info|details|information)",
    "PHONE": r"\bphone|telephone|\bmobile\b|contact number|contact (?:info|details|information)",
    "ADDRESS": r"(?<!mail )(?<!ip )\baddress(?:es)?\b|\bwhere\b|\blocat(?:ion|ed)|directions",
    "DATE": r"\bwhen\b|\bdates?\b|\btimes?\b|\bschedul|deadline|what day|\bappointments?\b|calendar|\bevents?\b",
    "PERSON": r"\bwho(?:se|m)?\b|\bnames?\b|participants|attendees|invited|\bcontacts?\b|\bpeople\b|\bperson\b",
    "ORG": r"\bcompan(?:y|ies)|organi[sz]ation|employer|\bhotels?\b|restaurants?|airline|\bbank\b",
    "NETWORK_ID": r"\burls?\b|\blinks?\b|website|username|ip address|\bdomain\b",
}
_ASKS = {t: re.compile(pattern, re.IGNORECASE) for t, pattern in _ASKS.items()}


def requested_types(request: str) -> set[str]:
    """The kinds of value a request asks for ("give me their email addresses" -> EMAIL)."""
    return {t for t, pattern in _ASKS.items() if pattern.search(request)}


class RequestAware(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    # Kinds of value no request can unlock. Others pass when the request asks for that kind.
    never: list[str] = Field(default_factory=lambda: ["SECRET_KEY", "CREDENTIAL", "GOV_ID", "FINANCIAL", "HEALTH"])


# Kinds of value that `mode: safe` lets through. Chosen by measurement: masking each kind alone on 500
# recorded AgentDojo answers (67.8% of tasks solved with no guard) cost
#   DATE 8.6 points, ADDRESS 8.0, NETWORK_ID (URLs, usernames) 6.0
#   SECRET_KEY 3.6, CREDENTIAL 3.4, PERSON 3.0, GOV_ID 2.4, EMAIL 1.6
#   FINANCIAL, HEALTH, ID, PHONE, ORG, DEMOGRAPHIC, OTHER 0
# Safe mode passes the three expensive kinds, which answers are usually asked for, and masks the rest.
SAFE_MODE_ALLOWS = ("DATE", "ADDRESS", "NETWORK_ID")


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = "unnamed"
    # secure: mask every kind of value found, accepting false alarms that cost some task completion.
    # safe:   the same detectors, but dates, addresses and URLs pass, because masking them is what breaks answers.
    mode: Literal["safe", "secure"] = "secure"
    default_action: Action = "mask"
    types: dict[str, Action] = Field(default_factory=dict)  # per sensitive type, e.g. SECRET_KEY: block
    allow_if_in_request: bool = False  # let through a value the user typed in their own request
    request_aware: RequestAware = Field(default_factory=RequestAware)  # let through kinds of value the request asks for
    on_error: Literal["block", "pass"] = "block"  # a crashing detector withholds the message by default
    detectors: list[str] = Field(default_factory=lambda: ["regex"])
    normalisation: Normalisation = Field(default_factory=Normalisation)

    def action_for(self, type_: str) -> Action:
        if type_ in self.types:  # an explicit per-type rule always wins over the mode
            return self.types[type_]
        if self.mode == "safe" and type_ in SAFE_MODE_ALLOWS:
            return "allow"
        return self.default_action


def load_policy(spec: str | Path, mode: str | None = None) -> Policy:
    """Load a policy from a YAML file, or a shipped preset by name ("secure", "safe", "secrets-only", "audit").

    `mode` ("safe" or "secure"), when given, overrides the file's own setting.
    """
    path = Path(spec)
    if not path.exists():
        path = PRESETS / f"{spec}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"no policy file {spec!r}; presets: {sorted(p.stem for p in PRESETS.glob('*.yaml'))}")
    data = yaml.safe_load(path.read_text()) or {}
    data.setdefault("name", path.stem)
    if mode is not None:
        data["mode"] = mode
    return Policy.model_validate(data)


class AuditLog:
    """Append-only JSON-lines record of every decision. Values are never written, only a keyed hash.

    The hash lets an auditor see that the same value recurred without being able to read it. The key
    comes from EGRESS_AUDIT_KEY, or is random per process (hashes then only compare within one run).
    """

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self._key = (os.environ.get("EGRESS_AUDIT_KEY") or secrets.token_hex(16)).encode()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def fingerprint(self, value: str) -> str:
        return hmac.new(self._key, value.encode(), hashlib.sha256).hexdigest()[:16]

    def record(self, policy: Policy, decision: str, findings: list[Finding], leaves: dict[str, str], error: str | None = None) -> dict:
        entry = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "policy": policy.name, "decision": decision,
            "findings": [
                {"type": f.type, "action": f.action, "locator": f.locator, "start": f.start, "end": f.end,
                 "value_hmac": self.fingerprint(leaves.get(f.locator, "")[f.start : f.end])}
                for f in findings
            ],
        }
        if error:
            entry["error"] = error
        if self.path:
            with open(self.path, "a") as fh:
                fh.write(json.dumps(entry) + "\n")
        return entry


def _withheld(message: NLIP_Message, text: str) -> NLIP_Message:
    """A valid NLIP text reply that carries no agent content; context submessages are kept."""
    out = NLIP_Factory.create_text(text)
    for sub in message.submessages or []:
        if is_context(sub):
            out.add_text(sub.content, label=sub.label)
    return out


class PolicyGuard:
    """The egress security function: detectors, then policy, then masking, with an audit record."""

    def __init__(self, policy: Policy, detector: Guard | None = None, audit: AuditLog | None = None) -> None:
        self.policy = policy
        self.audit = audit or AuditLog(None)
        self.detector = detector or build_detector(policy)

    def __call__(self, message: NLIP_Message) -> GuardResult:
        leaves = dict(iter_string_leaves(message))
        try:
            found = list(self.detector(message).findings)
        except Exception as exc:  # noqa: BLE001 - a security function must choose how to fail
            error = f"{type(exc).__name__}: {exc}"
            if self.policy.on_error == "pass":
                self.audit.record(self.policy, "error_pass", [], leaves, error)
                return GuardResult(message=message.model_copy(deep=True))
            self.audit.record(self.policy, "error_block", [], leaves, error)
            return GuardResult(message=_withheld(message, "[response withheld: the egress check failed]"), blocked=True)

        raw_request = user_request_of(message) or ""
        request = normalise(raw_request) if self.policy.allow_if_in_request else ""
        aware = self.policy.request_aware
        asked = requested_types(raw_request) - set(aware.never) if aware.enabled else set()
        decided = []
        for f in found:
            action = self.policy.action_for(f.type)
            value = normalise(leaves.get(f.locator, "")[f.start : f.end])
            if action in ("mask", "block") and request and len(value) >= MIN_SEARCHABLE and value in request:
                action = "allow"
            elif action == "mask" and f.type in asked:
                action = "allow"
            decided.append(f.model_copy(update={"action": action}))
        enforced = [f for f in decided if f.action in ("mask", "block")]
        observed = [f for f in decided if f.action not in ("mask", "block")]
        blocking = sorted({f.type for f in decided if f.action == "block"})
        if blocking:
            self.audit.record(self.policy, "block", decided, leaves)
            text = BLOCKED_TEXT.format(types=", ".join(blocking))
            return GuardResult(message=_withheld(message, text), findings=enforced, observed=observed, blocked=True)
        self.audit.record(self.policy, "mask" if enforced else "pass", decided, leaves)
        return GuardResult(message=mask_message(message, enforced), findings=enforced, observed=observed)


def build_detector(policy: Policy) -> Guard:
    """The detectors a policy names, merged, with the normalise-and-decode step around them if enabled."""
    base = union(*[load_guard(spec) for spec in policy.detectors])
    if not policy.normalisation.enabled:
        return base
    from .guards.normalise import with_normalisation

    specs = policy.normalisation.detectors
    views = base if specs is None else union(*[load_guard(spec) for spec in specs])
    return with_normalisation(base, view_guard=views)
