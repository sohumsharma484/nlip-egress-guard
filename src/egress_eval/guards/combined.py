"""Combined candidates, built up one step at a time so each step's effect can be measured.

  guard            one PII model, one secrets model and the pattern rules, findings merged
  with_credsweeper ... plus CredSweeper
  with_presidio    ... plus Presidio (a second PII detector: spaCy NER and its own rules)
  normalised       ... plus the normalise-and-decode step (what the `strict` policy runs)
"""
from __future__ import annotations

from ..guard import RegexGuard, union
from . import cbx_secrets, credsweeper_guard, presidio_guard, privacy_filter
from .normalise import with_normalisation

guard = union(privacy_filter.guard, cbx_secrets.guard, RegexGuard())
fast = union(cbx_secrets.guard, credsweeper_guard.guard, RegexGuard())  # a few milliseconds per message
with_credsweeper = union(privacy_filter.guard, fast)
with_presidio = union(with_credsweeper, presidio_guard.guard)
normalised = with_normalisation(with_presidio, view_guard=fast)
fast_normalised = with_normalisation(fast)
