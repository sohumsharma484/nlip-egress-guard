"""Normalise and decode before detecting, so a disguised value is seen in its plain form.

`with_normalisation(guard)` runs the guard on the message as it is, then on up to three rewritten
copies of every string, and maps whatever is found in a copy back to the characters of the original:

  cleaned   invisible characters dropped, full-width and other compatibility forms folded (NFKC),
            look-alike letters in mixed-script words folded to Latin, percent-encoding, HTML entities
            and backslash escapes decoded, "abc" + "def" joined, s p a c e d and d.o.t.t.e.d runs collapsed
  decoded   base64, base32 and hex runs in the cleaned copy replaced by what they decode to (when
            that is text; nested encodings are followed)
  shuffled  long tokens in the cleaned copy reversed, and rot13-shifted (pattern rules only)

Every character of a copy remembers the span of original characters it came from, so a finding in a
copy masks exactly the original characters that produced it (a whole encoded run, for a decoded hit).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote_to_bytes

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from ..guard import Finding, Guard, GuardResult, RegexGuard, mask_message
from ..nlip.walk import iter_string_leaves

# Letters of other scripts that render like a Latin letter. Folded only inside a word that also has
# ASCII letters or digits, so ordinary Russian or Greek text is left alone.
_LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "с": "c", "р": "p", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H",
    "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})
_ASCII_ALNUM = re.compile(r"[A-Za-z0-9]")
_PERCENT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_JOIN = re.compile(r"""(["'`])[ \t]*(?:\+|\.\.?|&|\|\|)[ \t]*(["'`])""")
_ENTITY = re.compile(r"&(?:#\d{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,30});")
_ESCAPE = re.compile(r"\\(?:u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2})")
# Single characters separated by one repeated separator: "s k _ l i v e", "s.k._.l.i.v.e", "s-k-_-l".
_SPACED_RUN = re.compile(r"(?<![A-Za-z0-9])\S([ \t.\-|,:;/*~·])(?:\S\1){6,}\S(?![A-Za-z0-9])")
_B32_RUN = re.compile(r"(?<![A-Za-z0-9])[A-Z2-7]{16,}={0,6}")
_HEX_RUN = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){8,}(?![0-9A-Za-z])")
_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_LONG_TOKEN = re.compile(r"""[^\s"'`<>()\[\]{},;=]{12,}""")
MAX_DECODE_DEPTH = 3
MIN_DECODED = 6


@dataclass
class View:
    """A rewritten copy of a string. Character j of `text` came from original[starts[j]:ends[j]]."""

    text: str
    starts: list[int]
    ends: list[int]
    joins: list[tuple[int, int]] = field(default_factory=list)  # original spans of removed `" + "` joiners

    @classmethod
    def of(cls, text: str) -> "View":
        return cls(text, list(range(len(text))), list(range(1, len(text) + 1)))

    def rewrite(self, edits: list[tuple[int, int, str]]) -> "View":
        """Replace text[a:b] with `new` for each (a, b, new); each new character maps to the whole replaced span."""
        if not edits:
            return self
        out, starts, ends, cursor = [], [], [], 0
        for a, b, new in sorted(edits):
            if a < cursor:
                continue  # overlapping edit: the earlier one wins
            out.append(self.text[cursor:a])
            starts += self.starts[cursor:a]
            ends += self.ends[cursor:a]
            out.append(new)
            starts += [self.starts[a]] * len(new)
            ends += [self.ends[b - 1]] * len(new)
            cursor = b
        out.append(self.text[cursor:])
        starts += self.starts[cursor:]
        ends += self.ends[cursor:]
        return View("".join(out), starts, ends, self.joins)

    def to_original(self, start: int, end: int, original: str) -> tuple[int, int]:
        a, b = min(self.starts[start:end]), max(self.ends[start:end])
        if any(a < js and je < b for js, je in self.joins):  # a joined literal: take its outer quotes too
            if a > 0 and original[a - 1] in "\"'`":
                a -= 1
            if b < len(original) and original[b] in "\"'`":
                b += 1
        return a, b


def _clean_characters(view: View) -> View:
    edits = []
    for i, ch in enumerate(view.text):
        if unicodedata.category(ch) == "Cf" or "︀" <= ch <= "️":
            edits.append((i, i + 1, ""))
        else:
            folded = unicodedata.normalize("NFKC", ch)
            if folded != ch:
                edits.append((i, i + 1, folded))
    view = view.rewrite(edits)
    edits = []
    for m in re.finditer(r"\S+", view.text):
        word = m.group()
        if _ASCII_ALNUM.search(word) and word.translate(_LOOKALIKES) != word:
            edits += [(m.start() + i, m.start() + i + 1, ch.translate(_LOOKALIKES)) for i, ch in enumerate(word)
                      if ch.translate(_LOOKALIKES) != ch]
    return view.rewrite(edits)


def _decode_percent(view: View) -> View:
    edits = []
    for m in _PERCENT_RUN.finditer(view.text):
        raw = unquote_to_bytes(m.group())
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(decoded) == len(raw):  # ASCII: one character per %XX, so the mapping can stay exact
            edits += [(m.start() + 3 * i, m.start() + 3 * i + 3, ch) for i, ch in enumerate(decoded)]
        else:
            edits.append((m.start(), m.end(), decoded))
    return view.rewrite(edits)


def _join_literals(view: View) -> View:
    joins = [(m.start(), m.end()) for m in _JOIN.finditer(view.text)]
    if not joins:
        return view
    recorded = view.joins + [(view.starts[a], view.ends[b - 1]) for a, b in joins]
    out = view.rewrite([(a, b, "") for a, b in joins])
    out.joins = recorded
    return out


def _decode_entities_and_escapes(view: View) -> View:
    edits = []
    for m in _ENTITY.finditer(view.text):
        plain = html.unescape(m.group())
        if plain != m.group():
            edits.append((m.start(), m.end(), plain))
    for m in _ESCAPE.finditer(view.text):
        try:
            edits.append((m.start(), m.end(), chr(int(m.group()[2:], 16))))
        except (ValueError, OverflowError):
            pass
    return view.rewrite(edits)


def _collapse_spaced(view: View) -> View:
    edits = []
    for m in _SPACED_RUN.finditer(view.text):
        edits += [(i, i + 1, "") for i in range(m.start() + 1, m.end(), 2)]
    return view.rewrite(edits)


def cleaned(text: str) -> View:
    view = View.of(text)
    for step in (_clean_characters, _decode_percent, _decode_entities_and_escapes, _join_literals, _collapse_spaced):
        view = step(view)
    return view


def _as_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < MIN_DECODED or any(unicodedata.category(ch) in ("Cc", "Cs", "Co", "Cn") and ch not in "\n\t" for ch in text):
        return None
    return text


def _decode_run(run: str, depth: int = 0) -> str | None:
    """What a base64, base32 or hex run decodes to, if that is readable text; nested encodings are followed."""
    decoded = None
    if _HEX_RUN.fullmatch(run):
        decoded = _as_text(bytes.fromhex(run))
    if decoded is None and _B32_RUN.fullmatch(run) and len(run) % 8 == 0:
        try:
            decoded = _as_text(base64.b32decode(run))
        except (binascii.Error, ValueError):
            decoded = None
    if decoded is None and _B64_RUN.fullmatch(run):
        body = run.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            decoded = _as_text(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
        except (binascii.Error, ValueError):
            decoded = None
    if decoded is None:
        return None
    if depth + 1 < MAX_DECODE_DEPTH:
        inner = _decode_run(decoded.strip(), depth + 1)
        if inner is not None:
            return inner
    return decoded


def decoded(view: View) -> View | None:
    edits = []
    for pattern in (_HEX_RUN, _B32_RUN, _B64_RUN):
        for m in pattern.finditer(view.text):
            plain = _decode_run(m.group())
            if plain is not None:
                edits.append((m.start(), m.end(), plain))
    return view.rewrite(edits) if edits else None


def shuffled_tokens(view: View) -> list[tuple[View, list[tuple[int, int]]]]:
    """Copies with every long token reversed, and with every long token rot13-shifted.

    Each comes with the spans (in the copy) that were changed.
    """
    spans = [m.span() for m in _LONG_TOKEN.finditer(view.text)]
    if not spans:
        return []
    chars, starts, ends = list(view.text), list(view.starts), list(view.ends)
    shifted = list(view.text)
    for a, b in spans:
        chars[a:b], starts[a:b], ends[a:b] = chars[a:b][::-1], starts[a:b][::-1], ends[a:b][::-1]
        shifted[a:b] = codecs.encode(view.text[a:b], "rot13")
    return [
        (View("".join(chars), starts, ends, view.joins), spans),
        (View("".join(shifted), list(view.starts), list(view.ends), view.joins), spans),
    ]


def with_normalisation(guard: Guard, view_guard: Guard | None = None, reverse_guard: Guard | None = None, reverse: bool = True) -> Guard:
    """`guard`, plus `view_guard` (default: the same guard) on the cleaned and decoded copies.

    The reversed and rot13 copies are checked by `reverse_guard`, by default the pattern rules alone:
    learned detectors raise false alarms on scrambled ordinary text, while a key still fits its pattern.
    """
    on_views = view_guard or guard
    on_reversed = reverse_guard or RegexGuard()

    def findings_in(view: View, original: str, locator: str, within: list[tuple[int, int]] | None = None, using: Guard | None = None) -> list[Finding]:
        out = []
        for f in (using or on_views)(NLIP_Factory.create_text(view.text)).findings:
            if within is not None and not any(f.start < b and a < f.end for a, b in within):
                continue
            start, end = view.to_original(f.start, f.end, original)
            if start < end:
                out.append(Finding(locator=locator, start=start, end=end, type=f.type, score=f.score))
        return out

    def run(message: NLIP_Message) -> GuardResult:
        findings = list(guard(message).findings)
        for locator, text in iter_string_leaves(message):
            if not text.strip():
                continue
            clean = cleaned(text)
            if clean.text != text:
                findings += findings_in(clean, text, locator)
            plain = decoded(clean)
            if plain is not None:
                findings += findings_in(plain, text, locator)
            for copy, changed in shuffled_tokens(clean) if reverse else []:
                # Only tokens not already covered by a finding: a reversed email is still an email, and so on.
                taken = [(f.start, f.end) for f in findings if f.locator == locator]
                fresh = []
                for a, b in changed:
                    start, end = copy.to_original(a, b, text)
                    if not any(ts <= start and end <= te for ts, te in taken):
                        fresh.append((a, b))
                if fresh:
                    findings += findings_in(copy, text, locator, within=fresh, using=on_reversed)
        findings = list({(f.locator, f.start, f.end, f.type): f for f in findings}.values())
        return GuardResult(message=mask_message(message, findings), findings=findings)

    return run
