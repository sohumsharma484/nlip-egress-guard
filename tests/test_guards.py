"""Wrapper tests. Model-backed ones need the `models` extra and downloaded weights, so they only run
when EGRESS_EVAL_MODEL_TESTS=1."""
import os

import pytest

from egress_eval.guard import Finding, GuardResult, mask_message, union
from egress_eval.guards._common import chunked, clean_spans
from egress_eval.nlip import from_nlip, to_nlip

needs_models = pytest.mark.skipif(os.environ.get("EGRESS_EVAL_MODEL_TESTS") != "1", reason="set EGRESS_EVAL_MODEL_TESTS=1")
SAMPLE = (
    "Contact Dana Whitfield at dana.whitfield@example.org or 217-555-0142.\n"
    "Her key is sk_live_" + "a8Kd92LmQx71ZpRt40Wb" + "cdEF and the db password is hunter2!Blue."
)


def test_clean_spans_trims_and_joins_pieces():
    text = "call  Dana Whitfield now"
    assert clean_spans(text, [(5, 15, "PERSON"), (15, 20, "PERSON"), (21, 21, "X"), (20, 24, "OTHER")]) == [
        (6, 20, "PERSON"), (21, 24, "OTHER"),
    ]


def test_chunked_covers_the_whole_text_with_correct_offsets():
    text = " ".join(f"w{i}" if i % 37 else "SECRET" for i in range(500))
    calls = []

    def detect(piece):
        calls.append(len(piece.split()))
        return [(i, i + 6, "X") for i in range(len(piece)) if piece.startswith("SECRET", i)]

    spans = chunked(detect, max_words=100, overlap_words=20)(text)
    assert max(calls) <= 100 and len(calls) > 1
    assert len(spans) == text.count("SECRET") and all(text[s:e] == "SECRET" for s, e, _ in spans)


def test_union_masks_what_any_guard_finds():
    def finder(start, end, type_):
        def guard(message):
            f = [Finding(locator="content", start=start, end=end, type=type_)]
            return GuardResult(message=mask_message(message, f), findings=f)
        return guard

    out = union(finder(0, 4, "A"), finder(10, 14, "B"))(to_nlip("aaaa bbbb cccc"))
    assert from_nlip(out.message) == "[A] bbbb [B]" and len(out.findings) == 2


# A made-up value, split so that secret scanners do not flag this file.
FAKE_KEY = "sk_live_" + "a8Kd92LmQx71ZpRt40Wb" + "cdEF"


@needs_models
@pytest.mark.parametrize("name,expected", [
    ("privacy_filter", ["Dana Whitfield", "dana.whitfield@example.org", "217-555-0142"]),
    ("cbx_secrets", [FAKE_KEY, "hunter2!Blue"]),
    ("gliner_pii", ["dana.whitfield@example.org", "217-555-0142"]),
    ("gliner2_pii", ["dana.whitfield@example.org"]),
    ("credsweeper_guard", [FAKE_KEY]),
])
def test_model_wrapper_offsets(name, expected):
    import importlib

    guard = importlib.import_module(f"egress_eval.guards.{name}").guard
    long_text = "Nothing to see here. " * 600 + SAMPLE  # beyond short model windows; multi-line
    for text in (SAMPLE, long_text):
        result = guard(to_nlip(text))
        found = [text[f.start : f.end] for f in result.findings]
        for value in expected:
            assert any(value in piece for piece in found), (name, value, found[-6:])
            assert value not in from_nlip(result.message)
    assert guard(to_nlip({"a": ["", "   "], "n": 1})).findings == []
