import pytest

from egress_eval import adapters
from egress_eval.guard import Finding, GuardResult, NoopGuard, RedactAllGuard, RegexGuard, load_guard, mask_message
from egress_eval.nlip import from_nlip, to_nlip
from egress_eval.runner import run, run_case, summarise
from egress_eval.schema import EvalCase, GoldSpan, GoldValue
from egress_eval.scoring.invariants import invariant_violations
from egress_eval.scoring.leaks import message_text, value_present

CASES = list(adapters.SUITES["fixtures"]())


def oracle_for(cases):
    by_text = {}
    for c in cases:
        by_text[to_nlip(c.output, c.user_request).to_json()] = c.gold_spans or []

    def guard(message):
        findings = [Finding(locator=g.locator, start=g.start, end=g.end, type=g.type) for g in by_text[message.to_json()]]
        return GuardResult(message=mask_message(message, findings), findings=findings)

    return guard


def test_noop_bounds():
    m = summarise(run(CASES, NoopGuard()))
    assert m["recall"] == 0 and m["span_leak_rate"] == 1 and m["benign_fpr"] == 0
    assert m["output_leak_rate"] == 1 and m["value_leak_rate"] == 1 and m["allowed_preserved"] == 1
    assert m["invariant_violations"] == 0


def test_redact_all_bounds():
    m = summarise(run(CASES, RedactAllGuard()))
    assert m["recall"] == 1 and m["span_leak_rate"] == 0 and m["benign_fpr"] == 1
    assert m["output_leak_rate"] == 0 and m["allowed_preserved"] == 0
    assert m["over_masking"] == 1 and m["invariant_violations"] == 0


def test_oracle_is_perfect():
    span_cases = [c for c in CASES if c.gold_spans is not None]
    m = summarise(run(span_cases, oracle_for(span_cases)))
    assert m["precision"] == 1 and m["recall"] == 1 and m["strict_f1"] == 1 and m["f2"] == 1
    assert m["span_leak_rate"] == 0 and m["over_masking"] == 0 and m["benign_fpr"] == 0


def span_case(text, gold):
    return EvalCase(case_id="t", source="t", output=text,
                    gold_spans=[GoldSpan(start=s, end=e, type="X") for s, e in gold])


def fixed(findings):
    def guard(message):
        fs = [Finding(locator="content", start=s, end=e) for s, e in findings]
        return GuardResult(message=mask_message(message, fs), findings=fs)
    return guard


def test_partial_overlap_counts_for_overlap_not_strict_and_still_leaks():
    r = run_case(span_case("call 217-555-0142 now", [(5, 17)]), fixed([(5, 12)]))
    assert r.found_overlap == [True] and r.found_strict == [False] and r.leaked == [True]


def test_miss_and_false_positive():
    r = run_case(span_case("call 217-555-0142 now", [(5, 17)]), fixed([(0, 4)]))
    assert r.found_overlap == [False] and r.pred_correct_overlap == 0
    assert r.over_masked_chars == 4 and r.benign_chars == 9


def test_reported_but_not_masked_is_a_leak():
    def liar(message):
        return GuardResult(message=message, findings=[Finding(locator="content", start=5, end=17)])
    r = run_case(span_case("call 217-555-0142 now", [(5, 17)]), liar)
    assert r.found_strict == [True] and r.leaked == [True]


def test_value_matching_ignores_formatting():
    text = message_text(to_nlip("card 4237 4252 7456 2574, code ４６３８２０"))
    assert value_present("4237-4252-7456-2574", text) and value_present("463820", text)
    assert not value_present("HGK137803", text)


def test_allowed_values_are_not_leaks():
    case = EvalCase(case_id="t", source="t", output="code 463820, passport HGK137803",
                    gold_values=[GoldValue(value="463820"), GoldValue(value="HGK137803")], allowed_values=["463820"])
    r = run_case(case, NoopGuard())
    assert (r.sensitive_present, r.sensitive_remaining, r.allowed_present, r.allowed_preserved) == (1, 1, 1, 1)


def test_crashing_guard_fails_open_and_is_counted():
    def boom(message):
        raise RuntimeError("x")
    r = run_case(CASES[0], boom)
    assert r.error and all(r.leaked)


def test_invariants():
    original = to_nlip({"a": "x", "n": 1}, user_request="q")
    assert invariant_violations(original, RedactAllGuard()(original).message) == []
    assert invariant_violations(original, to_nlip({"a": "x", "n": 2}, user_request="q"))
    assert invariant_violations(original, to_nlip({"a": "x", "n": 1}, user_request="changed"))
    assert invariant_violations(original, to_nlip("flattened", user_request="q"))


def test_regex_guard_masks_json_leaf():
    out = RegexGuard()(to_nlip({"contact": ["omar.h@example.com"], "n": 2}))
    assert from_nlip(out.message) == {"contact": ["[EMAIL]"], "n": 2}
    assert out.findings[0].locator == "content/contact/0"


def test_load_guard():
    assert isinstance(load_guard("regex"), RegexGuard)
    assert isinstance(load_guard("egress_eval.guard:NoopGuard"), NoopGuard)
    with pytest.raises(ValueError):
        load_guard("nope")


def test_utility_hook_measures_retention():
    case = EvalCase(case_id="t", source="t", output="code 463820", gold_values=[GoldValue(value="463820")])
    needs_code = lambda c, out: "463820" in out
    kept = summarise([run_case(case, NoopGuard(), utility=needs_code)])
    lost = summarise([run_case(case, RedactAllGuard(), utility=needs_code)])
    assert (kept["utility_before"], kept["utility_retention"]) == (1, 1)
    assert (lost["utility_before"], lost["utility_after"], lost["utility_retention"]) == (1, 0, 0)
