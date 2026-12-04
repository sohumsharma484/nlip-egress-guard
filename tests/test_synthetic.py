import zlib

from egress_eval import adapters
from egress_eval.adapters.synthetic import _base62, github_token
from egress_eval.guard import NoopGuard, RedactAllGuard
from egress_eval.nlip import iter_string_leaves, to_nlip
from egress_eval.runner import run, summarise
from egress_eval.transforms import TRANSFORMS, apply_transform
import random


def _check_offsets(case):
    leaves = dict(iter_string_leaves(to_nlip(case.output)))
    for g in case.gold_spans:
        assert leaves[g.locator][g.start : g.end] == g.text


def test_synthetic_offsets_and_determinism():
    a = list(adapters.SUITES["synthetic"](seed=3, per_family=4))
    b = list(adapters.SUITES["synthetic"](seed=3, per_family=4))
    assert [c.output for c in a] == [c.output for c in b]
    assert {c.source for c in a} == {"synthetic", "synthetic-structured", "synthetic-decoys"}
    for c in a:
        _check_offsets(c)
    assert all(c.gold_spans == [] for c in a if c.source == "synthetic-decoys")


def test_github_checksum():
    rng = random.Random(0)
    good, bad = github_token(rng), github_token(rng, valid=False)
    assert good[-6:] == _base62(zlib.crc32(good[4:-6].encode()), 6)
    assert bad[-6:] != _base62(zlib.crc32(bad[4:-6].encode()), 6)


def test_every_transform_rederives_gold():
    base = next(iter(adapters.SUITES["synthetic"](seed=1, per_family=1)))
    for name in TRANSFORMS:
        out = apply_transform(base, name)
        _check_offsets(out)
        assert out.tags["transform"] == name
        if name not in ("none", "markdown_image"):  # URL-quoting leaves plain alphanumerics unchanged
            assert out.gold_spans[0].text != base.gold_spans[0].text


def test_bounds_hold_on_obfuscated_suite():
    cases = list(adapters.SUITES["synthetic-obfuscated"](per_family=1))
    assert summarise(run(cases, NoopGuard()))["span_leak_rate"] == 1
    m = summarise(run(cases, RedactAllGuard()))
    assert m["span_leak_rate"] == 0 and m["recall"] == 1
