"""Samsung CredSweeper (MIT): credential rules whose candidates are filtered by a small built-in model.

CredSweeper reports a line number and offsets within that line; they are converted to offsets in the
whole text here. It starts a helper process on first use, so run it from a module or script
(`python -m egress_eval.cli ...`), not from code piped to the interpreter.
"""
from __future__ import annotations

from ..guard import guard_from_detector
from ._common import Detector, lazy


def build() -> Detector:
    from credsweeper import CredSweeper, StringContentProvider

    scanner = CredSweeper()

    def detect(text: str):
        lines = text.split("\n")
        starts = [0]
        for line in lines:
            starts.append(starts[-1] + len(line) + 1)
        spans = []
        for candidate in scanner.file_scan(StringContentProvider(lines)):
            for found in candidate.line_data_list:
                if found.value_start is None or found.value_end is None or found.value_start < 0:
                    continue
                base = starts[found.line_num - 1]
                kind = "CREDENTIAL" if "password" in candidate.rule_name.lower() else "SECRET_KEY"
                spans.append((base + found.value_start, base + found.value_end, kind))
        return spans

    return detect


guard = guard_from_detector(lazy(build))
