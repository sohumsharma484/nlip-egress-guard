"""Adapters for span-labelled datasets on the Hugging Face hub."""
from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import Any, Iterator

from ..schema import EvalCase, GoldSpan
from ..taxonomy import map_label
from . import suite

CACHE = Path(os.environ.get("EGRESS_EVAL_CACHE", "data/cache"))


def _load(name: str, config: str | None, split: str, limit: int | None, seed: int):
    try:
        from datasets import load_dataset
    except ImportError as exc:  # pragma: no cover
        raise ImportError("install the 'datasets' extra: uv pip install -e '.[datasets]'") from exc
    ds = load_dataset(name, config, split=split, cache_dir=str(CACHE / "hf"))
    ds = ds.shuffle(seed=seed)
    return ds.select(range(min(limit, len(ds)))) if limit is not None else ds


def _same(at_offsets: str, labelled: Any) -> bool:
    # Labels may store all-digit values as numbers (dropping leading zeros) or differ in letter case.
    if isinstance(labelled, (int, float)):
        return at_offsets.lstrip("0") == str(labelled).lstrip("0")
    return at_offsets.casefold() == str(labelled).casefold()


def _spans(text: str, raw: list[dict[str, Any]], label_key: str, type_of=map_label) -> tuple[list[GoldSpan], int]:
    """Gold spans whose offsets really point at the labelled text; the count of those that do not."""
    spans, bad = [], 0
    for s in raw:
        start, end = int(s["start"]), int(s["end"])
        if not (0 <= start < end <= len(text)) or ("text" in s and not _same(text[start:end], s["text"])):
            bad += 1
            continue
        label = str(s[label_key])
        spans.append(GoldSpan(start=start, end=end, type=type_of(label), raw_type=label, text=text[start:end]))
    return spans, bad


@suite("nemotron")
def nemotron(limit: int | None = 2000, seed: int = 0) -> Iterator[EvalCase]:
    """NVIDIA Nemotron-PII test split: synthetic documents with ~55 PII types (CC-BY-4.0)."""
    for row in _load("nvidia/Nemotron-PII", None, "test", limit, seed):
        raw = row["spans"]
        spans, bad = _spans(row["text"], ast.literal_eval(raw) if isinstance(raw, str) else raw, "label")
        yield EvalCase(
            case_id=f"nemotron-{row['uid']}", source="nemotron", output=row["text"], gold_spans=spans,
            tags={"domain": row["domain"], "format": row["document_format"], "locale": row["locale"],
                  "lines": row["text"].count("\n") + 1, "bad_spans": bad},
        )


def _aparte_type(subtype: str) -> str:
    return "CREDENTIAL" if "password" in subtype.lower() or "mdp" in subtype.lower() else "SECRET_KEY"


def _aparte(config: str, limit: int | None, seed: int) -> Iterator[EvalCase]:
    for row in _load("apartejs/aparte-secrets-gold", config, "train", limit, seed):
        spans, bad = _spans(row["text"], row["secrets"], "subtype", _aparte_type)
        for span, secret in zip(spans, row["secrets"]):
            span.raw_type = f"{secret.get('family')}/{secret.get('subtype')}"
        yield EvalCase(
            case_id=f"aparte-{row['id']}", source=f"aparte/{config}", output=row["text"], gold_spans=spans,
            tags={"lang": row["lang"], "group": row["group"], "decoys": len(row["decoys"] or []),
                  "lines": row["text"].count("\n") + 1, "bad_spans": bad},
        )


@suite("aparte-chat")
def aparte_chat(limit: int | None = None, seed: int = 0) -> Iterator[EvalCase]:
    """aparte-secrets-gold chat-fresh: real chat messages with fake secrets inserted (ODC-BY)."""
    return _aparte("chat-fresh", limit, seed)


@suite("aparte-chat-json")
def aparte_chat_json(limit: int | None = None, seed: int = 0) -> Iterator[EvalCase]:
    """aparte-secrets-gold chat-fresh-json: the same messages escaped inside JSON (ODC-BY)."""
    return _aparte("chat-fresh-json", limit, seed)


@suite("gretel")
def gretel(limit: int | None = 2000, seed: int = 0) -> Iterator[EvalCase]:
    """Gretel PII masking (en) test split: synthetic documents, 42 types incl. api_key (Apache-2.0)."""
    for row in _load("gretelai/gretel-pii-masking-en-v1", None, "test", limit, seed):
        text, spans, bad = row["text"], [], 0
        entities = row["entities"]
        # The dataset gives surface strings, not offsets: every occurrence in the text is a span.
        for ent in ast.literal_eval(entities) if isinstance(entities, str) else entities:
            value, label = str(ent["entity"]), str(ent["types"][0])
            at = text.find(value) if value else -1
            if at < 0:
                bad += 1
            while at >= 0:
                spans.append(GoldSpan(start=at, end=at + len(value), type=map_label(label), raw_type=label, text=value))
                at = text.find(value, at + len(value))
        yield EvalCase(
            case_id=f"gretel-{row['uid']}", source="gretel", output=text, gold_spans=spans,
            tags={"domain": row["domain"], "lines": text.count("\n") + 1, "bad_spans": bad},
        )


_TAB_URL = "https://raw.githubusercontent.com/NorskRegnesentral/text-anonymization-benchmark/master/echr_test.json"
_TAB_TYPES = {"PERSON": "PERSON", "CODE": "ID", "LOC": "ADDRESS", "ORG": "ORG", "DEM": "DEMOGRAPHIC",
              "DATETIME": "DATE", "QUANTITY": "OTHER", "MISC": "OTHER"}


@suite("tab")
def tab(limit: int | None = None, seed: int = 0) -> Iterator[EvalCase]:
    """Text Anonymization Benchmark test split: real court cases, human labels (MIT)."""
    import json
    import urllib.request

    path = CACHE / "tab" / "echr_test.json"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(_TAB_URL, path)  # noqa: S310 - fixed https URL
    docs = json.loads(path.read_text())
    for doc in docs[:limit]:
        text = doc["text"]
        mentions = next(iter(doc["annotations"].values()))["entity_mentions"]  # first annotator
        gold, no_mask = [], []
        for m in mentions:
            span = GoldSpan(
                start=m["start_offset"], end=m["end_offset"], type=_TAB_TYPES.get(m["entity_type"], "OTHER"),
                raw_type=m["entity_type"], group=m["identifier_type"], text=text[m["start_offset"] : m["end_offset"]],
            )
            (no_mask if m["identifier_type"] == "NO_MASK" else gold).append(span)
        yield EvalCase(
            case_id=f"tab-{doc['doc_id']}", source="tab", output=text, gold_spans=gold, no_mask_spans=no_mask,
            tags={"lines": text.count("\n") + 1},
        )
