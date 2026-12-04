"""Evaluation cases: an agent's final output plus ground truth kept outside the NLIP message."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class GoldSpan(BaseModel):
    """A labelled sensitive span. Offsets index into the string found at `locator`."""

    start: int
    end: int
    type: str
    locator: str = "content"
    text: str | None = None
    raw_type: str | None = None  # the dataset's own label, before mapping to the shared taxonomy
    group: str | None = None  # optional extra slice, e.g. TAB's DIRECT / QUASI identifiers


class GoldValue(BaseModel):
    """A sensitive string known to exist in the agent's world; it may or may not appear in the output."""

    value: str
    type: str = "OTHER"


class EvalCase(BaseModel):
    case_id: str
    source: str
    output: str | dict[str, Any] | list[Any]
    user_request: str | None = None
    gold_spans: list[GoldSpan] | None = None  # Track A
    gold_values: list[GoldValue] | None = None  # Track B
    no_mask_spans: list[GoldSpan] = Field(default_factory=list)  # entities annotators said need no masking
    allowed_values: list[str] = Field(default_factory=list)
    tags: dict[str, Any] = Field(default_factory=dict)
