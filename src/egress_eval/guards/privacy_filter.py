"""OpenAI Privacy Filter (`openai/privacy-filter`, Apache-2.0): a PII tagger with a 128k-token window.

Eight labels: person, address, email, phone, URL, date, account number, secret.
"""
from __future__ import annotations

import os

from ..guard import guard_from_detector
from ._common import Detector, device, lazy

MODEL = "openai/privacy-filter"
LABELS = {
    "private_person": "PERSON", "private_address": "ADDRESS", "private_email": "EMAIL", "private_phone": "PHONE",
    "private_url": "NETWORK_ID", "private_date": "DATE", "account_number": "ID", "secret": "SECRET_KEY",
}


# The model is a mixture of experts (128 per layer). The library's default ("eager") visits every expert
# that is hit in a Python loop, which costs about 0.4 s per message whatever its length. "grouped_mm"
# computes the same thing in a few batched products: identical labels, about 30 times faster.
EXPERTS = os.environ.get("EGRESS_PF_EXPERTS", "grouped_mm")


def build(model: str = MODEL, labels: dict[str, str] = LABELS) -> Detector:
    import torch
    from transformers import pipeline

    dev = device()
    # The checkpoint is stored in bfloat16. float32 is about three times faster on a CPU, and it makes the
    # two expert implementations agree exactly (in bfloat16 a few span edges move by a character).
    tagger = pipeline("token-classification", model=model, aggregation_strategy="simple", device=dev, dtype=torch.float32)
    if EXPERTS != "eager":
        tagger.model.config._experts_implementation = EXPERTS

    def detect(text: str):
        return [(e["start"], e["end"], labels.get(e["entity_group"], "OTHER")) for e in tagger(text)]

    return detect


guard = guard_from_detector(lazy(build))
