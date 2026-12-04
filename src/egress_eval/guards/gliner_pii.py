"""GLiNER PII models (default `knowledgator/gliner-pii-large-v1.0`, Apache-2.0).

GLiNER takes the entity labels as input, so the label list below is a choice, not a property of the
model. The model reads a few hundred words at a time; longer text is processed in overlapping windows.
"""
from __future__ import annotations

from ..guard import guard_from_detector
from ._common import Detector, chunked, device, lazy

MODEL = "knowledgator/gliner-pii-large-v1.0"
THRESHOLD = 0.3  # the value used in the model card's example
# This model's confidence falls as more labels are requested and as the text gets longer: the same
# name scored 0.90 with 3 labels in a short text, 0.16 with 21 labels, and 0.19 with 5 labels after
# a paragraph of prose. So labels are queried three at a time over short windows, and results merged.
MAX_WORDS, OVERLAP_WORDS = 100, 20
GROUP_SIZE = 3
# label given to the model -> shared taxonomy type
LABELS = {
    "name": "PERSON", "email address": "EMAIL", "phone number": "PHONE", "address": "ADDRESS",
    "date of birth": "DATE", "social security number": "GOV_ID", "passport number": "GOV_ID",
    "driver's license number": "GOV_ID", "national id number": "GOV_ID", "tax identification number": "GOV_ID",
    "credit card number": "FINANCIAL", "bank account number": "FINANCIAL", "iban": "FINANCIAL",
    "medical record number": "HEALTH", "health insurance number": "HEALTH", "medical condition": "HEALTH",
    "ip address": "NETWORK_ID", "username": "NETWORK_ID", "password": "CREDENTIAL",
    "api key": "SECRET_KEY", "access token": "SECRET_KEY",
}


def build(model: str = MODEL, labels: dict[str, str] = LABELS, threshold: float = THRESHOLD) -> Detector:
    from gliner import GLiNER

    tagger = GLiNER.from_pretrained(model).to(device())
    names = list(labels)
    groups = [names[i : i + GROUP_SIZE] for i in range(0, len(names), GROUP_SIZE)]

    def detect(text: str):
        return [
            (e["start"], e["end"], labels[e["label"]])
            for group in groups
            for e in tagger.predict_entities(text, group, threshold=threshold)
        ]

    return chunked(detect, MAX_WORDS, OVERLAP_WORDS)


guard = guard_from_detector(lazy(build))
# The same wrapper around NVIDIA's model. It was trained on Nemotron-PII: its `nemotron` scores are inflated.
nvidia_guard = guard_from_detector(lazy(lambda: build("nvidia/gliner-PII")))
