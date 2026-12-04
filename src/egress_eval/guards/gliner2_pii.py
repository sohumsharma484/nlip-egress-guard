"""Fastino GLiNER2 PII model (`fastino/gliner2-privacy-filter-PII-multi`, Apache-2.0).

Labels are given at run time, as with GLiNER. Not trained on any of this project's benchmark datasets.
"""
from __future__ import annotations

from ..guard import guard_from_detector
from ._common import Detector, chunked, device, lazy

MODEL = "fastino/gliner2-privacy-filter-PII-multi"
THRESHOLD = 0.5  # the value used in the model card's example
MAX_WORDS, OVERLAP_WORDS = 200, 40
GROUP_SIZE = 5  # labels queried per pass; see gliner_pii.py for why
LABELS = {
    "person": "PERSON", "email": "EMAIL", "phone_number": "PHONE", "address": "ADDRESS",
    "date_of_birth": "DATE", "ssn": "GOV_ID", "passport_number": "GOV_ID", "driver_license": "GOV_ID",
    "national_id": "GOV_ID", "tax_id": "GOV_ID", "credit_card_number": "FINANCIAL",
    "bank_account_number": "FINANCIAL", "iban": "FINANCIAL", "medical_record_number": "HEALTH",
    "ip_address": "NETWORK_ID", "username": "NETWORK_ID", "password": "CREDENTIAL",
    "api_key": "SECRET_KEY", "access_token": "SECRET_KEY", "secret": "SECRET_KEY",
}


def build(model: str = MODEL, labels: dict[str, str] = LABELS, threshold: float = THRESHOLD) -> Detector:
    from gliner2 import GLiNER2

    tagger = GLiNER2.from_pretrained(model)
    try:
        tagger = tagger.to(device())
    except Exception:  # noqa: BLE001 - stay on CPU if the model cannot be moved
        pass
    names = list(labels)
    groups = [names[i : i + GROUP_SIZE] for i in range(0, len(names), GROUP_SIZE)]

    def detect(text: str):
        return [
            (e["start"], e["end"], labels[label])
            for group in groups
            for label, entities in tagger.extract_entities(text, group, threshold=threshold, include_spans=True)
            .get("entities", {})
            .items()
            for e in entities
        ]

    return chunked(detect, MAX_WORDS, OVERLAP_WORDS)


guard = guard_from_detector(lazy(build))
