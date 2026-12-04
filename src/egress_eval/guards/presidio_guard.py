"""Presidio (MIT; a community project, originally from Microsoft) with its default recognisers and the spaCy `en_core_web_lg` model.

Presidio is a widely used open-source PII detector, so it also serves as the "what people already
use" comparison. Needs `pip install presidio-analyzer` and
`python -m spacy download en_core_web_lg`.
"""
from __future__ import annotations

from ..guard import guard_from_detector
from ..taxonomy import map_label
from ._common import Detector, lazy

_TYPES = {
    "PERSON": "PERSON", "EMAIL_ADDRESS": "EMAIL", "PHONE_NUMBER": "PHONE", "LOCATION": "ADDRESS", "DATE_TIME": "DATE",
    "CREDIT_CARD": "FINANCIAL", "IBAN_CODE": "FINANCIAL", "US_BANK_NUMBER": "FINANCIAL", "CRYPTO": "FINANCIAL",
    "US_SSN": "GOV_ID", "US_PASSPORT": "GOV_ID", "US_DRIVER_LICENSE": "GOV_ID", "US_ITIN": "GOV_ID",
    "IP_ADDRESS": "NETWORK_ID", "URL": "NETWORK_ID", "MEDICAL_LICENSE": "HEALTH", "NRP": "DEMOGRAPHIC",
}


def build() -> Detector:
    from presidio_analyzer import AnalyzerEngine

    engine = AnalyzerEngine()

    def detect(text: str):
        return [(r.start, r.end, _TYPES.get(r.entity_type) or map_label(r.entity_type)) for r in engine.analyze(text=text, language="en")]

    return detect


guard = guard_from_detector(lazy(build))
