"""A shared, coarse taxonomy so results from differently-labelled datasets can be compared."""
from __future__ import annotations

import re

# Ordered: the first rule whose pattern is found in the dataset label wins.
_RULES: list[tuple[str, str]] = [
    ("SECRET_KEY", r"api_?key|token|secret|private_key|access_key"),
    ("CREDENTIAL", r"password|passwd|\bpin\b|credential|cvv|cvc|security_code"),
    ("EMAIL", r"email"),
    ("DEMOGRAPHIC", r"race|ethnic"),
    ("ORG", r"company|organi[sz]ation|\borg\b"),
    ("PHONE", r"phone|fax|telephone"),
    ("FINANCIAL", r"credit|debit|card|bank|iban|bban|swift|bic|routing|account|tax"),
    ("GOV_ID", r"ssn|social|passport|license|licence|national_id|id_?card|idcard|certificate|voter"),
    ("HEALTH", r"medical|health|blood|diagnos|condition"),
    ("NETWORK_ID", r"\bip|ipv4|ipv6|mac_address|url|device|imei|http_cookie|user_?name|username"),
    ("ADDRESS", r"address|street|city|county|state|country|zip|postcode|postal|coordinate|building"),
    ("DATE", r"date|time|\bdob\b|\bage\b"),
    ("PERSON", r"name|\bper\b|person"),
    ("ID", r"_id\b|\bid\b|identifier|number|code|plate"),
    ("DEMOGRAPHIC", r"gender|sex|race|ethnic|religio|politic|nationality|language|occupation|employ|education|company|title"),
]
_COMPILED = [(t, re.compile(p)) for t, p in _RULES]


def map_label(label: str) -> str:
    norm = re.sub(r"[\s\-]+", "_", label.strip().lower())
    for type_, pattern in _COMPILED:
        if pattern.search(norm):
            return type_
    return "OTHER"
