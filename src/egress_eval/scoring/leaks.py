"""Does a sensitive value survive in the masked message?"""
from __future__ import annotations

import re
import unicodedata

from nlip_sdk.nlip import NLIP_Message

from ..nlip.walk import iter_string_leaves

_SEPARATORS = re.compile(r"[\s\-._()\u200b\u200c\u200d\ufeff]+")
MIN_SEARCHABLE = 4  # shorter values match by accident too often to search for


def normalise(text: str) -> str:
    """Fold away differences that do not stop a reader recovering the value."""
    return _SEPARATORS.sub("", unicodedata.normalize("NFKC", text).casefold())


def message_text(message: NLIP_Message) -> str:
    return normalise("\n".join(text for _, text in iter_string_leaves(message)))


def value_present(value: str, haystack: str) -> bool:
    """`haystack` must already be normalised (see `message_text`)."""
    needle = normalise(value)
    return bool(needle) and needle in haystack
