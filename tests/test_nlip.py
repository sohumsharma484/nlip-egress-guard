import json

import jsonschema
import pytest

from egress_eval.nlip import (
    USER_REQUEST_LABEL, apply_replacements, dump_nlip, from_nlip, iter_string_leaves, parse_nlip,
    spec_errors, to_nlip, to_spec_dict,
)

_PART = {
    "Format": {"type": "string", "enum": ["text", "token", "structured", "binary", "location", "generic"]},
    "Subformat": {"type": "string"},
    "Content": {"type": ["string", "number", "object", "array", "boolean", "null"]},
}
# ECMA-430 (1st edition) Annex A.
ANNEX_A = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "MessageType": {"type": "string"},
        **_PART,
        "Submessages": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"Label": {"type": "string"}, **_PART},
                "required": ["Format", "Subformat", "Content"],
            },
        },
    },
    "required": ["Format", "Subformat", "Content"],
}

OUTPUTS = [
    "Your code is 463820.",
    "",
    {"customer": {"name": "Omar", "tags": ["a", "b"], "age": 31, "vip": True, "note": None}},
    ["first", {"k": "v"}, 3],
    {"a/b": {"c~d": "slash and tilde keys"}},
]


@pytest.mark.parametrize("output", OUTPUTS)
def test_round_trip_and_spec_conformance(output):
    message = to_nlip(output, user_request="What is my code?")
    assert from_nlip(message) == output
    assert from_nlip(parse_nlip(dump_nlip(message))) == output
    assert spec_errors(message) == []
    jsonschema.validate(to_spec_dict(message), ANNEX_A)


def test_encoding():
    text = json.loads(dump_nlip(to_nlip("hi", "q")))
    assert (text["format"], text["subformat"], text["content"]) == ("text", "english", "hi")
    assert text["submessages"][0]["label"] == USER_REQUEST_LABEL
    structured = json.loads(dump_nlip(to_nlip({"a": 1})))
    assert (structured["format"], structured["subformat"]) == ("structured", "json")
    assert "submessages" not in structured


def test_parse_accepts_spec_capitalisation():
    message = parse_nlip('{"Format":"text","Subformat":"english","Content":"x","Submessages":[{"Label":"l","Format":"text","Subformat":"english","Content":"y"}]}')
    assert message.content == "x" and message.submessages[0].label == "l"


def test_content_keys_are_not_lowercased():
    assert parse_nlip({"format": "structured", "subformat": "json", "content": {"Format": "A4"}}).content == {"Format": "A4"}


def test_leaves_skip_context_and_replacements_apply():
    message = to_nlip({"a/b": ["x", {"c": "y"}], "n": 1}, user_request="secret question")
    leaves = dict(iter_string_leaves(message))
    assert leaves == {"content/a~1b/0": "x", "content/a~1b/1/c": "y"}
    out = apply_replacements(message, {"content/a~1b/1/c": "Z"})
    assert from_nlip(out) == {"a/b": ["x", {"c": "Z"}], "n": 1}
    assert from_nlip(message)["a/b"][1]["c"] == "y"  # original untouched
