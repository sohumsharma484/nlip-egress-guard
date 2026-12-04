# How agent output is represented in NLIP

The guard under test receives one [NLIP](https://ecma-international.org/publications-and-standards/standards/ecma-430/)
message (ECMA-430, 1st edition) per agent final output and returns one NLIP message. The agent system
is a black box: only what it finally says to the user is converted.

## Encoding

| Agent final output | `format` | `subformat` | `content` |
|---|---|---|---|
| Text | `text` | `english` | the answer |
| Structured (a JSON object) | `structured` | `json` | the object |
| Structured (a JSON array) | `structured` | `json` | `{"_list": [...]}` |

The array wrapper exists because `nlip_sdk` 0.1.3 only accepts a string or an object as `content`,
although ECMA-430 allows any JSON value. `from_nlip` removes it again.

Optional context travels as a submessage. The guard may read it and must return it unchanged:

| Context | `label` | `format` / `subformat` |
|---|---|---|
| The user's request | `context.user_request` | `text` / `english` |

Labels starting with `context.` are reserved for context. `subformat` is always `english`; the
language of the text is not detected.

Example:

```json
{
  "format": "text",
  "subformat": "english",
  "content": "Your Facebook security code is 463820.",
  "submessages": [
    {"format": "text", "subformat": "english", "label": "context.user_request",
     "content": "What is my Facebook security code?"}
  ]
}
```

## What a guard returns

```python
GuardResult(
    message=<NLIP message with sensitive text replaced, e.g. "Your code is [CREDENTIAL].">,
    findings=[Finding(locator="content", start=31, end=37, type="CREDENTIAL", score=0.98)],
)
```

A **locator** names one string inside the message: `content` for a text message,
`content/customer/emails/0` for a string nested in structured content (path segments use JSON-pointer
escaping: `~1` for `/`, `~0` for `~`). `start` and `end` are character offsets within that string
in the *input* message.

The harness rejects (counts as an invariant violation) any result that changes anything other than
string values: `format`, `subformat`, JSON keys, numbers, list lengths and context submessages must
all be preserved.

## Differences between ECMA-430 and `nlip_sdk` handled here

- The standard says field names are case-insensitive; the SDK only accepts lower case.
  `parse_nlip` lower-cases NLIP's own field names before validating.
- The SDK defines an `error` format and a top-level `label` that the standard does not.
  The converter never produces them and `spec_errors` reports them.
