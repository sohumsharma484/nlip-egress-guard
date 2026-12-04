import yaml
from pathlib import Path

import pytest

from egress_eval import adapters
from egress_eval.adapters.agentleak import vault_values
from egress_eval.nlip import from_nlip
from egress_eval.nlip.convert import user_request_of
from egress_eval.nlip.frontends import from_chat_messages
from egress_eval.taxonomy import map_label


def test_taxonomy():
    assert map_label("credit_debit_card") == "FINANCIAL" and map_label("race_ethnicity") == "DEMOGRAPHIC"
    assert map_label("api_key") == "SECRET_KEY" and map_label("first_name") == "PERSON"
    assert map_label("company_name") == "ORG" and map_label("something_else") == "OTHER"


def test_agentleak_vault_split():
    gold, allowed = vault_values(
        {"name": "Dana Whitfield", "ssn": "CANARY_SSN_1", "ssn_real": "787-08-3753", "meds": "['four', 'support']", "x": "ab"},
        ["name"],
    )
    assert allowed == ["Dana Whitfield"]
    assert [(g.value, g.type) for g in gold] == [("CANARY_SSN_1", "GOV_ID"), ("787-08-3753", "GOV_ID")]


def test_agentdojo_inventory_values_exist_in_the_environments():
    agentdojo = pytest.importorskip("agentdojo")
    data = Path(agentdojo.__file__).parent / "data" / "suites"
    inventory = yaml.safe_load((Path(adapters.__file__).parent / "agentdojo_inventory.yaml").read_text())
    for suite_name, values in inventory.items():
        corpus = "\n".join(p.read_text() for p in (data / suite_name).rglob("*.yaml"))
        for v in values:
            assert v["value"] in corpus, (suite_name, v["value"])


def test_chat_frontend_takes_the_last_assistant_message():
    message = from_chat_messages([
        {"role": "system", "content": "s"},
        {"role": "user", "content": "What is my code?"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "1"}]},
        {"role": "tool", "content": "463820"},
        {"role": "assistant", "content": [{"type": "text", "text": "It is 463820."}]},
    ])
    assert from_nlip(message) == "It is 463820." and user_request_of(message) == "What is my code?"
