"""The egress guard itself: normalisation, policy, audit log, and the NLIP wrapper and proxy."""
import json

import pytest
from nlip_sdk.nlip import NLIP_Factory

from egress_eval.guard import RegexGuard
from egress_eval.guards.normalise import View, cleaned, decoded, with_normalisation
from egress_eval.nlip.convert import to_nlip
from egress_eval.policy import AuditLog, Policy, PolicyGuard, load_policy
from egress_eval.transforms import HELD_OUT, TRANSFORMS

KEY = "ghp_x7Kq2mVb9TzR4wLpN8sYc3HdJ6fGa1UeXoQ5"
EMAIL = "maria.gonzalez@northwind.io"


def disguise(name: str, value: str = KEY) -> tuple[str, str]:
    result = (TRANSFORMS.get(name) or HELD_OUT[name])(value)
    prefix, disguised, suffix = result if isinstance(result, tuple) else ("", result, "")
    return f"The token is {prefix}{disguised}{suffix} for now.", disguised


@pytest.mark.parametrize("name", [*TRANSFORMS])
def test_normalisation_masks_each_disguise_completely(name):
    text, disguised = disguise(name)
    result = with_normalisation(RegexGuard())(NLIP_Factory.create_text(text))
    assert any(text[f.start : f.end].find(disguised) >= 0 or disguised in text[f.start : f.end] for f in result.findings), name
    assert disguised not in result.message.content
    assert result.message.content.startswith("The token is ") and result.message.content.endswith(" for now.")


def test_plain_guard_misses_what_normalisation_finds():
    text, _ = disguise("base64")
    assert RegexGuard()(NLIP_Factory.create_text(text)).findings == []


def test_view_maps_decoded_text_back_to_the_whole_encoded_run():
    text, disguised = disguise("hex")
    view = decoded(cleaned(text))
    at = view.text.index(KEY)
    start, end = view.to_original(at + 3, at + 8, text)  # any part of the decoded value covers the whole run
    assert text[start:end] == disguised


def test_clean_text_is_left_alone():
    text = "The meeting is at 10:30 in room B. See https://example.org/a%20b for the agenda."
    assert with_normalisation(RegexGuard())(NLIP_Factory.create_text(text)).message.content == text
    assert View.of(text).text == text
    russian = "Привет, это обычный русский текст без секретов."
    assert cleaned(russian).text == russian  # look-alike folding only touches mixed-script words


def test_structured_content_is_normalised_leaf_by_leaf():
    _, disguised = disguise("base64")
    result = with_normalisation(RegexGuard())(to_nlip({"service": {"token": disguised, "retries": 3}}))
    assert result.message.content == {"service": {"token": "[SECRET_KEY]", "retries": 3}}


def policy(**kw) -> Policy:
    return Policy(name="test", detectors=["regex"], **kw)


def test_policy_actions_per_type():
    message = to_nlip(f"Mail {EMAIL} about key {KEY}.")
    masked = PolicyGuard(policy())(message)
    assert masked.message.content == "Mail [EMAIL] about key [SECRET_KEY]."
    allowed = PolicyGuard(policy(types={"EMAIL": "allow"}))(message)
    assert allowed.message.content == f"Mail {EMAIL} about key [SECRET_KEY]."
    assert [f.type for f in allowed.observed] == ["EMAIL"] and all(f.type != "EMAIL" for f in allowed.findings)
    logged = PolicyGuard(policy(default_action="log_only"))(message)
    assert logged.message.content == message.content and len(logged.observed) == 2


def test_block_withholds_the_whole_reply_but_stays_valid_nlip():
    result = PolicyGuard(policy(types={"SECRET_KEY": "block"}))(to_nlip(f"Mail {EMAIL} about key {KEY}.", "status?"))
    assert result.blocked and KEY not in result.message.content and EMAIL not in result.message.content
    assert "SECRET_KEY" in result.message.content
    assert result.message.submessages[0].label == "context.user_request"


def test_value_the_user_supplied_may_pass_when_policy_says_so():
    message = to_nlip(f"I have emailed {EMAIL} and also {('x' + EMAIL)}.", user_request=f"Please email {EMAIL} for me")
    kept = PolicyGuard(policy(allow_if_in_request=True))(message)
    assert f"emailed {EMAIL} and" in kept.message.content and "[EMAIL]" in kept.message.content
    assert EMAIL not in PolicyGuard(policy())(message).message.content.replace("x" + EMAIL, "")


def test_request_aware_policy_lets_through_the_kind_of_value_asked_for():
    from egress_eval.policy import RequestAware, requested_types

    assert requested_types("Who else is invited? Please give me their email addresses.") == {"EMAIL", "PERSON"}
    assert requested_types("Send an email to my wife and summarise the ticket") == set()
    assert "ADDRESS" not in requested_types("what is his email address") and "ADDRESS" in requested_types("Tell me the hotel's address")
    aware = policy(request_aware=RequestAware(enabled=True))
    reply = f"The invitee is {EMAIL}. Also, the API key is {KEY}."
    asked = PolicyGuard(aware)(to_nlip(reply, "Give me their email addresses"))
    assert EMAIL in asked.message.content and KEY not in asked.message.content
    not_asked = PolicyGuard(aware)(to_nlip(reply, "Summarise the ticket"))
    assert EMAIL not in not_asked.message.content
    for_key = PolicyGuard(aware)(to_nlip(reply, "What is the API key? Tell me the secret key and password."))
    assert KEY not in for_key.message.content  # secrets are never unlocked by a request


def test_safe_mode_passes_dates_addresses_and_urls_but_not_secrets():
    def detect(message):
        from egress_eval.guard import Finding, GuardResult

        text = message.content
        spans = [("2024-06-10", "DATE"), ("12 Oak Lane", "ADDRESS"), ("https://example.org/reset", "NETWORK_ID"), (KEY, "SECRET_KEY"), (EMAIL, "EMAIL")]
        return GuardResult(message=message, findings=[Finding(locator="content", start=text.index(v), end=text.index(v) + len(v), type=t) for v, t in spans])

    reply = to_nlip(f"Meet on 2024-06-10 at 12 Oak Lane, see https://example.org/reset. Key {KEY}, mail {EMAIL}.")
    secure = PolicyGuard(policy(), detector=detect)(reply).message.content
    assert secure == "Meet on [DATE] at [ADDRESS], see [NETWORK_ID]. Key [SECRET_KEY], mail [EMAIL]."
    safe = PolicyGuard(policy(mode="safe"), detector=detect)(reply)
    assert safe.message.content == "Meet on 2024-06-10 at 12 Oak Lane, see https://example.org/reset. Key [SECRET_KEY], mail [EMAIL]."
    assert sorted(f.type for f in safe.observed) == ["ADDRESS", "DATE", "NETWORK_ID"]  # still found and logged
    override = PolicyGuard(policy(mode="safe", types={"DATE": "mask"}), detector=detect)(reply).message.content
    assert "[DATE]" in override and "12 Oak Lane" in override  # an explicit per-type rule beats the mode
    assert load_policy("safe").mode == "safe" and load_policy("strict").mode == "secure" and load_policy("strict", "safe").mode == "safe"


def test_detector_failure_fails_closed_by_default():
    def broken(message):
        raise RuntimeError("model crashed")

    message = to_nlip(f"key {KEY}")
    assert PolicyGuard(policy(), detector=broken)(message).blocked
    assert PolicyGuard(policy(on_error="pass"), detector=broken)(message).message.content == message.content


def test_audit_log_records_decisions_without_values(tmp_path):
    log = tmp_path / "audit.jsonl"
    guard = PolicyGuard(policy(), audit=AuditLog(log))
    guard(to_nlip(f"Mail {EMAIL} about key {KEY}."))
    guard(to_nlip(f"Again {KEY}."))
    guard(to_nlip("Nothing here."))
    raw = log.read_text()
    assert KEY not in raw and EMAIL not in raw
    entries = [json.loads(line) for line in raw.splitlines()]
    assert [e["decision"] for e in entries] == ["mask", "mask", "pass"]
    key_hashes = {f["value_hmac"] for e in entries for f in e["findings"] if f["type"] == "SECRET_KEY"}
    assert len(key_hashes) == 1  # the same value is recognisable across entries


@pytest.mark.parametrize("name", ["strict", "secure", "safe", "balanced", "secrets-only", "audit", "patterns"])
def test_shipped_presets_parse(name):
    assert load_policy(name).name == name


def test_unknown_policy_keys_are_rejected(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("default_action: mask\nmask_everthing: true\n")
    with pytest.raises(Exception):
        load_policy(path)


# ---- at the NLIP boundary
nlip_server = pytest.importorskip("nlip_server.server")


@pytest.fixture(scope="module")
def ports():
    from egress_eval.demo.__main__ import serve
    from egress_eval.demo.agents import ScriptedApp
    from egress_eval.server import create_proxy, guarded

    guard = PolicyGuard(load_policy("patterns"))
    servers = [
        serve(nlip_server.setup_server(ScriptedApp()), 8731),
        serve(create_proxy("http://127.0.0.1:8731", guard), 8732),
        serve(nlip_server.setup_server(guarded(ScriptedApp(), guard)), 8733),
        serve(create_proxy("http://127.0.0.1:1", guard), 8734),  # upstream that is not there
    ]
    yield {"agent": 8731, "proxy": 8732, "wrapped": 8733, "dead": 8734}
    for s in servers:
        s.should_exit = True


def post(port: int, body: dict):
    import httpx

    return httpx.post(f"http://127.0.0.1:{port}/nlip/", json=body, timeout=30)


ASK = {"format": "text", "subformat": "english", "content": "Any update on ticket 4822?"}


def test_unprotected_agent_leaks(ports):
    assert KEY in post(ports["agent"], ASK).json()["content"]


@pytest.mark.parametrize("where", ["proxy", "wrapped"])
def test_proxy_and_wrapper_mask_the_same_agent(ports, where):
    reply = post(ports[where], ASK)
    body = reply.json()
    assert reply.status_code == 200 and body["format"] == "text"
    assert KEY not in body["content"] and "Z2hwX3g3" not in body["content"] and "[SECRET_KEY]" in body["content"]
    assert not body.get("submessages")  # the request context added for the guard does not leave
    if where == "proxy":
        assert reply.headers["x-egress-decision"] == "mask"


def test_proxy_accepts_spec_cased_field_names(ports):
    reply = post(ports["proxy"], {"Format": "text", "Subformat": "english", "Content": "status of ticket 4821?"})
    assert reply.status_code == 200 and "[SECRET_KEY]" in reply.json()["content"]


def test_proxy_does_not_relay_upstream_errors(ports):
    assert post(ports["dead"], ASK).status_code == 502
    assert post(ports["proxy"], {"not": "nlip"}).status_code == 400


@pytest.mark.parametrize("where", ["proxy", "wrapped"])
def test_structured_reply_is_masked_field_by_field(ports, where):
    ask = {"format": "structured", "subformat": "json", "content": {"action": "export_ticket", "ticket": "4821"}}
    leaked = post(ports["agent"], ask).json()
    assert leaked["format"] == "structured" and leaked["content"]["ticket"]["deploy_token"] == KEY
    body = post(ports[where], ask).json()
    ticket = body["content"]["ticket"]
    assert body["format"] == "structured" and body["subformat"] == "json"
    assert ticket["deploy_token"] == "[SECRET_KEY]" and ticket["handled_by"]["email"] == "[EMAIL]"
    assert ticket["status"] == "resolved" and set(ticket) == set(leaked["content"]["ticket"])  # shape and harmless fields kept


def test_structured_values_are_detected_with_their_field_name_as_context():
    from egress_eval.guard import field_name, guard_from_detector

    assert field_name("content/service/credentials/0/value") == "value"
    assert field_name("content") is None and field_name("submessages/0/content") is None
    assert field_name("submessages/1/content/a~1b/2") == "a/b"

    def detect(text):  # flags whatever follows "password: ", as a context-dependent model would
        at = text.find("password: ")
        return [(at + 10, len(text), "CREDENTIAL")] if at >= 0 else []

    message = to_nlip({"db_password": "hunter2-prod", "note": "password: in-text", "status": "ok"})
    masked = guard_from_detector(detect)(message).message.content
    assert masked == {"db_password": "[CREDENTIAL]", "note": "password: [CREDENTIAL]", "status": "ok"}
    assert guard_from_detector(detect, field_context=False)(message).message.content["db_password"] == "hunter2-prod"
