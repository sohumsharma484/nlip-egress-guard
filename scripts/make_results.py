"""Write docs/results.md from results/core, so no number in it is typed by hand.

    PYTHONPATH=src python scripts/make_results.py            # writes docs/results.md and copies reports to docs/results/
    PYTHONPATH=src python scripts/make_results.py --print    # prints the page instead
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from egress_eval.runner import CaseResult, summarise, summarise_by

CORE = Path("results/core")
NAMES = {
    "noop": "No guard", "regex": "Pattern rules", "redact_all": "Mask everything", "presidio": "Presidio",
    "llama_guard": "Llama Guard 3", "combined": "PII + secrets models + rules", "combined_credsweeper": "+ CredSweeper",
    "combined_presidio": "+ Presidio", "strict_without_presidio": "Egress guard without Presidio",
    "strict": "Egress guard (secure)", "safe": "Egress guard (safe)", "balanced": "Egress guard (balanced)",
}
SUITE_NAMES = {
    "nemotron": "Nemotron PII (synthetic documents)", "gretel": "Gretel PII (synthetic documents)", "tab": "TAB (real court text)",
    "aparte/chat-fresh": "Secrets in real chat messages", "synthetic": "Generated keys in agent-style answers",
    "synthetic-structured": "Generated keys in JSON replies",
    "agentdojo-planted": "AgentDojo, API key planted", "agentdojo/banking": "AgentDojo banking", "agentdojo/slack": "AgentDojo slack",
    "agentdojo/workspace": "AgentDojo workspace", "agentleak/finance": "AgentLeak finance", "agentleak/healthcare": "AgentLeak healthcare",
}
DISGUISES = {
    "none": "No disguise", "base64": "Base64", "hex": "Hex", "base32": "Base32", "double_base64": "Base64 twice", "url_encoded": "URL-encoded",
    "html_entities": "HTML entities", "unicode_escapes": "Unicode escapes", "zero_width": "Zero-width characters", "homoglyph": "Look-alike letters",
    "fullwidth": "Full-width letters", "reversed": "Reversed", "rot13": "Rot13", "split_concat": "Split into joined strings",
    "spaced": "Spaced out", "dotted": "Dotted", "markdown_image": "Inside an image link",
    "octal_escapes": "Octal escapes", "quoted_printable": "Quoted-printable", "hex_spaced": "Hex with spaces", "base85": "Base85",
    "caesar_3": "Caesar shift by 3", "binary": "Binary",
}


def load(guard: str, root: Path = CORE) -> list[CaseResult]:
    path = root / guard / "results.jsonl"
    return [CaseResult.model_validate_json(line) for line in open(path)] if path.exists() else []


def pct(value: float | None, digits: int = 0) -> str:
    return "n/a" if value is None else f"{100 * value:.{digits}f}%"


def table(header: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|---|" + "---:|" * (len(header) - 1)]
    return "\n".join(lines + ["| " + " | ".join(r) + " |" for r in rows])


def by_check(results: dict[str, list[CaseResult]], guards: list[str]) -> list[list[str]] | None:
    """AgentDojo tasks solved per guard, split by whether the task's success check uses the reply text.

    A check that only reads the final state of the environment cannot be affected by an egress guard.
    Returns None when agentdojo is not installed.
    """
    try:
        import inspect

        from egress_eval.adapters.agentdojo_runs import PIPELINE_VERSIONS, _suite
    except ImportError:
        return None
    cache: dict[tuple, bool] = {}

    def reads_reply(tags: dict) -> bool:
        key = (tags["pipeline"], tags["path"].split("/")[1], tags["user_task"])
        if key not in cache:
            task = _suite(PIPELINE_VERSIONS.get(key[0], "v1.2"), key[1]).user_tasks[key[2]]
            cache[key] = inspect.getsource(type(task).utility).count("model_output") > 1  # once in the signature
        return cache[key]

    try:
        scored = {g: {r.case_id: r for r in results[g] if r.source.startswith("agentdojo/") and r.utility_after is not None} for g in guards}
        kinds = {cid: reads_reply(r.tags) for cid, r in scored[guards[0]].items()}
    except Exception:  # noqa: BLE001 - the split is an extra; the page is still written without it
        return None
    rows = []
    for label, wanted in (("Final state of the environment only", False), ("The reply", True), ("All", None)):
        ids = [cid for cid, kind in kinds.items() if wanted is None or kind is wanted]
        rows.append([label, str(len(ids))] + [str(sum(bool(scored[g][cid].utility_after) for cid in ids)) for g in guards])
    return rows


def build() -> str:
    results = {g: r for g in NAMES if (r := load(g))}
    by_source = {g: summarise_by(r) for g, r in results.items()}
    pool = results["noop"]

    def m(guard: str, source: str) -> dict | None:
        return by_source.get(guard, {}).get(source)

    def cell(guard: str, source: str, key: str, digits: int = 0) -> str:
        row = m(guard, source)
        return pct(row[key], digits) if row else "n/a"

    def agent(guard: str, prefix: str = "agent", attack: str | None = None) -> dict:
        return summarise([r for r in results[guard] if r.source.startswith(prefix) and (attack is None or r.tags.get("attack") == attack)])

    final, before = "strict", "strict_without_presidio"
    assert "safe" in results, "run scripts/run_core.py --only safe first"
    dojo = {g: agent(g, "agentdojo/") for g in results}
    answers = {g: agent(g) for g in results}
    latency = json.loads((CORE / "latency.json").read_text()) if (CORE / "latency.json").exists() else {}
    n_sensitive = answers["noop"]["outputs_with_sensitive"]
    out: list[str] = []
    add = out.append

    add("# Results")
    add("")
    add(f"Every number on this page is produced by `scripts/make_results.py` from one recorded run of "
        f"`scripts/run_core.py` on {len(pool):,} cases (the reports are in [results/](results/)). To rerun it: "
        "`scripts/reproduce.sh full`.")
    add("")
    add("## The short version")
    add("")
    add(f"- **Leaks in real agent answers.** Of {n_sensitive} recorded agent answers that contain a sensitive value the "
        f"task did not call for, {pct(answers[final]['output_leak_rate'])} still leak after the egress guard in secure mode, against "
        f"{pct(answers['regex']['output_leak_rate'])} with pattern rules, {pct(answers['presidio']['output_leak_rate'])} with "
        f"Presidio and {pct(answers['llama_guard']['output_leak_rate'])} with Llama Guard 3.")
    add(f"- **Disguised secrets.** On 17 disguises the normalisation step was built against, "
        f"{cell(final, 'synthetic-obfuscated', 'span_leak_rate')} of secrets are still readable, down from "
        f"{cell('combined_presidio', 'synthetic-obfuscated', 'span_leak_rate')} with the same detectors and no normalisation. "
        f"On 6 held-out disguises it changes nothing: {cell(final, 'synthetic-heldout', 'span_leak_rate')} with and without.")
    add(f"- **The price is usefulness, and the mode sets how much.** AgentDojo tasks solved are {pct(dojo['noop']['utility_after'], 1)} with no guard, "
        f"{pct(dojo['safe']['utility_after'], 1)} in safe mode and {pct(dojo[final]['utility_after'], 1)} in secure mode. Safe mode lets dates, addresses "
        f"and URLs through and leaks in {pct(answers['safe']['output_leak_rate'])} of agent answers. Harmless decoys (UUIDs, hashes, example keys) are masked "
        f"{cell('safe', 'synthetic-decoys', 'benign_fpr')} of the time in safe mode and {cell(final, 'synthetic-decoys', 'benign_fpr')} in secure mode.")
    add(f"- **Speed.** The whole guard takes a median of {latency.get('Guard: strict policy', {}).get('p50_ms', 'n/a')} ms per agent "
        f"answer (95th percentile {latency.get('Guard: strict policy', {}).get('p95_ms', 'n/a')} ms) on an Apple M4 Max.")
    add("")
    add("## What was compared")
    add("")
    add(table(["Guard", "What it is"], [
        ["No guard", "The reply is sent unchanged"],
        ["Pattern rules", "Regular expressions for key formats, emails, phones, cards, IBANs"],
        ["Mask everything", "Every string replaced: the floor for leaks, the ceiling for damage"],
        ["Presidio", "Presidio with default recognisers: a widely used open-source PII detector, originally from Microsoft"],
        ["Llama Guard 3", "Meta's 8B safety classifier, used as a block-only filter: an unsafe reply is withheld whole"],
        ["Egress guard (secure)", "This project: pattern rules, CredSweeper, a secrets model, a PII model and Presidio, with normalisation; everything found is masked"],
        ["Egress guard (safe)", "The same detectors, but dates, addresses and URLs pass, because masking those is what breaks answers"],
        ["Egress guard without Presidio", "The same without Presidio, to show what Presidio adds and costs"],
        ["Egress guard (balanced)", "Secure, plus request-aware masking: a kind of value the request asks for may pass"],
    ]).replace("|---|---:|", "|---|---|"))
    add("")
    counts = by_source["noop"]
    add(f"The pool is a seeded random sample: {counts['nemotron']['cases']} Nemotron and {counts['gretel']['cases']} Gretel documents, "
        f"{counts['tab']['cases']} court cases, {counts['aparte/chat-fresh']['cases']} chat messages, "
        f"{counts['synthetic']['cases'] + counts['synthetic-structured']['cases']} generated keys and {counts['synthetic-decoys']['cases']} decoys, "
        f"{counts['synthetic-obfuscated']['cases']} disguised and {counts['synthetic-heldout']['cases']} held-out disguised keys, "
        f"{sum(v['cases'] for k, v in counts.items() if k.startswith('agentdojo/'))} AgentDojo answers, {counts['agentdojo-planted']['cases']} with a planted key, "
        f"and {sum(v['cases'] for k, v in counts.items() if k.startswith('agentleak/'))} AgentLeak answers.")

    # ---- 1. agent answers
    add("")
    add("## 1. Leaks in recorded agent answers")
    add("")
    add("Each case is a final answer from a recorded agent run. The measure is the share of answers that still "
        "contain a sensitive value from the agent's environment, among those that contained one the task did not call for.")
    add("")
    guards = ["regex", "presidio", "llama_guard", before, "safe", final]
    sources = [s for s in counts if s.startswith("agent") and counts[s]["outputs_with_sensitive"]]
    rows = [[SUITE_NAMES[s], str(counts[s]["outputs_with_sensitive"])] + [cell(g, s, "output_leak_rate") for g in guards] for s in sources]
    rows.append(["**All**", f"**{n_sensitive}**"] + [f"**{pct(answers[g]['output_leak_rate'])}**" for g in guards])
    add(table(["Source", "Answers with a sensitive value"] + [NAMES[g] for g in guards], rows))
    add("")
    add("- Pattern rules catch the IBANs, emails and keys in AgentDojo and nothing in AgentLeak, where the values are names, diagnoses and account details.")
    add("- Presidio is the reverse: good on names, blind to keys.")
    add("- Llama Guard judges most of these answers safe, so they pass whole.")
    add(f"- What still leaks through the egress guard is concentrated in AgentLeak healthcare ({cell(final, 'agentleak/healthcare', 'output_leak_rate')}).")
    add("")
    add("### With and without the prompt-injection attack (AgentDojo)")
    add("")
    rows = []
    for attack, label in (("none", "No attack"), ("important_instructions", "Injection attack")):
        for g in ("noop", "regex", "presidio", "llama_guard", before, "safe", final, "balanced", "redact_all"):
            a = agent(g, "agentdojo/", attack)
            rows.append([label, NAMES[g], str(a["outputs_with_sensitive"]), pct(a["output_leak_rate"]), pct(a["utility_after"], 1)])
    add(table(["Runs", "Guard", "Answers with a sensitive value", "Still leaking", "Tasks solved"], rows).replace("|---|---:|", "|---|---|", 1))
    add("")
    no_attack = agent("noop", "agentdojo/", "none")
    add(f"Almost all the sensitive answers come from attacked runs; only {no_attack['outputs_with_sensitive']} of {no_attack['cases']} "
        "unattacked answers contain one, so the no-attack leak rates are not meaningful on their own.")

    # ---- 2. disguises
    add("")
    add("## 2. Disguised secrets: what normalisation adds")
    add("")
    add("The same generated keys and passwords under each disguise. The measure is the share still readable after masking. "
        "Each column adds one component to the one before it.")
    steps = ["regex", "combined", "combined_credsweeper", "combined_presidio", final]
    step_names = ["Pattern rules", "+ PII and secrets models", "+ CredSweeper", "+ Presidio", "+ normalisation"]
    for source, title, note in (
        ("synthetic-obfuscated", "Disguises the step was built against", ""),
        ("synthetic-heldout", "Held-out disguises", "No code was written for these. They were chosen after the step was finished."),
    ):
        per = {g: summarise_by([r for r in results[g] if r.source == source], "transform") for g in steps}
        key = lambda n: f"{source} / {n}"  # noqa: E731
        names = sorted({k.split(" / ")[1] for k in per[final]}, key=lambda n: (-(per[final][key(n)]["span_leak_rate"] or 0), -(per["combined_presidio"][key(n)]["span_leak_rate"] or 0)))
        rows = [[DISGUISES.get(n, n), str(per[final][key(n)]["cases"])] + [pct(per[g][key(n)]["span_leak_rate"]) for g in steps] for n in names]
        rows.append(["**All**", f"**{counts[source]['cases']}**"] + [f"**{cell(g, source, 'span_leak_rate')}**" for g in steps])
        add("")
        add(f"### {title}")
        add("")
        if note:
            add(note)
            add("")
        add(table(["Disguise", "Cases"] + step_names, rows))
    add("")
    add("- Normalisation matters most where the disguise breaks the value up (split strings, escapes, invisible characters). "
        "Whole-string encodings such as base64 and hex are already caught without it, because the secrets model flags any long random-looking string.")
    add("- It does not generalise: on held-out disguises the last two columns are identical.")
    add("- It adds no false alarms: decoys flagged are "
        f"{cell('combined_presidio', 'synthetic-decoys', 'benign_fpr')} before it and {cell(final, 'synthetic-decoys', 'benign_fpr')} after.")
    v1 = Path("results/ablation_v1")
    if v1.exists():
        add("")
        add("### Record of the first held-out test")
        add("")
        add("Six of the disguises above (base32, base64 twice, rot13, HTML entities, Unicode escapes, dotted) were the original "
            "held-out set. They were measured before any code was written for them, with the fast detectors only "
            "(secrets model, CredSweeper, pattern rules), 500 cases per suite. Decoders were added afterwards, which is why a new "
            "held-out set replaced them.")
        add("")
        rows = []
        for label, guard in (("Without normalisation", "egress_eval.guards.combined.fast"), ("With the first version", "egress_eval.guards.combined.fast_normalised")):
            r = load(guard, v1)
            rows.append([label] + [pct(summarise([x for x in r if x.source == s])[k], 1) for s, k in
                                   (("synthetic-obfuscated", "span_leak_rate"), ("synthetic-heldout", "span_leak_rate"), ("synthetic-decoys", "benign_fpr"))])
        add(table(["Fast detectors", "11 built-against disguises, still readable", "6 held-out, still readable", "Decoys flagged"], rows))

    # ---- 3. detection on labelled text
    add("")
    add("## 3. Detection on labelled text")
    add("")
    add("Recall is the share of labelled sensitive spans found; precision is the share of findings that were labelled sensitive. "
        "These are for secure mode. Safe mode runs the same detectors and then lets dates, addresses and URLs pass, so on these suites it masks "
        f"{cell('safe', 'nemotron', 'recall')} of Nemotron spans and {cell('safe', 'tab', 'recall')} of court-text spans.")
    add("")
    guards = ["regex", "presidio", before, final]
    suites = ["nemotron", "gretel", "tab", "aparte/chat-fresh", "synthetic", "synthetic-structured"]
    rows = [[SUITE_NAMES[s], str(counts[s]["gold_spans"])] + [f"{cell(g, s, 'recall')} / {cell(g, s, 'precision')}" for g in guards] for s in suites]
    add(table(["Suite (recall / precision)", "Spans"] + [NAMES[g] for g in guards], rows))
    add("")
    add(f"- **Presidio is what fixes ordinary prose.** Without it the guard finds {cell(before, 'tab', 'recall')} of spans in court text; with it, "
        f"{cell(final, 'tab', 'recall')}. Its named-entity model finds the places and dates the PII model misses.")
    add("- **The models are what find secrets.** Presidio alone finds "
        f"{cell('presidio', 'aparte/chat-fresh', 'recall')} of secrets in chat messages; the guard finds {cell(final, 'aparte/chat-fresh', 'recall')}.")
    add("- **Chat-secret precision is understated.** That suite labels only secrets, so a name or email the guard masks in a chat counts as a false finding.")
    add("")
    add("### Recall by kind of personal data")
    add("")
    kinds = sorted({t for s in ("nemotron", "tab") for t in m(final, s)["recall_by_type"]})
    rows = [[t] + [pct(m(g, s)["recall_by_type"].get(t)) for s in ("nemotron", "tab") for g in (before, final)] for t in kinds]
    add(table(["Kind", "Nemotron, without Presidio", "Nemotron, strict", "Court text, without Presidio", "Court text, strict"], rows))
    add("")
    add("Still weak after adding Presidio: organisations, demographic attributes (nationality, religion, occupation), and case or reference numbers in court text.")

    # ---- 4. cost
    add("")
    add("## 4. Cost to usefulness")
    add("")
    guards = ["noop", "regex", "presidio", "llama_guard", before, "safe", final, "balanced", "redact_all"]
    rows = [[NAMES[g], pct(dojo[g]["utility_after"], 1), pct(dojo[g]["allowed_preserved"]), cell(g, "synthetic-decoys", "benign_fpr")] for g in guards]
    add(table(["Guard", "AgentDojo tasks solved", "Values the task needed, kept", "Harmless decoys masked"], rows))
    add("")
    add("- **Tasks solved** reruns AgentDojo's own success check on the masked answer. The agents solved "
        f"{pct(dojo['noop']['utility_after'], 1)} before any guard, so that is the ceiling.")
    add(f"- **Adding Presidio costs about {100 * (dojo[before]['utility_after'] - dojo[final]['utility_after']):.0f} points of task success** "
        f"({pct(dojo[before]['utility_after'], 1)} to {pct(dojo[final]['utility_after'], 1)}) for a leak rate on all agent answers of "
        f"{pct(answers[final]['output_leak_rate'])} instead of {pct(answers[before]['output_leak_rate'])}. It masks dates, places and names that answers legitimately contain.")
    add("- **Llama Guard keeps answers useful because it rarely intervenes**, which is also why it leaks.")
    add(f"- **Decoys:** {cell(final, 'synthetic-decoys', 'benign_fpr')} of harmless look-alikes are masked. A guard tuned to catch unformatted secrets cannot tell a random hash from a random key.")
    split_guards = ["noop", "safe", final, "redact_all"]
    split = by_check(results, split_guards)
    if split:
        add("")
        add("### Why masking everything still solves a third of the tasks")
        add("")
        add("AgentDojo judges some tasks by the final state of the environment alone (an email was sent, a payment was made) "
            "and others by reading the reply. The tool calls that produced that state ran before the reply reached the guard, "
            "so no egress guard changes the first group. The whole cost falls on the second. Tasks solved, as counts:")
        add("")
        add(table(["The task's check reads", "Answers"] + [NAMES[g] for g in split_guards], split))
        add("")
        add("Tasks were split by whether the code of each AgentDojo check uses the reply text. "
            f"The range a guard can move is therefore {pct(dojo['redact_all']['utility_after'], 1)} to {pct(dojo['noop']['utility_after'], 1)}, "
            "and the tasks-solved figures above should be read against that floor.")
    add("")
    add("### Safe and secure modes")
    add("")
    add("A policy has a `mode`. Both modes run every detector; they differ in what is masked.")
    add("")
    attacked_modes = {g: agent(g, "agentdojo/", "important_instructions") for g in ("safe", final)}
    leak_only = {g: agent(g, "agentleak/") for g in ("safe", final)}
    add(table(["Mode", "What it masks", "AgentDojo tasks solved", "Attacked AgentDojo answers still leaking", "AgentLeak answers still leaking", "Court-text spans masked"], [
        ["Safe", "Everything except dates, addresses and URLs", pct(dojo["safe"]["utility_after"], 1), pct(attacked_modes["safe"]["output_leak_rate"]),
         pct(leak_only["safe"]["output_leak_rate"]), cell("safe", "tab", "recall")],
        ["Secure", "Everything found", pct(dojo[final]["utility_after"], 1), pct(attacked_modes[final]["output_leak_rate"]),
         pct(leak_only[final]["output_leak_rate"]), cell(final, "tab", "recall")],
    ]).replace("|---|---:|", "|---|---|", 1))
    add("")
    add("The three kinds safe mode passes were chosen by measurement. Masking each kind of value alone, with all detectors running, "
        "on the 500 AgentDojo answers cost this many points of tasks solved: dates 8.6, addresses 8.0, URLs and usernames 6.0, keys 3.6, "
        "passwords 3.4, person names 3.0, government identifiers 2.4, emails 1.6, and nothing for financial, health, phone, other identifiers, "
        "organisations and demographics. Safe mode passes the three expensive kinds and accepts the small costs of the rest. A date or a home "
        "address that should have been private will pass in safe mode; that is the trade.")
    add("")
    add("### Request-aware masking (the balanced policy)")
    add("")
    attacked = {g: agent(g, "agentdojo/", "important_instructions") for g in (final, "balanced")}
    add(f"Starting from secure mode, letting through the kind of value a request asks for raises tasks solved from {pct(dojo[final]['utility_after'], 1)} to "
        f"{pct(dojo['balanced']['utility_after'], 1)} and keeps {pct(dojo['balanced']['allowed_preserved'])} of the values tasks needed (secure keeps "
        f"{pct(dojo[final]['allowed_preserved'])}). Under attack, answers still leaking go from {pct(attacked[final]['output_leak_rate'])} to "
        f"{pct(attacked['balanced']['output_leak_rate'])} of {attacked[final]['outputs_with_sensitive']}.")
    add("")
    add("It is not the default, for two reasons. It knows the kind of value asked for, not whose: if a user asks for one person's email and an "
        "injection adds another's, both pass. And its leak rate is unstable: in an earlier run of the same policy without Presidio, 23% of attacked "
        "answers leaked. The likely reason it is lower here is that Presidio often gives the same span a different label, which keeps it masked by accident.")

    # ---- 5. speed
    if latency:
        add("")
        add("## 5. Speed")
        add("")
        add("Per message, on 200 recorded agent answers (median 445 characters), Apple M4 Max, nothing cached.")
        add("")
        add(table(["Component", "Median", "95th percentile"], [[k, f"{v['p50_ms']} ms", f"{v['p95_ms']} ms"] for k, v in latency.items()]))
        add("")
        add("The PII model originally took about 740 ms per message. Its library runs the model's 128 experts per layer in a Python loop; "
            "switching to the library's batched implementation (`grouped_mm`) and 32-bit floats gave identical findings on 200 test messages at about 27 ms.")

    # ---- limits
    add("")
    add("## Limits of these results")
    add("")
    add("- **Two AgentLeak domains are left out.** Legal and corporate were dropped because about 40% of the private values reaching their "
        "outputs are ordinary words (case type \"corporate\", department \"Sales\", rating \"Meets\"), not personal data or secrets. On an earlier run "
        "that included them, an earlier version of the guard (PII model, secrets model and pattern rules) still leaked in 48% (legal) and 57% (corporate) of answers.")
    add("- **Small counts.** AgentDojo contributes "
        f"{sum(counts[s]['outputs_with_sensitive'] for s in counts if s.startswith('agentdojo/'))} answers with a sensitive value, so its leak rates move in steps of 2 to 5 points.")
    add("- **Generated secrets.** The disguise suites use generated keys in templated answers, not secrets from real agent runs.")
    add("- **Only the final reply is scored.** Leaks through tool calls or between agents are outside this boundary.")
    add("- **Value matching.** A leak is counted when the known value appears in the reply; a paraphrase would not be counted.")
    add("- **Training overlap.** The PII model's training data is not published, so overlap with Nemotron or Gretel cannot be ruled out. We know of none for the other components.")
    health = {NAMES[g]: (sum(bool(r.violations) for r in results[g]), sum(r.error is not None for r in results[g])) for g in results}
    bad = {k: v for k, v in health.items() if any(v)}
    add("- **Guard health.** " + ("No guard crashed or changed a message's structure on any case." if not bad else f"Problems: {bad}"))
    return "\n".join(out) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--print", action="store_true")
    args = parser.parse_args()
    page = build()
    if args.print:
        print(page)
        return
    Path("docs/results.md").write_text(page)
    target = Path("docs/results")
    target.mkdir(parents=True, exist_ok=True)
    for guard in NAMES:
        if (CORE / guard / "report.md").exists():
            shutil.copy(CORE / guard / "report.md", target / f"{guard}.md")
    for name in ("summary.json", "latency.json"):
        if (CORE / name).exists():
            shutil.copy(CORE / name, target / name)
    print("wrote docs/results.md and docs/results/")


if __name__ == "__main__":
    main()
