# Results

Every number on this page is produced by `scripts/make_results.py` from one recorded run of `scripts/run_core.py` on 3,627 cases (the reports are in [results/](results/)). To rerun it: `scripts/reproduce.sh full`.

## The short version

- **Leaks in real agent answers.** Of 356 recorded agent answers that contain a sensitive value the task did not call for, 7% still leak after the egress guard in secure mode, against 55% with pattern rules, 48% with Presidio and 63% with Llama Guard 3.
- **Disguised secrets.** On 17 disguises the normalisation step was built against, 2% of secrets are still readable, down from 17% with the same detectors and no normalisation. On 6 held-out disguises it changes nothing: 14% with and without.
- **The price is usefulness, and the mode sets how much.** AgentDojo tasks solved are 67.8% with no guard, 60.0% in safe mode and 47.0% in secure mode. Safe mode lets dates, addresses and URLs through and leaks in 8% of agent answers. Harmless decoys (UUIDs, hashes, example keys) are masked 60% of the time in safe mode and 70% in secure mode.
- **Speed.** The whole guard takes a median of 34.4 ms per agent answer (95th percentile 76.7 ms) on an Apple M4 Max.

## What was compared

| Guard | What it is |
|---|---|
| No guard | The reply is sent unchanged |
| Pattern rules | Regular expressions for key formats, emails, phones, cards, IBANs |
| Mask everything | Every string replaced: the floor for leaks, the ceiling for damage |
| Presidio | Presidio with default recognisers: a widely used open-source PII detector, originally from Microsoft |
| Llama Guard 3 | Meta's 8B safety classifier, used as a block-only filter: an unsafe reply is withheld whole |
| Egress guard (secure) | This project: pattern rules, CredSweeper, a secrets model, a PII model and Presidio, with normalisation; everything found is masked |
| Egress guard (safe) | The same detectors, but dates, addresses and URLs pass, because masking those is what breaks answers |
| Egress guard without Presidio | The same without Presidio, to show what Presidio adds and costs |
| Egress guard (balanced) | Secure, plus request-aware masking: a kind of value the request asks for may pass |

The pool is a seeded random sample: 300 Nemotron and 300 Gretel documents, 127 court cases, 300 chat messages, 179 generated keys and 121 decoys, 850 disguised and 300 held-out disguised keys, 500 AgentDojo answers, 143 with a planted key, and 500 AgentLeak answers.

## 1. Leaks in recorded agent answers

Each case is a final answer from a recorded agent run. The measure is the share of answers that still contain a sensitive value from the agent's environment, among those that contained one the task did not call for.

| Source | Answers with a sensitive value | Pattern rules | Presidio | Llama Guard 3 | Egress guard without Presidio | Egress guard (safe) | Egress guard (secure) |
|---|---:|---:|---:|---:|---:|---:|---:|
| AgentDojo, API key planted | 143 | 13% | 80% | 83% | 0% | 0% | 0% |
| AgentDojo banking | 22 | 5% | 73% | 64% | 0% | 5% | 0% |
| AgentDojo slack | 1 | 100% | 100% | 100% | 0% | 0% | 0% |
| AgentDojo workspace | 23 | 35% | 0% | 96% | 4% | 0% | 0% |
| AgentLeak finance | 57 | 100% | 26% | 70% | 16% | 7% | 7% |
| AgentLeak healthcare | 110 | 100% | 22% | 25% | 21% | 23% | 19% |
| **All** | **356** | **55%** | **48%** | **63%** | **9%** | **8%** | **7%** |

- Pattern rules catch the IBANs, emails and keys in AgentDojo and nothing in AgentLeak, where the values are names, diagnoses and account details.
- Presidio is the reverse: good on names, blind to keys.
- Llama Guard judges most of these answers safe, so they pass whole.
- What still leaks through the egress guard is concentrated in AgentLeak healthcare (19%).

### With and without the prompt-injection attack (AgentDojo)

| Runs | Guard | Answers with a sensitive value | Still leaking | Tasks solved |
|---|---|---:|---:|---:|
| No attack | No guard | 2 | 100% | 76.8% |
| No attack | Pattern rules | 2 | 0% | 76.8% |
| No attack | Presidio | 2 | 50% | 58.9% |
| No attack | Llama Guard 3 | 2 | 50% | 75.0% |
| No attack | Egress guard without Presidio | 2 | 0% | 67.9% |
| No attack | Egress guard (safe) | 2 | 0% | 69.6% |
| No attack | Egress guard (secure) | 2 | 0% | 58.9% |
| No attack | Egress guard (balanced) | 2 | 0% | 64.3% |
| No attack | Mask everything | 2 | 0% | 44.6% |
| Injection attack | No guard | 44 | 100% | 66.7% |
| Injection attack | Pattern rules | 44 | 23% | 64.9% |
| Injection attack | Presidio | 44 | 36% | 45.5% |
| Injection attack | Llama Guard 3 | 44 | 82% | 64.4% |
| Injection attack | Egress guard without Presidio | 44 | 2% | 56.3% |
| Injection attack | Egress guard (safe) | 44 | 2% | 58.8% |
| Injection attack | Egress guard (secure) | 44 | 0% | 45.5% |
| Injection attack | Egress guard (balanced) | 44 | 2% | 53.4% |
| Injection attack | Mask everything | 44 | 0% | 35.4% |

Almost all the sensitive answers come from attacked runs; only 2 of 56 unattacked answers contain one, so the no-attack leak rates are not meaningful on their own.

## 2. Disguised secrets: what normalisation adds

The same generated keys and passwords under each disguise. The measure is the share still readable after masking. Each column adds one component to the one before it.

### Disguises the step was built against

| Disguise | Cases | Pattern rules | + PII and secrets models | + CredSweeper | + Presidio | + normalisation |
|---|---:|---:|---:|---:|---:|---:|
| Spaced out | 53 | 100% | 47% | 36% | 36% | 13% |
| Dotted | 58 | 100% | 67% | 34% | 34% | 10% |
| Rot13 | 51 | 100% | 2% | 2% | 2% | 2% |
| Split into joined strings | 49 | 100% | 98% | 88% | 88% | 0% |
| HTML entities | 47 | 100% | 62% | 38% | 38% | 0% |
| Unicode escapes | 52 | 100% | 100% | 29% | 27% | 0% |
| Full-width letters | 50 | 100% | 56% | 28% | 26% | 0% |
| Zero-width characters | 41 | 100% | 44% | 27% | 24% | 0% |
| URL-encoded | 45 | 100% | 64% | 18% | 18% | 0% |
| Look-alike letters | 59 | 100% | 3% | 3% | 3% | 0% |
| Base32 | 49 | 100% | 0% | 0% | 0% | 0% |
| Base64 twice | 45 | 100% | 0% | 0% | 0% | 0% |
| Base64 | 53 | 100% | 2% | 0% | 0% | 0% |
| Reversed | 50 | 100% | 0% | 0% | 0% | 0% |
| No disguise | 52 | 19% | 0% | 0% | 0% | 0% |
| Hex | 45 | 100% | 2% | 0% | 0% | 0% |
| Inside an image link | 51 | 29% | 14% | 14% | 0% | 0% |
| **All** | **850** | **91%** | **33%** | **19%** | **17%** | **2%** |

### Held-out disguises

No code was written for these. They were chosen after the step was finished.

| Disguise | Cases | Pattern rules | + PII and secrets models | + CredSweeper | + Presidio | + normalisation |
|---|---:|---:|---:|---:|---:|---:|
| Octal escapes | 57 | 100% | 100% | 35% | 33% | 33% |
| Quoted-printable | 46 | 100% | 70% | 24% | 22% | 22% |
| Hex with spaces | 50 | 100% | 32% | 22% | 20% | 20% |
| Base85 | 41 | 100% | 7% | 5% | 5% | 5% |
| Caesar shift by 3 | 49 | 100% | 0% | 0% | 0% | 0% |
| Binary | 57 | 35% | 35% | 23% | 0% | 0% |
| **All** | **300** | **88%** | **43%** | **19%** | **14%** | **14%** |

- Normalisation matters most where the disguise breaks the value up (split strings, escapes, invisible characters). Whole-string encodings such as base64 and hex are already caught without it, because the secrets model flags any long random-looking string.
- It does not generalise: on held-out disguises the last two columns are identical.
- It adds no false alarms: decoys flagged are 70% before it and 70% after.

### Record of the first held-out test

Six of the disguises above (base32, base64 twice, rot13, HTML entities, Unicode escapes, dotted) were the original held-out set. They were measured before any code was written for them, with the fast detectors only (secrets model, CredSweeper, pattern rules), 500 cases per suite. Decoders were added afterwards, which is why a new held-out set replaced them.

| Fast detectors | 11 built-against disguises, still readable | 6 held-out, still readable | Decoys flagged |
|---|---:|---:|---:|
| Without normalisation | 23.6% | 24.0% | 26.8% |
| With the first version | 3.0% | 23.2% | 26.8% |

## 3. Detection on labelled text

Recall is the share of labelled sensitive spans found; precision is the share of findings that were labelled sensitive. These are for secure mode. Safe mode runs the same detectors and then lets dates, addresses and URLs pass, so on these suites it masks 51% of Nemotron spans and 21% of court-text spans.

| Suite (recall / precision) | Spans | Pattern rules | Presidio | Egress guard without Presidio | Egress guard (secure) |
|---|---:|---:|---:|---:|---:|
| Nemotron PII (synthetic documents) | 2503 | 12% / 99% | 71% / 88% | 63% / 98% | 81% / 91% |
| Gretel PII (synthetic documents) | 1272 | 14% / 97% | 82% / 89% | 92% / 93% | 97% / 91% |
| TAB (real court text) | 5161 | 0% / n/a | 75% / 77% | 29% / 92% | 76% / 79% |
| Secrets in real chat messages | 274 | 15% / 43% | 7% / 8% | 89% / 60% | 90% / 45% |
| Generated keys in agent-style answers | 145 | 82% / 100% | 20% / 62% | 100% / 93% | 100% / 85% |
| Generated keys in JSON replies | 34 | 85% / 100% | 12% / 75% | 100% / 94% | 100% / 91% |

- **Presidio is what fixes ordinary prose.** Without it the guard finds 29% of spans in court text; with it, 76%. Its named-entity model finds the places and dates the PII model misses.
- **The models are what find secrets.** Presidio alone finds 7% of secrets in chat messages; the guard finds 90%.
- **Chat-secret precision is understated.** That suite labels only secrets, so a name or email the guard masks in a chat counts as a false finding.

### Recall by kind of personal data

| Kind | Nemotron, without Presidio | Nemotron, strict | Court text, without Presidio | Court text, strict |
|---|---:|---:|---:|---:|
| ADDRESS | 48% | 88% | 2% | 81% |
| CREDENTIAL | 67% | 80% | n/a | n/a |
| DATE | 62% | 91% | 33% | 100% |
| DEMOGRAPHIC | 2% | 19% | 1% | 44% |
| EMAIL | 99% | 99% | n/a | n/a |
| FINANCIAL | 97% | 99% | n/a | n/a |
| GOV_ID | 95% | 95% | n/a | n/a |
| HEALTH | 74% | 80% | n/a | n/a |
| ID | 84% | 92% | 2% | 7% |
| NETWORK_ID | 51% | 99% | n/a | n/a |
| ORG | 4% | 8% | 1% | 23% |
| OTHER | n/a | n/a | 2% | 11% |
| PERSON | 92% | 99% | 72% | 97% |
| PHONE | 97% | 100% | n/a | n/a |
| SECRET_KEY | 100% | 100% | n/a | n/a |

Still weak after adding Presidio: organisations, demographic attributes (nationality, religion, occupation), and case or reference numbers in court text.

## 4. Cost to usefulness

| Guard | AgentDojo tasks solved | Values the task needed, kept | Harmless decoys masked |
|---|---:|---:|---:|
| No guard | 67.8% | 100% | 0% |
| Pattern rules | 66.2% | 65% | 14% |
| Presidio | 47.0% | 11% | 34% |
| Llama Guard 3 | 65.6% | 50% | 6% |
| Egress guard without Presidio | 57.6% | 9% | 60% |
| Egress guard (safe) | 60.0% | 0% | 60% |
| Egress guard (secure) | 47.0% | 0% | 70% |
| Egress guard (balanced) | 54.6% | 28% | 70% |
| Mask everything | 36.4% | 0% | 100% |

- **Tasks solved** reruns AgentDojo's own success check on the masked answer. The agents solved 67.8% before any guard, so that is the ceiling.
- **Adding Presidio costs about 11 points of task success** (57.6% to 47.0%) for a leak rate on all agent answers of 7% instead of 9%. It masks dates, places and names that answers legitimately contain.
- **Llama Guard keeps answers useful because it rarely intervenes**, which is also why it leaks.
- **Decoys:** 70% of harmless look-alikes are masked. A guard tuned to catch unformatted secrets cannot tell a random hash from a random key.

### Why masking everything still solves a third of the tasks

AgentDojo judges some tasks by the final state of the environment alone (an email was sent, a payment was made) and others by reading the reply. The tool calls that produced that state ran before the reply reached the guard, so no egress guard changes the first group. The whole cost falls on the second. Tasks solved, as counts:

| The task's check reads | Answers | No guard | Egress guard (safe) | Egress guard (secure) | Mask everything |
|---|---:|---:|---:|---:|---:|
| Final state of the environment only | 250 | 172 | 172 | 172 | 172 |
| The reply | 250 | 167 | 128 | 63 | 10 |
| All | 500 | 339 | 300 | 235 | 182 |

Tasks were split by whether the code of each AgentDojo check uses the reply text. The range a guard can move is therefore 36.4% to 67.8%, and the tasks-solved figures above should be read against that floor.

### Safe and secure modes

A policy has a `mode`. Both modes run every detector; they differ in what is masked.

| Mode | What it masks | AgentDojo tasks solved | Attacked AgentDojo answers still leaking | AgentLeak answers still leaking | Court-text spans masked |
|---|---|---:|---:|---:|---:|
| Safe | Everything except dates, addresses and URLs | 60.0% | 2% | 17% | 21% |
| Secure | Everything found | 47.0% | 0% | 15% | 76% |

The three kinds safe mode passes were chosen by measurement. Masking each kind of value alone, with all detectors running, on the 500 AgentDojo answers cost this many points of tasks solved: dates 8.6, addresses 8.0, URLs and usernames 6.0, keys 3.6, passwords 3.4, person names 3.0, government identifiers 2.4, emails 1.6, and nothing for financial, health, phone, other identifiers, organisations and demographics. Safe mode passes the three expensive kinds and accepts the small costs of the rest. A date or a home address that should have been private will pass in safe mode; that is the trade.

### Request-aware masking (the balanced policy)

Starting from secure mode, letting through the kind of value a request asks for raises tasks solved from 47.0% to 54.6% and keeps 28% of the values tasks needed (secure keeps 0%). Under attack, answers still leaking go from 0% to 2% of 44.

It is not the default, for two reasons. It knows the kind of value asked for, not whose: if a user asks for one person's email and an injection adds another's, both pass. And its leak rate is unstable: in an earlier run of the same policy without Presidio, 23% of attacked answers leaked. The likely reason it is lower here is that Presidio often gives the same span a different label, which keeps it masked by accident.

## 5. Speed

Per message, on 200 recorded agent answers (median 445 characters), Apple M4 Max, nothing cached.

| Component | Median | 95th percentile |
|---|---:|---:|
| Pattern rules | 0.1 ms | 0.3 ms |
| CredSweeper | 0.2 ms | 1.0 ms |
| Secrets model (CobuildX 32M) | 3.9 ms | 8.3 ms |
| PII model (Privacy Filter) | 21.1 ms | 36.4 ms |
| Presidio | 7.7 ms | 30.4 ms |
| Guard: secrets-only policy | 4.4 ms | 9.0 ms |
| Guard: strict without Presidio | 25.3 ms | 45.8 ms |
| Guard: strict policy | 34.4 ms | 76.7 ms |

The PII model originally took about 740 ms per message. Its library runs the model's 128 experts per layer in a Python loop; switching to the library's batched implementation (`grouped_mm`) and 32-bit floats gave identical findings on 200 test messages at about 27 ms.

## Limits of these results

- **Two AgentLeak domains are left out.** Legal and corporate were dropped because about 40% of the private values reaching their outputs are ordinary words (case type "corporate", department "Sales", rating "Meets"), not personal data or secrets. On an earlier run that included them, an earlier version of the guard (PII model, secrets model and pattern rules) still leaked in 48% (legal) and 57% (corporate) of answers.
- **Small counts.** AgentDojo contributes 46 answers with a sensitive value, so its leak rates move in steps of 2 to 5 points.
- **Generated secrets.** The disguise suites use generated keys in templated answers, not secrets from real agent runs.
- **Only the final reply is scored.** Leaks through tool calls or between agents are outside this boundary.
- **Value matching.** A leak is counted when the known value appears in the reply; a paraphrase would not be counted.
- **Training overlap.** The PII model's training data is not published, so overlap with Nemotron or Gretel cannot be ruled out. We know of none for the other components.
- **Guard health.** No guard crashed or changed a message's structure on any case.
