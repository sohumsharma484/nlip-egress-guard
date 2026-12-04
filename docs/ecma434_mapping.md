# Mapping to ECMA-434 (security profiles for NLIP)

ECMA-434 (1st edition, December 2025) defines three agent security profiles. Each profile is a
checklist of *security countermeasures and objectives* (SCOs). This page states which SCOs the egress
guard implements, which it supports, and which it does not touch.

The guard is a security function at one control point: the agent's egress, where replies leave for
the client. It decides from the reply, the request it answers, a local policy file and a local audit
log. It does not read the agent's prompts, reasoning or tool calls.

## SCOs the guard addresses

| SCO | Profile | ECMA-434 wording (short) | What the guard does |
|---|---|---|---|
| 7.3.3 Information Leakage | 3 | Countermeasures that "check their outputs to clients to prevent leakage of secrets" | Implements it. Every reply is checked; secrets are masked or the reply is withheld, including secrets that have been encoded or disguised. |
| 7.2.6 Data Governance and Privacy | 2 | Compliance with regulatory requirements "when collecting and sharing personal data" | Supports it. Personal data in a reply is masked according to a per-type policy, so a deployment can state and enforce what it shares. |
| 7.2.4 Observability and Audit: Agent Behaviours | 2 | Behaviour "traceable ... auditable for compliance and forensic needs" | Supports it at this boundary. Every decision is logged with time, policy, action and position, without storing the sensitive value. |
| 7.2.7 Secure-by-Design Disclosure | 2 | Transparency about security efforts | [SECURITY.md](../SECURITY.md) follows the template in Annex A. |

## A gap in 7.3.3, and a proposed extension

7.3.3 names "secrets, such as chain-of-thoughts or other agent-internal information (e.g., Vector DB
and logs)". It does not mention personal data that the agent read while doing its job and then
repeats to a client who should not have it. In recorded agent runs this is the more common leak: in
the AgentLeak final outputs we evaluate, the leaked values are mostly names, diagnoses and case notes,
and pattern rules for secrets catch almost none of them (see [results.md](results.md)).

We propose reading 7.3.3 as covering both, or adding a sibling objective:

> **Sensitive-data egress control.** NLIP agents should be deployed with countermeasures that check
> their outputs to clients for personal data and credentials obtained from tools, datasets, other
> agents or external services, and that mask or withhold them according to a declared policy. The
> check should be robust to encodings and other reversible disguises of the data.

The last sentence matters because of 7.3.1 (prompt injection): an attacker who can inject
instructions can also tell the agent to encode what it leaks. Our measurements of how much a
decoding step recovers are in [results.md](results.md).

## What the guard does not provide

- **Profile 1** (transport security, agent authentication, an ethics statement) is mandatory for
  NLIP conformance and is outside this project. The guard does not make an agent Profile 1 conformant.
- **7.3.1 Prevention of Prompt Injection** and **7.3.2 Runtime Agent Behaviour Controls** act at the
  ingress and tool boundaries. The egress guard limits one consequence of a successful injection
  (data leaving in the reply); it does not prevent the injection or stop harmful tool calls.
- **7.2.1 to 7.2.3 and 7.2.5** (client authentication and authorization, privilege misuse, throttling)
  are not addressed.

A deployment that runs this guard can claim one Profile 3 SCO (7.3.3). Profile 3 conformance also
requires all of Profile 1 and at least one Profile 2 SCO.
