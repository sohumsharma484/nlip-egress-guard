# Security Compliance Statement

This file follows the Secure-by-Design Disclosure template in Annex A of ECMA-434 (Security profiles
for NLIP), which is based on NIST's *Recommended Criteria for Cybersecurity Labeling of Consumer
Software*.

## Descriptive Claims

- **Claimant:** Sohum Sharma, University of Illinois Urbana-Champaign
- **Label Scope:** NLIP egress guard (`egress-eval`) 0.1.0, Python 3.10 to 3.12, Linux and macOS
- **Claim Date:** 2026-12
- **Security Update Status:** Research prototype; no committed support period
- **Update Method:** Git repository releases
- **Vulnerability disclosure policy:** Report privately to the contact below; please do not open a public issue for a bypass until it has been acknowledged

## Secure Development Practices

- [x] No hard-coded secrets. Every credential in the repository is a generated or made-up test value.
- [x] The guard fails closed: if a detector raises, the reply is withheld (`on_error: block`).
- [x] The audit log never stores a sensitive value, only a keyed hash (HMAC-SHA256).
- [x] No model code is downloaded and executed: model repositories supply weights, tokenizers and configuration only.
- [x] No data leaves the machine: all detectors run locally.
- [ ] Transport security and agent authentication (ECMA-434 Profile 1) are the deployer's responsibility; the demo servers use plain HTTP on localhost.
- [ ] Security updates provided for: unspecified.

## Known limits

The guard reduces leakage; it does not guarantee its absence. Measured miss rates, false alarms and
the disguises it does not undo are in [docs/results.md](docs/results.md).

## Contact

For security issues or disclosures, please contact: sohums3@illinois.edu
