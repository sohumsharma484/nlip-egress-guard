"""Candidate guards: wrappers around published models, each exposing a module-level `guard`.

Run one with:  python -m egress_eval.cli run --guard egress_eval.guards.privacy_filter:guard
Models load on first use, so importing a module is cheap. Needs the `models` extra.
"""
