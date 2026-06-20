"""necromancer-patterns — shared primitives for the necromancer suite.

Two things live here:

1. **Credential / secret-detection patterns** (the original library): the single
   source of truth for the detection regex rules used across the suite. Re-exported
   here, so ``from necromancer_patterns import match, get_rules, Rule`` works.

2. **The confirmation / validation gate** (Packet 05), under
   :mod:`necromancer_patterns.confirm`: the suite-wide gate that turns a
   ``detected`` finding into ``confirmed`` (with mandatory evidence) or
   ``not_vulnerable``, plus the shared canary / OOB primitives and the per-class
   confirmation strategies. It is imported from the subpackage
   (``from necromancer_patterns.confirm import Gate, Confirmer, ...``) rather than
   eagerly here, so detection-only consumers do not pull in its ``pydantic`` /
   ``httpx`` dependencies.
"""

from __future__ import annotations

from .matcher import Match, match, match_rule
from .patterns import (
    ANTHROPIC_API_KEY,
    AWS_ACCESS_KEY,
    AZURE_DEVOPS_PAT,
    CLOUD_RULES,
    GCP_SERVICE_ACCOUNT_KEY,
    GENERIC_HIGH_ENTROPY,
    GITHUB_PAT,
    HUGGINGFACE_TOKEN,
    OPENAI_API_KEY,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    STRIPE_SECRET_KEY,
    Rule,
    available_pattern_sets,
    get_rules,
    shannon_entropy,
)

__version__ = "0.3.0"

__all__ = [
    "Match",
    "Rule",
    "SEVERITY_CRITICAL",
    "SEVERITY_HIGH",
    "AWS_ACCESS_KEY",
    "STRIPE_SECRET_KEY",
    "GENERIC_HIGH_ENTROPY",
    "GITHUB_PAT",
    "GCP_SERVICE_ACCOUNT_KEY",
    "AZURE_DEVOPS_PAT",
    "OPENAI_API_KEY",
    "HUGGINGFACE_TOKEN",
    "ANTHROPIC_API_KEY",
    "CLOUD_RULES",
    "available_pattern_sets",
    "get_rules",
    "match",
    "match_rule",
    "shannon_entropy",
    "__version__",
]
