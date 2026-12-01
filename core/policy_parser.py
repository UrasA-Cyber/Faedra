# Uras AKAS | urasakas.com
"""Faedra Pro - Program Policy Parser.
Parse bug bounty program policy text for banned activities, required headers, and rate limits.
Author: Uras AKAS | urasakas.com
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Set


@dataclass
class ProgramPolicy:
    raw: str
    banned_activities: Set[str] = field(default_factory=set)
    banned_modules: Set[str] = field(default_factory=set)
    requires_header: bool = False
    header_name: str = ""
    header_value: str = ""
    rate_limit_rps: float = 0.0
    dos_allowed: bool = False
    automated_allowed: bool = True


# Activity name → (regex to detect, modules to skip)
_ACTIVITY_RULES = [
    ("dos", r"\b(denial[- ]of[- ]service|dos\s+prohibited|dos\s+not\s+allowed|resource.exhaustion)\b",
     {"race_condition"}),
    ("automation", r"\b(automated\s+tools?|scripts?|bots?|high[- ]volume).{0,40}(prohibited|not\s+allowed|disabled)\b",
     {"bug_bounty", "pentest", "race_condition"}),
    ("customer_data", r"\b(customer\s+(data|environments?|programs?)|do\s+not\s+access)\b",
     {"cloud_secrets", "api_security"}),
    ("third_party", r"\b(third[- ]party|out[- ]of[- ]scope).{0,30}(not\s+authorized|prohibited)\b", set()),
    ("social_engineering", r"\b(social\s+engineering|phishing|pretexting)\b", {"auth_session"}),
    ("physical", r"\b(physical\s+access|on[- ]site)\b", set()),
]

_HEADER_PATTERNS = [
    (r"X-Bug-Bounty:\s*HackerOne-(\w+)", "X-Bug-Bounty", "HackerOne-{username}"),
    (r"X-HackerOne-Research:\s*(\S+)", "X-HackerOne-Research", "{username}"),
    (r"Researcher[- ]Header:\s*(\S+)", "Researcher-Header", "{username}"),
]

_RATE_PATTERNS = [
    r"(\d+)\s+requests?\s+per\s+second",
    r"(\d+)\s+req(?:uest)?s?/s",
    r"rate[- ]limit[^.]*?(\d+)\s+(?:per|/)",
]


def parse_policy(text: str, username: str = "") -> ProgramPolicy:
    """Parse policy text, extract banned activities and required headers."""
    if not text:
        return ProgramPolicy(raw="")

    lower = text.lower()
    policy = ProgramPolicy(raw=text[:5000])

    for activity, pattern, modules in _ACTIVITY_RULES:
        if re.search(pattern, lower, re.IGNORECASE):
            policy.banned_activities.add(activity)
            policy.banned_modules.update(modules)
            if activity == "dos":
                policy.dos_allowed = False
            if activity == "automation":
                policy.automated_allowed = False

    for pattern, header_name, header_template in _HEADER_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            policy.requires_header = True
            policy.header_name = header_name
            policy.header_value = header_template.format(username=username or m.group(1))
            break

    for pattern in _RATE_PATTERNS:
        m = re.search(pattern, lower)
        if m:
            try:
                policy.rate_limit_rps = float(m.group(1))
            except (ValueError, IndexError):
                pass
            break

    return policy


def filter_modules(policy: ProgramPolicy, requested: List[str]) -> List[str]:
    """Remove banned modules from requested list."""
    return [m for m in requested if m not in policy.banned_modules]


def policy_summary(policy: ProgramPolicy) -> str:
    lines = []
    if policy.banned_activities:
        lines.append(f"Banned: {', '.join(sorted(policy.banned_activities))}")
    if policy.banned_modules:
        lines.append(f"Skipped modules: {', '.join(sorted(policy.banned_modules))}")
    if policy.requires_header:
        lines.append(f"Required header: {policy.header_name}: {policy.header_value}")
    if policy.rate_limit_rps:
        lines.append(f"Rate limit: {policy.rate_limit_rps} req/s")
    return " | ".join(lines) or "No restrictions detected"