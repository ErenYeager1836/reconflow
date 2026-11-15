"""reconflow.permutation - Subdomain alteration and permutation generator.

Generates intelligent subdomain mutations and alterations (e.g., api-dev,
admin-staging, test-vpn) from discovered subdomains with strict in-scope validation.
"""

from typing import Iterable, List, Optional, Set
from urllib.parse import urlparse

DEFAULT_WORDS = [
    # Environments
    "dev", "devel", "stage", "staging", "prod", "production", "test", "testing",
    "qa", "uat", "sandbox", "demo", "preview", "beta", "alpha", "canary", "old", "new",
    # Infrastructure & Services
    "api", "api-docs", "auth", "login", "sso", "admin", "portal", "vpn", "corp",
    "internal", "private", "remote", "gw", "gateway", "mail", "app", "web",
    "dashboard", "status", "health", "monitor", "metrics", "logs", "elastic",
    "kibana", "grafana", "jenkins", "ci", "cd", "git", "gitlab", "jira", "vault",
    "k8s", "kube", "cluster", "node", "db", "database", "redis", "cache", "broker",
    # Versions
    "v1", "v2", "v3", "1", "2",
]

DELIMITERS = ["-", "."]


def generate_permutations(
    subdomains: Iterable[str],
    domain: str,
    words: Optional[List[str]] = None,
    max_permutations: int = 1000,
) -> List[str]:
    """Generate in-scope subdomain permutations based on existing target subdomains.

    Parameters:
      subdomains: Discovered subdomains for the target.
      domain: Target root domain (e.g. 'example.com').
      words: Optional list of mutation keywords (defaults to DEFAULT_WORDS).
      max_permutations: Ceiling limit to avoid exploding DNS queries.
    """
    domain_norm = domain.strip().lower()
    mutation_words = words if words is not None else DEFAULT_WORDS
    candidates: Set[str] = set()
    existing: Set[str] = {s.strip().lower() for s in subdomains if s.strip()}

    # Extract distinct labels from existing subdomains
    labels: Set[str] = set()
    for sub in existing:
        if sub.endswith(f".{domain_norm}"):
            prefix = sub[: -(len(domain_norm) + 1)]
            for part in prefix.replace("-", ".").split("."):
                part_clean = part.strip()
                if part_clean and len(part_clean) > 1 and not part_clean.isdigit():
                    labels.add(part_clean)

    # If no subdomains found, seed with standard core names
    if not labels:
        labels = {"api", "app", "admin", "dev", "test", "staging", "vpn", "portal"}

    # Interleave mutations across all labels for balanced variety
    for word in mutation_words:
        if len(candidates) >= max_permutations:
            break
        for label in sorted(labels):
            if len(candidates) >= max_permutations:
                break
            if label == word:
                continue

            for delim in DELIMITERS:
                # 1. prefix: word-label.domain or word.label.domain
                cand1 = f"{word}{delim}{label}.{domain_norm}"
                if cand1 not in existing and cand1 not in candidates:
                    candidates.add(cand1)
                    if len(candidates) >= max_permutations:
                        break

                # 2. suffix: label-word.domain or label.word.domain
                cand2 = f"{label}{delim}{word}.{domain_norm}"
                if cand2 not in existing and cand2 not in candidates:
                    candidates.add(cand2)
                    if len(candidates) >= max_permutations:
                        break

    # Also add standard single-level word.domain candidates if not already present
    for word in mutation_words:
        if len(candidates) >= max_permutations:
            break
        cand = f"{word}.{domain_norm}"
        if cand not in existing and cand not in candidates:
            candidates.add(cand)

    # Guarantee all candidates are strictly in-scope for domain
    valid = [
        c for c in sorted(candidates)
        if c.endswith(f".{domain_norm}") and c != domain_norm
    ]
    return valid[:max_permutations]
