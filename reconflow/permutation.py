"""reconflow.permutation - Subdomain alteration and permutation generator.

Generates intelligent subdomain mutations and alterations (e.g., api-dev,
admin-staging, test-vpn) from discovered subdomains with strict in-scope validation.
"""

from typing import Iterable, List, Optional, Set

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

DELIMITERS = ["-", ".", ""]

# Numeric suffixes commonly found on environment/host clones (host1, host-2, host01, ...)
NUMERIC_SUFFIXES = ["0", "1", "2", "3", "01", "02", "2023", "2024", "2025"]

# Common leetspeak-style character substitutions used to generate plausible
# typo/alteration variants of an existing label (e.g. "login" -> "log1n").
CHAR_SUBSTITUTIONS = {
    "o": "0",
    "i": "1",
    "l": "1",
    "e": "3",
    "a": "4",
    "s": "5",
}


def _char_substitution_variants(label: str) -> List[str]:
    """Generate single-character leetspeak/typo substitution variants of a label.

    Only one character is swapped per variant (e.g. 'admin' -> 'adm1n', '4dmin'),
    keeping the mutation plausible rather than generating unreadable noise.
    """
    variants: List[str] = []
    for idx, ch in enumerate(label):
        repl = CHAR_SUBSTITUTIONS.get(ch)
        if repl and repl != ch:
            variant = f"{label[:idx]}{repl}{label[idx + 1:]}"
            if variant and variant != label:
                variants.append(variant)
    return variants


def _numeric_suffix_variants(label: str) -> List[str]:
    """Generate numeric-suffix alteration variants of a label (host1, host-01, ...)."""
    variants: List[str] = []
    for suffix in NUMERIC_SUFFIXES:
        variants.append(f"{label}{suffix}")
        variants.append(f"{label}-{suffix}")
    return variants


def generate_permutations(
    subdomains: Iterable[str],
    domain: str,
    words: Optional[List[str]] = None,
    max_permutations: int = 1000,
) -> List[str]:
    """Generate in-scope subdomain permutations based on existing target subdomains.

    Combines several alteration strategies commonly used in DNS permutation tooling
    (e.g. altdns/alterx):
      - Environment/infra keyword prefixes and suffixes (dev-, -staging, -prod, ...),
        joined with '-', '.', or no delimiter (hyphenation/concatenation variants).
      - Numeric suffixes on discovered labels (api1, api-01, api2024, ...).
      - Single-character typo/look-alike substitutions on discovered labels
        (login -> log1n, admin -> adm1n).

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

    def _add(cand: str) -> bool:
        """Add a candidate if room remains. Returns False once the cap is reached."""
        if len(candidates) >= max_permutations:
            return False
        if cand not in existing and cand not in candidates:
            candidates.add(cand)
        return len(candidates) < max_permutations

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
                # 1. prefix: word-label.domain, word.label.domain, or wordlabel.domain
                if not _add(f"{word}{delim}{label}.{domain_norm}"):
                    break
                # 2. suffix: label-word.domain, label.word.domain, or labelword.domain
                if not _add(f"{label}{delim}{word}.{domain_norm}"):
                    break

    # Numeric suffix alterations on discovered labels (host1, host-01, host2024, ...)
    for label in sorted(labels):
        if len(candidates) >= max_permutations:
            break
        for variant in _numeric_suffix_variants(label):
            if not _add(f"{variant}.{domain_norm}"):
                break

    # Typo / look-alike character substitution alterations on discovered labels
    for label in sorted(labels):
        if len(candidates) >= max_permutations:
            break
        for variant in _char_substitution_variants(label):
            if not _add(f"{variant}.{domain_norm}"):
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
