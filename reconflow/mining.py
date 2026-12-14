"""reconflow.mining - JavaScript and endpoint mining with masked secrets detection.

Safely mines crawled JavaScript files for endpoints, discovered subdomains,
and exposed secrets/tokens. All discovered credentials are strictly masked
(e.g., AKIA****************) and never output or stored in plaintext.
"""

import hashlib
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

# Endpoints and path patterns in JS code
ENDPOINT_REGEXES = [
    re.compile(
        r"""(?:["']|`)(/(?:api|v[0-9]|rest|graphql|oauth|auth|admin|"""
        r"""user|v1|v2|v3)[a-zA-Z0-9_\-\./?=&%]*)(?:["']|`)""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""(?:["']|`)(https?://[a-zA-Z0-9_\-\.]+(?:/[a-zA-Z0-9_\-\./?=&%]*)?)(?:["']|`)""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""(?:path|endpoint|url|route)\s*[:=]\s*(?:["']|`)(/[a-zA-Z0-9_\-\./?=&%]+)(?:["']|`)""",
        re.IGNORECASE,
    ),
]

# Patterns for discovering subdomains inside JS code
SUBDOMAIN_REGEX = re.compile(
    r"""(?:["']|`|//)([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+"""
    r"""\.[a-zA-Z]{2,})(?:["']|`|/|:)"""
)

# Common secret signatures with prefix length to retain for identification
SECRET_PATTERNS = [
    {
        "name": "AWS Access Key ID",
        "pattern": re.compile(r"""\b(AKIA[0-9A-Z]{16})\b"""),
        "prefix_len": 4,
    },
    {
        "name": "Google API Key",
        "pattern": re.compile(r"""\b(AIza[0-9A-Za-z\-_]{35})\b"""),
        "prefix_len": 4,
    },
    {
        "name": "GitHub Personal Access Token",
        "pattern": re.compile(r"""\b(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82})\b"""),
        "prefix_len": 4,
    },
    {
        "name": "Slack Token",
        "pattern": re.compile(r"""\b(xox[baprs]-[0-9a-zA-Z\-]{10,48})\b"""),
        "prefix_len": 5,
    },
    {
        "name": "Stripe Live Secret Key",
        "pattern": re.compile(r"""\b(sk_live_[0-9a-zA-Z]{24})\b"""),
        "prefix_len": 8,
    },
    {
        "name": "JSON Web Token (JWT)",
        "pattern": re.compile(
            r"""\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_\-+/=]{10,})\b"""
        ),
        "prefix_len": 6,
    },
]


def mask_secret(raw: str, prefix_len: int = 4) -> str:
    """Mask a secret string preserving only the leading prefix for identification."""
    if not raw:
        return ""
    if len(raw) <= prefix_len:
        return "*" * len(raw)
    prefix = raw[:prefix_len]
    masked = prefix + ("*" * (len(raw) - prefix_len))
    return masked


def secret_fingerprint(raw: str) -> str:
    """Short SHA-256 digest that tells two secrets apart without revealing either."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def mine_js_content(
    content: str,
    base_url: str = "",
    target_domain: Optional[str] = None,
    log_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """Parse JavaScript content for endpoints, subdomains, and masked secrets."""
    endpoints: Set[str] = set()
    subdomains: Set[str] = set()
    secrets: List[Dict[str, Any]] = []
    seen_secrets: Set[str] = set()

    # 1. Mine endpoints
    for reg in ENDPOINT_REGEXES:
        for match in reg.finditer(content):
            ep = match.group(1).strip()
            # Ignore binary/image asset false positives
            if ep.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2")):
                continue
            if ep.startswith("http://") or ep.startswith("https://"):
                if target_domain:
                    parsed_host = urlparse(ep).netloc.split(":")[0].lower()
                    t_low = target_domain.lower()
                    if (
                        parsed_host
                        and not parsed_host.endswith(f".{t_low}")
                        and parsed_host != t_low
                    ):
                        msg1 = f"[*] [scope] Skipped out-of-scope host: {ep}"
                        msg2 = f"[*] [scope] out of scope, skip {ep}"
                        if log_fn:
                            log_fn(msg1)
                            log_fn(msg2)
                        else:
                            print(msg1)
                            print(msg2)
                        continue
                endpoints.add(ep)
            elif base_url:
                endpoints.add(urljoin(base_url, ep))
            else:
                endpoints.add(ep)

    # 2. Mine subdomains
    for match in SUBDOMAIN_REGEX.finditer(content):
        host = match.group(1).strip().lower()
        # Filter out common extensions or TLD-only matches
        if target_domain:
            t_low = target_domain.lower()
            if not host.endswith(f".{t_low}") and host != t_low:
                msg1 = f"[*] [scope] Skipped out-of-scope host: {host}"
                msg2 = f"[*] [scope] out of scope, skip {host}"
                if log_fn:
                    log_fn(msg1)
                    log_fn(msg2)
                else:
                    print(msg1)
                    print(msg2)
                continue
        if "." in host and not host.endswith((".js", ".json", ".html", ".png", ".jpg", ".css")):
            subdomains.add(host)

    # 3. Detect exposed secrets with mandatory masking
    lines = content.splitlines()
    for line_idx, line in enumerate(lines, start=1):
        for sec in SECRET_PATTERNS:
            for match in sec["pattern"].finditer(line):
                raw = match.group(1)
                masked = mask_secret(raw, prefix_len=sec["prefix_len"])
                # Dedupe on a digest of the raw value, not the masked form:
                # every AWS key masks to "AKIA" + 16 stars, so keying on the
                # mask dropped every key after the first.
                fingerprint = secret_fingerprint(raw)
                if fingerprint not in seen_secrets:
                    seen_secrets.add(fingerprint)
                    secrets.append({
                        "type": sec["name"],
                        "masked": masked,
                        "fingerprint": fingerprint,
                        "line": line_idx,
                    })

    return {
        "endpoints": sorted(endpoints),
        "subdomains": sorted(subdomains),
        "secrets": secrets,
    }


def filter_js_urls(urls: List[str]) -> List[str]:
    """Filter a list of URLs down to JavaScript asset files."""
    js_urls = []
    for u in urls:
        path = urlparse(u).path.lower()
        if path.endswith(".js") or ".js?" in u.lower():
            js_urls.append(u)
    return js_urls


# Static noise extensions that rarely yield web vulnerabilities
STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp", ".tif", ".tiff",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm", ".flv", ".wav", ".ogg",
    ".pdf", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".bz2", ".xz",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".exe", ".dmg", ".iso", ".apk", ".bin",
}

# Parameter patterns that are especially valuable in bug bounty (IDOR, SSRF, XSS, Redirect, LFI)
HIGH_VALUE_PARAMS = {
    "id", "user", "username", "account", "email", "uid", "uuid", "file", "filename",
    "path", "folder", "url", "redirect", "next", "dest", "destination", "return",
    "target", "r", "u", "callback", "token", "auth", "key", "api_key", "secret",
    "query", "q", "search", "cmd", "exec", "eval", "command", "debug", "admin",
    "role", "source", "view", "page_name", "doc", "action",
}


def declutter_urls(urls: List[str], max_param_variants: int = 2) -> List[str]:
    """Normalize and declutter URLs by eliminating static asset noise and redundant query patterns.

    Inspired by `uro`. Strips fragments, default ports, static media extensions,
    and collapses URLs with identical path and parameter keys into representative samples.
    """
    cleaned: List[str] = []
    seen_exact: Set[str] = set()
    pattern_counts: Dict[str, int] = {}

    for raw_url in urls:
        if not raw_url or not isinstance(raw_url, str):
            continue
        u = raw_url.strip()
        if not u.startswith(("http://", "https://")):
            continue

        try:
            parsed = urlparse(u)
        except Exception:
            continue

        # 1. Filter out static file extensions
        path_lower = parsed.path.lower()
        # Extract extension if any
        dot_idx = path_lower.rfind(".")
        if dot_idx != -1:
            ext = path_lower[dot_idx:]
            # Only consider extension if it doesn't contain a slash
            if "/" not in ext and ext in STATIC_EXTENSIONS:
                continue

        # 2. Normalize scheme and netloc (strip default ports :80 and :443)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        if scheme == "http" and netloc.endswith(":80"):
            netloc = netloc[:-3]
        elif scheme == "https" and netloc.endswith(":443"):
            netloc = netloc[:-4]

        # 3. Strip fragment
        path = parsed.path or "/"

        # 4. Handle query parameters
        query = parsed.query
        if query:
            # Parse parameters and sort keys
            from urllib.parse import parse_qsl, urlencode
            param_pairs = parse_qsl(query, keep_blank_values=True)
            if not param_pairs:
                clean_url = f"{scheme}://{netloc}{path}"
                pattern_key = f"{scheme}://{netloc}{path}"
            else:
                # Group parameter keys
                param_keys = tuple(sorted(k.lower() for k, _ in param_pairs))
                has_high_value = any(k in HIGH_VALUE_PARAMS for k in param_keys)

                # Build canonical query with sorted keys
                sorted_pairs = sorted(param_pairs, key=lambda x: x[0].lower())
                clean_query = urlencode(sorted_pairs)
                clean_url = f"{scheme}://{netloc}{path}?{clean_query}"
                pattern_key = f"{scheme}://{netloc}{path}?{'&'.join(param_keys)}"

                # For high value parameters allow more variants, otherwise limit
                limit = max_param_variants + 2 if has_high_value else max_param_variants
                count = pattern_counts.get(pattern_key, 0)
                if count >= limit:
                    continue
                pattern_counts[pattern_key] = count + 1
        else:
            clean_url = f"{scheme}://{netloc}{path}"
            pattern_key = clean_url

        if clean_url not in seen_exact:
            seen_exact.add(clean_url)
            cleaned.append(clean_url)

    return cleaned


def extract_parameters_from_urls(urls: List[str]) -> Dict[str, List[str]]:
    """Extract distinct parameter names observed across URLs."""
    from urllib.parse import parse_qsl
    param_map: Dict[str, Set[str]] = {}

    for u in urls:
        try:
            parsed = urlparse(u)
            if parsed.query:
                base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                pairs = parse_qsl(parsed.query, keep_blank_values=True)
                if pairs:
                    if base not in param_map:
                        param_map[base] = set()
                    for k, _ in pairs:
                        param_map[base].add(k)
        except Exception:
            continue

    return {k: sorted(v) for k, v in param_map.items()}
