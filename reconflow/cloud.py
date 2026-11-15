"""reconflow.cloud - Cloud bucket and object storage discovery.

Discovers and safely verifies public access and dangling status of AWS S3,
Google Cloud Storage, and Azure Blob storage buckets associated with the target domain.
"""

import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

CLOUD_CNAME_PATTERNS = [
    ("AWS S3", re.compile(r"([a-z0-9\.\-_]+)\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com", re.I)),
    ("Google Cloud Storage", re.compile(r"([a-z0-9\.\-_]+)\.storage\.googleapis\.com", re.I)),
    ("Azure Blob", re.compile(r"([a-z0-9\-]+)\.blob\.core\.windows\.net", re.I)),
]

CLOUD_URL_PATTERNS = [
    (
        "AWS S3",
        re.compile(
            r"https?://([a-z0-9\.\-_]+)\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com(?:/|\b)",
            re.I,
        ),
    ),
    (
        "AWS S3",
        re.compile(
            r"https?://s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9\.\-_]+)(?:/|\b)",
            re.I,
        ),
    ),
    (
        "Google Cloud Storage",
        re.compile(r"https?://storage\.googleapis\.com/([a-z0-9\.\-_]+)(?:/|\b)", re.I),
    ),
    (
        "Azure Blob",
        re.compile(r"https?://([a-z0-9\-]+)\.blob\.core\.windows\.net/([a-z0-9\-]+)?", re.I),
    ),
]

COMMON_BUCKET_SUFFIXES = [
    "assets",
    "static",
    "media",
    "backup",
    "backups",
    "public",
    "data",
    "files",
    "upload",
    "uploads",
    "dev",
    "staging",
    "prod",
    "logs",
]


def _make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_bucket_access(
    url: str,
    timeout: int = 5,
    request_fn: Optional[Callable] = None,
) -> Tuple[int, str]:
    """Perform a safe probe to check bucket status (200=public, 403=protected, 404=not found)."""
    if request_fn:
        return request_fn(url, timeout=timeout)

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "reconflow/cloud-recon"},
        method="GET",
    )
    ctx = _make_ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            code = resp.getcode()
            body = resp.read(1024).decode("utf-8", errors="replace")
            # If 200 and XML listing appears, it's public listing
            if "<ListBucketResult" in body or "<Contents>" in body:
                return 200, "public_listing"
            return code, "public"
    except urllib.error.HTTPError as e:
        code = e.code
        body = e.read(1024).decode("utf-8", errors="replace") if hasattr(e, "read") else ""
        if code == 403:
            return 403, "protected"
        elif code == 404:
            if "NoSuchBucket" in body or "The specified bucket does not exist" in body:
                return 404, "not_found"
            return 404, "not_found"
        return code, "error"
    except Exception:
        return 0, "unreachable"


def extract_buckets_from_cnames(cnames: List[str]) -> List[Dict[str, str]]:
    """Extract cloud storage bucket references from DNS CNAME records."""
    found = []
    seen = set()
    for c in cnames:
        c_clean = c.strip().lower()
        for provider, pattern in CLOUD_CNAME_PATTERNS:
            m = pattern.search(c_clean)
            if m:
                name = m.group(1).strip(".")
                if name and name not in seen:
                    seen.add(name)
                    found.append({
                        "provider": provider,
                        "name": name,
                        "source": "cname",
                        "raw": c_clean,
                    })
    return found


def extract_buckets_from_urls(urls: List[str]) -> List[Dict[str, str]]:
    """Extract cloud storage bucket references from harvested URLs and JS files."""
    found = []
    seen = set()
    for u in urls:
        for provider, pattern in CLOUD_URL_PATTERNS:
            m = pattern.search(u)
            if m:
                name = m.group(1).strip("/")
                if name and name not in seen:
                    seen.add(name)
                    found.append({
                        "provider": provider,
                        "name": name,
                        "source": "url",
                        "raw": u,
                    })
    return found


def generate_bucket_permutations(domain: str) -> List[Dict[str, str]]:
    """Generate common cloud storage bucket names from the target domain."""
    name_core = domain.split(".")[0].lower()
    if not name_core:
        return []

    candidates = [name_core]
    # Suffix combinations
    for suff in COMMON_BUCKET_SUFFIXES:
        candidates.append(f"{name_core}-{suff}")
        candidates.append(f"{name_core}_{suff}")
        candidates.append(f"{name_core}{suff}")

    found = []
    for c in candidates:
        found.append({
            "provider": "AWS S3",
            "name": c,
            "source": "permutation",
            "raw": c,
        })
    return found


def scan_cloud_assets(
    domain: str,
    cnames: Optional[List[str]] = None,
    urls: Optional[List[str]] = None,
    check_permutations: bool = True,
    timeout: int = 5,
    delay: float = 0.05,
    request_fn: Optional[Callable] = None,
) -> List[Dict[str, Any]]:
    """Discover and verify cloud storage buckets associated with the target."""
    buckets_to_check: List[Dict[str, str]] = []
    seen_names: Set[str] = set()

    if cnames:
        for b in extract_buckets_from_cnames(cnames):
            if b["name"] not in seen_names:
                seen_names.add(b["name"])
                buckets_to_check.append(b)

    if urls:
        for b in extract_buckets_from_urls(urls):
            if b["name"] not in seen_names:
                seen_names.add(b["name"])
                buckets_to_check.append(b)

    if check_permutations:
        for b in generate_bucket_permutations(domain):
            if b["name"] not in seen_names:
                seen_names.add(b["name"])
                buckets_to_check.append(b)

    results: List[Dict[str, Any]] = []
    for b in buckets_to_check:
        if delay > 0:
            time.sleep(delay)

        name = b["name"]
        provider = b["provider"]

        if provider == "AWS S3":
            probe_url = f"https://{name}.s3.amazonaws.com"
        elif provider == "Google Cloud Storage":
            probe_url = f"https://storage.googleapis.com/{name}"
        elif provider == "Azure Blob":
            probe_url = f"https://{name}.blob.core.windows.net"
        else:
            continue

        status, access = check_bucket_access(probe_url, timeout=timeout, request_fn=request_fn)

        # Only report existing or notably missing (for CNAME takeover) buckets
        if status in (200, 403) or (status == 404 and b["source"] == "cname"):
            results.append({
                "provider": provider,
                "name": name,
                "url": probe_url,
                "status": status,
                "access": access,
                "source": b["source"],
            })

    return results
