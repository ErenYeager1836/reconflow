"""reconflow.bypass - 403/401 Forbidden bypass testing heuristics.

Tests in-scope 401 Unauthorized and 403 Forbidden endpoints for common access
control misconfigurations using non-destructive header tampering and path mutations.
Inspired by nomore403 and XFFenum techniques.
"""

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

# Header tampering candidates commonly accepted by misconfigured reverse proxies and WAFs
BYPASS_HEADERS = [
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Forwarded-For", "10.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Custom-IP-Authorization", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Remote-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
]

# Path mutations that bypass poorly configured URL-matching access control rules
PATH_MUTATION_SUFFIXES = [
    "/",
    "/.",
    ";/",
    "?",
    "??",
]


def _make_ssl_context() -> ssl.SSLContext:
    """Create a permissive SSL context for testing diverse targets."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def probe_url(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 5,
    request_fn: Optional[Callable] = None,
) -> Tuple[int, int, str]:
    """Execute a single GET request and return (status_code, content_length, body_snippet)."""
    if request_fn:
        return request_fn(url, headers=headers, timeout=timeout)

    req_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) reconflow/bypass",
        "Accept": "*/*",
    }
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, method="GET")
    ctx = _make_ssl_context()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = resp.getcode()
            body = resp.read(2048)
            length = len(body)
            snippet = body.decode("utf-8", errors="replace")[:200]
            return status, length, snippet
    except urllib.error.HTTPError as e:
        body = e.read(2048) if hasattr(e, "read") else b""
        return e.code, len(body), body.decode("utf-8", errors="replace")[:200]
    except Exception:
        return 0, 0, ""


def check_url_bypass(
    url: str,
    original_status: int = 403,
    timeout: int = 5,
    delay: float = 0.05,
    request_fn: Optional[Callable] = None,
) -> List[Dict[str, Any]]:
    """Test a 403/401 endpoint for header and path-based access control bypasses."""
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return []

    path = parsed.path or "/"
    base = f"{parsed.scheme}://{parsed.netloc}"
    results: List[Dict[str, Any]] = []

    # 1. Header Tampering
    for header_name, header_val in BYPASS_HEADERS:
        if delay > 0:
            time.sleep(delay)
        headers = {header_name: header_val}
        status, length, snippet = probe_url(
            url, headers=headers, timeout=timeout, request_fn=request_fn
        )

        # Successful bypass check: status changes to 200/204/302 from 401/403
        if status in (200, 204, 302) and status != original_status:
            results.append({
                "url": url,
                "type": "header",
                "technique": f"{header_name}: {header_val}",
                "original_status": original_status,
                "bypass_status": status,
                "content_length": length,
                "snippet": snippet,
            })

    # Header rewrite/original-url bypasses
    for rewrite_header in ("X-Original-URL", "X-Rewrite-URL"):
        if delay > 0:
            time.sleep(delay)
        # Send request to root with rewrite header pointing to target path
        root_url = f"{base}/"
        headers = {rewrite_header: path}
        status, length, snippet = probe_url(
            root_url, headers=headers, timeout=timeout, request_fn=request_fn
        )
        if status in (200, 204, 302) and status != original_status:
            results.append({
                "url": url,
                "type": "header_rewrite",
                "technique": f"{rewrite_header}: {path}",
                "original_status": original_status,
                "bypass_status": status,
                "content_length": length,
                "snippet": snippet,
            })

    # 2. Path Mutations
    clean_path = path.rstrip("/")
    if clean_path:
        for suffix in PATH_MUTATION_SUFFIXES:
            if delay > 0:
                time.sleep(delay)
            mutated_url = f"{base}{clean_path}{suffix}"
            if mutated_url == url:
                continue
            status, length, snippet = probe_url(mutated_url, timeout=timeout, request_fn=request_fn)
            if status in (200, 204, 302) and status != original_status:
                results.append({
                    "url": mutated_url,
                    "type": "path_mutation",
                    "technique": f"Path suffix '{suffix}'",
                    "original_status": original_status,
                    "bypass_status": status,
                    "content_length": length,
                    "snippet": snippet,
                })

        # URL encoded dot mutation (/%2e/path)
        if delay > 0:
            time.sleep(delay)
        dot_url = f"{base}/%2e{clean_path}"
        status, length, snippet = probe_url(dot_url, timeout=timeout, request_fn=request_fn)
        if status in (200, 204, 302) and status != original_status:
            results.append({
                "url": dot_url,
                "type": "path_mutation",
                "technique": "URL-encoded dot '/%2e'",
                "original_status": original_status,
                "bypass_status": status,
                "content_length": length,
                "snippet": snippet,
            })

    return results


def check_forbidden_hosts(
    hosts_data: List[Dict[str, Any]],
    timeout: int = 5,
    delay: float = 0.05,
    request_fn: Optional[Callable] = None,
) -> List[Dict[str, Any]]:
    """Scan all probed live hosts that returned 401 or 403 for bypass opportunities."""
    all_findings: List[Dict[str, Any]] = []

    for entry in hosts_data:
        url = entry.get("url") or ""
        status = entry.get("status_code") or 0
        if status in (401, 403) and url.startswith(("http://", "https://")):
            findings = check_url_bypass(
                url,
                original_status=status,
                timeout=timeout,
                delay=delay,
                request_fn=request_fn,
            )
            all_findings.extend(findings)

    return all_findings
