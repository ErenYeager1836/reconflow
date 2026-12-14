"""Test package setup: the suite never touches the network.

Real DNS lookups and TCP connections are replaced with an immediate OSError.
Code under test already treats network failure as "no result", so a test that
accidentally reaches for the network fails fast and deterministically instead
of waiting on timeouts or depending on what the internet returns today.
Set RECONFLOW_TEST_NETWORK=1 to allow real network access.
"""

import os
import socket

if os.environ.get("RECONFLOW_TEST_NETWORK") != "1":

    def _blocked(*_args, **_kwargs):
        raise OSError("network access is disabled in the reconflow test suite")

    socket.getaddrinfo = _blocked
    socket.gethostbyname = _blocked
    socket.gethostbyname_ex = _blocked
    socket.create_connection = _blocked
    socket.socket.connect = _blocked
    socket.socket.connect_ex = _blocked


def scan_args(**overrides):
    """argparse-style arguments for scan.run with every optional flag off.

    Prefer this over MagicMock(): an unset MagicMock attribute is truthy, so
    `getattr(args, "full_audit", False)` turns on every audit (and its network
    calls) without the test asking for it.
    """
    import argparse

    defaults = dict(
        domain="example.com", output="output", scope=None, stages=None, skip=None,
        threads=10, timeout=5, rate=None, dry_run=False, resume=False, silent=False,
        intrusive=False, all_vulns=False, keep_wildcard=False, json_report=False,
        json=False, csv=False, screenshots=False, full_audit=False, audits=False,
        axfr=False, dns_sec=False, permute=False, perm_wordlist=None, params=False,
        cache_audit=False, jwt=False, cve_correlate=False, github_leaks=False,
        github_token=None, cloud=False, bypass_403=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)
