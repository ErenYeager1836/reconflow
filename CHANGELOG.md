# Changelog

All notable changes to `reconflow` will be documented in this file.

## [Unreleased]

### Added
- **DNS permutation/alteration stage plugin (`--stages permutations`)**: `reconflow/permutation.py`'s `generate_permutations()` now also generates numeric-suffix alterations (`api1`, `api-01`, `api2024`), single-character typo/look-alike substitutions (`login` -> `log1n`), and hyphenation/concatenation variants (`dev-api`, `dev.api`, `devapi`) on top of the existing environment-keyword mutations. The `permute`/`permutations` stage was previously only displayed by `--dry-run`'s pipeline planner but never actually executed by `reconflow scan`; it is now wired into the real scan execution path in `scan.py`, tries the external `alterx` binary first and falls back to the native engine, and — per the stage's hard scope gate — every generated candidate is filtered through `reconflow.scope` *before* being merged into `subdomains.txt` and handed to the existing `dns`/`http` probing stages. Closes #22.

### Fixed
- **Scope exclusions failed open** for lines written the way programs publish them. `!admin.example.com  # do not test` (inline comment), `!https://*.staging.example.com/` and `!*.staging.example.com:443` (wildcards as URLs or with a port), and `!10.1.0.0/16 # vpn` (CIDR with a comment) all parsed into rules that never matched, so the excluded hosts were scanned. Inline comments are now stripped and wildcard/CIDR rules go through the same host normalization as exact rules.
- **Backslash host confusion**: `http://evil.test\@api.example.com/` was judged in scope (urllib-style userinfo split gives `api.example.com`), while WHATWG parsers read the host as `evil.test`. Hosts containing a backslash or whitespace are now rejected.
- `can_scan_domain("com")` was allowed whenever any exact in-scope host ended in `.com`. A bare TLD is no longer accepted as a parent seed.
- **The `vulns` stage never ran nuclei**: it passed live-host display lines (`https://host [200] [Title]`) to the scope gate, where `urlparse` raised `Invalid IPv6 URL` on the brackets. Nuclei and katana now receive a `live_urls.txt` of bare in-scope URLs.
- **Nuclei replaced earlier findings**: the `vulns` stage assigned its results to `vuln_records`, discarding `bypass` and `cloud` findings collected before it. It now appends.
- **Distinct findings were collapsed**: the findings table's unique key and the diff key ignored `matched_at`. Built-in audits report every finding with `host=<domain>`, so a second public bucket or bypassed path was dropped from the database and never reported as new. Existing databases are migrated in place.
- **Distinct secrets were collapsed**: JS secret mining deduplicated on the masked value, and every AWS key masks to `AKIA****************`, so only the first key per file was reported. Secrets now carry a short SHA-256 `fingerprint` and are deduplicated on it.
- `--params`, `--jwt` and the cloud-asset audit expected `{"url": ...}` records but the `urls` stage produces plain strings, so they silently ignored every crawled URL and fell back to live-host display lines.
- Resumed runs no longer write duplicate findings when audits rerun.

### Changed
- The test suite is hermetic: `tests/__init__.py` blocks DNS and TCP. Three tests built `scan` arguments from `MagicMock`, whose unset attributes are truthy, so they silently enabled `--full-audit` and spent ~70 s on real network calls. Full suite now runs in about 5 s.
- CI measures coverage and fails below 70%.
- Added `docs/DESIGN.md`.
- `--params`/`--full-audit` parameter analysis stage: `scan.py` was calling `analyze_parameters(url_targets, out_dir)`, but `params_analyzer.analyze_parameters()`'s real signature is `(params_list, urls_list, output_dir=None)`. The two-argument call silently bound `out_dir` (a `Path`) to the `urls_list` parameter, which the function then tried to iterate over, raising `'PosixPath' object is not iterable` on every run (caught and logged, never surfaced). The parameter analysis matrix (`param_matrix.json`) was never generated. Fixed the call site to pass the correct three arguments; added a regression test (`tests/test_scan_extended.py::test_scan_with_params_writes_param_matrix`) that fails without the fix.

## [0.5.0] - 2026-11-09

### Added
- **Wave 1: Web & API Intelligence Modules**:
  - `reconflow/jwt_analyzer.py`: Decode and audit JSON Web Tokens for `alg: none` signature evasion, missing expiration claims, and dictionary cracking against weak HMAC secrets.
  - `reconflow/params_analyzer.py`: Categorize URL query parameters for high-impact vulnerability surfaces (SSRF, IDOR, LFI/RFI, SQLi, and administrative privilege escalation).
  - `reconflow/cache_audit.py`: Web Cache Deception detection, CDN cacheability header analysis (`CF-Cache-Status`, `X-Cache`), and unkeyed header reflection audits.
- **Wave 2: DNS & Discovery Expansion Modules**:
  - `reconflow/zone_transfer.py`: RFC 1035 / RFC 5936 raw TCP socket AXFR query builder and response parser, with DoH authoritative nameserver discovery.
  - `reconflow/permute_scale.py`: Scaled subdomain permutation engine with SecLists wordlist support and `(status, content_length)` fingerprint clustering to eliminate wildcard DNS false positives.
  - `reconflow/dns_sec.py`: RFC 8484 DoH query engine for DNSSEC validation (DS/DNSKEY records), RFC 6844 CAA policy extraction, and dangling cloud nameserver detection (AWS Route53, Azure DNS, NS1).
- **Wave 3: Vulnerability & External OSINT Modules**:
  - `reconflow/cve_correlate.py`: Correlate detected web server and framework technologies against NVD CVE API v2.0 with rate limit throttling.
  - `reconflow/github_leaks.py`: Authenticated public GitHub code search for leaked credentials, API keys, and `.env` files referencing the target domain.
  - `reconflow/audits.py`: 15 built-in zero-dependency defensive audits:
    - Cloud asset bucket discovery across AWS S3, GCP Storage, Azure Blob, and DigitalOcean Spaces.
    - ASN & IP range mapping via RDAP.
    - CORS misconfiguration auditing (`null` origin, unvalidated reflections).
    - Dangling CNAME takeover verification.
    - crt.sh Certificate Transparency sub-issuer and SAN harvesting.
    - Exposed sensitive files and dev artifacts (`/.git/HEAD`, `/.env`, `/.DS_Store`).
    - Web Application Firewall (WAF) and reverse-proxy fingerprinting.
    - Crawl route harvesting (`/robots.txt`, `/sitemap.xml`).
    - Email security & anti-spoofing audit (SPF and DMARC enforcement).
    - SSL/TLS certificate security, cipher suite checks, and expiry warnings.
    - Favicon MD5/MurmurHash framework identification.
    - RFC 9116 `security.txt` discovery and disclosure policy verification.
    - Defensive HTTP security headers grading (A+ to F).
- **Scan CLI Integration & Findings Persistence**:
  - New scan flags: `--jwt`, `--params`, `--cache-audit`, `--axfr`, `--permute`, `--perm-wordlist`, `--dns-sec`, `--cve-correlate`, `--github-leaks`, `--github-token`, `--audits`, and convenience flag `--full-audit`.
  - Audits automatically record structured vulnerability findings into SQLite `reconflow.db` (`findings` table), `vulns.json`, and scan reports, participating in `reconflow diff` comparisons.
  - Shell completion scripts updated for Bash and Zsh (`tests/test_completions.py`).
  - Test suite expanded to 212 tests across unit, integration, and security audit suites.

## [0.4.2] - 2026-11-08

### Added
- **Upfront Target Scope Gate**:
  - `reconflow scan <domain> --scope scope.txt` validates the target domain upfront and refuses to scan if out of scope, exiting with code 1 without spawning subprocesses or initiating network calls.
  - Added dedicated scope matching tests for apex vs. wildcard boundaries, CIDR blocks, lookalike domain isolation (e.g., `notexample.com`), and precedence of exclusions.
  - Test suite expanded to 176 automated tests.

### Changed
- **Python Support**: Dropped end-of-life Python 3.9; set minimum runtime requirement to `requires-python >= 3.10`.
- **CI Modernization**: Returned GitHub Actions runners from `ubuntu-22.04` to `ubuntu-latest` testing Python 3.10, 3.11, 3.12, and 3.13.

## [0.4.1] - 2026-10-31

### Fixed
- **Resolved `httpx` Name Collision**:
  - Implemented multi-candidate binary resolution searching PATH, `RECONFLOW_HTTPX`, `reconflow.toml`, and common installation paths (`~/go/bin`, `$GOPATH/bin`, `C:\\Tools\\recon`).
  - Added `-version` identity verification checking for `"projectdiscovery"` or `"Current Version"` to prevent Python's `httpx` CLI from shadowing ProjectDiscovery's binary.
  - Added clear diagnostic warning in `reconflow doctor` and scans when only the clashing Python `httpx` CLI is detected.
  - Applied identity verification across ProjectDiscovery toolchain (`subfinder`, `dnsx`, `httpx`, `katana`, `naabu`, `nuclei`) and `gau`.
  - Enhanced `--dry-run` to display verified binary paths and detected version numbers.

## [0.4.0] - 2026-10-31

### Added
- **Stage-based Pipeline & Tool Plugins**:
  - Modular plugin architecture supporting standard external hunter binaries: `subfinder`, `dnsx`, `httpx`, `naabu`, `katana`, `gau`, `waybackurls`, `nuclei`.
  - Canonical execution pipeline: `subdomains -> dns -> http -> urls -> ports -> vulns`.
  - Fine-grained stage filtering via `--stages` and `--skip`.
  - `reconflow doctor` subcommand inspecting toolchain availability, versions, paths, and installation hints.
- **Safety, Strict Scope Gates & Politeness**:
  - Universal scope gate enforcing program boundaries across all stages. Out-of-scope targets are dropped before invoking external binaries.
  - Polite rate-limiting (`--rate <req/sec>`) and concurrency limits (`--threads <n>`).
  - Safe vulnerability scanning defaults: Nuclei executes safe informational/low checks by default; aggressive templates require `--intrusive` or `--all-vulns` with high-visibility warnings.
  - `--dry-run` mode displaying pipeline execution plan and exact shell commands without network activity or subprocess execution.
- **State Storage, Resume & Extended Diffing**:
  - Target SQLite database (`output/<domain>/reconflow.db`) tracking runs, subdomains, DNS, live hosts, endpoints, open ports, and findings.
  - Incremental scan resumption via `reconflow scan --resume`, skipping already completed stages on interrupted scans.
  - Extended differential tracking in `reconflow diff`: detecting new open ports, new endpoints/URLs, and deduplicated vulnerability findings.
- **Analysis & Heuristics**:
  - Subdomain takeover detection (`reconflow/takeover.py`) matching CNAME fingerprints and service signatures (GitHub Pages, AWS S3, Heroku, Azure, Shopify, Fastly, Pantheon, Ghost, etc.), conservatively flagged as `"candidate, verify manually"`.
  - JavaScript and endpoint mining (`reconflow/mining.py`) extracting endpoints, discovered subdomains, and exposed secrets with **strictly masked previews only** (e.g., `AKIA****************`).
  - Actionable lead scoring (`reconflow/leads.py`) prioritizing high-value administrative, documentation, debug, and credential interfaces.
- **Configuration, Reporting & Webhooks**:
  - Configuration support via `reconflow.toml` (`./reconflow.toml` and `~/.config/reconflow/reconflow.toml`).
  - Multiple report formats via `reconflow report --format md|csv|json|sarif`.
  - Export scan results to CSV format via `--csv` and `report --format csv` (closes #15).
  - Pipe-safe execution with `--silent` / `--quiet` / `-q` suppressing headers and diagnostic logs (closes #14).
  - Native Bash and Zsh shell auto-completion scripts in `scripts/completions/` (closes #16).
  - SARIF v2.1.0 exporter (`report.sarif`) for GitHub Code Scanning and IDE integration.
  - Concise webhook alert digests in `reconflow/notify.py` emitting summarized changes to Discord and Slack (closes #13).

## [0.3.0] - 2026-10-28
- Subdomain discovery and live host probing pipeline.
- Wildcard DNS detection and filtering.
- Differential change detection (`reconflow diff`) with lead hints.
- Triage state tracking (`reconflow mark`).
- Scope verification (`reconflow scope`).
- Markdown, CSV, and JSON report generation.
