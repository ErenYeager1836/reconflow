# reconflow design

This document explains how reconflow is put together, why, and where it is
weak. The README says what the tool does; this says how and at what cost.

## Goal and non-goals

reconflow answers one question for a bug bounty hunter: *what changed on this
target since the last time I looked?* It does that by running existing recon
tools on a schedule, normalizing their output, storing every run, and diffing
the latest two.

Non-goals: it is not a scanner (it shells out to subfinder, httpx, naabu,
nuclei and others), it is not distributed, and it does not decide whether
something is a vulnerability. "Lead hints" are keyword heuristics.

## Shape of a run

```
reconflow scan <domain> [--scope FILE] [--stages ...] [audit flags]
  |
  |-- load scope (fail closed) and refuse the target if it is not permitted
  |-- init run: output/<domain>/runs/<run_id>/ and a row in reconflow.db
  |
  |-- stages, in canonical order, each gated by scope:
  |     subdomains -> dns (wildcard filter) -> http -> permute -> urls
  |     -> params -> cloud -> bypass -> ports -> vulns
  |
  |-- audits enabled by flags (--axfr, --dns-sec, --jwt, --audits, ...)
  |-- persist: SQLite rows, snapshot.json, vulns.json, report.md, SARIF
  `-- reconflow diff <domain> compares the latest two runs
```

`scan.py` executes the stages. `pipeline.py` holds the stage registry, the
plugin wrappers in `plugins.py`, the scope filter used by every stage, and the
`--dry-run` planner. Both paths call the same scope functions.

## Scope model

Scope is the safety boundary, so it is designed to fail closed.

- **Loading.** A missing, unreadable or empty scope file, or one with no
  in-scope rule, aborts the scan. Without `--scope`, reconflow limits itself
  to `<domain>` and `*.<domain>`.
- **Rule kinds.** Exact host, wildcard (`*.example.com` matches subdomains
  only, never the apex and never `notexample.com`), and IP/CIDR. Exclusions are
  prefixed with `!`, `-` or `out:`.
- **Precedence.** Any matching exclusion wins over any inclusion.
- **Normalization.** Rules and candidates go through one function,
  `normalize_host`: lowercase, strip scheme, userinfo, port, path, query,
  fragment and trailing dot. Rules are normalized too, because programs
  publish scope as URLs (`https://*.example.com/`). Text after ` #` on a scope
  line is a comment.
- **Ambiguous input is rejected.** A host containing a backslash or
  whitespace returns an empty string, which is never in scope. The reason is
  parser disagreement: for `http://evil.test\@api.example.com/`, urllib-style
  splitting says the host is `api.example.com`, a browser says `evil.test`. When
  two parsers disagree, the gate refuses.
- **Where the gate sits.** Host and URL lists handed to tools (subdomains to
  httpx and naabu, live URLs to katana and nuclei, crawled URLs) pass through
  `filter_in_scope_targets` first. httpx redirects to out-of-scope hosts are
  flagged as `redirect_out_of_scope`. `filter_wildcard` also drops hosts that
  resolve into an excluded CIDR.
- **The seed domain.** `can_scan_domain` decides whether the *target argument*
  may be used as an enumeration seed. A parent of an in-scope host is allowed
  (scope `api.example.com` lets you seed `example.com` so subfinder can find
  it), but a bare TLD is not. Results are still filtered host by host.

Known gap: audits that take the seed domain itself (`--axfr`, `--dns-sec`,
`--github-leaks`) run against the seed even when only its subdomains are in
scope. AXFR in particular is an active query to the domain's nameservers.

## Data model

Each target has `output/<domain>/reconflow.db` (SQLite, WAL mode) plus a
directory per run holding `snapshot.json` and an append-only `scan.jsonl`
written as hosts are found, so an interrupted run still leaves usable data.

Tables: `runs`, `subdomains`, `dns`, `hosts`, `urls`, `ports`, `findings`.
Every row carries `run_id`, and each table has a unique key that includes it,
so inserts are idempotent (`INSERT OR IGNORE`) and a resumed run can rewrite
a stage safely.

The findings key is `(domain, template_id, host, matcher_name, matched_at,
run_id)`. `matched_at` was added after a bug: built-in audits report every
finding with `host=<domain>`, so without the location two public buckets in one
run collapsed into one row. `init_db` migrates older databases by rebuilding
the table.

## Diff semantics

`diff.compare(old, new)` returns new and removed subdomains, newly live and gone
hosts, changed hosts, new ports, new URLs and new findings.

- Hosts are matched by hostname, not URL, so an http to https flip is a
  change, not one host leaving and another arriving.
- Technology tags that flip with CDN behavior (`HTTP/2`, `HTTP/3`, `HSTS`) are
  ignored.
- If either run is marked incomplete, nothing is reported as gone: absence in
  a partial scan is not evidence.
- Triage state (`reconflow mark`) suppresses hosts you already tested or chose
  to ignore.
- `reconflow diff` exits 1 when anything is new, so it can drive cron.

## Safety defaults

- Nuclei runs low-risk templates unless `--intrusive` or `--all-vulns` is
  given, and those print a warning to stderr.
- `--rate` defaults to 50 requests per second.
- Secrets found in JavaScript are stored masked (`AKIA****************`) with a
  12-hex-character SHA-256 fingerprint so two different keys can be told apart.
  The raw value is never written. For the formats matched (AWS, Google, GitHub,
  Slack, Stripe keys, JWTs) the remaining entropy makes the truncated digest
  useless for recovering the secret.

## Testing

- About 260 unit and integration tests, run with `python -m unittest discover
  tests`. External tools are mocked at the plugin or function boundary.
- The suite cannot touch the network: `tests/__init__.py` replaces DNS lookup
  and socket connect with an immediate `OSError`. Before this, three tests
  built arguments with `MagicMock`, whose unset attributes are truthy, so they
  quietly ran every audit against the real internet and took about 70 s. Use
  `tests.scan_args(...)` to build scan arguments.
- `tests/test_regressions.py` holds one test per bug found by adversarial
  testing. Each failed before its fix.
- CI runs lint and tests on Python 3.10 to 3.13 and fails below 70% line
  coverage (74% at the time of writing).

## Known weaknesses

These are deliberate notes, not a roadmap:

- `scan.py` is about 1,500 lines, and `_run_scan` runs every stage and audit
  inline. Several bugs fixed in this file came from stages sharing loosely
  typed lists (`live` holds display strings, `all_urls` holds plain strings,
  some consumers expected dicts). Typed records per stage would remove that
  class of bug.
- Two execution paths exist: the default `subdomains -> dns -> http` path and
  the `--stages` path. The `Pipeline` class only drives `--dry-run`.
- Flags are read with `getattr(args, name, False)`. That is fine with argparse
  but makes the scanner easy to misconfigure from Python.
- SQLite with one writer per target: concurrent scans of the same target can
  contend for the lock.
