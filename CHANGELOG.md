# Changelog

All notable changes to ShadowSaaS Surface Scanner are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/).

## [1.3.1] - 2026-12-23

### Fixed
- `analyze_subdomain()` was passing the already-prefix-stripped `dns_target`
  into `detect_saas_by_domain()`, `is_saas_dns_plausible()`, and `risk_score()`,
  instead of the raw `"A -> "`/`"CNAME -> "`-prefixed value those functions
  rely on to tell A-records from CNAMEs apart. Since the cleaned string never
  carries that prefix, every A-record-vs-CNAME check downstream could never
  fire — this silently broke the existing GitHub Pages A-record detection
  (masked only because `fingerprint_saas()` independently catches it via body
  text) and suppressed the `"Dangling CNAME detected"` reason from appearing
  in any generic CNAME-based SaaS finding. Fixed by passing the raw,
  prefixed `raw_dns_target` into all three calls instead; the cleaned
  `dns_target` is unchanged everywhere else, including the JSON output field.
- Added `VERCEL_APEX_IPS` (`76.76.21.21`) and `NETLIFY_APEX_IPS`
  (`75.2.60.5`) so Vercel's and Netlify's documented static apex A-records
  are recognized as takeover-capable, matching the existing GitHub Pages
  A-record handling instead of being unconditionally rejected as
  first-party infrastructure.

### Compatibility
- Fully backward compatible. No new `saas` values; existing findings are
  unaffected except where the bug above was previously suppressing a
  correct result.

## [1.3.0] - 2026-12-12

### Added
- Orphaned NS delegation detection for Azure DNS, AWS Route 53, and Google Cloud DNS. Previously ShadowSaaS only detected dangling CNAME/A records pointing at a deprovisioned SaaS resource; it had no way to catch the same risk one level up the zone, where a subdomain's own authority is delegated via NS records to a managed DNS zone at one of these providers that was never created, or has since been deleted. `check_ns_delegation_orphaned()` confirms this by querying every nameserver in the delegated cluster directly for the subdomain's SOA record: a consistent REFUSED/NXDOMAIN across all of them (never a single flaky response) confirms the zone itself doesn't exist — a takeover an attacker can claim by provisioning a new zone with the same name at the provider.
- `resolve_ns()` now falls back to a direct, non-recursive referral query against the parent zone's own authoritative servers when the subdomain's own recursive NS lookup fails outright. This covers the case a plain recursive lookup cannot handle: a genuinely orphaned delegation causes the recursive resolver to try to follow the broken referral down to the dead provider cluster, get REFUSED partway through, and give up with SERVFAIL/timeout rather than ever returning the subdomain's NS hostnames — exactly the condition this feature exists to detect. The fallback reads the delegation straight out of the parent zone's own referral response instead.

### Changed
- Help banner, HTML report subtitle, and CLI description updated from "Dangling CNAME" to "Dangling DNS" to reflect the new NS-delegation coverage above and beyond CNAME/A records.
- The recursive NS lookup attempt is now capped at a 2-second lifetime (down from the resolver's ~5s default) before falling back, since the fallback above already covers its failure case — this avoids paying the full default timeout per genuinely-broken subdomain in a scan.

### Compatibility
- Fully backward compatible. The NS delegation check runs automatically alongside existing CNAME/A-based detection and only adds new `saas` values (`azure_dns_orphaned_ns_delegation`, `aws_route53_orphaned_ns_delegation`, `gcp_dns_orphaned_ns_delegation`); no existing field or detection path changed behaviour.


## [1.2.0] - 2026-11-18

### Added
- `--trustleak-output FILE` — when continuing into TrustLeak, save its
  findings (plus the summary info needed to regenerate a report later)
  to FILE as JSON. Previously TrustLeak's findings were only ever
  printed to stdout, interleaved with scan progress, with no way to
  persist them cleanly for reuse.
- `--all` — shorthand for `--trustleak --allow-active-probes`, plus an
  auto-generated filename (domain + timestamp) for any of `-o`,
  `--html`, `--trustleak-html`, `--trustleak-output` not specified
  explicitly. Still respects each active analyzer's own per-analyzer
  confirmation prompt past its request-volume threshold (JS, OIDC,
  CORS) — only skips the two higher-level decisions (continue into
  TrustLeak at all, allow active probes at all), not those volume
  safeguards. Explicit paths the person already gave are never
  overridden.

### Compatibility
- Fully backward compatible. Neither new flag changes behaviour unless
  passed explicitly.

## [1.1.0] - 2026-10-31

### Added
- `--proxy URL` — route HTTP probes and CT log lookups through a proxy.
  Supports `http://`, `https://`, `socks5://`, and `socks5h://`. DNS
  CNAME/A resolution is intentionally **not** routed through the proxy
  (raw DNS queries, not HTTP), and the tool prints a note when a
  `socks5://`/`socks5h://` proxy is configured so this isn't a silent gap.
- `--proxy-ca PATH` — trust a custom CA bundle (PEM) for the CT log
  HTTPS lookups (`crt.sh`, `certspotter`, `hackertarget`) when inspecting
  traffic through an intercepting proxy such as Burp. Subdomain probes
  (`http_probe`) are unaffected — they already use `verify=False` on
  purpose, since dangling/expired certs on abandoned subdomains are
  expected there, not a MITM signal.
- Proxy URL validation: a malformed `--proxy` value (nested scheme, e.g.
  `socks5h://http://127.0.0.1:8080`, or a URL missing host/port) is now
  rejected immediately with a clear error, instead of producing an
  opaque connection failure later.
- A certificate verification failure while `--proxy` is active and no
  `--proxy-ca` is set is now detected as a systemic condition (the same
  untrusted CA affects every HTTPS request through that proxy) rather
  than a per-provider issue:
  - The CT log cascade fails fast (1 attempt, not 3x backoff per
    provider) instead of retrying three CT log sources against the same
    certificate error.
  - The entire target scan aborts — including `--speculative` and
    `--bruteforce` fallbacks — rather than silently falling back to a
    partial enumeration that would be indistinguishable from a genuine
    zero-subdomain result.
  - `summary.warnings` is added to the JSON/HTML output whenever this
    happens, so the condition is visible even to someone who only reads
    the report later, not just the console output at scan time.
- `requests.exceptions.ProxyError` during a subdomain HTTP probe is now
  surfaced with a clear message instead of being silently absorbed into
  the same code path as a genuinely offline host — a broken proxy no
  longer produces a false "not a takeover" result.

### Changed
- CLI entry point moved from a bare `if __name__ == "__main__":` block
  into a `main()` function, eliminating `redefined-outer-name` lint
  warnings that the bare module-level script triggered for every
  function parameter named `proxies`/`verify`.
- Version string centralized into a single `__version__` constant;
  previously it was hardcoded independently in five places (module
  docstring, two User-Agent headers, the CLI help banner, and the HTML
  report), which had already drifted out of sync during development.

### Compatibility
- Fully backward compatible. Every new parameter (`proxies`, `verify`,
  `warnings`) defaults to the v1.0 behaviour when omitted — running
  without `--proxy`/`--proxy-ca` produces byte-identical HTTP requests
  to v1.0.
- No changes to the detection logic (`risk_score`, `detect_saas_by_domain`,
  `fingerprint_saas`, provider fingerprinting) — only the transport layer
  and CLI changed.

## [1.0.0] - 2026-04-29

Initial public release. Subdomain enumeration via CT log cascade
(crt.sh → certspotter → hackertarget), DNS resolution, HTTP probing,
and conservative SaaS takeover detection for Azure, AWS CloudFront,
GitHub Pages, Heroku, Vercel, Netlify, Shopify, and Firebase.