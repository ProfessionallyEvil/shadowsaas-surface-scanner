# ShadowSaaS Surface Scanner

[![Release](https://img.shields.io/github/v/release/ProfessionallyEvil/shadowsaas-surface-scanner?label=release)](https://github.com/ProfessionallyEvil/shadowsaas-surface-scanner/releases/latest)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/github/license/ProfessionallyEvil/shadowsaas-surface-scanner)](LICENSE)

**Subdomain Takeover & Dangling DNS Detector**  
Author: [Jordan Bonagura](https://www.linkedin.com/in/jordan-bonagura) | [Secure Ideas - Professionally Evil](https://www.secureideas.com) | Version: 1.3

---

## HTML Report Preview

![ShadowSaaS HTML Report Preview](docs/report_preview.svg)

> Generated with `--html report.html --quiet`. Each row links to [web-check.xyz](https://web-check.xyz) for instant OSINT on the target subdomain.

---

## Overview

ShadowSaaS Surface Scanner enumerates subdomains and detects dangling or abandoned SaaS integrations by correlating DNS records, HTTP responses, and provider-specific fingerprints. Designed for authorized penetration tests and security assessments to identify subdomain takeover opportunities before attackers do.

A dangling CNAME occurs when a DNS record points to a hostname for a resource that has been deprovisioned or deleted, leaving it available for an attacker to claim. Once claimed, an attacker can host a service that appears to belong to the legitimate organization, enabling phishing, credential harvesting, CSP bypass, and cookie theft.

An orphaned NS delegation is the same risk one level up the zone: instead of a CNAME pointing at a deprovisioned SaaS hostname, the subdomain's own authority has been delegated — via NS records — to a DNS zone at a managed provider (Azure DNS, AWS Route 53, Google Cloud DNS) that was never created, or has since been deleted. Anyone can provision a new zone with that same name at the provider and start answering for the subdomain — a takeover that never touches a CNAME at all.

---

## Providers Covered

| Provider              | Detection Method |
|------------------------|-------------------|
| Azure App Service      | CNAME to azurewebsites.net + provider 404 body signature |
| Azure Traffic Manager  | CNAME to trafficmanager.net + unreachable probe + non-HTTP detection |
| Azure Blob Storage     | CNAME to blob.core.windows.net + storage error signature |
| Azure Static Apps      | CNAME to azurestaticapps.net |
| Azure asverify         | Derived CNAME — domain ownership verification records |
| AWS CloudFront         | CNAME to cloudfront.net + deleted signature + active header check |
| GitHub Pages           | A-record to GitHub IPs or CNAME to github.io |
| Heroku                 | HTTP body signature (no such app) OR empty-body 404 from Heroku's router with no backend app match, cross-checked against CNAME to herokudns.com/herokuapp.com |
| Vercel                 | HTTP headers + body signature, cross-checked against CNAME to vercel-dns.com/vercel.app |
| Netlify                | HTTP headers + body signature, cross-checked against CNAME to netlify.app/netlify.com |
| Shopify                | HTTP headers, cross-checked against CNAME to myshopify.com |
| Firebase               | HTTP headers + body signature (strict) + CNAME to googlehosted.com required |
| Cloudflare Pages       | HTTP body signature, cross-checked against CNAME to pages.dev (not claimable — informational) |
| Azure DNS (NS delegation)       | Subdomain delegated via NS to an `azure-dns.{com,net,org,info}` cluster that returns REFUSED/NXDOMAIN on a direct, authoritative SOA query to every nameserver in the cluster — zone not provisioned |
| AWS Route 53 (NS delegation)    | Subdomain delegated via NS to an `awsdns-*.{com,net,org,co.uk}` cluster with no corresponding hosted zone, confirmed the same way |
| Google Cloud DNS (NS delegation) | Subdomain delegated via NS to a Google Cloud DNS nameserver cluster with no corresponding managed zone, confirmed the same way |

> **Note (v1.1):** Providers detected only via HTTP fingerprinting (Heroku, Vercel, Netlify, Shopify, Cloudflare Pages) are now cross-validated against their expected CNAME domain pattern before being flagged. This prevents false positives when a backend behind an unrelated CDN (e.g. Fastly) returns a body or header that coincidentally matches a provider's fingerprint. Heroku detection was further refined to distinguish a live app's own 404 (not a takeover) from an empty-body 404 returned directly by Heroku's router when no app is bound to the hostname (confirmed dangling).

> **Note (v1.3):** NS delegation is checked for every subdomain regardless of discovery source, including ones fed in directly via `--file` that CT logs/wordlists would never surface on their own (an orphaned zone never gets a TLS certificate issued, so it leaves no CT log trail). A subdomain is only confirmed orphaned when every nameserver in its delegated cluster consistently returns REFUSED or NXDOMAIN on a direct SOA query — a subdomain delegated via NS but resolving normally against an active zone is correctly left unflagged.
## Installation

**Requirements:** Python 3.8+

```bash
git clone https://github.com/ProfessionallyEvil/shadowsaas-surface-scanner.git
cd shadowsaas-surface-scanner
pip install -r requirements.txt
```

---

## Usage

```
python shadow_saas_surface.py [-h] [--file FILE] [--speculative] [--bruteforce]
                               [-o FILE] [--pretty] [--html FILE]
                               [--quiet] [--takeovers-only] [domain]
```

### Arguments

| Argument | Description |
|---|---|
| `domain` | Target domain or subdomain (e.g. `example.com` or `sub.example.com`) |
| `--file FILE`, `-f FILE` | Path to a file with one domain/subdomain per line |
| `--speculative` | Include subdomains from a built-in wordlist (login, auth, api, app, etc.) |
| `--bruteforce` | DNS brute-force against a built-in wordlist |
| `-o FILE`, `--output FILE` | Write JSON results to a file instead of stdout |
| `--pretty` | Pretty-print JSON output |
| `--html FILE` | Generate a self-contained HTML report |
| `--quiet` | Suppress JSON stdout — useful when using `--html` or `-o` |
| `--takeovers-only` | Only include results where `takeover_possible` is true |
| `-h`, `--help` | Show help message |

### Examples

```bash
# Enumerate a root domain via CT logs
python shadow_saas_surface.py example.com

# Analyse a single subdomain directly
python shadow_saas_surface.py staging.example.com

# Read multiple targets from a file
python shadow_saas_surface.py --file targets.txt

# Full scan with speculative wordlist and brute-force
python shadow_saas_surface.py example.com --speculative --bruteforce

# Save results as JSON
python shadow_saas_surface.py example.com -o results.json --pretty

# Generate HTML report only (no JSON printed to terminal)
python shadow_saas_surface.py example.com --html report.html --quiet

# JSON + HTML simultaneously, suppress terminal output
python shadow_saas_surface.py example.com -o results.json --html report.html --quiet

# Only show takeover findings in output
python shadow_saas_surface.py example.com --takeovers-only --html report.html --quiet

# Scan a file of targets and save both formats
python shadow_saas_surface.py --file targets.txt -o results.json --html report.html --quiet
```

### File Format (`targets.txt`)

```
example.com
staging.example.com
# Lines starting with # are treated as comments and skipped
another.com
```

---

## Detection Modes

### CT Log Enumeration (default)
Queries Certificate Transparency logs to discover subdomains. Uses a cascade of three sources — if one fails or is blocked, the next is tried automatically:

1. **crt.sh** — most comprehensive, may block datacenter IPs
2. **certspotter** — Sectigo CT aggregator, free tier, no key required
3. **hackertarget** — free tier with daily request limits, no key required

### Direct Mode
When given a subdomain with two or more dots (e.g. `staging.example.com`), analyses that specific subdomain directly instead of enumerating.

### Speculative Mode (`--speculative`)
Adds a built-in wordlist of common subdomain names. Useful when CT logs return no results.

### Brute-Force Mode (`--bruteforce`)
DNS brute-force against a built-in wordlist. Slower but finds subdomains not indexed in CT logs.

### asverify Derivation (automatic)
After the first analysis pass, automatically derives `asverify.<subdomain>` candidates for every confirmed Azure subdomain. These records never appear in CT logs.

---

## Output

### JSON (`-o` / `--pretty`)

```json
{
  "summary": {
    "total_subdomains": 42,
    "potential_takeovers": 3,
    "targets_scanned": 1
  },
  "results": [
    {
      "subdomain": "dev.example.com",
      "source": "ct_log",
      "dns_active": true,
      "dns_target": "app-example-dev.azurewebsites.net",
      "saas": "azure_app_service",
      "http_status": null,
      "risk_score": 90,
      "takeover_possible": true,
      "confidence": "high",
      "analysis": [
        "Azure App Service CNAME detected",
        "Azure app unreachable (probe failed) - possible orphaned app",
        "DNS active pointing to SaaS",
        "Critical subdomain name"
      ]
    }
  ]
}
```

### HTML (`--html`)
Generates a self-contained branded report with:
- Risk score bars, confidence badges, and takeover indicators
- Filter buttons (All / Takeovers only / High confidence / DNS active)
- Live search across subdomains and targets
- **Inspect** button per row linking to [web-check.xyz](https://web-check.xyz) for instant OSINT (DNS, headers, certificate, screenshot, ports)

### Output Fields

| Field | Description |
|---|---|
| `subdomain` | The subdomain analysed |
| `source` | How it was discovered (`ct_log`, `dns_bruteforce`, `wordlist`, `asverify_derived`, `direct_input`) |
| `dns_active` | Whether the subdomain resolves in DNS |
| `dns_target` | The resolved A record IP or CNAME target |
| `saas` | Detected SaaS provider, or `null`. Includes `azure_dns_orphaned_ns_delegation`, `aws_route53_orphaned_ns_delegation`, and `gcp_dns_orphaned_ns_delegation` for confirmed orphaned NS delegations |
| `http_status` | HTTP status code from the probe, or `null` if unreachable |
| `risk_score` | Integer 0–100 indicating overall risk |
| `takeover_possible` | `true` if a takeover is assessed as possible |
| `confidence` | `high`, `medium`, `low`, or `speculative` |
| `analysis` | List of human-readable reasons supporting the assessment |

### Risk Score Reference

| Score | Meaning |
|---|---|
| 20 | Baseline — no indicators |
| 30–40 | Minor signal (critical subdomain name, CDN detected) |
| 50–60 | DNS active pointing to SaaS provider |
| 70–94 | Takeover indicators confirmed |
| 95 | Orphaned NS delegation confirmed — REFUSED/NXDOMAIN on direct SOA query across every nameserver in the delegated cluster |

---

## False Positive Guidance

**Azure App Service 403** — HTTP 403 means the app exists and is responding with access denied. Not a takeover.

**Azure App Service 404** — Generic 404 from a live app is not a takeover. The tool only flags Azure takeovers when the response body contains Azure's specific "app not found" signatures, or when the probe fails entirely.

**AWS CloudFront 403** — Active distributions always inject `x-cache` and `x-amz-cf-id` headers even on 403 responses. The tool checks for the absence of these headers before confirming a takeover, eliminating false positives from WAF/geo-restriction/signed URL blocks.

**AWS CloudFront 404** — CloudFront distribution IDs are unique and never reused by AWS. A 404 from an active distribution is not a takeover.

**Azure Traffic Manager with non-HTTP protocol** — Endpoints fronting LDAP, SMTP, VPN, or other non-HTTP services will not respond to HTTP probes. The tool checks for non-HTTP indicators in the subdomain name and DNS target before flagging these as orphaned.

**NS delegation to an active zone** — A subdomain delegated via NS records is not itself a finding. The tool only confirms an orphaned delegation when every nameserver in the delegated cluster consistently returns REFUSED or NXDOMAIN on a direct SOA query; a delegation that resolves normally against a live zone at the provider is left unflagged.

---

## Legal Notice

This tool is intended for authorized security testing and research only. Use against systems without explicit written permission is illegal. The author assumes no liability for misuse.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Related Projects

### TrustLeak (optional, separate project)

ShadowSaaS can optionally hand its results off to [**TrustLeak**](https://github.com/jbonagura/trustleak), a companion tool that correlates active applications against the dangling subdomains found here, surfacing trust relationships that extend takeover risk beyond the subdomain itself — shared cookies, CSP references, live-confirmed CORS misconfigurations, OAuth/OIDC discovery documents, and more.

TrustLeak is a separate, standalone project — not bundled with this one. To use it:

```bash
git clone https://github.com/jbonagura/trustleak.git
```

Place the cloned `trustleak/` folder as a sibling of this one (or inside it — both layouts are detected automatically), then run:

```bash
python shadow_saas_surface.py example.com --trustleak
```

For active-probe analyzers (JS, OAuth/OIDC discovery, CORS reflection) and a saved findings file you can reuse later without re-running them, add `--allow-active-probes` and `--trustleak-output`:

```bash
python shadow_saas_surface.py example.com --trustleak --allow-active-probes --trustleak-output findings.json --trustleak-html report.html
```

Or use `--all` as a shorthand for the same two decisions (`--trustleak --allow-active-probes`), with every output file auto-named from the domain and timestamp for anything you didn't specify yourself:

```bash
python shadow_saas_surface.py example.com --all
```

`--all` still respects each active analyzer's own per-analyzer confirmation prompt past its request-volume threshold — it only skips the two higher-level decisions (continue into TrustLeak, allow active probes), not those volume safeguards.

See [TrustLeak's own README](https://github.com/jbonagura/trustleak) for full usage, including `--render-from` for regenerating TrustLeak's HTML report from a saved findings file without touching the network again.