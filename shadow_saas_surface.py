"""
ShadowSaaS Surface Scanner
Author: Jordan Bonagura
Secure Ideas - Professionally Evil

Enumerates subdomains and detects dangling or abandoned SaaS integrations
by correlating DNS records, HTTP responses, and provider-specific fingerprints.
Intended for authorized security testing and research only.
"""
import json
import re
import sys
import tempfile
import time
import datetime
import dns.resolver
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import requests
import tldextract
import urllib3
import os
from urllib.parse import urlparse

__version__ = "1.3.1"

BRUTEFORCE_NAMES = [
    "api", "admin", "login", "auth", "portal",
    "app", "dev", "staging", "test", "old",
    "beta", "internal", "vpn", "mail",
    "dashboard", "service", "services"
]

# Critical subdomains - Speculative
CRITICAL_NAMES = [
    "login", "auth", "api", "app", "portal",
    "dev", "staging", "old", "test", "preview",
]

GITHUB_PAGES_IPS = {
    "192.30.252.153",
    "192.30.252.154",
    "185.199.108.153",
    "185.199.109.153",
    "185.199.110.153",
    "185.199.111.153",
}

# Vercel's documented static IP for apex-domain A-record configuration.
# https://vercel.com/docs/concepts/projects/domains/add-a-domain
VERCEL_APEX_IPS = {"76.76.21.21"}

# Netlify's documented static IP for apex-domain A-record configuration.
# https://docs.netlify.com/domains-https/custom-domains/configure-external-dns/
NETLIFY_APEX_IPS = {"75.2.60.5"}

# Azure provider 404-page signatures — confirms the app slot is deleted/unprovisioned.
# A generic 404 from a live app will NOT contain these strings.
AZURE_404_SIGNATURES = [
    "the web app you have attempted to reach is not available",
    "error 404 - web app not found",
    "no web app was found for the hostname",
    "this web app has been stopped",
    "this azure website has been removed",
]

# Azure Blob Storage 404/error signatures — confirms the storage account is deleted.
# A 404 on a missing container/blob within an existing account will NOT contain these.
AZURE_BLOB_404_SIGNATURES = [
    "the specified resource does not exist",
    "blobnotfound",
    "storageaccountnotfound",
    "no such host",
    "the storage account being accessed does not exist",
]

# Azure service hostnames that can appear as asverify CNAME targets.
# Used to generalise asverify detection beyond App Service only.
AZURE_TAKEOVER_TARGETS = [
    "azurewebsites.net",
    "blob.core.windows.net",
    "azurestaticapps.net",
    "trafficmanager.net",
    "azureedge.net",
    "cloudapp.azure.com",
]

# CloudFront distribution deleted signatures.
# A 404 from an active distribution serving missing content will NOT contain these.
# The AWS identifier (e.g. d3kalschzfy4m2) is unique and never reused,
# so takeover is only possible if the distribution itself was deleted.
CLOUDFRONT_DELETED_SIGNATURES = [
    "the request could not be satisfied",
    "error: the request could not be satisfied",
    "no such distribution",
    "distribution is disabled",
]
# Heroku "domain not claimed by any app" signatures.
# A generic 404 from a live app (wrong route, crashed app, custom error
# page) does NOT contain these strings and must not be treated as a
# takeover — see _heroku_router_rejected() for the companion check.
HEROKU_NO_SUCH_APP_SIGNATURES = [
    "no such app",
    "herokucdn.com/error-pages/no-such-app.html",
]

# SaaS types with dedicated risk blocks — excluded from the generic SaaS block.
# Each type here has provider-specific body signatures to avoid false positives.
MANAGED_SAAS_TYPES = (
    "azure_app_service",
    "azure_traffic_manager",
    "azure_asverify",
    "azure_blob_storage",
    "aws_cloudfront",
)

# NS delegation patterns for major cloud DNS providers. A subdomain
# delegated via NS to one of these providers, where every one of its own
# listed name servers refuses to answer authoritatively for it, means the
# parent zone still points at a provider account/zone that no longer
# exists -- the zone was released/deleted, but nobody removed the NS
# records pointing at it. This is a fundamentally different takeover
# mechanism from everything else in this file: it isn't "a SaaS project
# was deleted", it's "DNS authority for this exact name was never
# reclaimed". Reclaiming it hands the claimant full DNS control over the
# subdomain -- not just A/CNAME, but MX/SPF/DKIM/DMARC too, meaning
# authenticated-looking outbound email as that subdomain becomes
# possible, not just a spoofed web page.
NS_DELEGATION_PROVIDER_PATTERNS = {
    "azure_dns": re.compile(
        r"^ns(\d+)-(\d+)\.azure-dns\.(com|net|org|info)\.?$", re.IGNORECASE
    ),
    "aws_route53": re.compile(
        r"^ns-(\d+)\.awsdns-(\d+)\.(com|net|org|co\.uk)\.?$", re.IGNORECASE
    ),
    "google_cloud_dns": re.compile(
        r"^ns-cloud-([a-e])(\d+)\.googledomains\.com\.?$", re.IGNORECASE
    ),
}

NS_DELEGATION_PROVIDER_LABELS = {
    "azure_dns": "Azure DNS",
    "aws_route53": "AWS Route 53",
    "google_cloud_dns": "Google Cloud DNS",
}

# Non-HTTP protocol indicators — subdomains/targets containing these labels
# will never respond to HTTP probes even when fully active (LDAP, VPN, etc.).
# Used to avoid false positives when http_status is null for non-HTTP services.
NON_HTTP_INDICATORS = [
    "ldap", "ldaps", "smtp", "ftp", "sftp",
    "rdp", "ssh", "sql", "db", "database",
    "vpn", "radius", "sip", "voip",
]
# Headers a future trust-relationship analyzer (TrustLeak) would consume,
# captured here so it can read them from ShadowSaaS's own http_probe()
# instead of re-requesting every host from scratch. Keep this list explicit
# and small — add a header only when something actually reads it.
TRUSTLEAK_RELEVANT_HEADERS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "set-cookie",
)

def extract_relevant_headers(headers):
    """
    Return a small dict of headers a downstream trust-relationship analyzer
    would need, keyed by lowercase header name, omitting anything not
    present. Returns {} (not None) when nothing matched, so callers never
    have to branch on None vs dict.
    """
    if not headers:
        return {}
    headers_l = {k.lower(): v for k, v in headers.items()}
    return {
        name: headers_l[name]
        for name in TRUSTLEAK_RELEVANT_HEADERS
        if name in headers_l
    }


# Simple attribute-value patterns for the HTML elements a downstream
# trust-relationship analyzer (TrustLeak) would read — iframe/script/form
# references to another host. Deliberately not a full HTML parser: we only
# need the raw attribute string, not a validated DOM, and http_probe()
# already lowercases the whole body, so these patterns are lowercase-only
# (no re.IGNORECASE needed) and match the same casing fingerprint_saas()
# already relies on.
_BODY_REF_PATTERNS = {
    "iframe_src": re.compile(r"<iframe[^>]+src=[\"']([^\"']+)[\"']"),
    "script_src": re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']"),
    "form_action": re.compile(r"<form[^>]+action=[\"']([^\"']+)[\"']"),
    # OAuth/SAML references that merely *appear* somewhere in the page
    # text (a login link's query string, an inline script variable, a
    # hidden form field) — still passive, since this is the same body
    # http_probe() already fetched. Deliberately NOT "samlrequest=": that
    # parameter is a base64-encoded XML blob, not a URL, so it carries no
    # hostname to correlate. Not anchored to a specific tag, since these
    # can appear as a query-string parameter on a plain link, inside an
    # inline <script> block, or as a form field value.
    "oauth_redirect_uri": re.compile(r"redirect_uri=([^&\s\"'<>]+)"),
    # Many OAuth JS SDKs (Okta's Sign-In Widget among them) configure
    # this as a JS object property/assignment in camelCase instead of a
    # query-string parameter — e.g. `redirectUri: '...'` or
    # `config.redirectUri = "...";`. Both conventions are common enough
    # in the wild to warrant their own pattern rather than trying to
    # force one regex to cover both shapes.
    "oauth_redirect_uri_js": re.compile(r"redirecturi\s*[:=]\s*[\"']([^\"']+)[\"']"),
    "saml_acs_url": re.compile(r"assertionconsumerserviceurl=([^&\s\"'<>]+)"),
}

# Cap per pattern so a page with hundreds of <script> tags (common on
# heavy ad-tech pages) doesn't bloat the output — downstream correlation
# only needs a representative sample, not an exhaustive inventory.
_BODY_REF_CAP_PER_PATTERN = 20


def extract_relevant_body_refs(body):
    """
    Return a small dict of {pattern_name: [raw attribute values]} found in
    a page's HTML body — same 'capture once, reuse downstream' philosophy
    as extract_relevant_headers(), reading the body ShadowSaaS's own
    http_probe() already fetched rather than requesting anything new.
    Returns {} (not None) when nothing matched.
    """
    if not body:
        return {}
    refs = {}
    for name, pattern in _BODY_REF_PATTERNS.items():
        matches = pattern.findall(body)[:_BODY_REF_CAP_PER_PATTERN]
        if matches:
            refs[name] = matches
    return refs

# ---------------------------------------------------------------------------
# Subdomain validation
# ---------------------------------------------------------------------------

def is_valid_subdomain(subdomain, root):
    """Return True if subdomain is a valid label under root domain."""
    if not subdomain.endswith(root):
        return False
    if subdomain == root:
        return True  # root domain is valid (optional)
    if subdomain.startswith("*."):
        return False
    if "@" in subdomain or " " in subdomain:
        return False
    dns_regex = r"^[a-z0-9.-]+$"
    if not re.match(dns_regex, subdomain):
        return False
    return True


# ---------------------------------------------------------------------------
# Enumeration
# ---------------------------------------------------------------------------

def enumerate_by_wordlist(_rd):
    """Return a dict of speculative subdomains from the built-in wordlist."""
    return {f"{name}.{_rd}": "wordlist" for name in CRITICAL_NAMES}


def _ct_request(url, _rd, source_label, parse_fn, retries=3, delay=5, proxies=None, verify=True):
    """
    Generic CT log fetcher with retry logic.
    parse_fn receives the response and _rd, returns {subdomain: source_label}
    or raises on bad responses.
    """
    subs = {}
    headers = {"User-Agent": f"Mozilla/5.0 (compatible; ShadowSaaSSurface/{__version__})"}

    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, headers=headers, timeout=30, proxies=proxies, verify=verify)

            if r.status_code == 403:
                raise ValueError(f"HTTP 403 - IP may be blocked by {source_label}")
            if r.status_code == 429:
                raise ValueError(f"HTTP 429 - Rate limited by {source_label}")
            if not r.ok:
                raise ValueError(f"HTTP {r.status_code} from {source_label}")

            found = parse_fn(r, _rd)
            subs.update(found)
            return subs


        except requests.exceptions.SSLError as _err:

            # Must be caught before the generic RequestException below:

            # SSLError is a subclass of it, and a cert verification failure

            # while a proxy is active has one overwhelmingly likely cause —

            # an intercepting proxy (Burp, mitmproxy) whose CA isn't trusted.

            # Retrying won't fix a cert mismatch, so fail this source fast

            # instead of burning 3 attempts with backoff on the same error.

            if proxies and verify:
                print(

                    f"[!] {source_label} lookup failed with a certificate "

                    f"verification error while --proxy is active: {_err}"

                )

                print(

                    "[!] This almost always means traffic is going through an "

                    "intercepting proxy (e.g. Burp) whose CA requests doesn't "

                    "trust yet. Export the proxy's CA certificate and pass it "

                    "with --proxy-ca <path.pem>, or drop --proxy for this run "

                    "if you don't need to inspect CT log traffic."

                )

                raise ProxyCertificateError(str(_err)) from _err

            print(f"[!] {source_label} lookup failed (attempt {attempt}/{retries}): {_err}")

            if attempt < retries:
                time.sleep(delay * attempt)


        except (

                requests.exceptions.RequestException,

                ValueError, KeyError, json.JSONDecodeError,

        ) as _err:

            print(f"[!] {source_label} lookup failed (attempt {attempt}/{retries}): {_err}")

            if attempt < retries:
                time.sleep(delay * attempt)

    return subs


def _parse_crtsh(r, _rd):
    """Parse crt.sh JSON response into {subdomain: ct_log} dict."""
    content_type = r.headers.get("Content-Type", "")
    if "application/json" not in content_type:
        raise ValueError("Non-JSON response (possible rate-limit or HTML error)")
    data = r.json()
    if not data:
        raise ValueError("Empty JSON dataset from crt.sh")
    subs = {}
    for entry in data:
        names = entry.get("name_value", "")
        for _sub in names.split("\n"):
            _sub = _sub.strip().lower()
            if is_valid_subdomain(_sub, _rd):
                subs[_sub] = "ct_log"
    return subs


def _parse_certspotter(r, _rd):
    """Parse certspotter JSON response into {subdomain: ct_log} dict."""
    data = r.json()
    if not data:
        raise ValueError("Empty JSON dataset from certspotter")
    subs = {}
    for entry in data:
        for name in entry.get("dns_names", []):
            name = name.strip().lower().lstrip("*.")
            if is_valid_subdomain(name, _rd):
                subs[name] = "ct_log"
    return subs


def _parse_hackertarget(r, _rd):
    """Parse HackerTarget plain-text response into {subdomain: ct_log} dict."""
    text = r.text.strip()
    if not text or "error" in text.lower() or "api count" in text.lower():
        raise ValueError(f"HackerTarget returned no usable data: {text[:80]}")
    subs = {}
    for _line in text.splitlines():
        parts = _line.split(",")
        name = parts[0].strip().lower()
        if is_valid_subdomain(name, _rd):
            subs[name] = "ct_log"
    return subs


def enumerate_ct_logs(_rd, retries=3, delay=5, proxies=None, verify=True):
    """
    Enumerates subdomains via CT logs using multiple sources in cascade.
    Falls back to the next source if the previous one fails or is blocked.

    Sources (in order):
      1. crt.sh       — most comprehensive, blocks some datacenter IPs
      2. certspotter  — Sectigo CT aggregator, free tier, no key required
      3. hackertarget — free tier (limited req/day), no key required
    """
    certspotter_url = (
        f"https://api.certspotter.com/v1/issuances"
        f"?domain={_rd}&include_subdomains=true&expand=dns_names"
    )
    sources = [
        (f"https://crt.sh/?q=%25.{_rd}&output=json", "crt.sh", _parse_crtsh),
        (certspotter_url, "certspotter", _parse_certspotter),
        (f"https://api.hackertarget.com/hostsearch/?q={_rd}", "hackertarget", _parse_hackertarget),
    ]

    for url, label, parse_fn in sources:
        print(f"[*] Querying {label} (CT logs)...")
        subs = _ct_request(url, _rd, label, parse_fn, retries=retries, delay=delay, proxies=proxies, verify=verify)
        if subs:
            print(f"[+] {label} returned {len(subs)} subdomains")
            return subs
        print(f"[!] {label} returned no results — trying next source...")

    print("[!] All CT log sources failed or returned no data.")
    return {}


def enumerate_asverify_candidates(analyzed_results, _rd):
    """
    Derives asverify.<subdomain> candidates ONLY from subdomains that:
      - Have DNS active
      - Point to a known Azure resource (azurewebsites, blob, trafficmanager, etc.)
      - Are not already an asverify record
      - Are not www.* (never have direct Azure custom domain binds)

    asverify records are Azure domain-ownership verification CNAMEs.
    They never appear in CT logs (no TLS cert is issued), so we derive
    them post-analysis from confirmed Azure subdomains only.

    Running pre-analysis against all subdomains would generate hundreds of
    useless candidates for non-Azure, inactive, or www.* entries.
    """
    candidates = {}

    for _entry in analyzed_results:
        _sub = _entry.get("subdomain", "")
        label = _sub.split(".")[0]

        # Skip already-asverify records
        if label == "asverify":
            continue

        # Skip www.* — never have direct Azure custom domain binds
        if label == "www":
            continue

        # Skip inactive DNS — asverify would not resolve either
        if not _entry.get("dns_active"):
            continue

        # Only generate for confirmed Azure targets
        dns_target = (_entry.get("dns_target") or "").lower()
        if not any(az in dns_target for az in AZURE_TAKEOVER_TARGETS):
            continue

        asverify = f"asverify.{_sub}"
        if is_valid_subdomain(asverify, _rd):
            candidates[asverify] = "asverify_derived"

    return candidates


def enumerate_subdomains(_rd, speculative=False, bruteforce=False, proxies=None, verify=True):
    """Enumerate subdomains via CT logs, optional wordlist, and optional brute-force."""
    subs = {}

    # Primary source — CT logs
    subs.update(enumerate_ct_logs(_rd, proxies=proxies, verify=verify))

    # Speculative wordlist (optional)
    if speculative:
        for _sub, src in enumerate_by_wordlist(_rd).items():
            if _sub not in subs:
                subs[_sub] = src

    # DNS brute-force (optional)
    if bruteforce:
        brute = enumerate_dns_bruteforce(_rd, BRUTEFORCE_NAMES)
        for _sub, src in brute.items():
            subs.setdefault(_sub, src)

    return subs


def enumerate_dns_bruteforce(_rd, names, delay=0.05):
    """Brute-force DNS resolution for each name in the provided list."""
    subs = {}

    print("[*] Performing DNS brute-force enumeration...")

    for name in names:
        _sub = f"{name}.{_rd}"
        try:
            dns.resolver.resolve(_sub, "A")
            subs[_sub] = "dns_bruteforce"
            time.sleep(delay)
        except dns.exception.DNSException:
            try:
                dns.resolver.resolve(_sub, "CNAME")
                subs[_sub] = "dns_bruteforce"
                time.sleep(delay)
            except dns.exception.DNSException:
                continue

    return subs


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def resolve_dns(subdomain):
    """
    Tries CNAME first, then A record.
    Returns (dns_active: bool, target: str)
    """
    try:
        answers = dns.resolver.resolve(subdomain, 'CNAME')
        return True, f"CNAME -> {answers[0].target}"
    except dns.exception.DNSException:
        try:
            answers = dns.resolver.resolve(subdomain, 'A')
            return True, f"A -> {answers[0].address}"
        except dns.exception.DNSException:
            return False, None


def clean_dns_target(dns_target):
    """Strip CNAME/A prefixes and trailing dots from a raw DNS target string."""
    if not dns_target:
        return None
    return dns_target.replace("CNAME ->", "").replace("A ->", "").strip().strip(".")


# ---------------------------------------------------------------------------
# Orphaned NS delegation detection
# ---------------------------------------------------------------------------
# Only meaningful when resolve_dns() above already failed on both CNAME
# and A: an orphaned delegation means the provider refuses every record
# type under that name, so a subdomain whose CNAME/A DID resolve cannot
# be this case by definition. See check_ns_delegation_orphaned() for the
# orchestration and analyze_subdomain() for where this plugs in.

def _resolve_domain_ns_ips(domain):
    """
    Resolve `domain`'s own authoritative NS hostnames (via the normal
    recursive resolver -- this works fine even for an orphaned child
    delegation, since the parent zone itself isn't broken) and return
    their IPv4 addresses. Returns [] on any failure.
    """
    try:
        answers = dns.resolver.resolve(domain, "NS", lifetime=3.0)
        hosts = [str(r.target).rstrip(".") for r in answers]
    except dns.exception.DNSException:
        return []
    ips = []
    for host in hosts:
        try:
            a = dns.resolver.resolve(host, "A", lifetime=3.0)
            ips.append(str(a[0].address))
        except dns.exception.DNSException:
            continue
    return ips


def resolve_ns(subdomain, _rd=None):
    """
    Resolve NS records for subdomain. Returns a list of NS hostnames
    (trailing dot stripped, lowercased), or [] if there is no NS
    delegation at all for this exact name.

    Tries the normal recursive resolver first -- fast, and correct for
    the common case. This deliberately is NOT enough on its own for a
    genuinely orphaned delegation: the recursive resolver tries to
    follow the referral down to the orphaned provider cluster, gets
    REFUSED from it, and gives up with SERVFAIL/timeout rather than
    ever handing back the NS hostnames themselves -- so the one case
    this function exists to detect is exactly the case where the fast
    path looks like "no NS records at all" if nothing further is done.

    That recursive attempt is capped at a short lifetime (2s) rather
    than the resolver's 5s default: we already have a working fallback
    for exactly the case where this attempt fails, so there's no reason
    to pay the full default timeout (observed ~5s, retried across every
    configured nameserver) before moving on to it. This matters because
    it's paid once per genuinely-broken subdomain in a scan, not once
    total.

    When the fast path fails and `_rd` (the registered/parent domain)
    is given, falls back to asking the parent zone's own authoritative
    servers directly for `subdomain`'s NS records and reading the
    referral out of the AUTHORITY section of that response -- this is
    the delegation information itself, served by the parent, so it
    doesn't require the broken child zone to answer at all.
    """
    try:
        answers = dns.resolver.resolve(subdomain, "NS", lifetime=2.0)
        return [str(r.target).rstrip(".").lower() for r in answers]
    except dns.exception.DNSException:
        pass

    if not _rd:
        return []

    for parent_ip in _resolve_domain_ns_ips(_rd):
        try:
            query = dns.message.make_query(subdomain, dns.rdatatype.NS)
            response = dns.query.udp(query, parent_ip, timeout=5)
        except (dns.exception.DNSException, OSError):
            continue
        ns_hosts = [
            str(rr.target).rstrip(".").lower()
            for rrset in list(response.answer) + list(response.authority)
            if rrset.rdtype == dns.rdatatype.NS
            for rr in rrset
        ]
        if ns_hosts:
            return sorted(set(ns_hosts))
    return []


def _detect_ns_delegation_provider(ns_hostnames):
    """
    Return the provider label (a key of NS_DELEGATION_PROVIDER_PATTERNS)
    if EVERY given NS hostname matches that same provider's naming
    pattern, else None. Requiring every listed NS to match (not just one)
    avoids misclassifying a mixed/custom delegation that merely happens
    to include one provider-pattern-shaped hostname.
    """
    if not ns_hostnames:
        return None
    for provider, pattern in NS_DELEGATION_PROVIDER_PATTERNS.items():
        if all(pattern.match(h) for h in ns_hostnames):
            return provider
    return None


def _resolve_ns_host_to_ip(hostname):
    """Resolve a single NS hostname to an IPv4 address, or None on failure."""
    try:
        answers = dns.resolver.resolve(hostname, "A", lifetime=3.0)
        return str(answers[0].address)
    except dns.exception.DNSException:
        return None


def _query_soa_directly(subdomain, server_ip, timeout=5):
    """
    Send a SOA query for `subdomain` directly to `server_ip` -- bypassing
    the normal resolver chain, which would otherwise just re-delegate
    through the same broken path -- and return the response's rcode as
    text (e.g. "REFUSED", "NXDOMAIN", "NOERROR"), or a "QUERY_FAILED (...)"
    string if the query itself couldn't be sent/answered at the network
    level (timeout, connection refused).
    """
    try:
        query = dns.message.make_query(subdomain, dns.rdatatype.SOA)
        response = dns.query.udp(query, server_ip, timeout=timeout)
        return dns.rcode.to_text(response.rcode())
    except (dns.exception.DNSException, OSError) as exc:
        return f"QUERY_FAILED ({exc})"


def check_ns_delegation_orphaned(subdomain, _rd=None):
    """
    Check whether `subdomain` is delegated (via NS) to a known cloud DNS
    provider where every one of its own listed name servers refuses to
    answer authoritatively for it -- i.e. the parent zone still points at
    a provider account/zone that no longer exists. Confirmed via a
    direct, non-recursive SOA query to each listed NS server's own IP
    (REFUSED across the board is the specific signal a provider's edge
    returns for "no zone configured here", not a transient failure).

    `_rd` (the registered/parent domain) is passed through to
    resolve_ns() so it can fall back to a direct referral query against
    the parent zone when the subdomain's own delegation is too broken
    for the recursive resolver to walk -- see resolve_ns() for why that
    fallback is necessary, not optional.

    Returns None if there are no NS records at all (not a delegation
    point). Otherwise returns a dict:
        {
            "is_candidate": bool,        # NS matched a known provider pattern
            "provider": str or None,
            "ns_records": [str, ...],
            "confirmed_orphaned": bool,  # every NS server returned REFUSED
            "per_server_rcode": {host: rcode, ...},
        }
    """
    ns_hostnames = resolve_ns(subdomain, _rd=_rd)
    if not ns_hostnames:
        return None

    provider = _detect_ns_delegation_provider(ns_hostnames)
    if not provider:
        return {
            "is_candidate": False,
            "provider": None,
            "ns_records": ns_hostnames,
            "confirmed_orphaned": False,
            "per_server_rcode": {},
        }

    per_server_rcode = {}
    for host in ns_hostnames:
        ip = _resolve_ns_host_to_ip(host)
        if not ip:
            per_server_rcode[host] = "COULD_NOT_RESOLVE"
            continue
        per_server_rcode[host] = _query_soa_directly(subdomain, ip)

    confirmed_orphaned = bool(per_server_rcode) and all(
        v == "REFUSED" for v in per_server_rcode.values()
    )

    return {
        "is_candidate": True,
        "provider": provider,
        "ns_records": ns_hostnames,
        "confirmed_orphaned": confirmed_orphaned,
        "per_server_rcode": per_server_rcode,
    }


# ---------------------------------------------------------------------------
# Proxy support (v1.1)
# ---------------------------------------------------------------------------

SUPPORTED_PROXY_SCHEMES = ("http://", "https://", "socks5://", "socks5h://")

class ProxyCertificateError(Exception):
    """
    Raised when a CT log request fails with a certificate verification
    error while a proxy is active. This is a systemic condition (the same
    untrusted CA affects every HTTPS request through that proxy), not a
    per-provider issue, so callers should stop the CT log cascade entirely
    instead of trying the remaining providers.
    """

def build_proxies(proxy_url):
    """
    Build a requests-compatible proxies dict from a single --proxy URL.

    Supports http://, https://, socks5:// and socks5h://.
    socks5h:// resolves the HTTP target's hostname through the proxy;
    socks5:// resolves it locally first, then connects through the proxy.

    IMPORTANT: this only affects requests.get() calls (HTTP probes and
    CT log API lookups). The CNAME/A lookups done via dns.resolver are
    raw DNS queries, not HTTP requests, and are NOT routed through this
    proxy. If full-traffic routing matters for the engagement, resolve
    that at the OS/network level (e.g. proxychains) instead of relying
    on this flag for the DNS stage.

    Returns None if no proxy was given (default, unchanged v1.0 behaviour).
    """
    if not proxy_url:
        return None

    if not proxy_url.startswith(SUPPORTED_PROXY_SCHEMES):
        raise ValueError(
            f"Unsupported proxy scheme: {proxy_url!r}. "
            f"Use one of: {', '.join(SUPPORTED_PROXY_SCHEMES)}"
        )

    # Catch a nested scheme (e.g. "socks5h://http://127.0.0.1:8080") before
    # it gets handed to requests/PySocks, which would silently misparse it
    # as host="http", no port, and fail later as an opaque connection error.
    remainder = proxy_url.partition("://")[2]
    if "://" in remainder:
        raise ValueError(
            f"Malformed proxy URL: {proxy_url!r} has a scheme nested inside "
            f"another scheme. Use exactly one scheme, matching the listener "
            f"you're pointing at — e.g. 'http://127.0.0.1:8080' for Burp, or "
            f"'socks5h://127.0.0.1:1080' for an SSH/PuTTY -D dynamic tunnel."
        )

    parsed = urlparse(proxy_url)
    if not parsed.hostname or not parsed.port:
        raise ValueError(
            f"Malformed proxy URL: {proxy_url!r} must include both host and "
            f"port, e.g. 'socks5h://127.0.0.1:1080'."
        )

    if proxy_url.startswith(("socks5://", "socks5h://")):
        try:
            import socks  # noqa: F401  (PySocks — requests[socks] / pysocks)
        except ImportError as exc:
            raise ImportError(
                "SOCKS proxy requested but PySocks is not installed. "
                "Run: pip install requests[socks]"
            ) from exc

    if proxy_url.startswith("socks5://"):
        print(
            "[!] socks5:// routes HTTP probes and CT log lookups through the "
            "proxy, but CNAME/A resolution (dns.resolver) still happens "
            "locally, outside the tunnel."
        )

    return {"http": proxy_url, "https": proxy_url}

def resolve_ca_bundle(proxy_ca_path):
    """
    Resolve the --proxy-ca argument into the 'verify' value requests expects.

    Only affects the CT log lookups (_ct_request), which use verify=True by
    default. http_probe() already uses verify=False on purpose, because
    dangling/expired certs on abandoned subdomains are expected, not a
    MITM signal to validate against.

    When inspecting CT log traffic through an intercepting proxy (Burp,
    mitmproxy, etc.), requests has no way to know that proxy's CA, so
    verify=True fails with CERTIFICATE_VERIFY_FAILED even though the
    connection itself is fine. Pass the proxy's exported CA (PEM) here
    instead of disabling verification globally.

    Returns True (default requests behaviour) if no path was given.
    """
    if not proxy_ca_path:
        return True

    if not os.path.isfile(proxy_ca_path):
        raise ValueError(
            f"--proxy-ca path not found: {proxy_ca_path!r}. "
            f"Export your proxy's CA certificate (e.g. in Burp: Settings > "
            f"Network > TLS > Import / export CA certificate) and convert it "
            f"to PEM if needed: openssl x509 -inform DER -in cert.der -out cert.pem"
        )

    return proxy_ca_path
# ---------------------------------------------------------------------------
# HTTP probe
# ---------------------------------------------------------------------------

def http_probe(subdomain, proxies=None):
    """Probe subdomain over HTTPS then HTTP; return (status, headers, body)."""
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    for scheme in ["https", "http"]:
        try:
            r = requests.get(
                f"{scheme}://{subdomain}",
                timeout=5,
                headers={"User-Agent": f"ShadowSaaSSurface/{__version__}"},
                verify=False,  # allow dangling/expired certs
                proxies=proxies
            )
            return r.status_code, r.headers, r.text.lower()
        except requests.exceptions.SSLError:
            continue
        except requests.exceptions.Timeout:
            continue
        except requests.exceptions.ProxyError as exc:
            # Must be caught before ConnectionError: ProxyError is a subclass
            # of it, and a silently-swallowed proxy failure here looks
            # identical to a genuinely offline subdomain — the exact false
            # negative that cost a confirmed takeover during testing.
            print(
                f"[!] Proxy error probing {scheme}://{subdomain} — {exc}"
            )
            print(
                "[!] Check that the proxy is reachable and that --proxy's "
                "scheme matches the listener (http:// for Burp-style proxies, "
                "socks5:// / socks5h:// for an SSH/PuTTY -D dynamic tunnel)."
            )
            continue
        except requests.exceptions.ConnectionError:
            continue
        except OSError:
            continue
    return None, {}, ""


# ---------------------------------------------------------------------------
# SaaS detection
# ---------------------------------------------------------------------------

# CNAME domain patterns required to confirm each HTTP-fingerprinted SaaS type.
# fingerprint_saas() only looks at headers/body, so any provider detected
# there MUST be cross-checked against the actual DNS target before it's
# trusted — otherwise a backend proxied behind a CDN (or any coincidental
# header/body match) gets misattributed to a provider it isn't even
# pointing at, producing a takeover finding that isn't actually reachable
# through that provider.
SAAS_DNS_PATTERNS = {
    "heroku":           ("herokudns.com", "herokuapp.com"),
    "vercel":           ("vercel-dns.com", "vercel.app"),
    "netlify":          ("netlify.app", "netlify.com"),
    "shopify":          ("myshopify.com",),
    "cloudflare_pages": ("pages.dev",),
}

def is_saas_dns_plausible(saas, dns_target):
    """Return True if the DNS target is consistent with the detected SaaS type."""
    if not saas or not dns_target:
        return False

    dns_target = dns_target.lower()

    # GitHub Pages is takeover-capable via A-record
    if saas == "github_pages":
        return True

    # Azure asverify, Traffic Manager, and Blob Storage use CNAME
    if saas in ("azure_asverify", "azure_traffic_manager", "azure_blob_storage"):
        return True

    # Vercel/Netlify also support a documented static-IP apex A-record
    # (in addition to their usual CNAME setup) — cross-check the IP itself
    # rather than treating every A-record as disqualifying.
    if dns_target.startswith("a ->"):
        if saas == "vercel":
            return dns_target.replace("a ->", "").strip() in VERCEL_APEX_IPS
        if saas == "netlify":
            return dns_target.replace("a ->", "").strip() in NETLIFY_APEX_IPS
        # All other SaaS require CNAME — reject A-records
        return False

    # Firebase requires googlehosted.com in the CNAME target
    if saas == "firebase" and "googlehosted.com" not in dns_target:
        return False

    # Providers detected only via HTTP fingerprint (no DNS-based detection
    # exists for them in detect_saas_by_domain) must have their CNAME
    # cross-checked against that provider's known domain patterns.
    patterns = SAAS_DNS_PATTERNS.get(saas)
    if patterns and not any(p in dns_target for p in patterns):
        return False

    return True


def detect_saas_by_domain(subdomain, dns_target, _rd):
    """Detect SaaS provider from subdomain label and CNAME/A target."""
    subdomain = subdomain.lower()
    _tgt = dns_target.split("->")[-1].strip().strip(".").lower() if dns_target else ""

    # ----------------------------
    # GitHub Pages via A-record
    # ----------------------------
    if dns_target and dns_target.lower().startswith("a ->"):
        ip = _tgt.strip()
        if ip in GITHUB_PAGES_IPS:
            return "github_pages"
        if ip in VERCEL_APEX_IPS:
            return "vercel"
        if ip in NETLIFY_APEX_IPS:
            return "netlify"

    # ----------------------------
    # First-party / internal DNS
    # ----------------------------
    if _rd and _rd in _tgt:
        return None

    # ----------------------------
    # Azure edge infra (not takeover-capable)
    # ----------------------------
    if _tgt.endswith(".azurefd.net"):
        return None

    # ----------------------------
    # Azure asverify — domain ownership verification record
    # Never generates a TLS cert, so never appears in CT logs.
    # Derived and checked separately via enumerate_asverify_candidates.
    # Generalised to cover all Azure resource types, not just App Service.
    # ----------------------------
    if subdomain.split(".")[0] == "asverify":
        if any(az in _tgt for az in AZURE_TAKEOVER_TARGETS):
            return "azure_asverify"

    # ----------------------------
    # Provider-based detection
    # ----------------------------
    if subdomain.endswith(".firebaseapp.com"):
        return "firebase"

    if "azurewebsites.net" in _tgt:
        return "azure_app_service"

    # Azure Static Apps — only match the actual static apps domain
    if subdomain.endswith(".azurestaticapps.net"):
        return "azure_static_apps"

    # Azure Traffic Manager — DNS-level load balancer/failover
    # Separate from Static Apps: TM can front any Azure resource type
    if "trafficmanager.net" in _tgt:
        return "azure_traffic_manager"

    # Azure Blob Storage — storage account custom domain binding
    if "blob.core.windows.net" in _tgt:
        return "azure_blob_storage"

    if "github.io" in _tgt:
        return "github_pages"

    if "cloudfront.net" in _tgt:
        return "aws_cloudfront"

    return None


def fingerprint_saas(headers, body):
    """
    Conservative SaaS fingerprinting via HTTP response headers and body.
    Requires provider-specific indicators — avoids false positives.
    """
    headers_l = {k.lower(): str(v).lower() for k, v in headers.items()}
    body_l = body.lower() if body else ""

    # GitHub Pages
    if (
        "github" in headers_l.get("server", "")
        or "there isn't a github pages site here" in body_l
    ):
        return "github_pages"

    # Heroku
    if (
        "heroku" in headers_l.get("server", "")
        or "no such app" in body_l
    ):
        return "heroku"

    # Vercel
    if (
        "vercel" in headers_l.get("server", "")
        or headers_l.get("x-vercel-id") is not None
        or "deployment could not be found" in body_l
    ):
        return "vercel"

    # Netlify
    if (
        "netlify" in headers_l.get("server", "")
        or "x-nf-request-id" in headers_l
        or "not found - request id" in body_l
    ):
        return "netlify"

    # Azure Static Web Apps
    if (
        headers_l.get("x-ms-request-id")
        and "web app not found" in body_l
    ):
        return "azure_static_apps"

    # Cloudflare Pages
    if (
        "cloudflare" in headers_l.get("server", "")
        and "project not found" in body_l
    ):
        return "cloudflare_pages"

    # Shopify
    if (
        "x-shopify-stage" in headers_l
        or "x-shopify-shop-api-call-limit" in headers_l
    ):
        return "shopify"

    # Firebase — EXTREMELY STRICT
    if (
        "x-firebase" in headers_l
        or ("firebase hosting" in body_l and "error 404" in body_l)
    ):
        return "firebase"

    return None


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

def _is_non_http_endpoint(_sub_name, _dns_tgt):
    """Return True if subdomain/target name suggests a non-HTTP protocol service.

    Endpoints fronting LDAP, VPN, SMTP, etc. will never respond to HTTP probes
    even when fully active. A null HTTP status for these is expected behaviour
    and should not be treated as an orphan signal.
    """
    label = (_sub_name or "").lower()
    tgt   = (_dns_tgt or "").lower()
    return any(ind in label or ind in tgt for ind in NON_HTTP_INDICATORS)

def _heroku_router_rejected(status, headers, body):
    """
    Heroku's own router (not a backend app) returns 404 with an empty body
    and 'server: Heroku' when the hostname isn't bound to any app's custom
    domains. A live app behind Heroku returns its OWN 404 (app-level
    routing), which carries the app's own 'server' header (or none) and
    a non-empty body. Empty body + Heroku router headers = router-level
    rejection = the domain isn't claimed by any app = confirmed dangling.
    """
    if status != 404:
        return False
    headers_l = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    server_is_heroku = "heroku" in headers_l.get("server", "")
    via_is_heroku_router = "heroku-router" in headers_l.get("via", "")
    body_empty = not body or not body.strip()
    return server_is_heroku and via_is_heroku_router and body_empty

def is_critical_subdomain(subdomain):
    """Returns True if the first label of the subdomain is in CRITICAL_NAMES."""
    label = subdomain.split(".")[0]
    return label in CRITICAL_NAMES


def takeover_reason(saas, dns_target, status, body):
    """Build a list of human-readable takeover indicators from provider signals."""
    reasons = []

    if dns_target and dns_target.lower().startswith("cname ->"):
        reasons.append("Dangling CNAME detected")

    if saas:
        reasons.append(f"Points to claimable SaaS provider: {saas}")

    if status == 404:
        reasons.append("HTTP 404 from provider endpoint")

    if body and "cloudfront" in body and "not found" in body:
        reasons.append("Possible dangling CloudFront distribution")

    if body:
        for keyword in [
            "no such app",
            "project not found",
            "deployment could not be found",
            "there isn't a github pages site here"
        ]:
            if keyword in body:
                reasons.append(f"Provider error message: '{keyword}'")
                break

    return reasons


def risk_score(
    subdomain, dns_active, saas, status, body, _source,
    dns_target=None, _rd=None, headers=None
):
    """
    Calculates risk score, analysis reasons, and takeover_possible flag.

    Each provider block uses specific signals to avoid false positives:
    - azurewebsites.net: requires provider 404 body signature OR unreachable probe
    - trafficmanager.net: same signals, slightly lower score due to indirection
    - blob.core.windows.net: requires storage-specific 404 signature OR unreachable probe
    - cloudfront.net: requires body signature AND absence of active CloudFront headers
    - asverify: informational only, raises score, identifies backing Azure service
    - Generic 404 from a live app does NOT trigger takeover
    - HTTP 403 is treated as "app exists, access denied" — not a takeover
    """
    score = 20
    reasons = []
    takeover_possible = False
    headers = headers or {}

    if _source == "dns_bruteforce":
        reasons.append("Subdomain confirmed via DNS brute-force")

    # -----------------------------------------------------------------------
    # Azure App Service — azurewebsites.net
    # -----------------------------------------------------------------------
    if dns_target and "azurewebsites.net" in dns_target.lower():
        reasons.append("Azure App Service CNAME detected")

        azure_404_confirmed = bool(body) and any(
            sig in body for sig in AZURE_404_SIGNATURES
        )

        if azure_404_confirmed:
            takeover_possible = True
            score += 40
            reasons.append("Azure provider 404 confirmed - app slot deleted or unprovisioned")
        elif status is None:
            if _is_non_http_endpoint(subdomain, dns_target):
                reasons.append(
                    "Azure app unreachable via HTTP"
                    " - likely non-HTTP protocol endpoint (not a takeover)"
                )
            else:
                takeover_possible = True
                score += 40
                reasons.append(
                    "Azure app unreachable (probe failed) - possible orphaned app"
                )
        elif status == 403:
            reasons.append("Azure app returned 403 - app exists but access denied (not a takeover)")
        elif status == 404:
            reasons.append("HTTP 404 from app - content missing but app likely still provisioned")

    # -----------------------------------------------------------------------
    # Azure Traffic Manager — trafficmanager.net
    # -----------------------------------------------------------------------
    if dns_target and "trafficmanager.net" in dns_target.lower():
        reasons.append("Azure Traffic Manager endpoint detected")

        azure_404_confirmed = bool(body) and any(
            sig in body for sig in AZURE_404_SIGNATURES
        )

        if azure_404_confirmed:
            takeover_possible = True
            score += 35
            reasons.append(
                "Traffic Manager backend: Azure provider 404 confirmed"
                " - possible orphaned endpoint"
            )
        elif status is None:
            if _is_non_http_endpoint(subdomain, dns_target):
                reasons.append(
                    "Traffic Manager backend unreachable via HTTP"
                    " - likely non-HTTP protocol endpoint (not a takeover)"
                )
            else:
                takeover_possible = True
                score += 35
                reasons.append(
                    "Traffic Manager backend unreachable (probe failed)"
                    " - possible orphaned endpoint"
                )
        elif status == 403:
            reasons.append(
                "Traffic Manager returned 403"
                " - backend exists but access denied (not a takeover)"
            )
        elif status == 404:
            reasons.append(
                "HTTP 404 from Traffic Manager backend"
                " - endpoint may exist but has no content"
            )

    # -----------------------------------------------------------------------
    # Azure Blob Storage — blob.core.windows.net
    # Takeover is possible if the storage account name has been released.
    # A 404 on a missing container/blob within a live account is NOT a takeover.
    # -----------------------------------------------------------------------
    if dns_target and "blob.core.windows.net" in dns_target.lower():
        reasons.append("Azure Blob Storage endpoint detected")

        blob_404_confirmed = bool(body) and any(
            sig in body for sig in AZURE_BLOB_404_SIGNATURES
        )

        if blob_404_confirmed:
            takeover_possible = True
            score += 40
            reasons.append(
                "Azure Blob Storage account deleted"
                " - storage account name available for registration"
            )
        elif status is None:
            takeover_possible = True
            score += 35
            reasons.append(
                "Azure Blob Storage unreachable (probe failed)"
                " - possible deleted storage account"
            )
        elif status == 403:
            reasons.append(
                "Azure Blob Storage returned 403"
                " - account exists but access denied (not a takeover)"
            )
        elif status == 404:
            reasons.append(
                "HTTP 404 from blob endpoint"
                " - container may be missing but account still exists"
            )

    # -----------------------------------------------------------------------
    # Azure asverify — dangling domain ownership verification record
    # Identifies which backing Azure service the bind pointed to for context.
    # -----------------------------------------------------------------------
    if saas == "azure_asverify" and dns_target:
        score += 20
        reasons.append("Dangling Azure asverify record - custom domain bind was removed")
        t = dns_target.lower()
        if "blob.core.windows.net" in t:
            reasons.append(
                "Investigate whether storage account has been deleted: "
                + dns_target
            )
        elif "azurewebsites.net" in t:
            reasons.append("Investigate parent subdomain for orphaned Azure App Service binding")
        elif "trafficmanager.net" in t:
            reasons.append(
                "Investigate parent subdomain for orphaned Azure Traffic Manager endpoint"
            )
        elif "azurestaticapps.net" in t:
            reasons.append("Investigate parent subdomain for orphaned Azure Static Web App binding")
        else:
            reasons.append("Investigate parent subdomain for orphaned Azure resource binding")

    # -----------------------------------------------------------------------
    # Speculative subdomains — cap score if DNS inactive
    # -----------------------------------------------------------------------
    if _source == "wordlist" and not dns_active:
        reasons.append("Speculative subdomain (not present in DNS)")
        score = min(score, 25)

    # -----------------------------------------------------------------------
    # Provider-specific early exits
    # -----------------------------------------------------------------------
    if saas == "firebase":
        return score, ["Firebase hosting is not takeover-capable"], False

    if saas == "cloudflare_pages":
        reasons.append("Cloudflare Pages projects are not publicly claimable")
        return score, reasons, False

    # -----------------------------------------------------------------------
    # Generic SaaS block — providers not handled by dedicated blocks above
    # -----------------------------------------------------------------------
    if dns_active and saas and saas not in MANAGED_SAAS_TYPES:
        # Skip if CNAME points back to own domain
        if dns_target and _rd and _rd in dns_target.lower():
            reasons.append("CNAME points to first-party domain")
            return score, reasons, False

        score += 30
        reasons.append("DNS active pointing to SaaS")

        if status == 200:
            takeover_possible = False
            reasons.append("HTTP 200 - SaaS endpoint active, takeover not possible")
        elif status == 404:
            if saas == "heroku":
                heroku_no_such_app = bool(body) and any(
                    sig in body for sig in HEROKU_NO_SUCH_APP_SIGNATURES
                )
                heroku_router_rejected = _heroku_router_rejected(status, headers, body)

                if heroku_no_such_app or heroku_router_rejected:
                    score += 30
                    takeover_possible = True
                    if heroku_router_rejected:
                        reasons.append(
                            "Heroku router returned empty-body 404 with no backend app "
                            "match - hostname not bound to any app (confirmed dangling)"
                        )
                    else:
                        reasons.append("Heroku 'No such app' confirmed - domain unclaimed")
                else:
                    reasons.append(
                        "HTTP 404 from Heroku app - response came from a live backend "
                        "(not a confirmed takeover)"
                    )
            else:
                score += 30
                takeover_possible = True
                reasons.append("SaaS project appears deleted or orphaned")
                reasons.extend(takeover_reason(saas, dns_target, status, body))
        else:
            if not takeover_possible:
                takeover_possible = False

    # -----------------------------------------------------------------------
    # Azure SaaS blocks — add "DNS active" label and handle 200 explicitly
    # -----------------------------------------------------------------------
    non_label_types = ("azure_asverify", "azure_blob_storage", "aws_cloudfront")
    if dns_active and saas in MANAGED_SAAS_TYPES and saas not in non_label_types:
        if dns_target and _rd and _rd in dns_target.lower():
            reasons.append("CNAME points to first-party domain")
            return score, reasons, False

        if "DNS active pointing to SaaS" not in reasons:
            score += 30
            reasons.append("DNS active pointing to SaaS")

        if status == 200:
            takeover_possible = False
            if "HTTP 200 - SaaS endpoint active, takeover not possible" not in reasons:
                reasons.append("HTTP 200 - SaaS endpoint active, takeover not possible")

    # -----------------------------------------------------------------------
    # Critical subdomain label — increases score only
    # -----------------------------------------------------------------------
    if is_critical_subdomain(subdomain):
        score += 10
        reasons.append("Critical subdomain name")

    # -----------------------------------------------------------------------
    # AWS CloudFront — cloudfront.net
    # CloudFront distribution IDs are unique and never reused by AWS.
    # Takeover is only possible if the distribution was deleted AND the body
    # contains AWS's specific error for a missing distribution AND the response
    # lacks active CloudFront headers (x-cache, x-amz-cf-id).
    #
    # An active distribution blocking access (WAF, geo-restriction, signed URLs)
    # returns the same body signatures BUT always injects x-cache and x-amz-cf-id.
    # Checking for the absence of these headers distinguishes a deleted distribution
    # from a live one that is simply restricting access — eliminating false positives
    # on 403 responses from active distributions.
    # -----------------------------------------------------------------------
    if dns_target and "cloudfront.net" in dns_target.lower():
        reasons.append("AWS CloudFront distribution detected")

        # Active distributions always inject these headers, even on error responses.
        # A deleted distribution has no infrastructure to add them.
        cf_has_active_headers = bool(
            headers.get("x-cache") or headers.get("x-amz-cf-id")
        )

        cf_deleted = (
            bool(body)
            and any(sig in body for sig in CLOUDFRONT_DELETED_SIGNATURES)
            and not cf_has_active_headers
        )

        if cf_deleted:
            takeover_possible = True
            score += 35
            reasons.append("CloudFront distribution deleted - dangling CNAME confirmed")
        elif status == 404:
            reasons.append(
                "HTTP 404 from CloudFront - origin missing content,"
                " distribution likely active (not a takeover)"
            )
        elif status is None:
            reasons.append(
                "CloudFront unreachable via HTTP"
                " - check if distribution is disabled or restricted"
            )
        elif status == 403:
            if cf_has_active_headers:
                reasons.append(
                    "CloudFront returned 403 with active headers"
                    " - distribution exists, access restricted (not a takeover)"
                )
            else:
                reasons.append(
                    "CloudFront returned 403 without active headers"
                    " - distribution may be deleted, manual verification recommended"
                )
        elif status == 503:
            # A live distribution with a broken origin or a failing
            # Lambda@Edge function returns 503 while still injecting
            # x-cache/x-amz-cf-id — same distinguishing signal used for
            # the 403 case above. A live distribution with a broken
            # edge function is not a takeover, but it's worth flagging
            # to the client separately as an operational issue.
            if cf_has_active_headers:
                reasons.append(
                    "CloudFront returned 503 with active headers"
                    " - distribution is live, likely an origin or Lambda@Edge"
                    " error (not a takeover, but worth reporting separately)"
                )
            else:
                reasons.append(
                    "CloudFront returned 503 without active headers"
                    " - inconclusive, manual verification recommended"
                )

    # A-record with no surviving SaaS classification — not takeover-capable.
    # `saas` has already passed is_saas_dns_plausible()'s gate by this point,
    # so whatever provider (if any) survived that check is trusted here
    # instead of this block keeping its own separate, easily-stale copy of
    # "which providers are A-record-capable" (that duplication is exactly
    # what let Vercel/Netlify apex A-records fall through before).
    if dns_target and dns_target.lower().startswith("a ->"):
        if not saas:
            reasons.append("A record points to first-party infrastructure")
            takeover_possible = False

    score = min(score, 100)

    return score, reasons, takeover_possible


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

def calculate_confidence(_source, dns_active, saas, takeover_possible):
    """Return a confidence string based on source and detection signals."""
    if _source == "wordlist":
        return "speculative"
    if _source == "dns_bruteforce":
        return "low"
    if _source == "asverify_derived":
        return "medium" if dns_active else "low"
    if dns_active and saas and takeover_possible:
        return "high"
    if dns_active and saas:
        return "medium"
    return "low"


def analyze_subdomain(subdomain, _source, _rd, proxies=None):
    """Run full DNS, HTTP, SaaS detection and risk scoring for one subdomain."""

    # Resolve DNS
    dns_active, raw_dns_target = resolve_dns(subdomain)
    dns_target = clean_dns_target(raw_dns_target)

    # Orphaned NS delegation check -- only when CNAME/A already failed.
    # A subdomain whose CNAME/A DID resolve cannot be an orphaned
    # delegation (that provider would refuse every record type under
    # the name, not just CNAME/A), so skip this extra DNS round-trip
    # entirely on the common path where dns_active is already True.
    if not dns_active:
        ns_check = check_ns_delegation_orphaned(subdomain, _rd=_rd)
        if ns_check and ns_check["is_candidate"] and ns_check["confirmed_orphaned"]:
            provider = ns_check["provider"]
            provider_label = NS_DELEGATION_PROVIDER_LABELS.get(provider, provider)
            ns_records = ns_check["ns_records"]
            return {
                "subdomain": subdomain,
                "_source": _source,
                "dns_active": True,
                "dns_target": "NS -> " + ", ".join(ns_records),
                "saas": f"{provider}_orphaned_ns_delegation",
                "http_status": None,
                "risk_score": 95,
                "takeover_possible": True,
                "confidence": "high",
                "analysis": [
                    f"Orphaned NS delegation to {provider_label} confirmed - "
                    f"all {len(ns_records)} delegated name server(s) returned "
                    f"REFUSED for this exact name",
                    "Reclaiming this zone grants full DNS control over this "
                    "subdomain, not just hosting -- includes MX/SPF/DKIM/DMARC, "
                    "so authenticated-looking outbound email as this subdomain "
                    "becomes possible (not just a spoofed web page)",
                ],
                "relevant_headers": {},
                "relevant_body_refs": {},
            }

    # HTTP probe (only if DNS resolves)
    if dns_active:
        status, headers, body = http_probe(subdomain, proxies=proxies)
    else:
        status, headers, body = None, {}, ""

    # Detect SaaS provider.
    #
    # NOTE: detect_saas_by_domain(), is_saas_dns_plausible() and risk_score()
    # all distinguish A-records from CNAMEs by checking for a literal
    # "a ->" / "cname ->" prefix on the dns_target string they're handed.
    # The cleaned `dns_target` above (clean_dns_target() already stripped
    # that prefix) can never match those checks — so they must be called
    # with the RAW, prefixed `raw_dns_target` instead, or every A-record
    # vs. CNAME distinction downstream silently never fires. The cleaned
    # `dns_target` is still what goes into this function's return value
    # (and anywhere else in the file that only needs the bare host/IP).
    saas = detect_saas_by_domain(subdomain, raw_dns_target, _rd)
    if not saas:
        saas = fingerprint_saas(headers, body)

    # DNS sanity check — discard SaaS classification if DNS doesn't support it
    if saas and not is_saas_dns_plausible(saas, raw_dns_target):
        saas = None

    # Calculate risk — pass headers so CloudFront block can inspect them
    score, reasons, takeover_possible = risk_score(
        subdomain,
        dns_active,
        saas,
        status,
        body,
        _source,
        dns_target=raw_dns_target,
        _rd=_rd,
        headers=headers,
    )

    # Confidence
    confidence = calculate_confidence(_source, dns_active, saas, takeover_possible)
    relevant_headers = extract_relevant_headers(headers)
    relevant_body_refs = extract_relevant_body_refs(body)

    return {
        "subdomain": subdomain,
        "_source": _source,
        "dns_active": dns_active,
        "dns_target": dns_target,
        "saas": saas,
        "http_status": status,
        "risk_score": score,
        "takeover_possible": takeover_possible,
        "confidence": confidence,
        "analysis": reasons,
        "relevant_headers": relevant_headers,
        "relevant_body_refs": relevant_body_refs,
    }



def _render_html_report(_report_data):
    """Render scan results as a self-contained HTML report string."""
    summary = _report_data.get("summary", {})
    results = _report_data.get("results", [])

    total     = summary.get("total_subdomains", 0)
    takeovers = summary.get("potential_takeovers", 0)
    scanned   = summary.get("targets_scanned", 0)

    confidence_order = {"high": 0, "medium": 1, "low": 2, "speculative": 3}
    results_sorted = sorted(
        results,
        key=lambda r: (
            0 if r.get("takeover_possible") else 1,
            confidence_order.get(r.get("confidence", "low"), 9),
            -(r.get("risk_score") or 0),
        ),
    )

    def badge(confidence):
        """Return HTML badge for confidence level."""
        colours = {
            "high":        ("cf-badge cf-badge-high",        "HIGH"),
            "medium":      ("cf-badge cf-badge-medium",      "MEDIUM"),
            "low":         ("cf-badge cf-badge-low",         "LOW"),
            "speculative": ("cf-badge cf-badge-speculative", "SPECULATIVE"),
        }
        cls, label = colours.get(confidence, ("cf-badge cf-badge-low", confidence.upper()))
        return f'<span class="{cls}">{label}</span>'

    def score_bar(score):
        """Return a risk-score progress bar."""
        pct = min(max(score or 0, 0), 100)
        clr = "#D32027" if pct >= 70 else ("#e07b00" if pct >= 45 else "#00a878")
        return (
            f'<div class="score-wrap">'
            f'<div class="score-bar" style="width:{pct}%;background:{clr}"></div>'
            f'<span class="score-num">{pct}</span>'
            f'</div>'
        )

    def row(r):
        """Return HTML table row for one result."""
        sub         = r.get("subdomain", "")
        takeover    = r.get("takeover_possible", False)
        dns_target  = r.get("dns_target") or "—"
        saas        = r.get("saas") or "—"
        http_status = r.get("http_status")
        status_str  = str(http_status) if http_status is not None else "—"
        risk        = r.get("risk_score", 20)
        conf        = r.get("confidence", "low")
        analysis    = r.get("analysis") or []
        row_cls     = "row-takeover" if takeover else ""
        takeover_cell = (
            '<span class="pill pill-yes">&#9888; YES</span>' if takeover
            else '<span class="pill pill-no">NO</span>'
        )
        analysis_html = (
            "".join(f"<li>{a}</li>" for a in analysis) if analysis else "<li>—</li>"
        )
        inspect_url = f"https://web-check.xyz/check/{sub}"
        inspect_btn = (
            f'<a class="inspect-btn" href="{inspect_url}" target="_blank" '
            f'rel="noopener noreferrer">&#128269; Inspect</a>'
        )
        return f"""
        <tr class="{row_cls}">
          <td class="td-sub"><span class="subdomain">{sub}</span></td>
          <td>{takeover_cell}</td>
          <td>{score_bar(risk)}</td>
          <td>{badge(conf)}</td>
          <td class="td-mono">{dns_target}</td>
          <td class="td-saas">{saas}</td>
          <td class="td-status">{status_str}</td>
          <td><ul class="analysis-list">{analysis_html}</ul></td>
          <td>{inspect_btn}</td>
        </tr>"""

    rows_html = "\n".join(row(r) for r in results_sorted)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>ShadowSaaS Report - Secure Ideas</title>
<style>
/* Lato and Share Tech Mono, embedded as base64 woff2 (SIL Open Font License 1.1)
   so the HTML report stays a single, truly self-contained file with no
   runtime fetch to fonts.googleapis.com / fonts.gstatic.com. Source:
   https://fonts.google.com/specimen/Lato and
   https://fonts.google.com/specimen/Share+Tech+Mono (latin subset only). */
@font-face {{
  font-family: 'Lato';
  font-style: normal;
  font-weight: 300;
  font-display: swap;
  src: url(data:font/woff2;base64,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) format('woff2');
}}
@font-face {{
  font-family: 'Lato';
  font-style: normal;
  font-weight: 400;
  font-display: swap;
  src: url(data:font/woff2;base64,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) format('woff2');
}}
@font-face {{
  font-family: 'Lato';
  font-style: normal;
  font-weight: 700;
  font-display: swap;
  src: url(data:font/woff2;base64,d09GMgABAAAAAFoAABAAAAAA5zgAAFmhAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAG6ZCHHAGYACBRAguCY1lEQwKgv5kguMVC4NCAAE2AiQDhnYEIAWFAAeERQxLG4nWNWxcZex2gH5TJH2PItg4GcPY2JsVNYVFzc/+/3MSpIxhaWBXAHWq/zhhMkOalkp1Qmrk1LYP9Xi0pu8coSWjddSEQ6ed9sKCBQuOcBvCY/8uyzcP/gMrEDGER1MZM66Sp0ZfwowMGNQttbtgI7wCgxaFFPzqXZfe41Sr/+Km8I14KrXdBpEm1fKOe9Gv9tLu0FbI5ywC3CZ+JETuI/JQ+fd8Z3p67v3wQog3AxRtCjP+6cKKwUhIhWzr9QDNraNEatRGrFjSG4yN6FWy0SsYURvRm6RUiGADFhhTVBSDsDGwAqsw+9+oDeVpb2B6dUAVSjLB7/f6M119MMtYFJIXLKqjKyL1t+rK4vznj/nTt77LuwyQqLsoa+tDR2zgExnQF/tgE3m+uV+1f4GoM5l0IU/opSxYOnTtgTPnFA7pbHfgl1UMvC86ge9iG12RFZ/FVua6JKl5kqbi6b9HkOmBGMoqBkiIn0lOtLTq36tiUYUrIFxAv8D/0zv1f+1DM5IMsWOlbKeAaS+4zgXUI/zlSZ0p+1myHKddgYatc6/LJEsh9vNUcrTI62clfHLyRNi5I7VZe8IDUvTkV2XC3hJY4biKP7AVmypypkCgvthH7HuYtj72GTRemQdigQQs5Xrg+pnYivz+7+dUmApboXJ1I/o3l6J7F/dHkqDw44akSuAzguT+uJCkTHrzQ135b2YkWTLIC14Cn7Q+QEyXj1CVqa+tkoAGAP432/tiQorD3C4ZNmbEiNsSZWPfvGnoqsN71V9cy+SOk/ZB6En7TGN5kFFtIsyc3fQczmv3XtZkGEsoeDdVGqGMY41vBRX+/5r6tX23VNKXk54Zu9FpTBrjIdxasQODuAKgqltPuqoqlSWXpNgqJz+OHLAdsh2y86leSc4vgRU7dJw0JfnUAOD4U6i7kzQBrAYRd1nOYjmrJdNiucHdLIfo+739dEOWCDmFWvmE+1b+DENIbkGoU6gt1HUkbZ5cibES6Dd7LPOE/kt7KKHIIq4Ekfy/X/sGs3x7zVZvd0VARUBAuIpaZ77Hj/3S8mA49O5ioAlanMLoXr/7vYNsKwYDr1Luv9UlBkzUo2LBvvzbX7P+Rd1qOVwrCUzpsCNKCaPzj/8HpQawjD8m44MOESYA0HNjRREAYgqgSmP0OAgQ55xW1vG/7QBMIDGNL2vmM/IKN3fB2tvfeNzTqC23i44A5a28u+LHikvPQOvlXyyfv/Tnv9TSCHUveTE3ZKWZYipaPj8/S8u1JwyW90M94xt38fa4FFoyINYENOY/qYC2ysWQtbc1kN2qS7d0rp17lDemlCv6qbUioGssn03llUB2FIUytIhQJqAJtoFChLXlPOGpI/5HASPFzFiyYsOWHXtTbKzYAXF63JP4Pe1Zgr5P2A/NNd9Ciy213EqrrSVKnKyXve5dH/oY2EZbyVOkTNVPqdOkTZe+/Q47ypApc5as2bLnyJkrT//ny1+gYKEiRYsVL1GyVGedd9FlV113ExwSGla6TNly5StUrNZtdxHVa9SsVbtO3Xr1GzRsFD2yPqwNyEIvWpzlvmvNa621iZ2Dk4u7yf70y+ieMdHWm6nIIgfWS8ISAUSiSUoGtBmrCBs7BycXdyEDFwEKg8vIyskrKCLSZtX7ONbyiHSd4dyFS1eu3dxjn7KS+CKFDGgTBIZAYXAZWTl5BUXEIStS61FQQ7eFGU3r7eewPzpiirn1mlpt9zq67YXR6beR+FE0Y2qorAu2LSpa867XVa5J6YuK/pKr6bu/mVPTdNemtNpB1+jwq0juUFArv/qu8E9F7O5SDh0xMaem5i5Nd1o6ukbnXsRAzTQVWxJn4RIQRqJLSga0ud32R65BNWpJ2nd1VE8NXovqEV/9CAgKiQTSBUOgMLiMrJy8gmJqGu76QIk8dVRD+gaGe39HCoiMRfFSWek4DBiTsk4zjjehWyGPAqCW4+Xa8A0QUCFbkUUSmJRs+4rFB7yPBXM3ZNNWtq3b3ZdzU/BTslLFqibQBKSdVLerz/bnsPmO6Mm8hlNMzWeuJcaKZTN2Dk4u7ngIfPwCgkIiObPo3IVLV67dBILBECgMPmm8DLLNIa+gmBJeWUU1NW53vWceCIi+dWmkGVBr2jgd6eq1LwNDo3OiSPEiO0CJF5WVjsdQw/SyTtcaKaB9vnMiHhJF0k02r/iBdJN1W4ImXtq76sh+vA4d1ZCZmGuJsTpgEzsHJxd3znicu3DpyrWbQIpgCBQGl5GVk1dQRKSuppFmvFrTxuugq9f+uQMZdlT35JHNozNggLllmTcOmxi2G0Aux8vVrW26cUOjR48eehjWA+uBrcEM1mxuDX60R+2GgeF442TCUItiNc/GzsHJxR2PGz5+AUEhkZzROHfh0pVrN4H0gCFQGLxpNePNSk5eQbElKauoTo3BHb2PeXCD6FvPbZi2nr6B4eE3saVwcAkI1zlR8xRq6OuBj19AUEgkUYqYuEQf6t6TyObQF5OwzAH2+RARlUSHdJEBbcZqjo2dg5OLO2dU5y5cunLtJpAOGAKFwWVk5eQVFBFpr97hy0iDgrrSW4zBhOlfZ6jgdw98r0Dv/ByLBcgizjKttRiJCukmA9ocuX2KaVV+A3LPh+mR6dk8o7uyGmpMdMy1xF+D2JqkBamADQKFwWVk5eQVFFOz7+4WlFSYCGYKj4JCuEXV410pqmsRTGBiJrUusSeIQcLWwREuAWEk8qRk81IU6N1kf0eE3CMFmYqqZ6Ml0an6YGDhqQ9+AUEhkUDyYAgUBpeRlZNXUEzNo7s+3CGmTtJA38BwjxaZjE7FXGVZAVjZ2Dk4ubjTpuq9fw5Dv0CQr5dfZppY+SZJUFKR5YMvHwuGjW66re7SE/4aOgrNCm8IFAZ/m16UoSiKoi+oUsuoqLp/Tdgrdz+lxLBEKzoGFnUNfQPDw/lIEArq5cWeaMY7NgUH3C/8YJZyyb/NmTdPtgAsclrGWouRi1BRdb9qIFoiHdVn+3OozxE11Jj0MdcS9XT1Gb+AoJBIomQxcYltEqsm4q4PTJ2oQZqQlo5u+kQDw47yKTuSAvK4FM+YEurQyZhW1uktINT5GwuilnQsE6yg6xi1Pu0vFo2CfeZaqQ12Dk4u7m2SoKmgNW2yDu3SXhi9/3fWvwhGHBk5BeM8JrTO9Di2KKCW4+Vq+GYJqJCIbJOQkq0vdbyy4cNdP1KwdsNt2lq3XdmRscsq901JpOLtjzp7H11AOOoR76OLCC+OLzqZ13CqKW4XEo4AAACAS8Yjyrf5BQSFRHJm27kLl65cuwGBIVAYfNI8Msg2h7yCYko8yiqqqfl213vmQRTRT92Rhn5aiFwcMeLI0cOjvelIAJmI4qUqdAQzLCJg5hgsDM8vqlkiWYatSFmr1Xy6b8y1wlY7HJxc3NBILhbDoA4wEgZhoMYoo9NnkTAoQt0yEGwyDi4B4S0XDKe8ZZw1rXJWCs9UXnW/ajC0CN2uPttnqNlY6rH6jF9AUOhtxOVwrKxkBMFgMBgEQVbGdGwlHHAJCCNRIyUD2qza6Hn46kdAUEgkkBoYAoXBZWTl5BUU+zBH/CiJDKGr7giY/oYFB1evAsIpdxMQZiFei7Mc0BqriETCTwoZ0OZWrUAL6KoPhrcWTUMQBEHQJfVM6tv8AoJCIttkQGck5y5cunLtJhA/GAKFwWVk5eQVFOdBAcH3OtCwrG+Mnn4AcDLXGG6eNR5cZ+Wm418RnWVqQi9NjVmb505O7LZMIZPHhMckd4xDzADjygEGtE2jp6a/aaj9t8QkVi+JiOzRbwTsAnAEAp2ebZdeJRECKMD26+bxF9X0zRNt27YBYD2AjPEowLaMAb+hd23IhDPYEMZyu0K9YP6za6V6hnZo8XEq7sb9bcEoKAqJwqDcUWEoptuBrmMcDAawGlCGgnE3c0S5oODNQ3/cuNX/9bSO1xKlb/j769+3c+Nze+Z2z+2c2z43MNc35/Vo+eEMYOS0przD8Nc4IlzD+CgHLUo5UZ/yKTvU58W8l/82cK9chnchLvmbN6QvJwt+P/xW/pbqeJdr0Sr+Dn497bv54BVJF/UXr77THYubxsZnRTngQWwclLLvw/GO+BnBdNJDYSzzjfRNOmNnqeDXbkXIHG1XNSMYTMjRBAmnpjR6ljPR0RIsNDj2P4clTI4ExRbIxxfS8TlsliE1DELJpF+HvC6GiNd2bYx4U5QSkw+tdVK4qm/eY7qTAshxup+rfqbIVYz0C9wgVRoMQ30lmR0f3cklrzdIlYvhrqSEPZYy9Ujip/sKkXqlhRQ/LEWqBu3rQE+nO0xxQOC3NzFeZAmmS5skJda/ZPW74AwTVLhAiuWsJPbx/2SSO0MLBGYBG0IKbFXqO8sFdv+dIex8DiutvaEDrdCuDFMAO2jnQZRiXhB/yTMMVefUM1R802W6InXGDXNghhQMiyVheDlCFL0fAd1/GAAvKzKf8p6NMD/JYodyJ6FO8Q9WiazfGrZKlpP0pTq8jcSmy8isZggnybwXP8+yI8UziVypZe3cM0LQWd79VvxDK1FoCnmLewTYeIFm3TSypA/U5BqUZPyv5eEPZ3lZXI1T43F8zdA7J6BVxFCxU7aDm6389hYyEGueQjS8CpUWr07dtReKjGBHasuxCwGovGwX80podVsfStTYZANiQ5BOOyOoy9CGgGTqHb0YDGbcIBzuQCvRnlneG1Z90V2R1R51ip0/C/SW05Lj49tA1qhgsy84E4vV0o2HPPNLRCs7iUnDJbl2wwdzzzrX0fFFnq0hqkqDTMIYHDUJRZ+UMbcM7yam7v4hBJnQU26f57A+S84eRs/OGkWclhljFi5fOwHRsQG7BJ33dmf0K64105EzJNiqm6Vmc70dWdh1R3jatgG7EpfOGsWu4sVuELVmdG3JaEngo5bWLbBw1jyj7hrJ9jV2FlfDHSPD7uHIvUMr80oPeFb7TthL2EI7hdO3UYgd66tUZ/NyH+WZhJPS1LEc67OP/2M9irdMEmqzTm3W5SvQgzKGOngEzcZkgMkmOWAbOTC3O9Bsl+QvbC9zdpA5O8qcnZ4l2Jks2Lks2IUs2i+xpa6QOGhN3xJgxJgN8zJY7VT3o6esvQ9oM2CT/yltf7IB4k1AexlwwS/A1A8z9p98E2aMGfmNd2CcMMGlFCdr0YjKKL+ocvrLmVAyOsIKAB/0LJsWbks3lTBTf53wuVwhr9LbsDHB3TOddB4dmRVUHAkcMhGVEf37zyhkRCDEANO8JzdrE8AAeLWyOD6zUgIWgH94ZYspAS+jkHkAKfiEeCP8os4a7PXWti3jYBGRLgYF4NoxaPNhpb0hDlzHcHxi9I5mG8WadXILlBMASMlGgyVZxMRDqf1dLOg7eY0M2C9vKigJ+aEAUyQHC2BBIsltAmCR7YORAUQMLACDsYWxYQZ7WIzgL74ZsyrTZPbnG3Qf50AAqtVaMBLDwVp7YEWEqFMADmt8pSuSZw6A49cGmCD5nUZm4Ak0hG4NPio0gaNqpbNrqcCgIh1eJpCyfquIzwX1s6dSZ1GZYmrtufzJaWrMyTXeeunew/BPgbSOej/Lg7LyugP1Am3p7tvFlaaEwU154aS8BWm+Z1Inx5DpHtc6WJxd20U8GYCsDeDOGFSITw6slaPJ4HC07auiLCdjNgvJHu/rWg+ClWOsdPNEgxc5QfI8Uknz17pexFJUHJfDFES3VnlHOUU27ZootbdrvMciePq5SFmiDLgsvp+CLfNZgzp91A1hPM2QzS3WRk7GuE43EWEbPLM7g6R/UV5ki/myOt16xGip1xI/0qyUwfhH4DjdUSolkpSdNXTp3BXG2ovMmkpU3Ir8wtyKPyTjBXic9F0pmPCFo59f1q2/tAhDhmIPR6ZZEQY/9e+dSyHMpXkbBrJGY8muL6bnsz4uEMUQRAYRoHOZJaaTsapt5bZOqC2SBRCXPSgRxQ59PB5ijaoz/MOO+3OFQoXT9p174QB1bAUnsuezzSoimdtFLOJ3P9lb4p/s4DWsVJ0uuLADtZ7Hebjas8S2EkkNVHjQlMmFOfp4bM1C3togTbIqa8ZTcx4EM05Bk1Fukf7rXTu9P5HOOilr2LUtZsaINWOCptP4/+5Z/0lCIHhEEcUdlVjK0cSy0rqxCB26CecC1fpWNmfNjhqd1c9o0MEBaffqmTFlIb7keXzLWhA2CRTwuHAgivTf6T1I8q9LVRXiPRFZHGdnYaYracpKdFw5zjJicpqUkYimS3fslZN84dtjTR3S7VSBOxfLGuCHgnqsdDI9GpOo9Lz6Kb/gQGRtobFp9vgsJzyeAyWDTkDbwjcpk0JhKbp139ZyI3YeYgP4VodtEQUpO/tTDE1lM8rqvem9RcqaXmjCkDm2OJsHMuCqA0GhJnfR+N5eUwMzRn/+if//NyUS66j9882lJhYry2u/xPncr7IedQIxUwqu8axoZtb1ZJSpyxn83wAm3cheM84O2Zt6gRrSRgX8dxOS5n0FlSs7l3YgBefoiMOO5OsM547LfEEXB+pozXdB4x+9XVATZ5Xzwwy1kIoQffL1FwhtsKP4tJq4ONl/hyspySCcdFPvk1XZrtELWRkbKexJy70gmxcZU3PEl6ZiW9ku6YEqsb2TGiRCY8/B6WOZMFJqVhHPZdJpjBuYhzj3N99E1QYmK1EwCTZJJgXC5OfuqglyifrdtVeTBRRVkAz12etp8rLslD0ejjSLXptD7V1rltJjQendrbdeHb7o6IGqFSYmJZZ4wJnG1MjkYDkJB6lcxkjbeNBO5IBXQjhQClc6fFRlMiPBT9ogKGrbNmPOGBn/GJ/dMjVMGQV1mkmP+NlesMe88EloiyE2H6D/wttebEmmJ+enjDnMX3oUvUyf9uCxPI9IWl3aktnxmaNdZjyesgCx/tcBbyQrTHEVpxyDUBA1knaQ0DFKTNU5bik84CyeR9/w2W0bT7HM5ou0i+5p3KIGaBJPtRgdan3V44SwWbo9ZyYYUKWD3vyoYw+OpSaBSJHUZFjh5xCCkn94dcLxwqk9Lpcmt8sfPtPkk0QZTXt25MF5qUmS+J10Dl2g0zm9LW2oicgnd7V8Uoj67TUBTwJ16IV1YGdJYh8nUhtjRz4Pyke2BJGj7ockP1zieuNAA2BQMhnO24CB4G2kEBXlDu+tAzNroclB33yujHd2m5gv37NUjd24dn3PELntTqQuXm8YpHF/ny61FRX87mqlNHPr8VbppPIMgkkIjArH2+od57JSurgYk5M4xIm3x2OlOe+UjPGhqdjGc0x8sJxEMTUhdgs3od20ZDuvTx1KNr4UxQ7g1EPv2ebWimB5cinoOCayLzWhOSZHxuRlDLtole1g/yaMh/ZBlKGCr34Zq++Rl7RwnuHgpySfQDqeGSZbUm3ZtnbMQg/otGYyyIsXVBnVoVMT4YY0SIHWHntDPPTGA5K3HrL0qmwbOwn9WvDW+fWCU21ckF6gTV7zaZfaXib8DtkQLMnaN6kSSBMPON579UKgGHO9EdpXRq4ugXrcpTDXsnmA44yn7JbG0eum5snquQXGX4gypQpHv18U6W4cSg0Mr/Up2PeSDVHxJNLGDMKTSCBlxLYL+eqVbdsbDxfQg0/yglSuc3SchdzyhMEP/i6aQxyRutUd+xsHUlwGd/kgapdoxqHXd9qTLHtsPgmXMCmz7W0zZEaV2nm/4rvVAQ7sBVKStOg70wF4MLu3B70rYZDgbqtpa4AY2bdXEHF+c1KVLCNtAI94sg6E3vwPdUEE+CbqSWtzSwXGdGuIVUaZvhXHG5JNZnoRL4ZN1zseb0SezZosFCuDwrP0NPbEslvybqgxKBB4D0YnKKMouAxzn+ljNtk13jFQVHWy/zSO7Rpp50+xf+lLbGBrAMKBUoPrXe78FV8BAnpAL+fiMt1HlDT4XT15kD+FWzSCeKKqMizw5QkmShqaYj/wzeYQ7tvOJwum2tVmA8vIb4eP8bltPBa3/JDWC2muj2+AvsRI3pZh9AJwi3jTdtAZyuNKpdZrvjaalSn3Juvu8Rzj9j2bnmxqMRC2xHMhaewOcoAqQTanqNpEaWXYUYGrRWFtla6dKxwpNtAazSeNCRLmBZA6Fa9gU4OLVbmt0MuN9S6S/tO78f0XD3YlC1u7M14hqROD7twh2uQgXFMhY9Q1H1RXs4poXJIxXzRjy+u0VoyxPPIAlAJgAyX48uGOryeWiDZuRHGPG1ck5UwmMZNhMClDGxO7G8weXstKn1F8RdK5PUXiIhMGBeybm/l5aovXBfIlyma3s3fuLnMDd3ppdHq6skw0G7UhANGpuGYs27Z3DxorzrkQ9hgXsl7aPFeOvRkV3er21UrzJu/ixGZdLcN0JImhYeYH6V0uOuMnzH8VhL1pPqtTDMrUAdqqBLbY2/jKTyge0BCa9Sg3G3wltD+B3w2nmW4+EsZaZElKsg7RIh5dWSxOEjFqJFjcCOAfoEnJtA5pvspJs9K6oHvw8ro7Zwhv+g73LLPzb0i/W4CSaN59IiqCj8D2PM18qtQ4eDKA0ToJB7gWhFbmtFMuWzHQ41IV0O7S+aUrX/YoZK2Erdyzm+egUBWXn5U21ueomKC10srLgCwMa8x+27Zq/gpvE+bNDvbg5KG/RFl5d1FiruInV804fdxkVzKMpeIJA3IxtQe/68x9/cEaQIrP2Y1bMhdH7kWkxi7MRfuh/eFC+Q4Xpu7VajnpptAHRqSFqCOSFT0IBz4g/l04aeNP03GoqzTrItMOXP0XRXMkUNbFRM9Jt+xD7fJUJwCp1/z3IcWZ+e6U2R/kIMkjk92Ym8qBp7PZCGCUZGBf40skvAnHfHhTJB7HfcoszcJw08gsjk5tdfatitbWwK4YnNIKmkyhdEvvC87XBSE/yUDWFhSRp1LaTGlBlsBx6v2Hy/wgPrhhMIsrUMlTiHzVaJqfHOSFIFMKc2ufbTiheOyaRvN4XpcpDZ3tCLjiZxNq1WtLlzJyDFRBdDsyyp1nId7gSMupufUDBDC7peEkCT20HZIiI1xkBXckNb+YsuQFlpxtno+HgIvt9nHufwbcaHfUSWtl1daPmcqUOpkDa9w0CsJZmmMr6hXdUiTov5qevqhMdjFexPRMCw+GxQy6XseyIKoRu9KErC7cmSdY7G8iziZ61BbzR3wbTqOAEXBTJg2OoDJM4QgwmQqp6PoCaP0XKlMNmCHUBiOkmT5CYb8TlL4FlB6nVEQYZyPdctt1KDfd2ueG0uq04zdFe84byGY9yml1fow3bp0CshrF+fRCziZ/7heuKkUexZrNNw0jXQyN7P3pUShYVY5C4kBo65gjZMebDjnZ/wUVR9J0qz1KBCsuCFcUYSfdLE0jo8+zRzQNzApwXIwC4UFoK1Hy7ov4x8AFg/ml+RW2F1QctqBknbGDE/JnrFcV/ijbsSuwSMpozxFG9JWXjvAKTS3rnAMRCruTaruBxNZw+bW9YNsm/u88zFoOZBGlJJ5Vm5oSuUFbOyoqNrda6hSEUCytc99qRXMrQK9Q2xSUPX/jPvDuSwqyNEeEctMsJSznxgU1K5RVJDq3iiRVkprjEkjt0pSqAC63OkCWQmo/Eh8GERUzkUiKCiwKCwHzU8hIJKMQwl9fdCQYtZeBbzzKhE5J7RNYQECLAeyw7FQnhlwLIhD9ds5JYFB5VU5IuwIzZCHlojUolLmJ/YbyziNlCVhvGvyKMxWHPD15zmjhYpBHtxnHabXzauAW3kdmFjH0i+OJwdKLmTkq0ZvkzoT1IXX5wv40hs8CUa4m/i+F77+YIwhqy8tcFWZ7EhyMT6ZFJKFI0r6gsZpWMZnbaIge3icoNrrsUmaPcmcBywIccquQzivNfU57jfxYV4f8lFK5z46HL6TdCnF0PKvYmbnY3LkxvvgVP6tUGdDgGXyCj/Cc0XvBFqwCpX5CeswhDNYkmCUZvWG5VhGWuU4BJWDQftB1ytB83BTLF6NpLPB+7SSEnTZ6E1q4kRxKxEAS418JKaE3Dl/2nsrzzlox2DrZuubMmubJ5sFo8So4NSEB5V6dCsf4w9XB6thMnh7pNH+jbvuXP5tS3II4LFXm8XmX5uG57ab9jGq8Y9y2O6jGMQ/XetPiD0FNYGVcOyxxWjx+XFpaOi3tGRc7HT4ihiR9+qiUCndyEsi/w2sJF4VVmf5BgRn+girfi2vXBiUpORUYVCqcwv+nX2c9hReQ8JdHz22xAQPVIs2U9vxH0/2oZfjNE1mbwyrzaatSJMT2mBp1+WqW8K8C5F3u+Q6/fC7OlZUzMZmblB2WicwJpSBiKoVQf1mZzEmweQxj69DoBMpNXNOQp6dMeEAmsoZCSrMi2sUsZF6YKCEwttFz4ZaFBeLN7SV7QrMKh0m69PgehLLA9yAC2rrJwZuxT4IKiU7xjKIhJV4USAIrvAldNCYHdG7sEJjYP7c4L11arnTijvdh7Fr525fBKOwJeqIXvMa1Of12eoZrKtul1vvasje3dqBMeJxpzdTiyBuRgXRazGIyId0xtmwHo1IXPpRSLjnc23aSV8GsgmmI8giSIK/U09WPgZe5UZm5PswYTAFV29HSqlbjB3x0h8/NeT1tjxsMrCzgDBdk88Zamw8JyiomeY0tzANlOXE3k8qll5yZaML9HdZXeo4uT3NGTUegMqgslXt0eIYHm+ORFhqFz2Ax07Hh4SoPJhuXtp7Zqs/35y/DUPKMrwTuxZrGYhhD+5ztnbdoGLYlU+HNhdzVaQ11Yy3eap+84bI4eo8uTx+WlaUPS8PoPXFl6uE8H6XUUg1pEkWmSI9QPB2pwLx3SwzQNVdVVISULiDH3xdHjlgdEYtHgiU+Xq68EDE6OFj1cl14Xj6II7lfeZ60pwp6ySV5jMG8dM5I48JxXlHxGKu2jr5LzXDSeReF5zH5t8zpKJ+n0/6mt6656VCgsXCskhYtRweFyHBRNLQ8qKq2vjxCiY+moWRrS0y30uv0Hs7pxsOu5t2udeStXddIjWvHwP75mv35qFOnUOnRO5DvDx4jNa4zbxdop7Qu2kkt+dnVUufA+Ggs7/8V0tosc+NELEISmOJR6ERNXuyXLQ2uixH6FNFjReEsCkbstGTEboOpuZmvD5UWIgikRfmIg3Bbf9AhHqExLkVSW9xf85MUfv6jyJDNnZtiaqLB7DBOc6QwWukTJUTmRYXCK0ILklIr2Us8ZaJCZ7yqzOCDfNkeAvHmU4JVqOaYJslMX8tZ+oLmuYxN25Wv2zdl/9it/xS/SNRqVwxX4ChhIMRRtDSXAUncM04unbteTzqaH3Q2e6x32S71hbCSxaapZ8Z0/4byow6UdPbHfF8PFf/wYBznuv6PicoPjFEQtFRqENvAkvYBn7GPD+S7J+e7a59jrmJb9Y7OJi0Xd80dhSfNzkKTpzuWAkP/dfGZwIbM8B4ZGaGMkqTR6E5edIOStbq15ER0Pbhqq70gC3seKib4Ifj/ZcI4tvtvdfZkFpYuVHW82M+hJTp9UpclFwDl+4aB88ZPpNkOb8wHnThhV7B5+FNOYoKstqbRyfkrz6sEm5yzjV3dzDykrWYermxcz1QGS634rnRPm375RVnGtfVqi6NHbdSbPAEzvecmG83RI2oLh3W66EOVTVtZGtdfrpqtrMqm6EM6Ol5/s3HJz8s/Bxpv9QFDP/Rt0A7ELYTI1r4KdgcMnVK0oS6Yj0PvQ/of83K1YW34AQfZOovCYycKbIc3qm2Pn4Dkj+42zpPFi6qy3F16v9DxEliWPT1/B6eqlXawoo51vK51lP08MQ2wXaBfwHCEbZG+yLb+GOj95x4o9pZRdfgJbedunjYo17rHZj3kHNy+0Ds0GRXGQZTFbbMZhTZzo93BTot/9OZ5v3ohzV9RYyVo/H/TB/83P/shoU7ExFobILfYnF33gPFQApjpbbKCmqS2cObsNQTLFnoCXW/EWeJwHpjVv9dDCX6weMrbfyg86t9b2N5gfyJM/x6Y1Z93WMKxr4eZYDvs/9c7lHnajfqVnw4wpiOKS6brRi0L9WOc8CNCF+xOoidDNXttvRp0dMamaNMmUNH0TNbXD0rSQWi0KT568mQc1+miDlU2b2VpNCMsbXP0IZ0u5LRNI0Cps6jfILLlz18bIPW3llxjdFbRRrLVrJ3ddVdZPWevnuMX4jhMbEZkGDaFQyvE8M91q2avpXuM8QfyG5j+Rb0P/YWuX669Jmhswpq+/uAWSuCfxvuXz0a0FUb1K3nejRK1Vixw9mWpIV+wVhZ+lyxaPcumtwpL8Fw6VhFc1Fe5YseG0OXrNx8Dg5EMvBwZFRIH7YXRPckhjBQ/Hb7WWxeSkhRSJ8+gb2uo389dwGqFVpM0rEFRw+gTR9f+GJLGU1BeV5ATGsJJ8dehazx0wSmykLZMcdSKBeW7WKUNt8QCzinuDf2DvWdtzo4/KL51O6aanJDi2xqfYZPRGHd39boH0u5unRpcl/saM2zS49l4avWVoxRg6e9gd2+DMMoskTm3ncrQyRByWdsNzB1cq/6rDJi5eoKdq7HNTO8F8dVVDvxd9ifStc8xYuyVbvuN6SpbUQ6IU+8H5H3FXINDxP/VdDxxP+68VHo+zvHr/a/qdy8vHLaGL+7jOginan3vJmCNr+55+MUGZjUc4xW+nEs1DP1x+VNKigsIsAlAfa14j228M/+JBi28PoMSquc92TyO+aDijesziSuIWS4fbgk04Ou7iC2I2Zv1ZWTAPHowHcpEdAHD8IlgQtPlRjOXNL5UXwtc5c08Dz7BhsAnP+uDwz/x5VSGxbjz6b51qLeNVVVxb1ajGm5Bj1SsGYokUduGwEMMUPaEl+b14i89cKLjN1Py1mJsxXoIN4NPEWNl9sG0QkwMyyeXFRZR0iN/G77TJCI3KSM+QgzbAEO6hm7wjRkb/iVfFJaeF7Ak+dF797/d3O2j+aZ90GQvDpomDDbQ2oFx6Ts/gjogzE3oYmY1Bx2rL488Uda7QZLtJ3L4nNZjyZTNuDpeixMVUN9cWJbhGRYi84pKRDfJ5PDaQJEQa2gLjPcaFYMdg+BMJzItnUhNdqsVx2EW0pJSfMPDuXAHoTPyBVvWq6LmuBfaBqm2sGvbuSfrS6nTdYv2i6vKd/CYTINZkv87x4yvrFCJl9IpKKGbldUSdKK+LPJEee+wJDupKugv8jugLz3aJ8qP/nVhaYZXaIjcKyqhC/8PcYwIYxBhTjqkb4is1NJ2FMOZJ6X21ZZrly2rjkiCUdFWzraKao6sN5ta5F5mG5Q/yW7vEl1oVzOm6jsmxLqxgqoqu+Ir/q4JqlicwXGMK7U5SYBlDwillO6M9B6yjHPctAaOQPsyHf65CEOZVmMmvN3ICjC9HPrTQ+lcdVJhNzCCEkZUaxKXEpPCNH9wbouUVpXGNRaVLsrAECWPSV9YnzkZoa3c7lvCD04P5Cani+AJBFaI8ydbqJ3IS9qdKoyoLkhaTnCqoCMDr8dZKE0zTG+sJHrBdg6nODBZmWAqbhaUTWS4nC/EC+VShUIuFeIKLzBdDJktwLj0PXyql5We0BiSlOO7OKnne09qUk4ytTjU/sU5l33Gxt+NYd6oVSP9aFTHQDsK3TnQgUL3jwwMuewzxjMwlUJpbYAcO/XavAU7iMcT52Y88S/PkpvOzy/FE10Pf/kXZpLk9iSq1jRAGPP9W+LnR4jy76YtLx4gQ25qaPlNl/FLEd9f3MUtxqv839kKRofpWCGYmF6bh0wq43ATCWkQUmIzWZZJ7E3p+d6TkZgR7051BWA8/54fPblxKbGBSkrdxw+EX4J2ko9MshCf7Ejp3dRnsJscyg/wmts5J6qqQ6q5M09RXn6Q19LJPVFdhVRLO5415uTMhurten31aENTzc7Nm2t2bG+OAcxiV7lA2I6pkeyh5IKELmtLHrf78yUvoPzbBFo+bPFoaiL66u2Kum4MZOz3K3NMigiXDCbb69cy/xg7ulvN6jNsiAt4mej+L9HuFuMl7vdooJqg1GWFSqGD2xQ6yt420kdUmICPXWgQEePD1ivtHZqlTEc/XnxkAHoHGy2DprjJPNlR3slR/MDaXHl/QGZgloMSHUO4G5IydNXZuTOF6xri+6zR1wU3ykbLoalucm82zVvFjCaVpiX0Bag0o6z+U9dtW3tXtkbmgc9CMzZByc7kGacGBmgM5Ov/v6fzm3yohdXdap5O2U0wmDplGS9SNgsxvw/IUWINDIoQJwWTExpCknMf/+JddK5tzrXF+CKMlzmDtXVS9PQ4KdzOYTNDXU/IgArjk3AZYyn2EChRs80l8f4IPj7UpRAWGr/F7xxY0q+xS7y4CsuQuR4EJxifRt2bkix6I0y523Mg5p7n4W6tneTTB9i6vptJ1MdDO2z2LHF8GvtcBfsAsxq+k9X8/ajn0B+XB7qPriPeuKmjg65fJ24jf5fedRz5rqjFb7/oUM5zPlUQtHENFDX9svHXEddc+3+mbzs+HbbULR+IDBFG90aHCCP9rJV2KdapJKFPrVzW5Z8aWGSzwQpibsHmJYuCrbKsU60Ufu5gRltnaFhHO5iB97NSWKdaZQULeclsC3OI1UabwsDULn+51KdWSLJOtUuxTllgfcpqGpiXT0ccH/CzTqEtSa9TaLMxJGT4uXT9YaED2pB7UHStDTZFZ8kWK/34/ha74FV7SCSHdlrkWSuUFvtxA9NgSSgBDJVxIOdbDOTK0XCI3X/nUTk6LWqD9npte+6ToNPl1EHNpdarJMUtUftKC2mHGroPxVeZ2qy5EvNMc3wWY7OQHhudtDYSDLqf+fV76BCTDSckg5H/MZI940MV7plgstVS57Y3zYGHbemb5PCQwTpb3a4Odz2mz6vgXWrw1tL67bwKSb1nBoubujIjyuCKn8YzRwjo3Oy2Be8HMlxy3eKP0/1ztvPsePw8h+dHMlyOrna+/+6Ql9nRh7NDgdDUzv5VtVUrVoykw4MoKmj/qlXV1StXDsLTgwKhKfnK4e2vGEiHBVFSXfvD1TUqTmI80B3OxDAQHh5MBAbBdPdEAJiMoXDP4lUtC8AuTwkXsWMH7r6McBZUVDgJw2+/1O/DXHb5SgB3RauiO6PNv5tTO6kq6tEhPY7XtMW053QCed+D9Sn2jo755Hp/Gcp3RX0UeWd45PpmBIpYREVELL8pzuNkSDqTT3HRUBYLhWOvwHUi1/A4OSPC86fYNwuX55UVIGb5qejiuNoE3M1QjTDavyQ9sTdApdnJ6ghJ816j9C/37SyPwPnWykglPlWnF6yye24Nl2Ti4DDTeAkcEZdoBoPjs+Mq4Scs/ppwMKOeBYHHE+Mrc/RSYLlLcmxSMHuEX541zC6rjdyamcMaqanWMzJK1vHkVGlytL39tVVfyREp7lQuOpfGxORGshNwAaSP45CwuTs5lEOqjW1tG1UHKTk5hygbVW1tqo2UQznZi7QBDskH/5fRBsrBtuwm5eMN+nuqhQsfqDbqUx43JXuvF3UVlbRKVvskJg76tEoKSkRdXuv/Ac1TXrzLIe3e8sPXeGhvBsRypxcazYwP7sHlG7sGvSNgDts/gDguK3hV1kqMCZFho6joZIo3yH3wfuywwOYk1A7F/a/aAmXoluBDYPaQmc43d9z+/u58O+OEiZXgud3JuS3af2lnr8I2x11p+mNJme3f/2V7c5l1s5F2cLS1TqZoSUMW3Hy9L+ASwa533trFrkH9MjLNjnYV5XYEtJOYbzgPWMqkdUl4k4pMDqVWqaij8Hj1lBRFYC2HFViToqwP5PHqApVKSs12On79hzd4/K8P6/HurtSPv/H4tx9dqfHeWXcyWqdaE88kNk81Z7iQZ69MXhFCXpSGydGv3WKIXi6MHtnFhY2TUudG+HtXNSLUfsZwJZRYMgZsgivAoksuDTc6mw2lZYDsypYVNji1lYYmo264MfHR5KT2vZHc8CiClBeWAvMPSgTTiSShhxCZ7IC/J/9e9htC+IyFXTPr8K7wLnhxDILXeGAbRprLwFZP5KAFxARWsAy6x2vFxDdTLBG+vOfL62pP8szyRMd9OHCXbuUersJSt89L8fpUTWkJeGOISdysv3wTmN16OxhvL6fHydtC1RZRl8UrqCu0+VvC83LlcR6jfA7cw5MJb/TwQNDDcE8Gf4Wj4yeemD/FZ9qh5zsgOC58C99lg45MKYTDJ6Px/8vAQV5sK28nQdJ7S8dv3Xl0YcRvB9saThD/1bEV5eVlu9Qu2VNcnU+ihFjB4xO1iXG5m8tf4KMG+Gn5PL8KTlFT8d4wqAkyGTWewQmq7klIm1dncwx8mLe//7rd6XwzA8E97iJDN4rbnfsjlMUpdv+ou4aCT8y+S1AbLV+UKrVxtIsYXj6MdtnkBxLEzG7nDYm5+yJR0wFnj8iz4BMG8dr6e6NuatBXp8599YlvXdAQh/2+hrqznLWUdXuLDDhnLB+ud9uyjKXB2Pd9OuejKup5goSS4nmtag4hOzG4+u2p6fwYMotAlPoOb2FGPEzzE3jTKD5sCkm0z5lrocwO+w/6dO6Hjf3FzCsTpL6/l5+R+kNvIXwy5/d4nPPHXSD8ryeJ41tWJB78gpGZzeoM58trXPUi0KMFa6bj/600szqGTc/QvSPOfFIyaDFlfOf7a6ozicfta+J6kuvTP5t37+NTubqotM9mO9QD6nHXFMARNlKXPWMyE+KbGuLjEhKeAxIT2ezGRjuZwTRnOB6X7N1eIg9B3mmJm7vmuFVZZj16jG146oumSbF+YbHHZItvOnXt+T83swTML9GXh44H03DXvHOjFrEPVx7qr8slbrmMYyBTCVV77jdAtpia9UDc1jY/znEgz+I1PjNHKzczcrP9Kslh7rGjDMJIAQLtxiMkk3l8klqUGNWQn7zYV0KUOcSheaVluO/qXwIDiJ+EaBE/wi9F4p9ClEQFylihXrEfeQHP13qjNdAY1+DmtqHVV77f1nB3tzUe437mZTkkr6AX1EXuLYEz93Htk2yWdnUVMRNcF8ogDjXVtPjedKrGvdCWUngoPSL3RrJATdI5RQq0+HiubwEnLKKiR/U2aqcJNjdJHR8hRm5EhtRHlUqmJdqKZcnuwhD+SFI+w/9wgEwmCNAsUTSTlIB4iM1kXZtWl7VYL9hNclb4swVef00Ey03ni4qvE9t0xWW3hO4rCYT3hCoLpcMwp3uHKdnOV5gfNJo3fcM2F5z7envkZ773HzZE02aCtKuCJ2TZHYiM899V6i/uA4Fe3pIQmhS1tBWY3bnL6C8ah47G1+btpjfW8feVK6mbtbVbeHmqtcwIGlid2Z8QMrPQ/KtPWLoXR+m9zFj9jEj7FAenUNO8aDx0eijPvYgukLnvl/+6MnlFfMQtV3diSe1S+63T5Wxtn58W9rUumsk8rIvWTsyth+cjT0lQ7oqBKzQma7oqbFNPf1SzEKEI5h+T9t50qg54kqVzE+n+lsY1d+2zMXzr2qsPt1U9r/xVbEA2xwDmCBbjPu3Ls30YVj0eyiWWhciOrHG897Th1+VfRyzZn5TyRr10+Zei0ZOpoPXr33ZqdCZOavmSt+qk1P3IWV3wEXXbKo4qbYDj3SFHdDql1K1KpamqYsr5Ig1Px1rM7ipCxLBjv52hThxZXF9wKO2nYnjadG5DzjZeTSfzRHUV60Rt+06euvZATlhqkGwyH0/O1JZu1+tLR7ULSndu1pdspxjvMa1X8n8Ir5a+zW7ovFTmCJs9wtSkarfZbn8GeRU5z4xAxApmxAhfQiziBk5AJOB412PhBF8x/CSW1+rr/sTX84u79ydP37k66GYx0s5nZQhSHkjlYwi4OymvwQhj74F/LHhqrC/udcqdLxt2+uzywf+WJ1wB/l/POMUy8yqjqDQra0IlEBJXlMy3WMi6dLr+OwoDEQ70gFAR5o6JfzxQxSHttcZThUMcL1w6Vf8yDg8uugRCcwomHhXz3R8Pfaho0fgiMwt3fy4U3f4sKJi6Uy+WyJlrK7VrGXL5eoYrMZdcxlxTWalktjZeSeWIf2/eOvo0KmdXELe48vqwtw6CrdI8+JhgTp7E/4aiG8cPtTpVZZ7s7Rzn53fPaOjypJRBCRhUPAl7afDVDg+7rf0mdGajjgOCvbWL5VaBM9tNCtu+bquWm+RezHaymlelSWfl3yrrrTwQ09mbfN6+bmFnhaWLtT0aqPjnHmHaU3qcFnutoeXfUi1kmWIl0TKjn4DzcPECr/S0TCGuVCxzyl5m77po0+XtlzcuWtr+SzupxV+Jez6gUyOH6iqP0pu9k+f/NF/odBuT3oSW0DFZDNfan995dbyP1V5VfeICVqjLhpnFig1Wsd3AmPoGaGtalhm2pLK23Ofr2Fuewd16nqHakxd98OTZEyAq2HWL5x0E6GYzTBXvCIc+JYthMCrlORQOSZDsgsLEZBM4zISR8TcR0wwGN6NQfX2/GdpbW7zwNNDxE2cPiqV7wAjvUzYHbYO3ZNFJ2QH2lfQs+pZg24Of735Dm89b5oNmlfJgXj4C2BI0y8cbzVwigPp48aClaGall8djX8/PHt4GT9+PZJh+Iwxk2xbgGvuThSLg6JCzLAjsk20HyTUOxkL54hiQs4FRjxm7wwHM7rYFgC+R99/vg9YR+Sjy3rUetk7Lk50fikL3o8jvjYL3wPeAyd0/D83vL/KgAvcsEjeBGSugRf/1Xeh+FPmfochHwXtWCAN/FwrdjyL/AAresyKwAvQAczLDUxSpjZyJPB2pyZzClcVl5/8aRWojZ4IaOH7AhPHlobm2+UxAk4jlZmYzseJa9P/ZRWojZyJPBzUB6ftl+B6pjZwJaiwllv8NAo33Kb/vvo9qvw1qdK9NgHHXZLgEX8mv32y2rI+z9CPK7SeD/GrEbFnrAtq3J3ZTKt6jzvB5/KkuXHPhuBtxDjNOmV5j1Kfxd3lE8qtYNGu21Aj+Hkh+pdCkfiqNHdjxh+pbxwQK6oPDwf7Bv43rc3818UBB/eD+ugVoT9vs5YC4aK46EhAXzlWzgDg1rGVAxnhA5DSVFLx2sp5Q037F9am/90CyXmWO+eKFcOPodxX69yOjoyIjwsNCQ96WODsOXZHFIaNEx3b3twkOL7OVEgYdcZO5zihM8RWAHRYNge6RomEYCkSqphO9NxBpbdVuh/23CQ8vs5xO08JhBgpSJIFPbHvp971sk2/VWgfhiOfTrIfD1WQoTxAYP6SOOFxGCgzue10KgEAMpOmEmYuI+96fYv9tIsXyPEZlMJ8AfpEJhQALoHk62Pci5m/lbiIc8ezUcTihkAPrWQfZPDTuXEnPrij9XiFVWVUB6Wh0ZXlauDNgn9RKMIcf5dAPEe0vNqI18CxSwcP47h79xE/fnp8dd9u+beqqSGOtpPCoO8fBtWsUdsMdPyyu1uYW1FPbDLQ2nbbdMgvEsVjV5mSAnGXKy7CysPzejkr4Tf1odQiJKnObV7vUwkgqM0sHU+tVhVP8IVKA8IYkZqyPUbYuKV8lcvltXUZa8FVO+f48TvqFn52Y/mwWhizTkECOmOyCC3KOQAn1FRESEWkXT7WXcS1bvodgRG0jzum6cXMs9NfT3e0i65wddtNQFcaezjG+oTjYh4PEcc6Ghh1al5WB0CbZ7ijDkLJXReYqb8tAdYwxiSrFmlCbU7WvpzaAlTsP6Qj7l1QEKXTgUbsImcLOCHaZLchMXZpvjbnxjmWN7L6UQw1Z5Or3qwcRjnhe/LyPqdNqknzZCA/6tsw9agRP4GkhgfJRij6Z/r6jTkn2L7Q9n47I3ORnzCBiA7RPyD1ETCJWJ6o+mSEqoHYZE4sYcgOZ+1RZdaMHrJ1h+U1i0HzLZpTc6Hf5iix55R2VbJINDXzO1k1tS5YAPxTyOGolSxAvNg4Wn5k1wCdjHEqI+2aqkSmG3TWnfbNjPj/RUD0N8WAau6pMucfs2mMjmOEeqTgo1Ewlq8JM8AWe8BJtcVgdICMbG2P/19izqLW7RTEknCAEiGQQaIpMAxFLI8V4i7nJ44Wb8Kl66aUnTIz2lUhhW6C0zSxUhsZLMhRkIL+v0Z4lJna2YD1IEJteAcFAMnA+2ALbmzbbiTnyXFnxWiI2XJA/5tEkmw2Ng2dIjji10rrpsgSCLplts5kYfLUF8pM+Ax1AYhLowL8fd3AqM3t2VUYY/atFhOJxghKvDunsqLvWQxNefbmUu91CB2AYjMXLm04OUPAr3BcSaPHVOHCjMG4cabvLxSxmahIQ8PCMEw3Gj7RKsvWuKsCnthzou45Hcnaw+ySTHQkXZXXuTyK9REYywfW2stuaIgvUQEycblAuVN3eGp9jiTG1wUgGAjzHOGboMW5+uDjbbqaxzEPlM8BMLoabhx1R1KjIBzKbm7TKarlNeJifyaVw1KMAbd3vuUww2MeQ00GivGmYR2LoerFngV3tt8mzkglJapBL7vWwPxvdU6htpK3zsRUWpWNGGdlcyIcnEISBBlByqcY1wsJvFqLEl94nDu8kVNNfyTEm65lue2jrNNbSoyvni6HT6W/ONfVOljfS8COeMI4TJdOQkwDBfk+EyTDY3mqoqm79JgWocFOiJzZferWXgmwrsxDhiOeOujlHeO/juxGBWZnpPixPTFSt9iYDhuNWe7HMhAJJeHeEwZfKhKR5NxanimgIspHsrxIB0Ga3GUOLJ6s5YtIONweAnAmgqWAQnG5YrDIzWV+pshoJhKgn9Nsc8PiTh/s8w3L9/f41eDbWs12+Y64s9DjqTugOV+qhYycQCw+eyKdmloQZUOoULMsmQF0Ewk0q4Ns9JDSWtKoWQPgDCV7G1zWQjU2lBHLtQtbM4tVpXw4c2NqNn2BaIl6/kFCDbgIaQ5ZT4SCD77GywMiiftRSHDiyAgtSwGnhGMSJm9MSCVGljMrz2FR+Ptq07DUxBHZhjAN1F+dBxDy1/P6nuqynSAHtAFv4wGwFCTBphHhwqiBaTWmbXZSh4k8SUnMAZ9DOWnLEUihD5xhEhgygSc0ouTJ4/f1h17dV4XsRMrgqPN6Bm6jJ/DMuwtuGVkuhyPMO0AMtBADH4iR4BALmzGNLsXbmSUIybeHy868nmf/lFOCfm9OXs5edrfHt9eVx3zVJ5LNl4ifwU1ncMHnKT1rU7L9ARhfyoyLjSKExeaajrNvsblI3NRfNqpovMUz4ls/WcgOumdkaWjasFsA+ca12/pw89DA4IeDodn7AsJcbxQtA7ZDRbNYeTILokhH7L4re1lBp6H6mi91zQEZeCYaeaRASWO3hF5Q78eHXxzj/YcF3GARYduE8Bv1oBYiG71VDBqkI0DV7p5/MHDvHY1I0zSYSHSDMZ7VMK/1aJl6nlxAkXWhzO99WHQliUchEBA5WcWFvj2T9dRxK/rYj2dVHmybuYjeX0gSwMco5Knbt+8pD0ZgJssP0J6o2lNNtn7G4fJf9ZVWDPiErGYKkBqXkdp9Y6h98to5gqPk0P/kCKwsHvXzfliINrAEaMEfaSewvQFCkS7wNnsejkSExexsHZTU2YqsIBwGJ82ydrsIGAMeJEZSyAOoGScS4lS9H6smhAcUxpbeeEr0DuPn9OA935omcrDntxps8DRVz21DRUAv1w/dnOIcLmuSMTbKs0sjJy1axMVgDGwdSyORmF0NvEpiMcilyV2xWde1W5HLigBRMcqT0Qz1IUrXhU8yBaBJrFPQy5NhKgNgw1+Wv6eDhFkRg6Mly8AOuREBynN0JCeJ5MiUQTSRRp0PAjT5Rt5ipMyepXm/BOtrUrARyB1AnWLVqy48V84xahllBGm+xEHcdvjBOl4Y7yRW0Qe4Xx4So4rd9yPxZFGqZBfgtomwscMKgW4diwySZGOQVeQRmcngrb2Evm5lEFyoHYQzX1bkXX2E6lQArD76Ugs4isaA7Ick0EAEhsZAM493vB77w0qR7RBdP5iQncQbFF3mmeJecIEOLP8M1vf8cAFd0USuw41sQiE5dXm9MLt2ocZBFeMDI8AEPnDGNyaSeipLtlz+eoJm1LkwsvJW29kL/qLOegDCCIZnvH0GezKmCbO5OiKdIq9vuaS1xKEHuZ5Ty2RDKEYGwPNTleQqGMJ41OwkwtRkh3d4HuHtX5kq481VMTtHc4iEzUtByvkhEsEokQd2WceYnToF/NTYCF3QQkCXhfnzRQXwRafSIh9dsPnda3mdiVY4gnGwn5VFBCqaJIqxoJVyEgjAi4LLuRweuXuoIL7EVZA/dQNYt1xFW00S3mLyVhu1qnws5G/XWyq+QYoQqdnxQlQEtno5RiAcaaw9fPP+zGQSQsCTR47+cFgMExGi8rIp6otaAMmgyZmrDRtB94CQIBZegLxwkqmtntGKkm31ZYnU7wDWhDJe8X+gCszpRn2bvfWHQgeVxa/mR21fuNNNOQKsESB1SRt0NzAlsFZSr9WTv/G8zbPNdliYRcwaCfizylWXqCZui0oHDFHRxqEE4ifpKlVq9bXcW6t1MHzN3Tq5VLS98BmQHaQ80IFpD5j6h4TfLPSyWb6faL9y0rpUbsrZUqnSbOKA9CLJB5Rt947bd2Po9fr26JDiQgllxSECkQHSCx6uM8RmCeZuYFclguA68eUEx9pamDs0eAiBRDNAppK9cLfXTFgIaVweAu1fXTtJk3wDdQ4EjNPUgwpJwDJ/oauqVLqQuvUDoVwC4xn3AnVjo7Kij7VnYdOG0bTLoLMzFghTQC8ebCWIC9Vde/5mt8yhDvGKUwRClX4AwgdNwcLN8HdYYoP2xn2XWx2miW/1+118MF1WRREqAb1bDeVA+xqDGll8otxTGx1KYad7/9ZOylnWfVFccTivWPEAdObxPzTJ5HV3TlBRYL6lm9NskkUh37Uwd5VJ4WVLNDvnexqggJUZfqJd2KbKq5DdumolGrN3qIRxKysadGyl1kFwg0KN+NksxS9OPgOLUmJ2NQzsdrKvMplyo2lZJ8gxonrRsxiJLjFENAlr+ykYwW02R/GqaRTWPLRT41oZOwtjGijS2ll3vt1n1gMBce8KyRh45HbItf/nXBeHWuyyR3GdugCSwk3osEoBZc2MHbWaGmN4H1Bo0eQa2MiBvQKywBjF6fC7CQHIZC+AaeHljhaU+qV734hb0MNQ1SNWNezjZs6czvdYVwu6uO2gedAPoUrZnlsxoFCS8CoMJDWeTck/iIEOHpUYWGm1eJZlRcaBKe6BQ1gAEGRmAsQwJCHQfGPG26PLG8scZX2+wbL1vtu02DsFz5zSw0vtgUCviAfawF/dO/Zma4bWqk/mmS0Gd2s5yYlkmBFWkXrCLXaNdeGvV2Pt58eWQOsCMtrujwKs1tjVYbpXYeFCGHUM2/j4AxMnwpy1ZQL8mPkgwZECslSpR20/sbTYHfFGm13NC3mPFLQcyQnia6K8HAL+fH9wf3u9s5eNYKOlRYlzpz7Sl7LFeW6TWP1/PtP3W4uR+HGmwt7ixS5dfH0fayIqGocTwUIjpit8AOljZTUU600VD/axwFLsCLMA1p1AMSlZKjV7OVXWwi3cwAGzDFqOOxTIRTgznWNYRa/mZ95j31B4t55IF1yHjNt8sw73Yz9xtjdONMzXNRWcXjmJbCPAtyppAbAnh66HCng1aXBqU5hnEWQLOk/zQd1HtjYIgAdAm1p71KXj8YvRfjhokzo7X8LNxdYeufyWoeX0NElxjDNrCiZtH+OImY++Ig65prpmZgS3R0roJjd6D61mfkvXN2RJkk0B/Am+TRR2BZeVfy/C74v+p1XPBDax0JvBFu3yAolVyDa9qOhGcj39ek0luztGouIlRXBMlz/PxqSC9Pv0FJwbaU40iJvKCkOAtvfb+RZxY6j+9zgviYnu1SAqS1061UQYl6wSv2CGX4P2VtwnHtPbv+b4AfdQ7fHzfVmUSKekzs7rc9Uesa4JtWdhxTehZze11xkb+1CM9KIYElLOxBhhIENAk6VBAtcScITvJFYETz8ytrpRP1JsqfiqKgp/oykJ16IhHN8BoHEPF+CXO8Ilf7B5zJP1U0xbG78bgqiKnJRFX0HrQBgxB3SUWgyabR13vAZbJI0iD1Kx0deanWvSpQ7CK4fEeRZUYF+tlpMJIxVFtrUIciK4+EoJDW2jXcUYSsTzKTnXoAQ+eUndEw0wD0yeBG6O5dO1dziHse9yvPK9VnhQxg0UkHCJ9QSI0wLzaxcpQOnmcd7dLoHoGRAkT+ZeufrFV40mIartXSKS7IaMfV3xy6EJnEQs7dIon9ITHtXohsNQH48zbE0iIBksON4btFSW3apYnNZ/BIGnumFjCIytMpHvgBUVTomzvJN+Qe1LJt0eRoT8BKxWmAoICR2sk43IhMsihpCk2XYkAIOvT3efmmpY6rQPkNxaybEYvbDvQMav5BnkIqPsUIZ4hJpXRX/oXEhUh38o83D7YLC9xqFZQtEWgELAtJPy1FDtIHKAFady/3v9eEsqexfkDhUic/aega8pcy/k4tvawoI8L6+g0SVQzDF/heptZwZpeug+xc9oO+a1E3xrbLjU7yfE0MSvKA6NNitqle+F1JAer8ixXSkGXXgwMxUMqv3JX6R75qPEO0B7JYYhxF+bjz+TgWW3o6WpTmDZx0JVujjMx3GJWAKPWJpzYPBDMcioueh/921qaxy2OUBfwVIvItCIovhPQluu5779zRRanMO0RG+r2rMrVemh1onPvY2HKxLDouoj0NOQNCOC/pdb6O98L0WcQvfINFR1xWL/4sB51xhZYz82or3l6ixgqWJtSM/o61z+scGU0AHZw0ycTq9zSDGvewidZ8mZRn1oS3z2rHM4gYJEgDrVis3s44N4QALe5+eH8qIVHB+/aCqT15nBA6sWy5hBToqxi4qq1USxaYSXFciVNAuaDm86umBVlSsO39wv1XORZcrwdfWpWp3GBU2CcWUQNVGWRIkm6hVckmtjukwG04KgkwxuPuXPs4Uy0HyjbeRWpC2FxX9SiIaUsUwOKVZROLJhbzRcOZLTqu6o8G3iioj8eK0Qa2UH123krik2KGbP3P5W5vN4chxMFJz49UY5fxyjC7R3ImWllikQ2IvkSVXfvqPFt2IfAXRkMLrd5eXXYDV2ZJ7Fu+s0MA1xOt8T8/HYWlbVjgo4/im4/UfV8VVWTIXSwVWoTu4p1kQ2R2tu2S7XKqLKtdTBxapyTuiCaet9BpI0S8dlmrSrSqXv5u4IFla0rdj1bJ2N6EjOe9A2a2rMSdYC1sa7QUaPIApYCzR6cja/lfyN47F+F58VGKJOtNQ6pejPr+c1g9KGmFQWasVuezMEssQqOooh40rIsaWNicpW7Rx9UlSB8Ik0+diokgZLCeeyEsfBxVYAySj7WWSL8XEHYoOU+u3rg8H3N3xv7IqvK1bW/fLH/62A0IkYjDa9iJaIu5V8pZBg6eKrOqUZfOSskVwS7/ioD/ISbbDJbQgo/QhC1xQM+Hfrn5f5ukcVHXTMmihpI1xQpuHu60SS3UIotC8QNhc6tDwQU2AUk788EYSXPZ5Bu2RkEB9jKtSaFsxoKMhUZXSZ9L/s8cMoFWbJArib3F9P2sNsO5+N5XY6Gw0TqtvaT2UeHM4Z8KHZsg7uHwqv7NALtPe7sxYMGsRf2J0CD98pc/+3szLqEIziTkRxe9x7YykTgPAZDVGe8ODLdL9tOOr4OeXI2DcA08Zf4Y7Xonl+cV52x8tg2bUT/6A5H75hdEc3akP/1Xc9hoz6qRfcp49c0qzzUB3agcJDnHa/bsfABnOegCZBECvMS6VFnfnuRFls44sPo93QRcp+VsKI72S6Fii+YOXBQUP33kPhnw4TF1XBn3YHrktc+ZGQYVprx9Wy8KTK95Wvt6gMGu29tmxS7enO4AfIC347Cx+P8/rDru7bJEiWYK7f679TlXei1mg1+NQgxcTAaJvoLF9DYx0dy2HRN1nQzQ9pJ5sjDSP78dYAFp6e6A0FqUJVU52aj/ntcCfuAEld9WGCWiRnp0ZiqvQsbClbN7YI3eKRyLhwfEGHSwVjwBhLYCrs91JtriONN5uqVw1vEWQuH7Is4eYovbefcWwBd9pouFqOXYJyrN/pnH4bm2i6a3G2ptkrltGspRGVHmcZoBCsMxVlLiMqXdg9mewBbd5oL7hyC7wY/Usyu3AC/kxsQWXUTG2hjCyHJN1CP5BVq6QIWkoNqC9k3wtP6jYpCYb5MBFScuxRF0kjLzG1JS0G4NAqpmWglQVCHMGJNlrV69JYUCg8b0fX+CE2uaQf+6Ed76L5/bnVgqOTvpw/345Dp2EXWxjGC7k3H6WPVPrQ+XKbM45OiL6XTsFFXU2+KCVeaWZvgNyss1ZRODA0elAl8P/YqgCVDHmqTMoUv7E6/+G4Gcgn71qw/1KgJA8IthsZz211ijO4Og4YLHrqaPz2btT+tr62uFKObq0vbRg80ibUwfkw/BDlrJ+9dXvCinLNEXJgGaqmZcqGGckt0Wcog7W8EwV5uk50okuLv3bzkEvYL60g0wsgE/qGGvZzxo+S+0Hhao9BHqtPwv7vjw93trjfvX54d6RDhP/r3Y1naQe+nzMMp8OuX6quv1Ib/A+5xZLNerTerM8M0TsN4ZkU2rCbRMGJt7KLZpr69Xr+fwldL70MdRsCOfolC4+ys1209h8LRdhAmYEuv7WpXdro+RzfiCgfFpq3N6NYsnnyX6biXvyjS1U+poqOiK3kqpP8uWx28Rukp1clAWqmwosnUuSRjgq0Km8QxgOh/TRvVLC+MSl2fogmcbEkbMGqrDjzSQgQXU7LMSKKekuhmnEM62nt+ygIbg9w8VSu7tetgsyLCJg1QoyAL94257X4c84CCzFeJEsNYbLbFSV6K3uX5qQnT1SSRCBbOB/joH6nbIY71rSJ/XHUn+SOwqFY6K1asoO44W2TTXca2/fFOuBqwslf0ftW7DXZciF3kXr5ZeJEW5zNMtvAMSzhnWMo5w4rOGVZ2zrC6Azbv41ZJ1fdyogad+S5DUkBFRs0PgCMsm9LX7MX+t5rvsaR+NGJO/XA1uuY1hIZqsExRUMRXrPOaNnTOHgt0/kBNncS8+70/oO5awZANq/peM/KGoMGZaU0EoprXEgilcJEmhkdeUShbmTURUHGOnjZVy0yXV3J2GfssEYHdHWgev12rmdvnc9eSFJtuSBR1QffypF6TOEjQaH9VIO1x8wt98QDY+gT3hJx0wyUGajOi4e1Hot2JRpX8QZk98Rm6YtuaqW2CPI5oIFpI/7ayhCSazrOYY0PGaDBNatqSzY3jPGbD67YuMiXQH8GbA+UtzRnGdewaiY7klZRlN5boQwHirrh1aT+Zqwnhgq2MTYGoSrJIibYtPlnmKNeJQN3t6ykSdfHur6E98firPx0D/Hp2fH1yvbeztjq+vbo4PWw3dan3cINn8FzVGinT9jlYSP2B3ODsVq1XVLdg3ZoapVGwZjusNVV0e5msIpgxu6Hy/kzJsJNnmERcLMDJj+ABJzRNrCkn1l+xQMY+rFZwu6wHVsD5uVWnzkZuAiGc9H1EE/lo4gKfHfzIPzHpjuSniCmkKBAY9TXsW/fZMNp49gYucw2DlQYHjRE8NMOaIvUa1/UnY9rLl6eQkezd+VpmmoZgcK61Rmi46B6SPI6P9pXgG7+C10VpJfXdxX8OAv07kCCM5uQPJ1wS25bV+tNX7dje0XU28g3YPLZaJasX0gK7SUgKYAAs0HWtUiFWUexDVCRqeMhErD68WWvQOO+O54Ps4TZn90+j06/0Y9JFYw5A5nIOsOkH5l+Ey6nymJOanqoseFtI2X4EUm/PljYubzcSkTi1oAEHoDUZbG67ZsJiyatoAqgKeSEj4dD67jSdbc7URXDY5Zq1NZCuzhQV6nVt8x7tJmGP73JBXWT70/p612NIAYHYDV3XKCPi17su/K8udCgQi2eilS264UZ/V0ree08ei9Lu0GpmhIVV1gUwOhBAsPBerwiK9KDAtzYiUNiUV6S4G0EOFN6L16SJ2HiZxc9XqfkOCTLnPHrKU4srrk4YY4JQDkeTnJlUuifh0kbChog4hskzZNZ0hLjlr6Gqj6+1KjEI8Ktwwp0aaW1iQXWXmu8Ahg5pX5ElRKqv5DcoKuwihmX0DksQ9AP3wzBAYPOV9YXFGBEaeC7GRpoHG+xq304cDhgih+nagRgfnLvHndfId/fHQwX+Eb2OXjtnh7vj3TQUWaRrsjc+0PdmUO5S60cK3JBGLozSuGRdTZ/SqW63+1ph9VdoO7bLRJ4B87c/mWGAVSOO1MavYh30rxk6AtVIHTuS9K5oCm4f7HfMESeuYSzwxBAHXfwX/BZMW4K1II7ORPOtxhUaL++LmICmcmKPoxXJQfOnkk+bO1ppBN63VlidYYEUxcjL4gbAYS1pQMla+1etz8SkKA5XP7uSt6ApX1AFEHB/YAKUaHGE6XkPCOlRNSNErgSIVi890USl3pZj+8mOjB6hb0ZDU1wUZsjc/NFcePYRjE6o6HcMBEASz9X73xCgXayHF99sJ3UWqcCtqCs1xMlp9rsKvBfKc3WK3xraC/MTvk3CMq/fXtA1w9fxn9kGB76Kn4iQIWTc4PX7DfigpmLx1+jY15eNHdRA7YxDuWgGymcLf/2AdxfJda8yqAEPHlpvQz/bUDF4RU1qg/eSS75m7+OKcdyPnep/aPjJ85mm23imwQG2cltoQhTBWeCGRe8OPGGUHUfVSWl8/2MfU/hijTdm2roqizyLtJLArAEnx5GuEQPuLk9LqNu6NJ1btdwYMjkH2en09us7ra+rQkyjLVMvDjE0aHyeC+CtdlujzFI2awIske/WDuVk9So7TptmzvsocqoLtl4kcz8tm0GemwBXpnVsoUCrobMt5Ly+uFhBFfdUpulUF8AUJ8l4c52SnpxoF9D0gpgacljScO+lAbqm0bnTccQAHHd0RhUk6pCbBoNlOcjCRIXFEUBrRlxyz41jQEPGlc01j22h4N2CadhqRPSvaM1QwONuVE/FF/rxRVJah2nNEILvgHBFobU4aZanBGPRkuSx5sycgrylKAfnYS+s0KRgnvWP0dYbigxglVRK4nTyLheuM4EfqxqE7CI1cwj/Qin1MXiykADoMY6/P3VbxqEW8V93na8A+GB96sfw6D8QGwzireof5jhGLBiPWjBsfnVBBVi6RyWMhz+ID+u/STZvcNR2MyA+d7ULNWcHj+XorIktcixHbfc1h5Tm0SfoKEJ+pKIdJ4lLslIfr8+rD6UeoGEzJIAcnEEIyZAGMTdtCgelKqAbOp6Y550HPxVijEXmjU0sHZGixi1Lswp65hH07NVJRIW9XcN9VFidlpbOTOCibaZojHxidRgeyFNMElzquYwxjWMR0yV7sR7HqGNtVT9zVlRIlXebehaXU84O1R0MiOvLkEJsVmjvB0Sr+sgknHIc5pxWUFmqJZAqAlqnUqw99y2flmvh8DkXmflKlac6KY3oGt59Hg8cvjh9gKa9mec+XPRI8/4URkghAlxYz8sOGWJXlVUD9CIYVqsfjf7FfdTXr8lPYEyJ7Rcco8PVfmxaD9yxgvsUMYgVdD6MQ+vtHVXQUQeF3sJdvqrPF9kv6Bt9hM9DlwjuPP4iLwjy81H1LB20NCAXQarWIayxrq6un5sIAoEnyGcHTYjpILgIML3y+c1E5AW98FSueWUIoDGQdStseV0dWT+bJehp4AlQJKrSfVREMaYDpheGyGfKJeUY0w2RUV8vQp003QidG6flmNWOy5CSZnWQDCnpsNmhd7zHiyY1j76+OF3ish8/dghNn7eXezjnLOeXcu302JKaVQLECOBHTcypmDKGQRAKcNP0nDEjgCVymDDKpYC2YZv3RTfigv90YwS/3cJEjK23MOVg5S3MSLD1eQhSdNDYBzhTxcecEmH8BpfLVEZ91CtyA1G5XpD0YkbPrb1DMTYhofSmxQjoivuyJMl2iPnkFCuCQkJE4o8iHEqybOUqbvuL+JBQqLKGcnl9xUpkQy9/6ZXVZZmyuZ+FWlqhikZPh56l+yrlS7/RtBpTNbWZFd65TGFQ1LhgywD+SEgBYZiMLTCr4m3mimNrFE+ZvPCX+SNQ5lAyZOVR21OKmpVFzVQ06Kghz4wTBwamdqWDwhabttbBMdIVynZJzNY5GETeGg8uKE5hVq4VPRPFFb2+eDxCZYmFSny9qcG3YLrhc9rYxcdYdzbk/D8CmCGDkfMD68HiznZJz13Sz57caw7M3PCAhzziMU94yjOOnLjlOS/OiMl8PdPfubUfuOPjuTGhoOn8mCp9M3t6F6WhoWNgYmHj4OLhExASiSE+ayY9wW1Ikkx69kx6ijunSpr03J8t02vfYSu90maxbmuN2FSYu5ot88VXPVbpcMJDn62zzf/+880Go846bacMmfpkOS/bGedcDnKv5di/Aq+4apdcnyxx03U35HnrvU4aavkKFSgypFipEmXKVaqgpfPGAtWq1KhTa8qwheo1aPTOBwfcMma32x64Y4+9Jkw6aZ9xM9ptd8RRh0rno2nHdsxq6ho0aop/Xh0e1ld+/zQ+vj4e2ps1/858adNH82q8fVisB7dmfXr7P21q36xtSn/59/enpe0fEFvsg/jXZkbjv9/FEW5Y8enr60n9tyaPd5BoExT6yeoI7WyE97+l3/XH009Pps2yK7rdlbP6a127O8KX1KLueL5ZOjXJHQAA) format('woff2');
}}
@font-face {{
  font-family: 'Lato';
  font-style: normal;
  font-weight: 900;
  font-display: swap;
  src: url(data:font/woff2;base64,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) format('woff2');
}}
@font-face {{
  font-family: 'Share Tech Mono';
  font-style: normal;
  font-weight: 400;
  font-display: swap;
  src: url(data:font/woff2;base64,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) format('woff2');
}}
</style>
<style>
  :root {{
    --bg:        #031B26;
    --surface:   #01161E;
    --surface2:  #063348;
    --border:    #0a4a63;
    --teal:      #004E63;
    --teal-lt:   #006b87;
    --red:       #D32027;
    --red-dk:    #a81820;
    --text:      #cdd9e0;
    --text-dim:  #7a9aaa;
    --muted:     #3d6070;
    --takeover:  rgba(211,32,39,.08);
    --radius:    5px;
  }}

  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}

  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'Lato', sans-serif;
    font-size: 13px;
    line-height: 1.6;
    min-height: 100vh;
  }}

  a {{ color: var(--teal-lt); text-decoration: none; transition: color .15s; }}
  a:hover {{ color: #fff; }}

  /* ── header ── */
  .header {{
    background: linear-gradient(160deg, #020f18 0%, var(--teal) 100%);
    border-bottom: 3px solid var(--red);
    padding: 36px 48px 28px;
    position: relative;
    overflow: hidden;
  }}
  .header::before {{
    content: "";
    position: absolute; inset: 0;
    background:
      repeating-linear-gradient(0deg,transparent,transparent 39px,rgba(0,78,99,.15) 40px),
      repeating-linear-gradient(90deg,transparent,transparent 39px,rgba(0,78,99,.15) 40px);
    pointer-events: none;
  }}
  .header::after {{
    content: "";
    position: absolute;
    right: -60px; top: -60px;
    width: 320px; height: 320px;
    border-radius: 50%;
    background: radial-gradient(circle, rgba(211,32,39,.18) 0%, transparent 70%);
    pointer-events: none;
  }}
  .header-inner {{ position: relative; z-index: 1; }}
  .logo {{
    font-size: 11px;
    letter-spacing: .22em;
    text-transform: uppercase;
    color: rgba(255,255,255,.55);
    margin-bottom: 8px;
    font-family: 'Share Tech Mono', monospace;
  }}
  h1 {{
    font-family: 'Lato', sans-serif;
    font-size: 42px;
    font-weight: 900;
    color: #fff;
    letter-spacing: -1px;
    line-height: 1;
    text-transform: uppercase;
  }}
  h1 .red {{ color: var(--red); }}
  .subtitle {{
    font-size: 12px;
    color: rgba(255,255,255,.45);
    margin-top: 8px;
    font-family: 'Share Tech Mono', monospace;
    letter-spacing: .04em;
  }}
  .subtitle a {{
    color: rgba(255,255,255,.65);
    border-bottom: 1px solid rgba(255,255,255,.2);
    padding-bottom: 1px;
  }}
  .subtitle a:hover {{ color: #fff; border-color: #fff; }}

  /* ── stat cards ── */
  .stats {{
    display: flex;
    gap: 16px;
    padding: 28px 48px;
    flex-wrap: wrap;
  }}
  .stat-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 22px 28px;
    min-width: 160px;
    flex: 1;
    position: relative;
    overflow: hidden;
  }}
  .stat-card::before {{
    content: "";
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 3px;
    background: var(--border);
  }}
  .stat-card.teal::before  {{ background: var(--teal-lt); }}
  .stat-card.danger::before {{ background: var(--red); }}
  .stat-card.neutral::before {{ background: var(--muted); }}
  .stat-label {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: .18em;
    color: var(--text-dim);
    font-weight: 700;
  }}
  .stat-value {{
    font-family: 'Lato', sans-serif;
    font-size: 54px;
    font-weight: 900;
    color: #fff;
    line-height: 1;
    margin-top: 6px;
    letter-spacing: -2px;
  }}
  .stat-card.teal   .stat-value {{ color: var(--teal-lt); }}
  .stat-card.danger .stat-value {{ color: var(--red); }}

  /* ── toolbar ── */
  .toolbar {{
    padding: 0 48px 18px;
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    align-items: center;
    border-bottom: 1px solid var(--border);
    margin-bottom: 4px;
  }}
  .filter-btn {{
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text-dim);
    padding: 6px 16px;
    border-radius: 20px;
    cursor: pointer;
    font-size: 11px;
    font-family: 'Lato', sans-serif;
    font-weight: 700;
    letter-spacing: .06em;
    text-transform: uppercase;
    transition: all .15s;
  }}
  .filter-btn:hover {{
    border-color: var(--teal-lt);
    color: #fff;
  }}
  .filter-btn.active {{
    background: var(--teal);
    border-color: var(--teal-lt);
    color: #fff;
  }}
  .filter-btn.active-danger {{
    background: var(--red-dk);
    border-color: var(--red);
    color: #fff;
  }}
  #search {{
    margin-left: auto;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 7px 14px;
    border-radius: var(--radius);
    font-size: 12px;
    font-family: 'Lato', sans-serif;
    width: 240px;
    outline: none;
    transition: border .15s;
  }}
  #search:focus {{ border-color: var(--teal-lt); }}
  #search::placeholder {{ color: var(--muted); }}

  /* ── table ── */
  .table-wrap {{
    padding: 16px 48px 48px;
    overflow-x: auto;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }}
  thead tr {{
    background: var(--surface2);
    border-bottom: 2px solid var(--teal);
  }}
  th {{
    padding: 11px 12px;
    text-align: left;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: .14em;
    color: var(--teal-lt);
    font-weight: 700;
    white-space: nowrap;
    font-family: 'Lato', sans-serif;
  }}
  td {{
    padding: 10px 12px;
    border-bottom: 1px solid rgba(10,74,99,.5);
    vertical-align: top;
  }}
  tr:hover td {{ background: rgba(0,78,99,.12); }}
  .row-takeover td {{ background: var(--takeover); }}
  .row-takeover:hover td {{ background: rgba(211,32,39,.14); }}

  /* ── cells ── */
  .subdomain {{
    font-family: 'Share Tech Mono', monospace;
    color: #fff;
    font-size: 12px;
    word-break: break-all;
  }}
  .td-mono {{
    font-family: 'Share Tech Mono', monospace;
    color: var(--text-dim);
    font-size: 11px;
    word-break: break-all;
    max-width: 200px;
  }}
  .td-saas {{
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    color: var(--teal-lt);
  }}
  .td-status {{
    font-family: 'Share Tech Mono', monospace;
    font-size: 12px;
    font-weight: 700;
    color: var(--text);
  }}

  /* ── pills ── */
  .pill {{
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: .08em;
    font-family: 'Lato', sans-serif;
  }}
  .pill-yes {{ background: rgba(211,32,39,.2); color: #f07070; border: 1px solid rgba(211,32,39,.45); }}
  .pill-no  {{ background: rgba(0,168,120,.12); color: #00a878; border: 1px solid rgba(0,168,120,.3); }}

  /* ── confidence badges ── */
  .cf-badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 9px;
    font-weight: 700;
    letter-spacing: .12em;
    font-family: 'Lato', sans-serif;
    text-transform: uppercase;
  }}
  .cf-badge-high        {{ background: rgba(211,32,39,.22);  color: #f07070; }}
  .cf-badge-medium      {{ background: rgba(224,123,0,.18);  color: #e07b00; }}
  .cf-badge-low         {{ background: rgba(61,96,112,.35);  color: #7a9aaa; }}
  .cf-badge-speculative {{ background: rgba(100,80,200,.2);  color: #9b8de8; }}

  /* ── score bar ── */
  .score-wrap {{
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 110px;
  }}
  .score-bar {{
    height: 5px;
    border-radius: 3px;
    flex: 1;
    max-width: 70px;
  }}
  .score-num {{
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    color: var(--text-dim);
    min-width: 22px;
  }}

  /* ── analysis list ── */
  .analysis-list {{
    list-style: none;
    padding: 0;
    max-width: 340px;
  }}
  .analysis-list li {{
    font-size: 11px;
    color: var(--text-dim);
    padding: 1px 0 1px 12px;
    position: relative;
    line-height: 1.5;
  }}
  .analysis-list li::before {{
    content: "›";
    position: absolute;
    left: 0;
    color: var(--teal-lt);
  }}

  /* ── inspect button ── */
  .inspect-btn {{
    display: inline-block;
    padding: 4px 12px;
    border-radius: var(--radius);
    font-size: 10px;
    font-family: 'Lato', sans-serif;
    font-weight: 700;
    letter-spacing: .06em;
    text-transform: uppercase;
    color: var(--teal-lt);
    border: 1px solid var(--teal);
    text-decoration: none;
    white-space: nowrap;
    transition: all .15s;
  }}
  .inspect-btn:hover {{
    background: var(--teal);
    color: #fff;
    border-color: var(--teal-lt);
  }}

  tr.hidden {{ display: none; }}

  /* ── footer ── */
  .footer {{
    text-align: center;
    padding: 24px 48px;
    font-size: 11px;
    color: var(--muted);
    font-family: 'Lato', sans-serif;
    letter-spacing: .04em;
    border-top: 1px solid var(--border);
  }}
  .footer a {{
    color: var(--text-dim);
    border-bottom: 1px solid var(--muted);
    padding-bottom: 1px;
  }}
  .footer a:hover {{ color: #fff; border-color: #fff; }}
</style>
</head>
<body>

<div class="header">
  <div class="header-inner">
    <div class="logo">&#9632; Secure Ideas · Professionally Evil</div>
    <h1>Shadow<span class="red">SaaS</span> Surface Scanner</h1>
    <div class="subtitle">
      Subdomain Takeover &amp; Dangling DNS Report &nbsp;·&nbsp;  v{__version__}
      &nbsp;·&nbsp;
      <a href="https://www.linkedin.com/in/jordan-bonagura" target="_blank" rel="noopener noreferrer">Jordan Bonagura</a>
      &nbsp;·&nbsp;
      <a href="https://www.secureideas.com" target="_blank" rel="noopener noreferrer">Secure Ideas - Professionally Evil</a>
    </div>
  </div>
</div>

<div class="stats">
  <div class="stat-card teal">
    <div class="stat-label">Targets Scanned</div>
    <div class="stat-value">{scanned}</div>
  </div>
  <div class="stat-card neutral">
    <div class="stat-label">Subdomains Analysed</div>
    <div class="stat-value">{total}</div>
  </div>
  <div class="stat-card danger">
    <div class="stat-label">Potential Takeovers</div>
    <div class="stat-value">{takeovers}</div>
  </div>
</div>

<div class="toolbar">
  <button class="filter-btn active" onclick="filterRows('all',this)">All</button>
  <button class="filter-btn" onclick="filterRows('takeover',this)">&#9888; Takeovers only</button>
  <button class="filter-btn" onclick="filterRows('high',this)">High confidence</button>
  <button class="filter-btn" onclick="filterRows('active',this)">DNS active</button>
  <input id="search" type="text" placeholder="Search subdomain / target…" oninput="searchRows(this.value)"/>
</div>

<div class="table-wrap">
  <table id="results-table">
    <thead>
      <tr>
        <th>Subdomain</th>
        <th>Takeover</th>
        <th>Risk Score</th>
        <th>Confidence</th>
        <th>DNS Target</th>
        <th>SaaS</th>
        <th>HTTP</th>
        <th>Analysis</th>
        <th>Inspect</th>
      </tr>
    </thead>
    <tbody id="results-body">
{rows_html}
    </tbody>
  </table>
</div>

<div class="footer">
  Generated by ShadowSaaS Surface Scanner  v{__version__} &nbsp;&middot;&nbsp;
  <a href="https://www.linkedin.com/in/jordan-bonagura" target="_blank" rel="noopener noreferrer">Jordan Bonagura</a>
  &nbsp;&middot;&nbsp;
  <a href="https://www.secureideas.com" target="_blank" rel="noopener noreferrer">Secure Ideas - Professionally Evil</a>
</div>

<script>
  const rows = Array.from(document.querySelectorAll('#results-body tr'));
  let currentFilter = 'all';
  let currentSearch = '';

  function applyFilters() {{
    rows.forEach(r => {{
      const takeover = r.classList.contains('row-takeover');
      const conf     = r.querySelector('.cf-badge');
      const confText = conf ? conf.textContent.trim().toLowerCase() : '';
      const dnsCell  = r.querySelector('.td-mono');
      const dnsActive = dnsCell ? dnsCell.textContent.trim() !== '—' : false;
      const text     = r.textContent.toLowerCase();

      let show = true;
      if (currentFilter === 'takeover' && !takeover)           show = false;
      if (currentFilter === 'high'     && confText !== 'high') show = false;
      if (currentFilter === 'active'   && !dnsActive)          show = false;
      if (currentSearch  && !text.includes(currentSearch))     show = false;

      r.classList.toggle('hidden', !show);
    }});
  }}

  function filterRows(type, btn) {{
    currentFilter = type;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active','active-danger'));
    btn.classList.add(type === 'takeover' ? 'active-danger' : 'active');
    applyFilters();
  }}

  function searchRows(val) {{
    currentSearch = val.toLowerCase();
    applyFilters();
  }}
</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def _summarize_findings(findings):
    """
    One short line breaking findings down by potential_impact — same
    helper as run_trustleak.py's, duplicated here since
    shadow_saas_surface.py's TrustLeak integration prints its own
    summary rather than calling into run_trustleak.py's main().
    """
    if not findings:
        return None
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        impact = f.get("assessment", {}).get("potential_impact", "low")
        counts[impact] = counts.get(impact, 0) + 1
    parts = [f"{counts[level]} {level} impact" for level in ("high", "medium", "low") if counts[level]]
    return ", ".join(parts)


def _default_evidence_base(source_name):
    """
    (base_dir, slug) shared by every auto-named evidence path below.
    Placed next to the scan output file itself (args.output's own
    directory), not wherever the current working directory happens to be
    — otherwise the same scan produces evidence in a different physical
    location depending on which folder you were standing in when you ran
    shadow_saas_surface.py vs. run_trustleak.py directly, which is
    confusing when managing an engagement's evidence across both entry
    points. Falls back to the current directory only when there's no
    output file to anchor to (args.output was never given — ShadowSaaS
    printed JSON to stdout instead).
    """
    if source_name:
        base_dir = os.path.dirname(os.path.abspath(source_name))
        slug = os.path.splitext(os.path.basename(source_name))[0]
    else:
        base_dir = os.getcwd()
        slug = "scan"
    return base_dir, slug


def _default_trustleak_html_path(source_name):
    """
    Auto-generated default HTML report path, used whenever
    --trustleak-html wasn't given — so a raw wall of JSON is never the
    only output a person gets out of continuing into TrustLeak.
    """
    base_dir, slug = _default_evidence_base(source_name)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(base_dir, f"trustleak_report_{slug}_{timestamp}.html")


def _default_js_output_dir(source_name):
    """
    Auto-generated default for where the JS active analyzer saves fetched
    files — nobody has to type a directory name just to get the evidence
    saved, and a later run doesn't silently overwrite an earlier one's.
    """
    base_dir, slug = _default_evidence_base(source_name)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(base_dir, f"trustleak_js_{slug}_{timestamp}")


def _default_oidc_output_dir(source_name):
    """Same philosophy as _default_js_output_dir(), for OAuth/OIDC discovery evidence."""
    base_dir, slug = _default_evidence_base(source_name)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(base_dir, f"trustleak_oidc_{slug}_{timestamp}")

def _default_cors_output_dir(source_name):
    """Same philosophy as _default_js_output_dir(), for CORS reflection evidence."""
    base_dir, slug = _default_evidence_base(source_name)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(base_dir, f"trustleak_cors_{slug}_{timestamp}")

def _locate_trustleak():
    """
    Try to import TrustLeak's public entry points (correlate, importer,
    report). TrustLeak is a separate, optional project — ShadowSaaS works
    exactly as before if it isn't installed or importable. Tries a plain
    import first (works if it's pip-installed, or already on PYTHONPATH),
    then a couple of common sibling-folder layouts before giving up,
    since the two projects are typically developed side by side rather
    than packaged.

    Deliberately NOT called at module import time — only from inside
    main(), so a missing TrustLeak install never affects anything else
    ShadowSaaS does.
    """
    result = _try_import_trustleak()
    if result:
        return result

    # Each candidate below is a directory to try adding to sys.path; it
    # only qualifies if it has a "trustleak" subdirectory directly under
    # it. That subdirectory can be the package itself (e.g. a sibling
    # "trustleak/" folder whose .py files sit right inside it) or one
    # level further in (e.g. "trustleak_prep/trustleak/") — both layouts
    # are common depending on how the two projects were cloned/unzipped.
    here = os.path.dirname(os.path.abspath(__file__))
    candidate_parents = (
        here,                                   # ./trustleak/
        os.path.dirname(here),                  # ../trustleak/ (sibling of this script's own folder)
        os.path.join(here, "trustleak_prep"),   # ./trustleak_prep/trustleak/
    )
    for parent in candidate_parents:
        package_dir = os.path.join(parent, "trustleak")
        if os.path.isdir(package_dir):
            sys.path.insert(0, os.path.abspath(parent))
            result = _try_import_trustleak()
            if result:
                return result
            sys.path.pop(0)

    return None

def _try_import_trustleak():
    """
    Attempt 'from trustleak import correlate, importer, report' and
    return the three modules as a tuple, or None on ImportError.

    Isolated in its own function so correlate/importer/report are only
    ever referenced inside the try block that defines them (the return
    happens right there) — nothing after the try/except reads those
    names, so there's nothing to assign a fallback value for and nothing
    left unused either.
    """
    try:
        from trustleak import correlate, importer, report
        return correlate, importer, report
    except ImportError:
        return None

def _maybe_run_trustleak(args, json_output, total_takeovers):
    """
    If TrustLeak is available and the person wants to continue into it
    (forced with --trustleak, or answered yes to the interactive prompt),
    correlate this scan's findings and print/save its results. A no-op
    in every other case — including when stdin isn't a TTY, so this
    never hangs an automated/CI run waiting for input.

    When total_takeovers is 0, there is nothing for TrustLeak to
    correlate against regardless of what else this scan found — skip the
    prompt (and the --trustleak auto-continue) entirely rather than ask
    a question whose answer can't matter.
    """
    if args.no_trustleak:
        return

    if total_takeovers == 0:
        if args.trustleak or (not args.quiet and sys.stdin.isatty()):
            print(
                "\n[*] No potential takeovers found in this scan, so "
                "there's nothing for TrustLeak to correlate trust "
                "relationships against — skipping."
            )
        return

    trustleak_entrypoints = _locate_trustleak()
    if not trustleak_entrypoints:
        if args.trustleak or (not args.quiet and sys.stdin.isatty()):
            print(
                "\n[!] TrustLeak isn't importable from this environment, so "
                "trust-relationship correlation was skipped. TrustLeak is a "
                "separate, optional companion project: "
                "https://github.com/jbonagura/trustleak"
            )
        return

    tl_correlate, tl_importer, tl_report = trustleak_entrypoints

    proceed = args.trustleak
    if not proceed and not args.quiet and sys.stdin.isatty():
        answer = input("\n[?] Continue to TrustLeak trust-relationship analysis? [y/N] ")
        proceed = answer.strip().lower() == "y"

    if not proceed:
        # The quiet/non-interactive case (where this could NEVER have
        # worked) is already caught early by _active_probes_flag_is_moot(),
        # before the scan even starts -- this covers only the genuinely
        # unpredictable case: an interactive person who just said "no" to
        # the prompt. There's no way to have known that in advance.
        if args.allow_active_probes and not args.quiet and sys.stdin.isatty():
            print(
                "\n[*] --allow-active-probes has no effect here because "
                "TrustLeak was declined (pass --trustleak as well to run "
                "both together without prompting)."
            )
        return

        # Active-probe analyzers (JS today) send a new request beyond what
        # ShadowSaaS collected — a separate, explicit decision from "continue
        # to TrustLeak at all". --allow-active-probes forces it without
        # asking; otherwise ask only when there's a person there to answer,
        # same TTY/quiet guard as the prompt above. Non-interactive runs
        # without the flag default to passive-only, never active by
        # assumption.
    allow_active = args.allow_active_probes
    if not allow_active and not args.quiet and sys.stdin.isatty():
        answer = input(
            "[?] Allow active-probe analyzers (e.g. downloading a "
            "referenced .js file)? This sends new requests beyond what "
            "ShadowSaaS collected. [y/N] "
        )
        allow_active = answer.strip().lower() == "y"

    tl_active_kwargs = None
    if allow_active:
        js_output_dir = args.js_output_dir or _default_js_output_dir(args.output)
        print(f"[*] JS evidence will be saved to {js_output_dir}")
        oidc_output_dir = args.oidc_output_dir or _default_oidc_output_dir(args.output)
        print(f"[*] OIDC evidence will be saved to {oidc_output_dir}")
        cors_output_dir = args.cors_output_dir or _default_cors_output_dir(args.output)
        print(f"[*] CORS reflection evidence will be saved to {cors_output_dir}")
        tl_active_kwargs = {
            "js_content": {"output_dir": js_output_dir},
            "oauth_discovery": {"output_dir": oidc_output_dir},
            "cors_reflection": {"output_dir": cors_output_dir},
        }

    tl_input_path = args.output
    tl_temp_path = None
    if not tl_input_path:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as tl_temp_file:
            tl_temp_file.write(json_output)
            tl_temp_path = tl_temp_file.name
        tl_input_path = tl_temp_path

    try:
        tl_result = tl_importer.import_shadowsaas_output(tl_input_path)
        tl_findings = tl_correlate.correlate_all(
            tl_result, allow_active=allow_active, active_analyzer_kwargs=tl_active_kwargs,
        )
        tl_impact_summary = _summarize_findings(tl_findings)
        tl_explanation = tl_correlate.explain_empty(tl_result, tl_findings)

        tl_html_path = None
        if tl_findings:
            tl_html_path = args.trustleak_html or _default_trustleak_html_path(args.output)
        elif args.trustleak_html:
            tl_html_path = args.trustleak_html
        if tl_html_path:
            tl_html = tl_report.render_html_report(tl_result, tl_findings)
            with open(tl_html_path, "w", encoding="utf-8") as fh:
                fh.write(tl_html)

        if args.trustleak_output:
            tl_saved_payload = {"findings": tl_findings, "summary": tl_result.summary()}
            with open(args.trustleak_output, "w", encoding="utf-8") as fh:
                json.dump(tl_saved_payload, fh, indent=2 if args.pretty else None)

        # The raw JSON dump below can be hundreds of lines long — long
        # enough on a real scan to push anything printed before it off
        # the top of a terminal's visible scrollback. It's printed here,
        # BEFORE the human-readable summary, so that summary — the part
        # actually worth reading without scrolling back up — is the last
        # thing on screen once the command finishes.
        print(json.dumps(
            {"findings": tl_findings}, indent=2 if args.pretty else None
        ))

        print(f"\n[+] TrustLeak: {len(tl_findings)} trust-relationship finding(s)")
        if tl_impact_summary:
            print(f"    {tl_impact_summary}")
        if tl_explanation:
            print(f"[*] {tl_explanation}")
        if tl_result.skipped:
            print(
                f"[!] TrustLeak skipped {len(tl_result.skipped)} record(s) "
                f"that failed its schema validation"
            )
        if tl_html_path:
            print(f"[+] TrustLeak HTML report saved to {tl_html_path}")
        if args.trustleak_output:
            print(
                f"[+] TrustLeak findings saved to {args.trustleak_output} (reusable later with run_trustleak.py --render-from)")
        if tl_active_kwargs:
            if "js_content" in tl_active_kwargs:
                print(f"[+] JS evidence saved to {tl_active_kwargs['js_content']['output_dir']}")
            if "oauth_discovery" in tl_active_kwargs:
                print(f"[+] OIDC evidence saved to {tl_active_kwargs['oauth_discovery']['output_dir']}")
            if "cors_reflection" in tl_active_kwargs:
                print(f"[+] CORS reflection evidence saved to {tl_active_kwargs['cors_reflection']['output_dir']}")
        if tl_findings:
            print(
                "[*] Tip: --state FILE keeps finding_ids stable across "
                "repeated scans of the same target."
            )
    except ValueError as exc:
        print(f"[!] TrustLeak could not process the scan output: {exc}")
    finally:
        if tl_temp_path:
            os.unlink(tl_temp_path)

def _normalize_target(_raw):
    """Strip scheme prefix and whitespace from a domain/subdomain string."""
    t = _raw.strip().lower()
    if t.startswith("http://"):
        t = t[len("http://"):]
    elif t.startswith("https://"):
        t = t[len("https://"):]
    return t.rstrip("/")


def _run_domain_scan(_scan_target, speculative, bruteforce, proxies=None, verify=True, warnings=None):
    """
    Run a full scan for a single root domain or direct subdomain.
    Returns (scan_results, scan_takeovers).
    """
    _sr = []
    _tc = 0

    # ================================
    # DIRECT SUBDOMAIN MODE
    # ================================
    if _scan_target.count(".") >= 2:
        ext = tldextract.extract(_scan_target)
        _root = ext.top_domain_under_public_suffix

        if not _root:
            print(f"[!] Could not determine root domain for {_scan_target}")
            _root = ".".join(_scan_target.split(".")[-2:])
            print(f"[+] Fallback root domain: {_root}")

        print(f"[+] Direct subdomain analysis: {_scan_target}")
        _res = analyze_subdomain(_scan_target, "direct_input", _root, proxies=proxies)
        _sr.append(_res)

        if _res["takeover_possible"]:
            _tc = 1

    # ================================
    # ROOT DOMAIN ENUMERATION MODE
    # ================================
    else:
        ext = tldextract.extract(_scan_target)
        _domain = ext.top_domain_under_public_suffix or _scan_target
        print(f"[+] Enumerating subdomains for {_domain}...")

        try:
            subdomains = enumerate_subdomains(
                _domain,
                speculative=speculative,
                bruteforce=bruteforce,
                proxies=proxies,
                verify=verify,
            )
        except ProxyCertificateError:
            print(
                f"[!] Aborting the scan of {_domain} entirely — a proxy "
                f"certificate error means CT log enumeration can't be "
                f"trusted, and falling back to --speculative/--bruteforce "
                f"would only produce a partial result mislabelled as a "
                f"full scan. Fix --proxy-ca (or drop --proxy) and re-run."
            )
            if warnings is not None:
                warnings.append(
                    f"Scan of {_domain} was aborted entirely due to a proxy "
                    f"certificate error. No enumeration method (CT logs, "
                    f"speculative, or brute-force) was run for this target."
                )
            return _sr, _tc

        if not subdomains:
            print("[!] No subdomains found via CT logs.")
            if speculative:
                print("[*] Using speculative wordlist fallback.")
                subdomains = enumerate_by_wordlist(_domain)
            else:
                print("[!] Tip: try --speculative")

        print(f"[+] Found {len(subdomains)} subdomains from CT logs/wordlist\n")

        # ---- First pass: analyse all discovered subdomains ----
        first_pass_results = []
        total = len(subdomains)
        for i, (_sub, _source) in enumerate(subdomains.items(), start=1):
            print(f"[+] [{i}/{total}] Analyzing {_sub}")
            _res = analyze_subdomain(_sub, _source, _domain, proxies=proxies)

            if _res["dns_target"] and _domain in _res["dns_target"].lower():
                _res["takeover_possible"] = False
                _res["confidence"] = "low"
                if "CNAME points to first-party domain" not in _res["analysis"]:
                    _res["analysis"].append("CNAME points to first-party domain")

            first_pass_results.append(_res)
            _sr.append(_res)
            if _res["takeover_possible"]:
                _tc += 1

        # ---- Second pass: asverify candidates from confirmed Azure subdomains only ----
        asverify_candidates = enumerate_asverify_candidates(first_pass_results, _domain)
        if asverify_candidates:
            count = len(asverify_candidates)
            print(f"[+] Derived {count} asverify candidates from Azure subdomains")
            av_total = len(asverify_candidates)
            for i, (_sub, _source) in enumerate(asverify_candidates.items(), start=1):
                print(f"[+] [asverify {i}/{av_total}] Analyzing {_sub}")
                _res = analyze_subdomain(_sub, _source, _domain, proxies=proxies)

                if _res["dns_target"] and _domain in _res["dns_target"].lower():
                    _res["takeover_possible"] = False
                    _res["confidence"] = "low"
                    if "CNAME points to first-party domain" not in _res["analysis"]:
                        _res["analysis"].append("CNAME points to first-party domain")

                _sr.append(_res)
                if _res["takeover_possible"]:
                    _tc += 1
            print(f"[+] {len(_sr)} subdomains total (CT logs/wordlist + asverify-derived)")
    return _sr, _tc

def _active_probes_flag_is_moot(args):
    """
    True when --allow-active-probes can never take effect because there's
    no way to reach TrustLeak at all before the scan even starts: neither
    --trustleak (which would force it) nor the interactive prompt (which
    needs a real TTY and non-quiet mode to ever be asked) can happen.
    Checked once, right after argument parsing, so the person finds out
    BEFORE sitting through a full scan — not after — that this specific
    flag combination was never going to do anything.
    """
    return (
        args.allow_active_probes
        and not args.trustleak
        and not args.no_trustleak
        and (args.quiet or not sys.stdin.isatty())
    )

def main():# pylint: disable=too-many-branches,too-many-statements,too-many-locals
    """Parse CLI arguments, run the scan, and write the requested outputs."""
    import argparse

    # ------------------------------------------------------------------
    # Argument parser
    # ------------------------------------------------------------------
    parser = argparse.ArgumentParser(
        prog="shadow_saas_surface.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"""
┌─────────────────────────────────────────────────────────────────┐
│               ShadowSaaS Surface Scanner  v{__version__}                │
│           Subdomain Takeover & Dangling DNS Detector            │
│                      Jordan Bonagura                            │
│               Secure Ideas - Professionally Evil                │
└─────────────────────────────────────────────────────────────────┘

Enumerates subdomains and detects dangling or abandoned SaaS
integrations by correlating DNS records, HTTP responses, and
provider-specific fingerprints.

Providers covered:
  Azure   — App Service, Traffic Manager, Blob Storage,
            Static Apps, asverify verification records
  AWS     — CloudFront distributions
  GitHub  — GitHub Pages (A-record and CNAME)
  Heroku, Vercel, Netlify, Shopify, Firebase

Orphaned NS delegation takeover (not a dangling CNAME/A -- the parent
zone's own NS delegation points at a provider account/zone that no
longer exists; reclaiming it grants full DNS control, MX/SPF/DKIM/DMARC
included):
  Azure DNS, AWS Route 53, Google Cloud DNS

Detection modes:
  CT logs      — Certificate Transparency log enumeration
                 (crt.sh → certspotter → hackertarget cascade)
  Direct       — Single subdomain analysis
  File         — Read targets from a file (one per line)
  Speculative  — Wordlist-based guessing for common subdomains
  Brute-force  — DNS brute-force against a built-in wordlist

Output options:
  -o / --output    — Save results as JSON file
  --pretty         — Pretty-print JSON output
  --html FILE      — Generate a self-contained HTML report
  --quiet          — Suppress JSON stdout (use with --html or -o)
  --takeovers-only — Only include takeover findings in output

Intended for authorized security testing only.
        """,
        epilog="""
Examples:
  # Enumerate a root domain via CT logs
  python shadow_saas_surface.py example.com

  # Analyse a single subdomain directly
  python shadow_saas_surface.py staging.example.com

  # Read multiple targets from a file (one domain/subdomain per line)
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

File format (targets.txt):
  example.com
  staging.example.com
  # Lines starting with # are treated as comments and skipped
  another.com
        """    )

    # Mutually exclusive: either a positional domain OR --file
    input_group = parser.add_mutually_exclusive_group(required=False)
    input_group.add_argument(
        "domain",
        nargs="?",
        help="Target domain or subdomain (e.g. example.com or sub.example.com)"
    )
    input_group.add_argument(
        "--file", "-f",
        metavar="FILE",
        help="Path to a file containing one domain or subdomain per line. "
             "Blank lines and lines starting with # are skipped."
    )

    parser.add_argument(
        "--speculative",
        action="store_true",
        help="Include speculative subdomains from a built-in wordlist "
             "(login, auth, api, app, portal, dev, staging, etc.). "
             "Useful when CT logs return no results."
    )
    parser.add_argument(
        "--bruteforce",
        action="store_true",
        help="Enable DNS brute-force enumeration against a built-in wordlist. "
             "Slower but finds subdomains not present in CT logs."
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Write JSON results to FILE instead of stdout."
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output (indent=2). Has no effect without -o or stdout."
    )
    parser.add_argument(
        "--html",
        metavar="FILE",
        help="Write a self-contained HTML report to FILE (e.g. report.html)."
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help=(
            "Suppress JSON stdout output. "
            "Useful when using --html or --output to avoid printing to terminal."
        )
    )
    parser.add_argument(
        "--takeovers-only",
        action="store_true",
        help="Only include results where takeover_possible is true in the output."
    )

    parser.add_argument(
        "--proxy",
        metavar="URL",
        help=(
            "Route HTTP probes and CT log lookups through a proxy. "
            "Accepts http://, https://, socks5:// or socks5h:// "
            "(e.g. http://127.0.0.1:8080 or socks5h://127.0.0.1:9050). "
            "DNS CNAME/A resolution is not routed through this proxy."
        ),
    )
    parser.add_argument(
        "--proxy-ca",
        metavar="PATH",
        help=(
            "Path to a CA bundle (PEM) to trust for CT log HTTPS lookups "
            "when inspecting traffic through an intercepting proxy like Burp. "
            "Only affects crt.sh/certspotter/hackertarget requests — "
            "http_probe() already uses verify=False for the subdomains "
            "themselves, since dangling/expired certs there are expected."
        ),
    )
    parser.add_argument(
        "--trustleak",
        action="store_true",
        help=(
            "After scanning, automatically continue into TrustLeak (if "
            "importable) to correlate active applications against any "
            "takeover candidates found, without the interactive prompt. "
            "Ignored if --no-trustleak is also given."
        ),
    )
    parser.add_argument(
        "--no-trustleak",
        action="store_true",
        help="Skip the TrustLeak prompt/continuation entirely, even if TrustLeak is available.",
    )
    parser.add_argument(
        "--trustleak-html",
        metavar="FILE",
        help="If continuing into TrustLeak, also write its HTML report to FILE.",
    )
    parser.add_argument(
        "--trustleak-output",
        metavar="FILE",
        help=(
            "If continuing into TrustLeak, also save its findings (+ enough "
            "summary info to --render-from later with run_trustleak.py) to "
            "FILE as JSON."
        ),
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help=(
            "Shorthand for --trustleak --allow-active-probes, plus an "
            "auto-generated filename (domain + timestamp) for any of -o, "
            "--html, --trustleak-html, --trustleak-output you didn't "
            "specify yourself -- the one-flag way to get a full scan, "
            "TrustLeak correlation, both HTML reports, and a reusable "
            "findings file, without typing out every path by hand. Still "
            "respects each active analyzer's own per-analyzer confirmation "
            "prompt past its request-volume threshold (JS, OIDC, CORS) -- "
            "only skips the two higher-level decisions (continue into "
            "TrustLeak at all, allow active probes at all), not those "
            "volume safeguards."
        ),
    )
    parser.add_argument(
        "--allow-active-probes",
        action="store_true",
        help=(
            "Allow TrustLeak's active-probe analyzers to send new requests "
            "(e.g. downloading a referenced .js file) beyond what this scan "
            "collected. Forces the decision without the extra interactive "
            "prompt that would otherwise appear after continuing into "
            "TrustLeak."
        ),
    )
    parser.add_argument(
        "--js-output-dir",
        metavar="DIR",
        help=(
            "If active probes are allowed, save every .js file TrustLeak's "
            "JS analyzer fetches into DIR (plus a manifest.json). Has no "
            "effect without active probes being allowed."
        ),
    )
    parser.add_argument(
        "--oidc-output-dir",
        metavar="DIR",
        help=(
            "If active probes are allowed, save every valid OIDC discovery "
            "document TrustLeak's OAuth analyzer finds into DIR (plus a "
            "manifest.json). Has no effect without active probes being "
            "allowed."
        ),
    )

    parser.add_argument(
        "--cors-output-dir",
        metavar="DIR",
        help=(
            "If active probes are allowed, save evidence for every "
            "CONFIRMED CORS origin reflection TrustLeak's CORS analyzer "
            "finds into DIR (plus a manifest.json). Has no effect without "
            "active probes being allowed."
        ),
    )

    args = parser.parse_args()

    if args.all:
        args.trustleak = True
        args.allow_active_probes = True
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        domain_slug = re.sub(r"[^a-zA-Z0-9]+", "_", args.domain).strip("_") if args.domain else "scan"
        base = f"{domain_slug}_{timestamp}"
        if not args.output:
            args.output = f"shadowsaas_{base}.json"
        if not args.html:
            args.html = f"shadowsaas_{base}.html"
        if not args.trustleak_html:
            args.trustleak_html = f"trustleak_report_{base}.html"
        if not args.trustleak_output:
            args.trustleak_output = f"trustleak_findings_{base}.json"
        print(
            "[*] --all: forcing --trustleak and --allow-active-probes; "
            "auto-naming any output file you didn't specify yourself.\n"
        )

    if _active_probes_flag_is_moot(args):
        print(
            "[*] --allow-active-probes has no effect without --trustleak "
            "when running quietly or non-interactively (there's no prompt "
            "to answer in that combination). Pass --trustleak as well if "
            "you want both together. The scan itself will still run "
            "normally.\n"
        )

    if not args.domain and not args.file:
        parser.print_help()
        sys.exit(0)

    try:
        proxies = build_proxies(args.proxy)
        verify = resolve_ca_bundle(args.proxy_ca)
    except (ValueError, ImportError) as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    # ------------------------------------------------------------------
    # Build target list
    # ------------------------------------------------------------------
    raw_targets = []

    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    raw_targets.append(line)
        except OSError as e:
            print(f"[!] Cannot read file: {e}")
            sys.exit(1)

        if not raw_targets:
            print(f"[!] No valid targets found in {args.file}")
            sys.exit(1)

        print(f"[+] Loaded {len(raw_targets)} target(s) from {args.file}")
    else:
        raw_targets = [args.domain]

    # ------------------------------------------------------------------
    # Validate and normalise targets
    # ------------------------------------------------------------------
    targets = []
    for raw in raw_targets:
        norm = _normalize_target(raw)
        if "." not in norm:
            print(f"[!] Skipping '{norm}' — does not look like a valid domain (missing TLD)")
            continue
        targets.append(norm)

    if not targets:
        print("[!] No valid targets to scan.")
        sys.exit(1)

    # ------------------------------------------------------------------
    # Scan
    # ------------------------------------------------------------------
    all_results = []
    total_takeovers = 0
    scan_warnings = []

    for idx, _scan_target in enumerate(targets, start=1):
        if len(targets) > 1:
            print(f"\n{'='*60}")
            print(f"[{idx}/{len(targets)}] Target: {_scan_target}")
            print(f"{'='*60}")

        scan_results, scan_takeovers = _run_domain_scan(
            _scan_target,
            speculative=args.speculative,
            bruteforce=args.bruteforce,
            proxies=proxies,
            verify=verify,
            warnings=scan_warnings,
        )
        all_results.extend(scan_results)
        total_takeovers += scan_takeovers

    # ------------------------------------------------------------------
    # Apply output filter
    # ------------------------------------------------------------------
    if args.takeovers_only:
        all_results = [r for r in all_results if r.get("takeover_possible")]

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------
    summary: dict = {
        "total_subdomains": len(all_results),
        "potential_takeovers": total_takeovers,
        "targets_scanned": len(targets),
    }
    if scan_warnings:
        summary["warnings"] = scan_warnings
        print("\n" + "=" * 60)
        print("[!] WARNING: this scan did not complete cleanly.")
        for w in scan_warnings:
            print(f"    - {w}")
        print("    The counts above are NOT a confirmed result — fix the")
        print("    issue above and re-run before trusting a '0 found' outcome.")
        print("=" * 60)

    output_data = {
        "summary": summary,
        "results": all_results,
    }
    json_output = json.dumps(
        output_data,
        indent=2 if args.pretty else None
    )

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(json_output)

        print("\n========== Scan Summary ==========")
        print(f"Targets scanned          : {len(targets)}")
        print(f"Total subdomains analyzed: {len(all_results)}")
        print(f"Potential takeovers found: {total_takeovers}")
        print("=================================\n")
        print(f"[+] Results saved to {args.output}")
    elif not args.quiet:
        print(json_output)

    if args.html:
        html = _render_html_report(output_data)
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html)
        print(f"[+] HTML report saved to {args.html}")

    _maybe_run_trustleak(args, json_output, total_takeovers)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user (Ctrl+C) — stopping.")
        sys.exit(130)