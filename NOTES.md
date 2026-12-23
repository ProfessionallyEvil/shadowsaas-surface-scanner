# ShadowSaaS Surface Scanner — design notes for future work

## Detection candidates (not started, not scoped yet)

Recorded here so they aren't lost, but none has a design doc yet and
none is scheduled.

### Azure DNS orphaned NS delegation takeover — Implemented in v1.3.0

> **Status update (v1.3.0):** implemented, and extended to also cover AWS
> Route 53 and Google Cloud DNS — the same class of bug (delegation via
> NS to a provider cluster that no longer has an active zone) isn't
> Azure-specific, as suspected below. See `check_ns_delegation_orphaned()`,
> `resolve_ns()`, and `NS_DELEGATION_PROVIDER_PATTERNS`/
> `NS_DELEGATION_PROVIDER_LABELS` in `shadow_saas_surface.py`.
>
> Two things turned out to matter in practice that weren't obvious from
> the design above:
>
> 1. **Discovery gap.** An orphaned delegation never gets a TLS
>    certificate issued (there's no zone left to issue one from), so it
>    leaves no CT log trail — and a subdomain name specific to one
>    organization's internal naming isn't in the built-in wordlist
>    either. CT-log and wordlist-based discovery will never surface
>    these subdomains on their own; they have to be fed in directly via
>    `--file`/`-f` from a DNS zone export or similar known-asset list.
>    Not a bug to fix — a structural limit of CT-log-based discovery
>    worth remembering when a scan against a known-good target list
>    comes back with nothing.
> 2. **The recursive-resolver trap.** `resolve_ns()` can't rely solely on
>    a normal recursive NS query — the thing you'd reach for first. For a
>    genuinely orphaned delegation, the recursive resolver tries to
>    follow the referral down to the dead cluster, gets REFUSED partway
>    through, and gives up with SERVFAIL/timeout rather than ever
>    returning the subdomain's own NS hostnames. That means the fast path
>    looks exactly like "no delegation at all" in precisely the case this
>    feature exists to catch. Fix: when the recursive attempt fails,
>    query the *parent* zone's own authoritative servers directly
>    (non-recursively) for the subdomain's NS records and read the
>    referral out of the `AUTHORITY` section of that response — the
>    parent zone itself isn't broken, so this always works. The
>    recursive attempt is capped at a 2s lifetime (vs. the ~5s default)
>    since the fallback already covers its failure case, avoiding the
>    full timeout per broken subdomain in a scan.
>
> Original design note below, kept for context — the SOA-REFUSED-across-
> all-four-nameservers confirmation logic and the "probabilistic reclaim
> via cluster reassignment" caveat are both still accurate and unchanged.

A fundamentally different takeover mechanism from everything this tool
currently detects. Every existing provider block in `risk_score()` works
off a **CNAME or A record** pointing at a claimable SaaS resource
(Azure App Service, CloudFront, Heroku, etc.) — `resolve_dns()` only
ever queries `CNAME` then `A`, never `NS`.

This candidate is a different kind of dangling reference entirely: the
*parent* zone (e.g. `example.com`) delegates a subdomain
(`payment.example.com`) via **NS records** to a specific Azure DNS
cluster (`ns{1-4}-NN.azure-dns.{com,net,org,info}`, where `NN` is a
cluster number). If the child zone is later deleted in Azure without
removing that delegation from the parent, the NS records keep pointing
at a cluster that no longer has any zone configured for that name —
confirmed by querying SOA directly against each of the cluster's four
name servers and getting REFUSED from all four (not a single-server
blip; the absence is consistent across the whole cluster). Anyone with
an Azure account can then create a new public zone with the same name,
and — if Azure happens to assign it to the same cluster — take over
authoritative DNS for that subdomain, including issuing a legitimate
public TLS certificate for it.

`resolve_dns()` never sees this condition today: a CNAME/A query against
an orphaned-delegation subdomain gets forwarded to the delegated (but
now zone-less) cluster, which refuses it: the query raises
`dns.exception.DNSException` exactly like a subdomain that simply
doesn't exist. There is currently no way to tell "nothing here" apart
from "a dangling delegation is here" from this tool's output alone —
both produce `dns_active: false` and an empty `analysis`.

**What real detection would need, roughly:**
- Resolve `NS` for each candidate subdomain (not just CNAME/A).
- Recognize the Azure DNS cluster naming pattern and extract the
  cluster number.
- Resolve each of that cluster's four `ns{1-4}-NN.azure-dns.*` hostnames
  to an IP, then send a direct SOA query for the subdomain to each IP
  (not through the normal resolver chain) and check for REFUSED on all
  four before concluding the zone is genuinely gone.
- A real claim then depends on Azure assigning the same cluster to a
  newly created zone of the same name — probabilistic, not immediate,
  since only a limited number of clusters exist; recreating the zone a
  few times until the cluster matches is viable in practice per public
  security research on this technique, but isn't a one-shot confirmation
  the way a CNAME-dangling claim is.

Harder than every existing provider block because it needs a different
DNS record type, direct per-server SOA queries (bypassing the normal
resolver), and is provider-specific rather than a generic pattern — a
dedicated analyzer, not a tweak to an existing provider block.

Confirmed real-world: Azure DNS, on this engagement. AWS Route 53 and
Google Cloud DNS are implemented on the same logic (same class of bug —
delegation by cluster/pool with no generic way to detect it beyond
per-provider patterns) but not yet confirmed against a real orphaned
delegation on an engagement; treat those two as implemented-but-
unconfirmed until one turns up.