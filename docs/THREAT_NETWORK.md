# Wardr Threat Network & Rapid-Defense Feeds

Supply `WARDR_ADMIN_TOKEN` through a secret manager for operator access.
Use `--admin-token-env` to name a different variable. Wardr no longer
accepts a token on the command line or prints generated tokens.

### Operator access under automated traffic

Wardr 0.5.5 shares a failure budget across cluster reads and updates, the
telemetry summary and feed publication. After ten invalid requests from
one TCP peer in a rolling minute, further operator requests from that peer
receive HTTP 429 until a failure ages out. Even valid requests must wait.
Public health and feed downloads remain separate. Recent failures are
held in memory for up to 4,096 peers. Restarting clears the counters.

Only expose operator routes to trusted networks. A reverse proxy shares
its address across users, so enforce per-user limits and strong authentication
at that proxy. Wardr ignores forwarded IP headers. A distributed source or
a stolen valid token can avoid a per-peer failure limit. Rotate exposed tokens,
review audit logs and restrict who can reach these routes.

Wardr's **Collective Immune System** (`wardr/reporting.py`, `wardr/threat_network.py`, and `wardr/feeds.py`) lets individuals and organizations turn local zero-day sightings into verified, community-wide defenses—without forced telemetry, without leaking sensitive host data, and without remote code execution.

## Zero-day immune loop

```mermaid
flowchart LR
    subgraph Node["Any Wardr Node (Personal or Server)"]
        Detect["Zero-Day Drift / FIM / Alert\n(monitor.py + fim.py + hunting.py)"]
        Redact["Local PII & Secret Redactor\n(reporting.py)"]
        Preview["User Reviews Exact JSON\n+ 32-Char Fingerprint"]
        Verify["Offline Ed25519 Verify\n(feeds.py · Zero-RCE Validator)"]
        Hunt["Declarative Hunting +\nAllowlisted 1-Click Fixes"]
        Detect --> Redact --> Preview
        Verify --> Hunt
    end

    subgraph Central["Wardr Threat Network (wardr threat-network)"]
        Intake["Rate-Limited Intake API\nPOST /v1/reports"]
        Cluster["Fingerprint Clustering &\nZero-Day Auto-Escalation"]
        CVD["Analyst Triage & Coordinated\nVulnerability Disclosure (CVD)"]
        Sign["Ed25519 Feed Signer\nPOST /v1/feeds/publish"]
        Intake --> Cluster --> CVD --> Sign
    end

    Preview -- "Opt-In HTTPS Submit\n(or Offline JSON Export)" --> Intake
    Sign -- "Signed defense-v1.json + .sig\n(Zero Local Data Sent on Pull)" --> Verify
```

## Client-side redaction guarantees (`Report to Wardr`)

Before any report is exported or submitted via `wardr report-issue` or the dashboard's **Report to Wardr** modal, `wardr/reporting.py` strips local identifiers automatically and displays both the exact redacted JSON and redaction count to the user:

| Category stripped | Replaced with |
| :--- | :--- |
| Hostname (full and short domain) | `<HOST>` |
| Local account usernames (`USER`, `USERNAME`, `LOGNAME`, POSIX `pwd`) | `<USER>` |
| Home directory paths (`/Users/...`, `/home/...`, `C:\Users\...`) | `<HOME>` |
| IPv4 and IPv6 addresses | `<IP>` |
| Email addresses | `<EMAIL>` |
| Private key PEM blocks, Bearer tokens, JWTs, OpenAI/Anthropic/GitHub/Google/AWS/Slack/HF API keys | `<REDACTED_SECRET>` |

Each report receives a deterministic 32-character SHA-256 **structural fingerprint** so the Threat Network can cluster identical anomalies across independent hosts without ever storing raw IPs or secrets. In `--offline` mode, HTTPS submission is strictly blocked while local JSON export (`--out redacted.json`) remains available for air-gapped teams.

## Ed25519-signed Rapid-Defense Feeds (Zero-RCE schema)

Rapid-Defense Feeds (`wardr/feeds.py`) deliver rapid detection rules and OSV-compatible emerging advisories without requiring a full application upgrade:

- **Cryptographic verification**: Every feed bundle (`defense-v1.json`) requires a 64-byte detached Ed25519 signature (`defense-v1.json.sig`) verified offline using PyCA `cryptography` against Wardr's pinned public key (`wardr/keys/release.pem`) or an explicit trusted key.
- **Declarative rules only (Zero ReDoS, Zero RCE)**: Rules use strictly bounded case-insensitive substring predicates (`event` or `burst` over bounded time windows)—never arbitrary code, shell commands, or unbounded regular expressions.
- **Allowlisted mitigations only**: Optional `mitigation_id` fields are validated against `feeds.ALLOWED_MITIGATIONS` (only locally compiled, audited Wardr repair IDs). Even a validly signed feed with an unlisted `mitigation_id` is rejected.

### Independent verification keys

Starting in 0.5.4 the client uses `/feeds/defense-v2.json` and its detached
signature. The document schema remains version 1. The application pins
`wardr/keys/defense.pem` independently from `wardr/keys/release.pem`.
A defense signature cannot authorize an application upgrade. The client
does not fall back to a different signing key after a verification failure.
Previously installed rules remain active until a valid replacement passes
freshness checks. Explicitly imported custom keys still pause automatic updates.

### Automatic delivery

`wardr/defense_updates.py` runs a background thread for each online dashboard,
watch process or continuous fleet agent. The saved verification time determines
the next hourly check. Failed checks retry after 5, 10, 20, 40 and then 60 minutes.
Manual checks share the same worker state. An OS file lock serializes writers
across processes. A verified replacement invalidates cached alert results on
the next evaluation. Package matches refresh on the next software assessment.

Offline mode blocks all feed downloads. Set `WARDR_AUTO_DEFENSES=0` for manual
downloads only. New imports with a custom key also pause the timer.

### Intelligence in the signed community feed

The publisher compares CISA KEV with its official mirror and monitors Google
Project Zero’s public tracker. It checks GitHub-reviewed advisories for matching
CVE IDs. Only version intervals that the shipped assessment engine can test at
both boundaries become automatic package records. Event rules remain curated.

The optional signed `intelligence` object contains a complete compact `kev`
snapshot and distinct `project_zero` identifiers. Only a community-key feed
can contribute the CISA index. Wardr reads it after a feed swap and prefers a
newer valid local index. It rejects index removal, rollback and same-date
conflicts. Project Zero membership alone never produces a CISA label or a
machine-specific finding. Clients through 0.5.2 ignore the additional field.

### Example Rapid-Defense Feed bundle

```json
{
  "schema_version": 1,
  "channel": "community",
  "version": "2026.11.21-1",
  "published_at": "2026-11-21T08:00:00+00:00",
  "rules": [
    {
      "id": "rapid-unexpected-listener",
      "title": "Emerging zero-day listener indicator",
      "severity": "critical",
      "confidence": "high",
      "summary": "Community-verified indicator for an actively exploited backdoor port.",
      "actions": ["Isolate the listening port and inspect the owning binary immediately."],
      "mitigation_id": "ssh-directory-permissions",
      "match": {
        "kind": "event",
        "source": "TCP listeners",
        "detail_contains": [":31337"]
      }
    }
  ],
  "advisories": [
    {
      "id": "WARDR-2026-0001",
      "modified": "2026-11-21T08:00:00Z",
      "summary": "Rapid emerging advisory prior to upstream CVE publication",
      "affected": [
        {
          "package": { "ecosystem": "PyPI", "name": "example-pkg" },
          "versions": ["1.2.3"]
        }
      ]
    }
  ]
}
```

## Operator CLI & self-hosted server

### Client commands

```console
# Preview a strictly redacted zero-day report
wardr report-issue --finding ssh-directory-permissions --zero-day

# Export a redacted report locally (air-gap friendly)
wardr report-issue --custom "Novel process anomaly" --zero-day --out redacted.json

# Sign, import, or inspect a Rapid-Defense Feed
wardr feed --sign defense-v1.json --signing-key feed-ed25519.pem --signature defense-v1.json.sig
wardr feed --import-bundle defense-v1.json --signature defense-v1.json.sig --public-key feed-public.pem
wardr feed
```

### Self-hosted Threat Network server

```console
wardr --state-dir /var/lib/wardr-tn threat-network \
  --host 127.0.0.1 --port 8787 \
  --signing-key /etc/wardr/feed-ed25519.pem
```

| Route | Auth | Purpose |
| :--- | :--- | :--- |
| `POST /v1/reports` | Public (rate-limited) | Ingest validated redacted report, cluster by fingerprint, auto-escalate spikes |
| `POST /api/v1/telemetry/ingest` | Public (rate-limited) | Ingest strictly opt-in, locally redacted system & scan diagnostics (`48 KB` cap, `opt_in` enforced) |
| `GET /api/v1/telemetry/summary` | Operator Bearer | Aggregated telemetry analytics (`by_os`, `by_arch`, `by_wardr_version`, `top_failing_checks`, `top_pentest_exposures`, `top_exposed_risky_ports`, `top_supply_chain_matches`) |
| `GET /v1/health` | Public | Service health, cluster counts, telemetry snapshot count, and active feed version |
| `GET /feeds/defense-v1.json` | Public | Serve active signed Rapid-Defense Feed bundle |
| `GET /feeds/defense-v1.json.sig` | Public | Serve detached 64-byte Ed25519 signature |
| `GET /v1/clusters` | Operator Bearer | List clustered vulnerability/zero-day candidates sorted by escalation |
| `POST /v1/clusters/{fp}/status` | Operator Bearer | Update CVD triage status (`escalated`, `vendor_notified`, `cve_assigned`, `mitigated`, `closed`) |
| `POST /v1/feeds/publish` | Operator Bearer | Validate declarative schema, sign with Ed25519, and atomically publish active feed |
