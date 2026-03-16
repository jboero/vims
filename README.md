# VIMS — VM Identity Metadata Service

> **Disclaimer:** This project was vibe-coded by Claude (Anthropic) and John Boero
> as an early-stage proof of concept. It is **not recommended for production use**.
> No security audit has been performed. Use at your own risk.
>
> Source: [github.com/jboero](https://github.com/jboero)

VIMS is a lightweight Go service that provides cloud-style identity metadata
to virtual machines running on hypervisor infrastructure. It solves the
"secure introduction" problem — how a freshly booted VM can prove who it is
and obtain credentials without pre-baked secrets in the image.

**Analogy:** VIMS is to your hypervisor what the `169.254.169.254` metadata
service is to AWS, GCP, or Azure.

---

## How It Works

```
VM (curl 169.254.169.254/v1/identity)
  │
  ▼
VIMS Service
  ├─ Extract source IP from TCP connection (not headers)
  ├─ Resolve IP → VM via hypervisor management API (govmomi)
  ├─ Optionally challenge VM to prove identity:
  │    Level 0: IP correlation only
  │    Level 1: BIOS UUID HMAC challenge-response
  │    Level 2: vTPM remote attestation (quote + PCR verification)
  ├─ Evaluate YAML policy rules (first match wins)
  ├─ Issue JWT identity token + credentials per policy
  └─ Return JSON response
```

A VM with **no pre-baked credentials** can discover its own identity by
making a single HTTP request to a well-known address. Identity is derived
from hypervisor-authoritative data (folder path, tags, resource pool, cluster),
not from anything in the VM image.

---

## Quick Start (Dev Mode)

Dev mode runs with a stub VM inventory — no real hypervisor connection needed.

```bash
go mod tidy
make dev

# In another terminal:
curl -s localhost:8169/v1/identity | jq .
curl -s localhost:8169/v1/identity/metadata | jq .
curl -s localhost:8169/.well-known/jwks.json | jq .
curl -s localhost:8169/metrics | jq .
curl -s localhost:8169/admin/v1/policies | jq .
```

Dev mode registers three stub VMs:

| VM | IP | Folder | Tags | Policy Match |
|----|------|--------|------|-------------|
| `web-01` | `127.0.0.1` | `/Production/Web/frontend` | `env:production, role:web` | `prod-web` |
| `db-01` | `10.0.2.20` | `/Production/Database/postgres` | `env:production, role:database` | `prod-db` |
| `dev-app-01` | `10.0.10.50` | `/Development/Apps/sandbox` | `env:development` | `dev-all` |

Since you're connecting from `127.0.0.1`, you'll be identified as `web-01`.

---

## Production Mode

Point VIMS at your real hypervisor management server:

```bash
# Create password file
echo -n 'your-password' > /etc/vims/vcenter-password
chmod 600 /etc/vims/vcenter-password

# Create HMAC key for BIOS UUID attestation
openssl rand -hex 32 > /etc/vims/hmac-key

# Optional: generate JWT signing key
openssl ecparam -genkey -name prime256v1 -noout -out /etc/vims/jwt-key.pem

# Create policy file
cp configs/policies.yaml /etc/vims/policies.yaml
# Edit to match your folder structure and tags

# Run
./vims-server --config /etc/vims/vims.yaml
```

The govmomi client connects to the hypervisor management API, batch-fetches
all VM properties using the property collector (one SOAP call per datacenter),
and builds the IP→VM cache. Background sync refreshes every 5 minutes.

---

## API Reference

### Identity Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/v1/identity` | Full identity: metadata + JWT token + credentials |
| `GET` | `/v1/identity/metadata` | VM metadata only (no secrets) |
| `GET` | `/v1/identity/token` | JWT identity token only |
| `GET` | `/v1/identity/credentials` | Credentials only (requires prior attestation) |

### Attestation Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/attest/bios-uuid` | BIOS UUID challenge-response (Level 1) |
| `POST` | `/v1/attest/vtpm` | vTPM quote verification (Level 2) |

**BIOS UUID flow:**
1. `POST /v1/attest/bios-uuid` with `{}` → receive `{"nonce": "..."}`
2. VM computes `HMAC-SHA256(nonce, /sys/class/dmi/id/product_uuid)`
3. `POST /v1/attest/bios-uuid` with `{"nonce": "...", "response": "..."}` → Level 1 granted

**vTPM flow:**
1. `POST /v1/attest/vtpm` with `{}` → receive nonce
2. VM generates `TPM2_Quote` with nonce, returns quote + signature + AK cert + PCRs
3. VIMS verifies AK cert chain, quote signature, nonce, and PCR golden values → Level 2 granted

### Operational Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe (hypervisor connected) |
| `GET` | `/metrics` | Request/attestation/credential counters (JSON) |
| `GET` | `/.well-known/jwks.json` | JWKS for JWT token verification |

### Admin Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/admin/v1/policies` | View active policy rules |
| `POST` | `/admin/v1/policies/reload` | Hot-reload policies from disk |
| `GET` | `/admin/v1/cache/stats` | Cache hit/miss statistics |
| `POST` | `/admin/v1/cache/flush` | Flush VM inventory cache |
| `GET` | `/admin/v1/audit/recent` | Last 50 audit events |

---

## Policy Configuration

Policies are YAML rules evaluated in order. First match wins. Implicit deny at the end.

```yaml
rules:
  - name: "prod-web"
    description: "Production web servers"
    match:
      folder: "/Production/Web/*"       # Glob matching
      tags:
        env: "production"               # All tags must match (AND)
        role: "web"
    attestation:
      level: 1                          # Require BIOS UUID
    identity:
      token_ttl: "1h"
    credentials:
      vault:
        type: "token"
        policies: ["web-secrets-read"]
        ttl: "1h"
      pki:
        role: "web-server"
        common_name_template: "{{.Name}}.web.prod.internal"
        san_template: ["{{.Name}}.web.prod.internal", "{{.IP}}"]
        ttl: "24h"
    metadata:
      expose: ["name", "folder", "tags", "cluster"]

  - name: "default-deny"
    match:
      any: true
    deny: true
```

**Match criteria:** `name` (glob), `folder` (glob), `resource_pool`, `cluster`,
`datacenter`, `tags` (key:value map), `custom_attributes`, `guest_os`, `power_state`.

Policies hot-reload automatically via fsnotify when the file changes on disk.

---

## Vault / OpenBao Integration

VIMS can issue credentials from a Vault or OpenBao instance as part of the
identity response. Configure in `vims.yaml`:

```yaml
credentials:
  vault:
    address: "http://127.0.0.1:8200"
    token: "hvs.dev-token"
    auth:
      method: "token"
  pki:
    vault_pki_mount: "pki-intermediate"
```

Credential types per policy rule: `token` (child token with scoped policies),
`approle` (generate secret_id for a role), `dynamic` (read from any secrets engine).

See also the companion **[vault-plugin-auth-vims](../vault-plugin-auth-vims/)**
for the reverse integration — VMs authenticating *to* Vault via VIMS identity.

---

## Project Structure

```
vims/
├── cmd/vims-server/main.go          # Entrypoint, wiring, dev mode
├── internal/
│   ├── config/config.go             # YAML config, validation, defaults
│   ├── server/server.go             # HTTP server, middleware, all handlers
│   ├── vsphere/
│   │   ├── types.go                 # VMIdentity, Resolver/Fetcher interfaces
│   │   ├── cache.go                 # IP→VM cache, background sync
│   │   ├── client.go                # govmomi hypervisor client (production)
│   │   └── stub.go                  # Stub fetcher (dev/testing)
│   ├── attestation/engine.go        # BIOS UUID + vTPM attestation
│   ├── identity/
│   │   ├── service.go               # Core orchestrator + response types
│   │   └── token.go                 # JWT issuance + JWKS
│   ├── policy/engine.go             # YAML loader, matcher, evaluator, fsnotify
│   ├── credentials/manager.go       # Vault/OpenBao + PKI (pure net/http)
│   └── audit/logger.go              # Structured JSON audit log
├── pkg/vimsctl/client.go            # Go client library for VMs
├── configs/
│   ├── vims.yaml                    # Example server config
│   └── policies.yaml                # Example policy rules
├── Dockerfile                       # Multi-stage scratch build
├── Makefile
└── go.mod
```

---

## Architecture Highlights

- **Interface-driven:** `Fetcher` and `Resolver` are interfaces — swap the stub for the real govmomi client (or any hypervisor API) without changing anything else
- **No external Vault SDK dependency:** credential backend uses pure `net/http` to talk to Vault/OpenBao, keeping the binary small
- **Constant-time HMAC verification:** attestation uses `crypto/subtle.ConstantTimeCompare`
- **Ephemeral keys in dev:** JWT signing key and HMAC key auto-generated when files aren't configured
- **First-match policy:** same mental model as firewall rules — specific rules first, catch-all deny at the end
- **Structured logging:** `slog` JSON output throughout, audit log separate from operational log

---

## Known Limitations (PoC)

- Metrics endpoint returns JSON, not Prometheus exposition format
- No TLS on the metadata endpoint (production should use TLS or network-level isolation)
- No mTLS on the admin endpoint
- The `?source_ip=` override on `/v1/identity` is not access-controlled (must be restricted in production)
- Tag resolution requires the govmomi VAPI/REST client (not yet implemented — tags from the SOAP API custom attributes work)
- No VM-side agent binary yet (`pkg/vimsctl` is the client library)
- vTPM quote parsing is structural, not a full TPM2 library

---

## License

MPL-2.0
