# Docker Hub + Google OSV & CISA KEV Container Image Radar MCP

Query strictly official unauthenticated public JSON APIs (**Docker Hub Registry v2 Repositories & Tags API**, **Google Open Source Vulnerabilities OSV API v1**, and the **CISA Known Exploited Vulnerabilities (KEV) Catalog**) with **Zero scraping**, **Zero CAPTCHA**, **DNS-pinned HTTPS SSRF protection**, and **Zero-PII scrubbing** — packaged as an **Apify Store Actor (Pay-Per-Event)**, zero-dependency Python CLI, and **Hosted/Stdio Model Context Protocol (MCP) Server** (`uvx` zero-clone ready).

Built for **DevSecOps / AppSec teams, platform engineers, SREs, and autonomous AI coding agents** needing verified container image freshness, `linux/amd64` + `linux/arm64` multi-arch manifest coverage, compressed size & digest drift detection against `:latest`, `Dockerfile` base-image & pinned package extraction, CycloneDX / SPDX SBOM CVE lookups, and a deterministic **0–100 Container Security Trust Score**.

---

## Official Public JSON Endpoints Queried (Zero Keys, Zero Scraping)

Every run queries strictly official unauthenticated public JSON APIs:

- `https://hub.docker.com/v2/repositories/{namespace}/{repo}/` — Official & community image repository metadata (`pull_count`, `star_count`, `date_registered`, `last_updated`, `status`).
- `https://hub.docker.com/v2/repositories/{namespace}/{repo}/tags/{tag}` & `/tags?page_size=25` — Tag push freshness (`tag_last_pushed`), `linux/amd64` & `linux/arm64` manifest digests, compressed layer sizes (MB), and digest drift vs `:latest`.
- `https://api.osv.dev/v1/query` & `https://api.osv.dev/v1/querybatch` — Google OSV CVE, GHSA, DEBIAN-CVE, ALPINE-CVE, and PYSEC advisories with CVSS severity and fixed remediation versions.
- `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` — Official CISA KEV catalog cross-reference flagging actively exploited CVEs and ransomware campaign links.

---

## Key Capabilities

- **Container Image Freshness & Digest Drift Detection:** Measures days since `tag_last_pushed` (`FRESH`, `RECENT`, `AGING`, `STALE`), flags floating tags (`:latest`, `:alpine`, `:slim`), and compares pinned tag digests against `:latest` (`SAME_AS_LATEST` vs `DRIFTED_FROM_LATEST`).
- **Multi-Arch (`linux/amd64` + `linux/arm64`) & Footprint Audit:** Verifies active architecture manifests and reports compressed size in MB per architecture to catch bloated layers or missing Apple Silicon / AWS Graviton (`arm64`) builds.
- **`Dockerfile` & SBOM (CycloneDX / SPDX / PURL) Supply-Chain Lookup:** Parses `FROM` base images (resolving `ARG` variables, skipping `scratch` and multi-stage aliases), extracts pinned `pip`, `npm`, and `apk` dependencies, and queries Google OSV + CISA KEV across `PyPI`, `npm`, `Debian`, `Alpine`, `Go`, `crates.io`, and `Maven`.
- **0–100 Container Security Trust Score Across 4 Pillars:**
  1. **Image Freshness & Maintenance (`0–25` pts):** Days since last tag push + repository pull adoption.
  2. **Multi-Arch & Tag Pinning Hygiene (`0–25` pts):** `linux/amd64` + `linux/arm64` coverage, non-floating version tag, and digest parity.
  3. **Footprint & Official Provenance (`0–20` pts):** Official `library/*` or high-adoption provenance + lean compressed image size (`<= 50 MB` earns full points).
  4. **OSV CVE & CISA KEV Posture (`0–30` pts):** Penalizes active OSV CVEs by severity (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) and applies an immediate `-20` pt penalty + `CRITICAL_RISK` escalation on any CISA KEV match.

---

## Security & Zero-PII Compliance by Design

- **DNS-Pinned HTTPS SSRF Allowlist:** Strictly enforces `https://` on port `443` and restricts requests exclusively to `hub.docker.com`, `api.osv.dev`, and `www.cisa.gov`. Non-Docker Hub registries (`ghcr.io`, `gcr.io`, `localhost`, RFC 1918 private IPs, link-local, CGNAT, cloud IMDS `169.254.169.254` / `fd00:ec2::254`, obfuscated IPs, and path traversals) are blocked cleanly.
- **32 MiB Bounded Reads:** Enforces a strict `32 MiB` ceiling on both raw HTTP streams and gzip/deflate decompression.
- **Graceful Non-Bypass Handling:** Honors `Retry-After` headers with exponential backoff on HTTP `429`/`5xx`, and cleanly records HTTP `401`/`403`/`404`/`410` or off-allowlist redirects in `feeds_status` without attempting bypasses.
- **Zero-PII Scrubbing:** Recursively strips sensitive key names and redacts emails, phone numbers, and secret tokens across all emitted JSON and Markdown artifacts.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `actor-start` | Charged once per Actor run initialization | `$0.005` |
| `container-registry-osv-query` | Charged per official Docker Hub / OSV / CISA KEV API query | `$0.004` |
| `container-image-profile-emitted` | Charged per Zero-PII container image or SBOM/Dockerfile risk profile emitted | `$0.005` |

---

## Output Artifacts

1. **Apify Dataset (`items`):** Normalized Zero-PII container image, multi-arch, digest drift, and OSV/CISA KEV risk JSON profiles.
2. **Key-Value Store `OUTPUT`:** Full JSON summary report with `feeds_status`, `blocked_targets`, `tier_counts`, PPE `billing`, and `profiles`.
3. **Key-Value Store `CONTAINER_OSV_BRIEF.md`:** Executive DevSecOps Markdown brief with Security Trust Score ranking, architecture digest table, and CISA KEV alert matrix.

---

## Local CLI & Zero-Clone `uvx` Usage

No third-party dependencies are required for CLI or MCP server mode (Python 3.9+ standard library only).

```bash
# Run zero-clone via uvx directly from GitHub
uvx --from git+https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp \
  container-image-osv-dockerhub-radar-mcp \
  --images nginx:latest,python:3.12-slim,node:20-alpine \
  --format markdown

# Local CLI run auditing a Dockerfile + SBOM packages and exporting JSON + Brief
python3 -B -m src.main \
  --dockerfile ./Dockerfile \
  --sbom-packages "PyPI:requests==2.31.0,Alpine:v3.18:openssl@3.1.4-r0" \
  --output-json ./out/container_osv.json \
  --output-md ./out/CONTAINER_OSV_BRIEF.md
```

---

## MCP Server Integration (Claude Desktop, Cursor, Windsurf, VS Code & Hosted HTTP)

### Claude Desktop / Cursor / Windsurf (`uvx` Stdio MCP)

Add this block to `claude_desktop_config.json`, `~/.cursor/mcp.json`, or Windsurf `mcp_config.json`:

```json
{
  "mcpServers": {
    "container-image-osv-dockerhub-radar": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp",
        "container-image-osv-dockerhub-radar-mcp",
        "--mcp"
      ]
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "container-image-osv-dockerhub-radar": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp",
        "container-image-osv-dockerhub-radar-mcp",
        "--mcp"
      ]
    }
  }
}
```

### Hosted JSON-RPC 2.0 HTTP Mode (`/mcp` and `/health`)

```bash
python3 -B -m src.main --mcp-http --http-host 127.0.0.1 --http-port 8080
```

### Exposed MCP Tools & Resources

- **Tools:** `analyze_container_images`, `inspect_dockerhub_image_tags`, `lookup_osv_kev_packages`, `audit_dockerfile_supply_chain`, `get_container_osv_brief`, `list_container_osv_sources`
- **Resources:** `container-osv://sources`, `container-osv://pricing`

---

## Pro Starter Kits & Ecosystem

- **Ship Production MCP Servers Faster:** Grab the [**MCP Production Starter Kit ($29/$49)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 battle-tested Python & TypeScript MCP server templates (`stdio` + Streamable HTTP) with DNS-pinned SSRF defense, token-bucket rate limiting, Zero-PII scrubbing, and micro-USD budget circuit breakers.
- **Browse More DevSecOps & Intelligence Actors:** [DevPulse Labs on Apify](https://apify.com/devpulse_labs)

---

## Testing

```bash
# Offline unit tests (mocked Docker Hub, OSV, and CISA KEV fixtures)
python3 -B -m unittest discover -s tests -p 'test_*.py' -v

# Optional live API smoke check
RUN_LIVE_TESTS=1 python3 -B -m unittest tests.test_live_smoke -v
```
