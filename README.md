# Docker Hub + Google OSV & CISA KEV Container Image Radar MCP

**Audit Docker Hub images (`amd64`/`arm64`, `:latest` digest drift), `Dockerfile` dependencies, and CycloneDX/SPDX SBOMs against Google OSV CVEs and CISA KEV in one zero-config call — zero API keys, zero scraping.**

| ☁️ Try Hosted Cloud MCP (24×7) | ⚡ Run Zero-Install via `uvx` | 📄 White-Label PDF & Commercial Kit |
| --- | --- | --- |
| [**Launch on Apify Cloud MCP →**](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp)<br>[Apify Store (`devpulse_labs`)](https://apify.com/devpulse_labs/container-image-osv-dockerhub-radar-mcp) | [**Copy `.vscode/mcp.json` & `uvx` →**](#quick-start-zero-install-uvx--ide-mcp-setup)<br>[GitHub Source](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp) | [**Preview White-Label PDF Dossier (`Cmd/Ctrl+P`) →**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)<br>[**Buy DevSecOps Kit ($29/$59)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**All-Access ($99)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |

> **Automate PR Gates & Read the Playbook:** [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) ([Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)) · [**CISA KEV SLA, CycloneDX SBOM & SOC 2 Playbook**](https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html) · [**GitHub Actions SARIF & Dockerfile PR Gate Guide**](https://allengoldon.github.io/guides/github-actions-sarif-openapi-dockerfile-pr-gate-guide.html)

---

## Live Sample Output (Real Engine JSON + `CONTAINER_OSV_BRIEF.md`)

Running `container-image-osv-dockerhub-radar-mcp` detects `:latest` digest drift, `linux/amd64` + `linux/arm64` parity, compressed layer size, and active OSV/CISA KEV CVEs in one deterministic **0–100 Container Security Trust Score**:

```json
{
  "image_ref": "library/python:3.12-slim",
  "is_official_library": true,
  "freshness_days": 7,
  "freshness_tier": "FRESH",
  "digest_drift_vs_latest": "DRIFTED_FROM_LATEST",
  "compressed_size_mb": 42.92,
  "multi_arch_supported": true,
  "architectures": ["linux/amd64", "linux/arm64"],
  "osv_vuln_count": 1,
  "osv_cve_ids": ["CVE-2024-47081"],
  "osv_findings": [
    {
      "osv_id": "GHSA-9hjg-9r4m-mvj7",
      "package": "PyPI:requests@2.31.0",
      "cves": ["CVE-2024-47081"],
      "severity": "CRITICAL",
      "cisa_kev": false,
      "fixed_versions": ["2.32.4"]
    }
  ],
  "cisa_kev_count": 0,
  "security_trust_score": 84.0,
  "risk_score": 16.0,
  "risk_tier": "LOW_RISK",
  "risk_flags": ["DIGEST_DRIFT_FROM_LATEST", "OSV_CVE_FOUND"]
}
```

Sample `CONTAINER_OSV_BRIEF.md` Security Posture Table:

| Rank | Image / Target | Trust | Risk Tier | Freshness | Multi-Arch | Size (MB) | Digest Drift | OSV CVEs | CISA KEV |
| ---: | --- | ---: | --- | --- | --- | ---: | --- | ---: | ---: |
| 1 | `library/python:3.12-slim` | 84.0 | LOW_RISK | 7d (FRESH) | amd64+arm64 | 42.9 | DRIFTED_FROM_LATEST | 1 | 0 |

---

## Quick Start: Zero-Install `uvx` & IDE MCP Setup

No third-party dependencies required (Python 3.9+ standard library only).

### 1. Run Immediately via `uvx` (Zero Clone)

```bash
# Audit Docker Hub images & print CONTAINER_OSV_BRIEF.md
uvx --from git+https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp \
  container-image-osv-dockerhub-radar-mcp \
  --images nginx:1.25,python:3.12-slim,node:20-alpine \
  --format markdown

# Local CLI run auditing a Dockerfile + SBOM packages
python3 -B -m src.main \
  --dockerfile ./Dockerfile \
  --sbom-packages "PyPI:requests==2.31.0,Alpine:v3.18:openssl@3.1.4-r0" \
  --output-json ./out/container_osv.json \
  --output-md ./out/CONTAINER_OSV_BRIEF.md
```

### 2. VS Code (`.vscode/mcp.json`)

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

### 3. Claude Desktop / Cursor / Windsurf (`mcp.json`)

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

### 4. Hosted JSON-RPC 2.0 HTTP Mode (`/mcp` & `/health`)

- **One-Click Cloud MCP:** [`https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp`](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp)
- **Local HTTP Server:** `python3 -B -m src.main --mcp-http --http-host 127.0.0.1 --http-port 8080`

---

## Free CLI/MCP vs. Commercial White-Label Kit ($29–$59 / $99 Bundle)

| Capability | Free Open-Source CLI & MCP (MIT) | [DevSecOps & Vendor KYB Pack ($29 Solo / $59 Team)](https://havsoul.gumroad.com/l/devsecops-evidence-pack) | [DevPulse All-Access Bundle ($99 Solo / $149 Team)](https://havsoul.gumroad.com/l/devpulse-all-access-bundle) |
| --- | :---: | :---: | :---: |
| Docker Hub v2, Google OSV & CISA KEV live JSON + Markdown brief | ✅ | ✅ | ✅ |
| `uvx` Stdio MCP + Hosted HTTP `/mcp` server | ✅ | ✅ | ✅ |
| **White-label print/PDF Compliance Dossier** ([Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)) | — | ✅ | ✅ |
| **CycloneDX 1.5 SBOM + 40-Question SOC 2 / KYB Answer Bank** | — | ✅ | ✅ |
| **Offline `Dockerfile` + `package.json` + `requirements.txt` + TLS Audit CLI** | — | ✅ | ✅ |
| **All 10+ DevSecOps, AI FinOps, GEO/SEO, OpsGuard & MCP Starter Kits (Save 60%+)** | — | — | ✅ |
| **Pricing Model** | Free (MIT) / Pay-Per-Event on Apify | **One-time purchase (Zero SaaS lock-in)** | **One-time purchase (All future v1.x updates)** |

---

## Official Public JSON Endpoints Queried (Zero Keys, Zero Scraping)

Every run queries strictly official unauthenticated public JSON APIs:

- `https://hub.docker.com/v2/repositories/{namespace}/{repo}/` — Official & community image repository metadata (`pull_count`, `star_count`, `date_registered`, `last_updated`, `status`).
- `https://hub.docker.com/v2/repositories/{namespace}/{repo}/tags/{tag}` & `/tags?page_size=25` — Tag push freshness (`tag_last_pushed`), `linux/amd64` & `linux/arm64` manifest digests, compressed layer sizes (MB), and digest drift vs `:latest`.
- `https://api.osv.dev/v1/query` & `https://api.osv.dev/v1/querybatch` — Google OSV CVE, GHSA, DEBIAN-CVE, ALPINE-CVE, and PYSEC advisories with CVSS severity and fixed remediation versions.
- `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` — Official CISA KEV catalog cross-reference flagging actively exploited CVEs and ransomware campaign links.

---

## Key Capabilities & 0–100 Container Security Trust Score

- **Container Image Freshness & Digest Drift Detection:** Measures days since `tag_last_pushed` (`FRESH`, `RECENT`, `AGING`, `STALE`), flags floating tags (`:latest`, `:alpine`, `:slim`), and compares pinned tag digests against `:latest` (`SAME_AS_LATEST` vs `DRIFTED_FROM_LATEST`).
- **Multi-Arch (`linux/amd64` + `linux/arm64`) & Footprint Audit:** Verifies active architecture manifests and reports compressed size in MB per architecture to catch bloated layers or missing Apple Silicon / AWS Graviton (`arm64`) builds.
- **`Dockerfile` & SBOM (CycloneDX / SPDX / PURL) Supply-Chain Lookup:** Parses `FROM` base images (resolving `ARG` variables, skipping `scratch` and multi-stage aliases), extracts pinned `pip`, `npm`, and `apk` dependencies, and queries Google OSV + CISA KEV across `PyPI`, `npm`, `Debian`, `Alpine`, `Go`, `crates.io`, and `Maven`.
- **4-Pillar Trust Score (`0–100`):**
  1. **Image Freshness & Maintenance (`0–25` pts):** Days since last tag push + repository pull adoption.
  2. **Multi-Arch & Tag Pinning Hygiene (`0–25` pts):** `linux/amd64` + `linux/arm64` coverage, non-floating version tag, and digest parity.
  3. **Footprint & Official Provenance (`0–20` pts):** Official `library/*` or high-adoption provenance + lean compressed image size (`<= 50 MB` earns full points).
  4. **OSV CVE & CISA KEV Posture (`0–30` pts):** Penalizes active OSV CVEs by severity (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) and applies an immediate `-20` pt penalty + `CRITICAL_RISK` escalation on any CISA KEV match.
- **Security & Zero-PII by Design:** DNS-pinned HTTPS SSRF allowlist (`hub.docker.com`, `api.osv.dev`, `www.cisa.gov` on port `443`), `32 MiB` bounded reads, graceful HTTP `429`/`5xx` backoff, and recursive Zero-PII scrubbing.

---

## Exposed MCP Tools, Resources & Pay-Per-Event (PPE) Pricing

- **Tools:** `analyze_container_images`, `inspect_dockerhub_image_tags`, `lookup_osv_kev_packages`, `audit_dockerfile_supply_chain`, `get_container_osv_brief`, `list_container_osv_sources`
- **Resources:** `container-osv://sources`, `container-osv://pricing`
- **Output Artifacts:** Apify Dataset (`items`), Key-Value Store `OUTPUT` (JSON summary + PPE billing), Key-Value Store `CONTAINER_OSV_BRIEF.md`.

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `actor-start` | Charged once per Actor run initialization | `$0.005` |
| `container-registry-osv-query` | Charged per official Docker Hub / OSV / CISA KEV API query | `$0.004` |
| `container-image-profile-emitted` | Charged per Zero-PII container image or SBOM/Dockerfile risk profile emitted | `$0.005` |

---

## Integrated DevSecOps & Vendor KYB Security Radar Matrix

Combine `container-image-osv-dockerhub-radar-mcp` with the rest of the DevPulse DevSecOps cluster for full-stack container, CVE, dependency, perimeter, and sanctions governance:

| Tool / Pack | Focus Area | Links |
| --- | --- | --- |
| **`cisa-kev-nvd-radar-mcp`** | CISA KEV active exploits, ransomware linkage, CVSS/SSVC & BOD SLAs | [GitHub](https://github.com/allengoldon/cisa-kev-nvd-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/cisa-kev-nvd-radar-mcp) |
| **`package-supply-chain-intel-mcp`** | npm & PyPI dependency OSV CVEs, bus factor, licenses & download velocity | [GitHub](https://github.com/allengoldon/package-supply-chain-intel-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/package-supply-chain-intel-mcp) |
| **`ofac-sanctions-kyb-radar-mcp`** | US Treasury OFAC SDN, Non-SDN & Trade.gov BIS vendor KYB screening | [GitHub](https://github.com/allengoldon/ofac-sanctions-kyb-radar-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/ofac-sanctions-kyb-radar-mcp) |
| **`domain-tls-dns-security-mcp`** | Perimeter TLS/SSL certs, SPF/DMARC/DKIM/CAA DNS & HTTP headers | [GitHub](https://github.com/allengoldon/domain-tls-dns-security-mcp) · [Hosted MCP](https://mcp.apify.com/?actors=devpulse_labs/domain-tls-dns-security-mcp) |
| **`devpulse-ai-ready-pr-gate`** | Free GitHub Action enforcing Dockerfile, OpenAPI, CSP/HSTS & SARIF gates | [GitHub Marketplace](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate) |
| **`DevSecOps & Vendor KYB Evidence Pack`** | Printable white-label HTML/PDF dossiers + 40-question SOC 2 / KYB pack ($29/$59) | [Live Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) · [Buy on Gumroad](https://havsoul.gumroad.com/l/devsecops-evidence-pack) |

---

## Testing

```bash
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
RUN_LIVE_TESTS=1 python3 -B -m unittest tests.test_live_smoke -v
```

---

## Upgrade to Audit-Ready Compliance Reports, CI/CD PR Gates & 24×7 Hosted MCP

- **One-Click White-Label HTML/PDF Reports + 40-Question SOC 2 / KYB Pack:** Preview the [**Interactive White-Label Compliance Dossier**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html) *(press `Cmd/Ctrl+P` in your browser to test print-ready PDF export)* and grab the [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack).
- **Full 10-in-1 Engineering & Security Toolkit (Save 60%+):** Unlock [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle).
- **Automated GitHub CI/CD PR Blocking Gate:** Install [**DevPulse AI-Ready PR Gate on GitHub Marketplace**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate) (`uses: allengoldon/devpulse-ai-ready-pr-gate@v1` · [Source](https://github.com/allengoldon/devpulse-ai-ready-pr-gate)).
- **24×7 Hosted Cloud MCP & Apify Store (LIVE):** Run scheduled container & SBOM scans on [Apify Store (`devpulse_labs/container-image-osv-dockerhub-radar-mcp`)](https://apify.com/devpulse_labs/container-image-osv-dockerhub-radar-mcp) ([All 23 Actors](https://apify.com/devpulse_labs)) or wire Claude Desktop, Cursor, and Windsurf directly to [`https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp`](https://mcp.apify.com/?actors=devpulse_labs/container-image-osv-dockerhub-radar-mcp) · [GitHub Source](https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp).
- **Build Your Own Hardened MCP Servers:** [**MCP Production Starter Kit ($29/$49)**](https://havsoul.gumroad.com/l/mcp-production-starter-kit) — 5 Python stdlib & TypeScript MCP templates with DNS-pinned SSRF defense and PPE budget circuit breakers.
