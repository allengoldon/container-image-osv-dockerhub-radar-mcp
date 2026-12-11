"""Official Docker Hub v2, Google OSV v1, and CISA KEV URL builders & Zero-PII parsers."""

from __future__ import annotations

import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from src.models import (
    ALLOWED_CONTAINER_RADAR_PATH_PREFIXES,
    CISA_KEV_URL,
    DOCKERHUB_API_BASE,
    OSV_API_BASE,
    ContainerImageRef,
    PackageVersionSpec,
    scrub_pii_text,
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def build_dockerhub_repo_url(image: ContainerImageRef) -> str:
    ns = urllib.parse.quote(image.namespace, safe="")
    repo = urllib.parse.quote(image.repository, safe="")
    return f"{DOCKERHUB_API_BASE}/{ns}/{repo}/"


def build_dockerhub_tag_url(image: ContainerImageRef, tag_override: Optional[str] = None) -> str:
    ns = urllib.parse.quote(image.namespace, safe="")
    repo = urllib.parse.quote(image.repository, safe="")
    tag = urllib.parse.quote(tag_override or image.tag, safe="")
    return f"{DOCKERHUB_API_BASE}/{ns}/{repo}/tags/{tag}"


def build_dockerhub_tags_list_url(image: ContainerImageRef, page_size: int = 25) -> str:
    ns = urllib.parse.quote(image.namespace, safe="")
    repo = urllib.parse.quote(image.repository, safe="")
    params = urllib.parse.urlencode({"page_size": max(1, min(100, int(page_size)))})
    return f"{DOCKERHUB_API_BASE}/{ns}/{repo}/tags?{params}"


def build_osv_query_url() -> str:
    return f"{OSV_API_BASE}/query"


def build_osv_querybatch_url() -> str:
    return f"{OSV_API_BASE}/querybatch"


def build_cisa_kev_url() -> str:
    return CISA_KEV_URL


def build_osv_query_payload(spec: PackageVersionSpec) -> Dict[str, Any]:
    pkg: Dict[str, Any] = {
        "name": spec.name,
        "ecosystem": spec.ecosystem,
    }
    payload: Dict[str, Any] = {"package": pkg}
    if spec.version:
        payload["version"] = spec.version
    return payload


def parse_iso_datetime(raw: Any) -> Optional[datetime]:
    """Parse ISO-8601 Docker Hub / OSV timestamps cleanly across Python 3.9+."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Truncate fractional seconds > 6 digits for Python 3.9/3.10 fromisoformat compatibility
    if "." in text and "+" in text:
        base, tz = text.rsplit("+", 1)
        head, frac = base.split(".", 1)
        text = f"{head}.{frac[:6]}+{tz}"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_dockerhub_repo(data: Any) -> Dict[str, Any]:
    """Extract normalized Docker Hub repository metadata (Zero-PII)."""
    if not isinstance(data, Mapping):
        return {}
    status_val = data.get("status")
    status_desc = str(data.get("status_description") or "").strip().lower()
    if status_desc:
        repo_status = status_desc
    elif status_val == 1:
        repo_status = "active"
    else:
        repo_status = str(status_val or "")

    return {
        "namespace": str(data.get("namespace") or data.get("user") or "").strip().lower(),
        "repository": str(data.get("name") or "").strip().lower(),
        "repo_status": scrub_pii_text(repo_status),
        "is_private": bool(data.get("is_private", False)),
        "is_automated": bool(data.get("is_automated", False)),
        "pull_count": int(data.get("pull_count") or 0),
        "star_count": int(data.get("star_count") or 0),
        "repo_registered_at": str(data.get("date_registered") or "").strip(),
        "repo_last_updated_at": str(data.get("last_updated") or "").strip(),
    }


def _format_arch_label(os_name: str, arch: str, variant: Optional[str]) -> str:
    os_clean = (os_name or "linux").strip().lower()
    arch_clean = (arch or "").strip().lower()
    var_clean = (variant or "").strip().lower()
    if not arch_clean:
        return ""
    if var_clean:
        return f"{os_clean}/{arch_clean}/{var_clean}"
    return f"{os_clean}/{arch_clean}"


def parse_dockerhub_tag(data: Any) -> Dict[str, Any]:
    """Extract digest, compressed size, push timestamps, and multi-arch coverage from Docker Hub tag JSON."""
    if not isinstance(data, Mapping):
        return {}

    tag_digest = str(data.get("digest") or "").strip().lower()
    full_size = int(data.get("full_size") or 0)
    tag_last_pushed = str(
        data.get("tag_last_pushed") or data.get("last_updated") or ""
    ).strip()
    tag_last_pulled = str(data.get("tag_last_pulled") or "").strip()

    images = data.get("images")
    architectures: List[str] = []
    arch_digests: Dict[str, str] = {}
    amd64_size_bytes: Optional[int] = None
    arm64_size_bytes: Optional[int] = None
    max_arch_size = 0

    if isinstance(images, list):
        for img in images:
            if not isinstance(img, Mapping):
                continue
            status = str(img.get("status") or "active").strip().lower()
            if status and status not in ("active", ""):
                continue
            os_name = str(img.get("os") or "").strip().lower()
            arch = str(img.get("architecture") or "").strip().lower()
            variant = img.get("variant")
            if arch in ("unknown", "") or os_name in ("unknown", ""):
                continue
            label = _format_arch_label(os_name, arch, str(variant) if variant else None)
            if not label:
                continue
            if label not in architectures:
                architectures.append(label)
            img_digest = str(img.get("digest") or "").strip().lower()
            if img_digest and label not in arch_digests:
                arch_digests[label] = img_digest
            size_val = int(img.get("size") or 0)
            if size_val > max_arch_size:
                max_arch_size = size_val
            if label == "linux/amd64" and size_val > 0:
                amd64_size_bytes = size_val
            if label.startswith("linux/arm64") and size_val > 0:
                arm64_size_bytes = size_val

    effective_bytes = full_size if full_size > 0 else (amd64_size_bytes or max_arch_size)
    if not tag_digest and "linux/amd64" in arch_digests:
        tag_digest = arch_digests["linux/amd64"]

    has_amd64 = "linux/amd64" in architectures
    has_arm64 = any(a == "linux/arm64" or a.startswith("linux/arm64/") for a in architectures)

    return {
        "tag_digest": tag_digest,
        "compressed_size_bytes": effective_bytes,
        "compressed_size_mb": round(effective_bytes / (1024 * 1024), 2) if effective_bytes else 0.0,
        "amd64_size_mb": (
            round(amd64_size_bytes / (1024 * 1024), 2) if amd64_size_bytes else None
        ),
        "arm64_size_mb": (
            round(arm64_size_bytes / (1024 * 1024), 2) if arm64_size_bytes else None
        ),
        "tag_last_pushed_at": tag_last_pushed,
        "tag_last_pulled_at": tag_last_pulled,
        "architectures": architectures,
        "arch_digests": arch_digests,
        "has_linux_amd64": has_amd64,
        "has_linux_arm64": has_arm64,
        "multi_arch_supported": bool(has_amd64 and has_arm64),
    }


def parse_dockerhub_tags_list(data: Any) -> Dict[str, Any]:
    """Extract recent tag names, total count, and latest digest if present in tags list."""
    if not isinstance(data, Mapping):
        return {"recent_tags_count": 0, "recent_tags_sample": [], "latest_digest": ""}
    results = data.get("results")
    if not isinstance(results, list):
        return {
            "recent_tags_count": int(data.get("count") or 0),
            "recent_tags_sample": [],
            "latest_digest": "",
        }
    sample: List[str] = []
    latest_digest = ""
    for item in results:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()
        if name and len(sample) < 12:
            sample.append(name)
        if name == "latest" and not latest_digest:
            latest_digest = str(item.get("digest") or "").strip().lower()
    return {
        "recent_tags_count": int(data.get("count") or len(results)),
        "recent_tags_sample": sample,
        "latest_digest": latest_digest,
    }


def build_cisa_kev_index(data: Any) -> Dict[str, Dict[str, str]]:
    """Build O(1) CVE-ID -> CISA KEV metadata lookup dictionary."""
    index: Dict[str, Dict[str, str]] = {}
    if not isinstance(data, Mapping):
        return index
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return index
    for item in vulns:
        if not isinstance(item, Mapping):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        index[cve_id] = {
            "cve_id": cve_id,
            "vendor_project": scrub_pii_text(item.get("vendorProject") or ""),
            "product": scrub_pii_text(item.get("product") or ""),
            "date_added": str(item.get("dateAdded") or "").strip(),
            "due_date": str(item.get("dueDate") or "").strip(),
            "known_ransomware_campaign_use": str(
                item.get("knownRansomwareCampaignUse") or "Unknown"
            ).strip(),
        }
    return index


def _extract_cves_from_vuln(vuln: Mapping[str, Any]) -> List[str]:
    """Extract canonical CVE-YYYY-NNNN IDs from OSV id, aliases, and upstream fields."""
    candidates: List[str] = []
    for field_val in (vuln.get("id"),):
        if isinstance(field_val, str):
            candidates.extend(_CVE_RE.findall(field_val))
    for list_field in ("aliases", "upstream", "related"):
        items = vuln.get(list_field)
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, str):
                    candidates.extend(_CVE_RE.findall(entry))
    deduped: List[str] = []
    seen = set()
    for cve in candidates:
        up = cve.upper()
        if up not in seen:
            seen.add(up)
            deduped.append(up)
    return deduped


def _classify_osv_severity(vuln: Mapping[str, Any]) -> str:
    """Classify OSV vulnerability severity as CRITICAL, HIGH, MODERATE, or LOW."""
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, Mapping):
        raw_sev = str(db_spec.get("severity") or "").strip().upper()
        if raw_sev in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
            return "MODERATE" if raw_sev == "MEDIUM" else raw_sev
        urgency = str(db_spec.get("urgency") or "").strip().lower()
        if urgency in ("high", "critical"):
            return urgency.upper()
        if urgency in ("medium", "moderate"):
            return "MODERATE"
        if urgency in ("low", "unimportant"):
            return "LOW"

    sev_list = vuln.get("severity")
    if isinstance(sev_list, list):
        for sev in sev_list:
            if not isinstance(sev, Mapping):
                continue
            score_str = str(sev.get("score") or "").strip()
            if score_str.startswith("CVSS:"):
                # Heuristic from CVSS v3.1 vector when numeric score isn't precomputed:
                # Network + No Privileges + High Confidentiality/Integrity/Availability => HIGH/CRITICAL
                upper_vec = score_str.upper()
                high_impacts = sum(
                    1 for tok in ("C:H", "I:H", "A:H") if tok in upper_vec
                )
                if "AV:N" in upper_vec and "PR:N" in upper_vec and high_impacts >= 2:
                    return "CRITICAL"
                if high_impacts >= 1:
                    return "HIGH"
                return "MODERATE"
            try:
                num = float(score_str)
                if num >= 9.0:
                    return "CRITICAL"
                if num >= 7.0:
                    return "HIGH"
                if num >= 4.0:
                    return "MODERATE"
                return "LOW"
            except ValueError:
                pass
    return "MODERATE"


def _extract_fixed_versions(vuln: Mapping[str, Any], pkg_name: str) -> List[str]:
    fixed: List[str] = []
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return fixed
    for aff in affected:
        if not isinstance(aff, Mapping):
            continue
        pkg = aff.get("package")
        if isinstance(pkg, Mapping):
            aff_name = str(pkg.get("name") or "").strip().lower()
            if aff_name and aff_name != pkg_name.lower():
                continue
        ranges = aff.get("ranges")
        if not isinstance(ranges, list):
            continue
        for r in ranges:
            if not isinstance(r, Mapping):
                continue
            events = r.get("events")
            if not isinstance(events, list):
                continue
            for ev in events:
                if isinstance(ev, Mapping) and ev.get("fixed"):
                    val = str(ev["fixed"]).strip()
                    if val and val not in fixed:
                        fixed.append(val)
    return fixed[:5]


def parse_osv_vulns_for_package(
    data: Any,
    spec: PackageVersionSpec,
    kev_index: Mapping[str, Dict[str, str]],
    max_findings: int = 50,
) -> Dict[str, Any]:
    """Parse OSV /v1/query response for a single PackageVersionSpec and match CISA KEV."""
    if not isinstance(data, Mapping):
        return {
            "findings": [],
            "cve_ids": [],
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0},
            "kev_matches": [],
        }
    raw_vulns = data.get("vulns")
    if not isinstance(raw_vulns, list):
        raw_vulns = []

    findings: List[Dict[str, Any]] = []
    cve_ids: List[str] = []
    seen_cves = set()
    kev_matches: List[Dict[str, Any]] = []
    seen_kevs = set()
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}

    for v in raw_vulns[:max_findings]:
        if not isinstance(v, Mapping):
            continue
        osv_id = str(v.get("id") or "").strip()
        cves = _extract_cves_from_vuln(v)
        severity = _classify_osv_severity(v)
        sev_counts[severity] = sev_counts.get(severity, 0) + 1
        fixed_versions = _extract_fixed_versions(v, spec.name)
        summary = scrub_pii_text((v.get("summary") or v.get("details") or "")[:240])

        is_kev = False
        for cve in cves:
            if cve not in seen_cves:
                seen_cves.add(cve)
                cve_ids.append(cve)
            if cve in kev_index:
                is_kev = True
                if cve not in seen_kevs:
                    seen_kevs.add(cve)
                    kev_matches.append(dict(kev_index[cve]))

        findings.append(
            {
                "osv_id": osv_id,
                "package": spec.label,
                "ecosystem": spec.ecosystem,
                "name": spec.name,
                "version": spec.version,
                "cves": cves,
                "severity": severity,
                "cisa_kev": is_kev,
                "fixed_versions": fixed_versions,
                "summary": summary,
            }
        )

    return {
        "findings": findings,
        "cve_ids": cve_ids,
        "severity_counts": sev_counts,
        "kev_matches": kev_matches,
    }


def get_supported_sources_catalog() -> Dict[str, Any]:
    """Static catalog of official APIs, SSRF allowlist, Zero-PII controls, and scoring pillars."""
    return {
        "official_apis": [
            {
                "name": "Docker Hub Registry v2 Repositories & Tags API",
                "base_url": DOCKERHUB_API_BASE,
                "auth_required": False,
                "purpose": "Repository popularity, tag push freshness, multi-arch (linux/amd64, linux/arm64) coverage, compressed size, and digest drift vs :latest.",
            },
            {
                "name": "Google Open Source Vulnerabilities (OSV) API v1",
                "base_url": OSV_API_BASE,
                "auth_required": False,
                "purpose": "Package/version vulnerability lookup across Debian, Alpine, PyPI, npm, Go, crates.io, and CycloneDX/SPDX SBOMs.",
            },
            {
                "name": "CISA Known Exploited Vulnerabilities (KEV) Catalog",
                "base_url": CISA_KEV_URL,
                "auth_required": False,
                "purpose": "Authoritative federal catalog of actively exploited CVEs for high-priority remediation triage.",
            },
        ],
        "ssrf_allowlist": {
            host: list(prefixes)
            for host, prefixes in ALLOWED_CONTAINER_RADAR_PATH_PREFIXES.items()
        },
        "security_controls": [
            "HTTPS-only on port 443 with DNS-pinned connections",
            "Private/loopback/CGNAT/link-local/cloud-IMDS IP blocking",
            "Non-Docker Hub registry and path-traversal blocking",
            "32 MiB bounded HTTP read & gzip/deflate decompression ceiling",
            "Zero-PII recursive key and regex scrubbing",
            "Graceful non-bypass handling for HTTP 401/403/404/410 and 429 Retry-After",
        ],
        "scoring_pillars": {
            "image_freshness_and_maintenance": "0-25 pts",
            "multi_arch_and_tag_pinning": "0-25 pts",
            "footprint_and_official_provenance": "0-20 pts",
            "osv_cve_and_cisa_kev_posture": "0-30 pts",
        },
    }
