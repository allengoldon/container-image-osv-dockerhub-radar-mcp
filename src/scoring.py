"""Container security trust scoring (0-100), risk classification, filtering & CONTAINER_OSV_BRIEF.md renderer."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping

from src.models import ContainerImageProfile, ContainerRadarConfig
from src.sources import parse_iso_datetime


def _assign_risk_tier(trust_score: float, cisa_kev_count: int) -> str:
    if cisa_kev_count > 0 or trust_score < 40.0:
        return "CRITICAL_RISK"
    if trust_score < 60.0:
        return "HIGH_RISK"
    if trust_score < 80.0:
        return "MODERATE_RISK"
    return "LOW_RISK"


def compute_freshness(
    profile: ContainerImageProfile,
    now_utc: datetime,
    stale_days_threshold: int = 180,
) -> ContainerImageProfile:
    """Compute days since tag_last_pushed_at (or repo_last_updated_at) relative to now_utc."""
    ts_str = profile.tag_last_pushed_at or profile.repo_last_updated_at
    dt = parse_iso_datetime(ts_str)
    now = now_utc.astimezone(timezone.utc)
    if dt is None:
        profile.freshness_days = None
        profile.freshness_tier = "UNKNOWN"
        return profile

    days = max(0, (now - dt).days)
    profile.freshness_days = days
    if days <= 30:
        profile.freshness_tier = "FRESH"
    elif days <= 90:
        profile.freshness_tier = "RECENT"
    elif days <= stale_days_threshold:
        profile.freshness_tier = "AGING"
    else:
        profile.freshness_tier = "STALE"
    return profile


def score_profile(
    profile: ContainerImageProfile,
    now_utc: datetime,
    stale_days_threshold: int = 180,
) -> ContainerImageProfile:
    """Compute 0-100 Security Trust Score & Risk Score across 4 deterministic pillars."""
    flags: List[str] = []

    if profile.profile_kind == "sbom_audit":
        pillar_freshness = 20.0
        pillar_arch = 25.0
        pillar_provenance = 15.0
    else:
        compute_freshness(profile, now_utc=now_utc, stale_days_threshold=stale_days_threshold)

        # Pillar 1: Freshness & Maintenance (0-25 pts)
        days = profile.freshness_days
        if days is None:
            age_pts = 4.0
        elif days <= 30:
            age_pts = 20.0
        elif days <= 90:
            age_pts = 15.0
        elif days <= stale_days_threshold:
            age_pts = 9.0
        elif days <= 365:
            age_pts = 4.0
            flags.append("STALE_IMAGE")
        else:
            age_pts = 0.0
            flags.append("STALE_IMAGE")

        if profile.freshness_tier == "STALE" and "STALE_IMAGE" not in flags:
            flags.append("STALE_IMAGE")

        if profile.pull_count >= 10_000_000:
            pop_pts = 5.0
        elif profile.pull_count >= 100_000:
            pop_pts = 3.0
        elif profile.pull_count > 0:
            pop_pts = 1.0
        else:
            pop_pts = 0.0
        pillar_freshness = round(min(25.0, age_pts + pop_pts), 2)

        # Pillar 2: Multi-Arch & Tag Pinning Hygiene (0-25 pts)
        if profile.multi_arch_supported:
            arch_pts = 10.0
        elif profile.has_linux_amd64 or profile.has_linux_arm64:
            arch_pts = 5.0
            if not profile.has_linux_arm64:
                flags.append("MISSING_ARM64_MANIFEST")
            if not profile.has_linux_amd64:
                flags.append("MISSING_AMD64_MANIFEST")
        else:
            arch_pts = 0.0
            flags.append("NO_LINUX_MULTIARCH_MANIFEST")

        if profile.is_floating_tag:
            pin_pts = 0.0
            flags.append("FLOATING_TAG")
        else:
            pin_pts = 8.0

        if profile.digest_drift_vs_latest == "SAME_AS_LATEST":
            drift_pts = 7.0
        elif profile.digest_drift_vs_latest == "DRIFTED_FROM_LATEST":
            drift_pts = 3.0
            flags.append("DIGEST_DRIFT_FROM_LATEST")
        elif profile.digest_drift_vs_latest == "IS_LATEST_FLOATING_TAG":
            drift_pts = 2.0
        elif profile.tag_digest:
            drift_pts = 5.0
        else:
            drift_pts = 2.0
        pillar_arch = round(min(25.0, arch_pts + pin_pts + drift_pts), 2)

        # Pillar 3: Footprint & Official Provenance (0-20 pts)
        if profile.is_official_library:
            prov_pts = 10.0
        elif profile.star_count >= 1000 or profile.pull_count >= 10_000_000:
            prov_pts = 7.0
        else:
            prov_pts = 4.0

        mb = profile.compressed_size_mb
        if mb <= 0:
            size_pts = 3.0
        elif mb <= 50.0:
            size_pts = 10.0
        elif mb <= 150.0:
            size_pts = 7.0
        elif mb <= 400.0:
            size_pts = 4.0
        else:
            size_pts = 1.0
            flags.append("LARGE_IMAGE_FOOTPRINT")
        pillar_provenance = round(min(20.0, prov_pts + size_pts), 2)

    # Pillar 4: OSV CVE & CISA KEV Posture (0-30 pts)
    if profile.osv_lookup_mode == "osv_checked":
        base_osv = 30.0
    else:
        base_osv = 22.0
        flags.append("NO_SBOM_SUPPLIED")

    sev = profile.osv_severity_counts
    penalty = (
        sev.get("CRITICAL", 0) * 12.0
        + sev.get("HIGH", 0) * 7.0
        + sev.get("MODERATE", 0) * 3.0
        + sev.get("LOW", 0) * 1.0
    )
    if profile.osv_vuln_count > 0:
        flags.append("OSV_CVE_FOUND")
    if profile.cisa_kev_count > 0:
        penalty += 20.0
        flags.append("CISA_KEV_EXPLOITED")

    pillar_osv = round(max(0.0, min(30.0, base_osv - penalty)), 2)

    trust_total = round(
        max(0.0, min(100.0, pillar_freshness + pillar_arch + pillar_provenance + pillar_osv)),
        2,
    )
    risk_total = round(max(0.0, 100.0 - trust_total), 2)

    profile.security_trust_score = trust_total
    profile.risk_score = risk_total
    profile.risk_tier = _assign_risk_tier(trust_total, profile.cisa_kev_count)
    profile.score_breakdown = {
        "image_freshness_and_maintenance": pillar_freshness,
        "multi_arch_and_tag_pinning": pillar_arch,
        "footprint_and_official_provenance": pillar_provenance,
        "osv_cve_and_cisa_kev_posture": pillar_osv,
    }
    profile.risk_flags = flags
    return profile


def filter_and_sort_profiles(
    profiles: List[ContainerImageProfile],
    config: ContainerRadarConfig,
) -> List[ContainerImageProfile]:
    """Apply configured filters and sort order."""
    filtered: List[ContainerImageProfile] = []
    for p in profiles:
        if config.min_trust_score > 0 and p.security_trust_score < config.min_trust_score:
            continue
        if (
            config.require_multi_arch
            and p.profile_kind == "container_image"
            and not p.multi_arch_supported
        ):
            continue
        filtered.append(p)

    if config.sort_by == "risk_score_desc":
        filtered.sort(key=lambda p: (-p.risk_score, -p.cisa_kev_count, p.image_ref))
    elif config.sort_by == "freshness_days_asc":
        filtered.sort(
            key=lambda p: (
                p.freshness_days if p.freshness_days is not None else 999999,
                -p.security_trust_score,
                p.image_ref,
            )
        )
    elif config.sort_by == "size_mb_asc":
        filtered.sort(
            key=lambda p: (
                p.compressed_size_mb if p.compressed_size_mb > 0 else 999999.0,
                -p.security_trust_score,
                p.image_ref,
            )
        )
    else:
        filtered.sort(key=lambda p: (-p.security_trust_score, p.image_ref))

    return filtered[: config.max_results]


def render_container_osv_brief_markdown(
    meta: Mapping[str, Any],
    profiles: List[ContainerImageProfile],
) -> str:
    """Render executive CONTAINER_OSV_BRIEF.md Markdown report (Zero-PII)."""
    run_ts = str(meta.get("run_timestamp") or "")
    tier_counts = meta.get("tier_counts") or {}
    blocked = meta.get("blocked_targets") or []
    warnings = meta.get("warnings") or []

    lines: List[str] = [
        "# CONTAINER_OSV_BRIEF.md — Docker Hub + Google OSV & CISA KEV Security Brief",
        "",
        f"- **Generated (UTC):** `{run_ts}`",
        (
            f"- **Profiles Evaluated:** `{meta.get('total_raw_scanned', len(profiles))}` | "
            f"**Returned:** `{len(profiles)}` | **Blocked (SSRF Guard):** `{len(blocked)}` | "
            f"**Avg Security Trust Score:** `{meta.get('average_trust_score', 0.0)}/100`"
        ),
        (
            f"- **Risk Tiers:** `LOW_RISK={tier_counts.get('LOW_RISK', 0)}`, "
            f"`MODERATE_RISK={tier_counts.get('MODERATE_RISK', 0)}`, "
            f"`HIGH_RISK={tier_counts.get('HIGH_RISK', 0)}`, "
            f"`CRITICAL_RISK={tier_counts.get('CRITICAL_RISK', 0)}`"
        ),
        f"- **Total OSV Findings:** `{meta.get('total_osv_vulns', 0)}` | **CISA KEV Matches:** `{meta.get('total_cisa_kev_matches', 0)}`",
        "",
        "## 1. Container Image & SBOM Supply-Chain Posture",
        "",
        "| Rank | Image / Target | Trust | Risk Tier | Freshness | Multi-Arch | Size (MB) | Digest Drift | OSV CVEs | CISA KEV |",
        "| ---: | --- | ---: | --- | --- | --- | ---: | --- | ---: | ---: |",
    ]

    for idx, p in enumerate(profiles, start=1):
        if p.profile_kind == "sbom_audit":
            fresh_str = "SBOM"
            arch_str = "N/A"
            size_str = "0.0"
            drift_str = "N/A"
        else:
            fresh_str = (
                f"{p.freshness_days}d ({p.freshness_tier})"
                if p.freshness_days is not None
                else p.freshness_tier
            )
            arch_str = "amd64+arm64" if p.multi_arch_supported else (
                ", ".join(p.architectures[:3]) or "NONE"
            )
            size_str = f"{p.compressed_size_mb:.1f}"
            drift_str = p.digest_drift_vs_latest

        lines.append(
            f"| {idx} | `{p.image_ref}` | {p.security_trust_score:.1f} | {p.risk_tier} | "
            f"{fresh_str} | {arch_str} | {size_str} | {drift_str} | "
            f"{p.osv_vuln_count} | {p.cisa_kev_count} |"
        )

    lines.extend(
        [
            "",
            "## 2. Architecture Digests, Adoption & Risk Flags",
            "",
            "| Image / Target | Official | Pulls | Stars | Tag Digest (Prefix) | Risk Flags |",
            "| --- | --- | ---: | ---: | --- | --- |",
        ]
    )
    for p in profiles:
        dig = p.tag_digest[:19] + "..." if len(p.tag_digest) > 19 else (p.tag_digest or "N/A")
        flags_str = ", ".join(p.risk_flags) if p.risk_flags else "NONE"
        lines.append(
            f"| `{p.image_ref}` | {'YES' if p.is_official_library else 'NO'} | "
            f"{p.pull_count:,} | {p.star_count:,} | `{dig}` | {flags_str} |"
        )

    kev_rows: List[Dict[str, Any]] = []
    for p in profiles:
        for km in p.cisa_kev_matches:
            kev_rows.append({"target": p.image_ref, **km})

    if kev_rows:
        lines.extend(
            [
                "",
                "## 3. CISA KEV Actively Exploited CVE Alerts",
                "",
                "| Target | CVE ID | Vendor / Product | Date Added | Due Date | Ransomware |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for row in kev_rows:
            lines.append(
                f"| `{row['target']}` | `{row.get('cve_id', '')}` | "
                f"{row.get('vendor_project', '')} / {row.get('product', '')} | "
                f"{row.get('date_added', '')} | {row.get('due_date', '')} | "
                f"{row.get('known_ransomware_campaign_use', 'Unknown')} |"
            )

    if blocked:
        lines.extend(["", "## Blocked Non-Allowlisted / SSRF Guard Targets", ""])
        for b in blocked:
            lines.append(f"- `{b.get('target', '')}`: {b.get('reason', 'Blocked by SSRF policy')}")

    if warnings:
        lines.extend(["", "## Run Warnings", ""])
        for w in warnings:
            lines.append(f"- {w}")

    return "\n".join(lines).rstrip() + "\n"
