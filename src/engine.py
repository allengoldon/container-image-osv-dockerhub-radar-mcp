"""Core execution engine for Docker Hub + Google OSV & CISA KEV Container Image Radar."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_API_QUERY,
    EVENT_PROFILE_EMITTED,
    BillingLedger,
)
from src.fetcher import (
    EndpointBlockedError,
    FetchError,
    HttpNotFoundError,
    RateLimitError,
    SSRFBlockedError,
    SafeContainerOsvFetcher,
)
from src.models import (
    ContainerImageProfile,
    ContainerImageRef,
    ContainerRadarConfig,
    PackageVersionSpec,
    dedupe_package_specs,
    is_floating_tag,
    parse_container_image_ref,
    parse_dockerfile,
    scrub_pii_dict,
    scrub_pii_text,
)
from src.scoring import (
    filter_and_sort_profiles,
    render_container_osv_brief_markdown,
    score_profile,
)
from src.sources import (
    build_cisa_kev_url,
    build_dockerhub_repo_url,
    build_dockerhub_tag_url,
    build_dockerhub_tags_list_url,
    build_osv_query_payload,
    build_osv_query_url,
    build_osv_querybatch_url,
    parse_dockerhub_repo,
    parse_dockerhub_tag,
    parse_dockerhub_tags_list,
    parse_osv_vulns_for_package,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ContainerOsvRadarResult:
    """Complete structured output from a ContainerOsvRadarEngine run."""

    run_timestamp: str
    images_requested: List[str]
    dockerfile_base_images: List[str]
    sbom_packages_evaluated: List[str]
    feeds_status: Dict[str, Any]
    blocked_targets: List[Dict[str, str]]
    total_raw_scanned: int
    total_returned: int
    tier_counts: Dict[str, int]
    average_trust_score: float
    total_osv_vulns: int
    total_cisa_kev_matches: int
    top_image: Optional[str]
    top_score: Optional[float]
    profiles: List[ContainerImageProfile]
    billing: Dict[str, Any]
    markdown_brief: str
    warnings: List[str] = field(default_factory=list)

    def dataset_items(self) -> List[Dict[str, Any]]:
        return [item.to_dict() for item in self.profiles]

    def to_summary_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "run_timestamp": self.run_timestamp,
            "images_requested": self.images_requested,
            "dockerfile_base_images": self.dockerfile_base_images,
            "sbom_packages_evaluated": self.sbom_packages_evaluated,
            "feeds_status": self.feeds_status,
            "blocked_targets": self.blocked_targets,
            "total_raw_scanned": self.total_raw_scanned,
            "total_returned": self.total_returned,
            "tier_counts": self.tier_counts,
            "average_trust_score": self.average_trust_score,
            "total_osv_vulns": self.total_osv_vulns,
            "total_cisa_kev_matches": self.total_cisa_kev_matches,
            "top_image": self.top_image,
            "top_score": self.top_score,
            "warnings": self.warnings,
            "billing": self.billing,
            "profiles": self.dataset_items(),
        }
        return scrub_pii_dict(payload)


class ContainerOsvRadarEngine:
    """Orchestrates SSRF-safe Docker Hub v2 + Google OSV & CISA KEV audits and scoring."""

    def __init__(
        self,
        fetcher: Optional[SafeContainerOsvFetcher] = None,
        now_fn: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._fetcher = fetcher
        self._now_fn = now_fn

    def _get_fetcher(self, config: ContainerRadarConfig) -> SafeContainerOsvFetcher:
        if self._fetcher is not None:
            return self._fetcher
        return SafeContainerOsvFetcher(user_agent=config.user_agent)

    def _call_api_safe(
        self,
        fetcher: SafeContainerOsvFetcher,
        ledger: BillingLedger,
        method: str,
        url: str,
        feed_key: str,
        feeds_status: Dict[str, Any],
        warnings: List[str],
        payload: Optional[Mapping[str, Any]] = None,
    ) -> Optional[Any]:
        if not ledger.charge(EVENT_API_QUERY, 1):
            warnings.append(f"Soft budget cap reached prior to {feed_key}.")
            feeds_status[feed_key] = {"status": "budget_stopped"}
            return None
        try:
            if method.upper() == "POST":
                res = fetcher.post_json_with_meta(url, payload or {})
            else:
                res = fetcher.get_json_with_meta(url)
            feeds_status[feed_key] = {
                "status": "ok",
                "http_status": res.status,
                "url": res.final_url or url,
                "bytes": res.raw_bytes_len,
            }
            return res.data
        except SSRFBlockedError as exc:
            msg = scrub_pii_text(f"{feed_key} blocked by SSRF allowlist: {exc}")
            feeds_status[feed_key] = {"status": "ssrf_blocked", "error": msg}
            warnings.append(msg)
        except EndpointBlockedError as exc:
            msg = scrub_pii_text(f"{feed_key} unavailable without bypass: {exc}")
            feeds_status[feed_key] = {"status": "blocked_no_bypass", "error": msg}
            warnings.append(msg)
        except RateLimitError as exc:
            msg = scrub_pii_text(f"{feed_key} rate limited (HTTP 429): {exc}")
            feeds_status[feed_key] = {"status": "rate_limited", "error": msg}
            warnings.append(msg)
        except HttpNotFoundError as exc:
            msg = scrub_pii_text(f"{feed_key} not found (HTTP 404): {exc}")
            feeds_status[feed_key] = {"status": "not_found", "error": msg}
            warnings.append(msg)
        except FetchError as exc:
            msg = scrub_pii_text(f"{feed_key} fetch error: {exc}")
            feeds_status[feed_key] = {"status": "error", "error": msg}
            warnings.append(msg)
        return None

    def _query_osv_and_kev(
        self,
        fetcher: SafeContainerOsvFetcher,
        ledger: BillingLedger,
        specs: List[PackageVersionSpec],
        include_cisa_kev: bool,
        feeds_status: Dict[str, Any],
        warnings: List[str],
    ) -> Dict[str, Any]:
        if not specs:
            return {
                "osv_lookup_mode": "no_sbom_supplied",
                "packages_checked": [],
                "vuln_count": 0,
                "cve_ids": [],
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0},
                "findings": [],
                "kev_matches": [],
            }

        # For > 15 packages, use /v1/querybatch first to skip non-vulnerable packages cleanly
        specs_to_query: List[PackageVersionSpec] = list(specs)
        if len(specs) > 15:
            batch_payload = {"queries": [build_osv_query_payload(s) for s in specs]}
            batch_data = self._call_api_safe(
                fetcher,
                ledger,
                "POST",
                build_osv_querybatch_url(),
                "osv:querybatch",
                feeds_status,
                warnings,
                payload=batch_payload,
            )
            if isinstance(batch_data, Mapping) and isinstance(batch_data.get("results"), list):
                results_list = batch_data["results"]
                filtered_specs: List[PackageVersionSpec] = []
                for idx, entry in enumerate(results_list):
                    if idx < len(specs) and isinstance(entry, Mapping) and entry.get("vulns"):
                        filtered_specs.append(specs[idx])
                specs_to_query = filtered_specs

        kev_index: Dict[str, Dict[str, str]] = {}
        # Collect per-package OSV responses first; fetch CISA KEV only if any CVEs or needed
        raw_osv_by_spec: List[Tuple[PackageVersionSpec, Any]] = []
        for spec in specs_to_query:
            if ledger.budget_stopped:
                break
            feed_key = f"osv:{spec.label}"
            data = self._call_api_safe(
                fetcher,
                ledger,
                "POST",
                build_osv_query_url(),
                feed_key,
                feeds_status,
                warnings,
                payload=build_osv_query_payload(spec),
            )
            if data is not None:
                raw_osv_by_spec.append((spec, data))

        has_any_vulns = any(
            isinstance(d, Mapping) and bool(d.get("vulns"))
            for _, d in raw_osv_by_spec
        )
        if include_cisa_kev and has_any_vulns and not ledger.budget_stopped:
            kev_data = self._call_api_safe(
                fetcher,
                ledger,
                "GET",
                build_cisa_kev_url(),
                "cisa:kev_catalog",
                feeds_status,
                warnings,
            )
            if kev_data is not None:
                from src.sources import build_cisa_kev_index

                kev_index = build_cisa_kev_index(kev_data)

        all_findings: List[Dict[str, Any]] = []
        all_cves: List[str] = []
        seen_cves = set()
        all_kevs: List[Dict[str, Any]] = []
        seen_kevs = set()
        total_sev = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}

        for spec, data in raw_osv_by_spec:
            parsed = parse_osv_vulns_for_package(data, spec, kev_index=kev_index)
            all_findings.extend(parsed["findings"])
            for k, v in parsed["severity_counts"].items():
                total_sev[k] = total_sev.get(k, 0) + v
            for cve in parsed["cve_ids"]:
                if cve not in seen_cves:
                    seen_cves.add(cve)
                    all_cves.append(cve)
            for km in parsed["kev_matches"]:
                cid = km.get("cve_id", "")
                if cid and cid not in seen_kevs:
                    seen_kevs.add(cid)
                    all_kevs.append(km)

        return {
            "osv_lookup_mode": "osv_checked",
            "packages_checked": [s.label for s in specs],
            "vuln_count": len(all_findings),
            "cve_ids": all_cves,
            "severity_counts": total_sev,
            "findings": all_findings,
            "kev_matches": all_kevs,
        }

    def _analyze_image(
        self,
        ref: ContainerImageRef,
        config: ContainerRadarConfig,
        fetcher: SafeContainerOsvFetcher,
        ledger: BillingLedger,
        feeds_status: Dict[str, Any],
        warnings: List[str],
        osv_summary: Dict[str, Any],
    ) -> Optional[ContainerImageProfile]:
        profile = ContainerImageProfile(
            image_ref=ref.canonical_ref,
            profile_kind="container_image",
            namespace=ref.namespace,
            repository=ref.repository,
            tag=ref.tag,
            pinned_digest=ref.pinned_digest,
            is_official_library=(ref.namespace == "library"),
            is_floating_tag=is_floating_tag(ref.tag),
        )

        # 1. Repository metadata
        repo_data = self._call_api_safe(
            fetcher,
            ledger,
            "GET",
            build_dockerhub_repo_url(ref),
            f"dockerhub_repo:{ref.full_repo}",
            feeds_status,
            warnings,
        )
        if isinstance(repo_data, Mapping):
            parsed_repo = parse_dockerhub_repo(repo_data)
            profile.repo_status = parsed_repo.get("repo_status", "")
            profile.is_private = bool(parsed_repo.get("is_private", False))
            profile.is_automated = bool(parsed_repo.get("is_automated", False))
            profile.pull_count = int(parsed_repo.get("pull_count", 0))
            profile.star_count = int(parsed_repo.get("star_count", 0))
            profile.repo_registered_at = parsed_repo.get("repo_registered_at", "")
            profile.repo_last_updated_at = parsed_repo.get("repo_last_updated_at", "")
            profile.source_feeds.append("dockerhub_repo")

        # 2. Specific tag metadata (multi-arch, digest, compressed size, push timestamp)
        tag_data = self._call_api_safe(
            fetcher,
            ledger,
            "GET",
            build_dockerhub_tag_url(ref),
            f"dockerhub_tag:{ref.full_repo}:{ref.tag}",
            feeds_status,
            warnings,
        )
        if isinstance(tag_data, Mapping):
            parsed_tag = parse_dockerhub_tag(tag_data)
            profile.tag_digest = parsed_tag.get("tag_digest", "")
            profile.compressed_size_bytes = int(parsed_tag.get("compressed_size_bytes", 0))
            profile.compressed_size_mb = float(parsed_tag.get("compressed_size_mb", 0.0))
            profile.amd64_size_mb = parsed_tag.get("amd64_size_mb")
            profile.arm64_size_mb = parsed_tag.get("arm64_size_mb")
            profile.tag_last_pushed_at = parsed_tag.get("tag_last_pushed_at", "")
            profile.tag_last_pulled_at = parsed_tag.get("tag_last_pulled_at", "")
            profile.architectures = list(parsed_tag.get("architectures") or [])
            profile.arch_digests = dict(parsed_tag.get("arch_digests") or {})
            profile.has_linux_amd64 = bool(parsed_tag.get("has_linux_amd64", False))
            profile.has_linux_arm64 = bool(parsed_tag.get("has_linux_arm64", False))
            profile.multi_arch_supported = bool(parsed_tag.get("multi_arch_supported", False))
            profile.source_feeds.append("dockerhub_tag")

        # 3. Recent tags list + digest drift comparison vs :latest
        tags_list_data = self._call_api_safe(
            fetcher,
            ledger,
            "GET",
            build_dockerhub_tags_list_url(ref, page_size=25),
            f"dockerhub_tags_list:{ref.full_repo}",
            feeds_status,
            warnings,
        )
        latest_digest = ""
        if isinstance(tags_list_data, Mapping):
            parsed_list = parse_dockerhub_tags_list(tags_list_data)
            profile.recent_tags_count = int(parsed_list.get("recent_tags_count", 0))
            profile.recent_tags_sample = list(parsed_list.get("recent_tags_sample") or [])
            latest_digest = str(parsed_list.get("latest_digest") or "")
            profile.source_feeds.append("dockerhub_tags_list")

        if ref.tag == "latest":
            profile.latest_tag_digest = profile.tag_digest
            profile.digest_drift_vs_latest = "IS_LATEST_FLOATING_TAG"
        else:
            if not latest_digest and config.include_digest_drift_check and not ledger.budget_stopped:
                latest_data = self._call_api_safe(
                    fetcher,
                    ledger,
                    "GET",
                    build_dockerhub_tag_url(ref, tag_override="latest"),
                    f"dockerhub_tag:{ref.full_repo}:latest",
                    feeds_status,
                    warnings,
                )
                if isinstance(latest_data, Mapping):
                    latest_digest = parse_dockerhub_tag(latest_data).get("tag_digest", "")
            profile.latest_tag_digest = latest_digest
            if profile.tag_digest and latest_digest:
                if profile.tag_digest == latest_digest:
                    profile.digest_drift_vs_latest = "SAME_AS_LATEST"
                else:
                    profile.digest_drift_vs_latest = "DRIFTED_FROM_LATEST"
            else:
                profile.digest_drift_vs_latest = "UNKNOWN"

        if ref.pinned_digest and profile.tag_digest and ref.pinned_digest != profile.tag_digest:
            profile.notes.append(
                f"Pinned digest {ref.pinned_digest[:19]}... differs from remote tag digest {profile.tag_digest[:19]}..."
            )

        # Attach OSV / CISA KEV results when SBOM/Dockerfile packages were checked
        profile.osv_lookup_mode = osv_summary["osv_lookup_mode"]
        profile.sbom_packages_checked = list(osv_summary["packages_checked"])
        profile.osv_vuln_count = int(osv_summary["vuln_count"])
        profile.osv_cve_ids = list(osv_summary["cve_ids"])
        profile.osv_severity_counts = dict(osv_summary["severity_counts"])
        profile.osv_findings = list(osv_summary["findings"])
        profile.cisa_kev_count = len(osv_summary["kev_matches"])
        profile.cisa_kev_matches = list(osv_summary["kev_matches"])
        if profile.osv_lookup_mode == "osv_checked":
            profile.source_feeds.append("google_osv")
            if profile.cisa_kev_count > 0:
                profile.source_feeds.append("cisa_kev")

        return profile

    def run(self, config: ContainerRadarConfig) -> ContainerOsvRadarResult:
        now = self._now_fn().astimezone(timezone.utc)
        run_timestamp = now.isoformat().replace("+00:00", "Z")
        ledger = BillingLedger(max_budget_usd=config.max_budget_usd)
        fetcher = self._get_fetcher(config)

        feeds_status: Dict[str, Any] = {}
        blocked_targets: List[Dict[str, str]] = []
        warnings: List[str] = []

        if not ledger.charge(EVENT_ACTOR_START, 1):
            warnings.append("Soft budget cap reached at actor initialization.")

        # Extract Dockerfile base images & pinned packages if provided
        df_images: List[str] = []
        df_packages: List[PackageVersionSpec] = []
        if config.dockerfile_content.strip():
            df_images, df_packages = parse_dockerfile(config.dockerfile_content)

        merged_raw_images: List[str] = []
        seen_raw = set()
        for raw in list(config.images) + df_images:
            key = raw.strip().lower()
            if key and key not in seen_raw:
                seen_raw.add(key)
                merged_raw_images.append(raw)

        all_packages = dedupe_package_specs(list(config.sbom_packages) + df_packages)

        # Query OSV + CISA KEV once for explicit SBOM / Dockerfile packages
        if config.include_osv and all_packages and not ledger.budget_stopped:
            osv_summary = self._query_osv_and_kev(
                fetcher=fetcher,
                ledger=ledger,
                specs=all_packages,
                include_cisa_kev=config.include_cisa_kev,
                feeds_status=feeds_status,
                warnings=warnings,
            )
        else:
            osv_summary = {
                "osv_lookup_mode": "no_sbom_supplied",
                "packages_checked": [],
                "vuln_count": 0,
                "cve_ids": [],
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0},
                "findings": [],
                "kev_matches": [],
            }

        raw_profiles: List[ContainerImageProfile] = []
        for raw_img in merged_raw_images:
            if ledger.budget_stopped:
                warnings.append("Stopped scanning remaining images due to finite budget cap.")
                break
            parsed_ref, block_reason = parse_container_image_ref(raw_img)
            if parsed_ref is None:
                blocked_targets.append(
                    {
                        "target": scrub_pii_text(raw_img),
                        "reason": scrub_pii_text(block_reason or "Blocked by SSRF policy."),
                    }
                )
                continue
            prof = self._analyze_image(
                ref=parsed_ref,
                config=config,
                fetcher=fetcher,
                ledger=ledger,
                feeds_status=feeds_status,
                warnings=warnings,
                osv_summary=osv_summary,
            )
            if prof is not None:
                score_profile(prof, now_utc=now, stale_days_threshold=config.stale_days_threshold)
                raw_profiles.append(prof)

        # If only SBOM packages were submitted (no images), emit a dedicated SBOM audit profile
        if not merged_raw_images and all_packages and not ledger.budget_stopped:
            sbom_prof = ContainerImageProfile(
                image_ref=f"sbom-audit ({len(all_packages)} packages)",
                profile_kind="sbom_audit",
                namespace="sbom",
                repository="packages",
                tag="pinned",
                osv_lookup_mode=osv_summary["osv_lookup_mode"],
                sbom_packages_checked=list(osv_summary["packages_checked"]),
                osv_vuln_count=int(osv_summary["vuln_count"]),
                osv_cve_ids=list(osv_summary["cve_ids"]),
                osv_severity_counts=dict(osv_summary["severity_counts"]),
                osv_findings=list(osv_summary["findings"]),
                cisa_kev_count=len(osv_summary["kev_matches"]),
                cisa_kev_matches=list(osv_summary["kev_matches"]),
                source_feeds=["google_osv"]
                + (["cisa_kev"] if osv_summary["kev_matches"] else []),
            )
            score_profile(sbom_prof, now_utc=now, stale_days_threshold=config.stale_days_threshold)
            raw_profiles.append(sbom_prof)

        selected = filter_and_sort_profiles(raw_profiles, config)
        emitted: List[ContainerImageProfile] = []
        for prof in selected:
            if not ledger.charge(EVENT_PROFILE_EMITTED, 1):
                warnings.append("Soft budget cap reached while emitting profiles.")
                break
            emitted.append(prof)

        tier_counts: Dict[str, int] = {
            "LOW_RISK": 0,
            "MODERATE_RISK": 0,
            "HIGH_RISK": 0,
            "CRITICAL_RISK": 0,
        }
        for p in emitted:
            tier_counts[p.risk_tier] = tier_counts.get(p.risk_tier, 0) + 1

        avg_trust = (
            round(sum(p.security_trust_score for p in emitted) / len(emitted), 2)
            if emitted
            else 0.0
        )

        meta = {
            "run_timestamp": run_timestamp,
            "total_raw_scanned": len(raw_profiles),
            "tier_counts": tier_counts,
            "average_trust_score": avg_trust,
            "total_osv_vulns": osv_summary["vuln_count"],
            "total_cisa_kev_matches": len(osv_summary["kev_matches"]),
            "blocked_targets": blocked_targets,
            "warnings": warnings,
        }
        markdown_brief = render_container_osv_brief_markdown(meta, emitted)

        return ContainerOsvRadarResult(
            run_timestamp=run_timestamp,
            images_requested=merged_raw_images,
            dockerfile_base_images=df_images,
            sbom_packages_evaluated=[s.label for s in all_packages],
            feeds_status=feeds_status,
            blocked_targets=blocked_targets,
            total_raw_scanned=len(raw_profiles),
            total_returned=len(emitted),
            tier_counts=tier_counts,
            average_trust_score=avg_trust,
            total_osv_vulns=int(osv_summary["vuln_count"]),
            total_cisa_kev_matches=len(osv_summary["kev_matches"]),
            top_image=emitted[0].image_ref if emitted else None,
            top_score=emitted[0].security_trust_score if emitted else None,
            profiles=emitted,
            billing=ledger.to_dict(),
            markdown_brief=markdown_brief,
            warnings=warnings,
        )
