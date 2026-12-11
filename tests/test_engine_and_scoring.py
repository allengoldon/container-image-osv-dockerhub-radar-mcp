"""Unit tests for container image parsing, Dockerfile/SBOM extraction, engine, scoring, and brief rendering."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from src.engine import ContainerOsvRadarEngine
from src.fetcher import JsonFetchResult
from src.models import (
    ContainerRadarConfig,
    extract_sbom_packages_from_json,
    parse_container_image_ref,
    parse_dockerfile,
    parse_sbom_package_spec,
)


def _fixed_now() -> datetime:
    return datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)


class _StubFetcher:
    def __init__(self, routes: Dict[str, Any]) -> None:
        self._routes = routes

    def get_json_with_meta(self, url: str) -> JsonFetchResult:
        if url not in self._routes:
            raise AssertionError(f"Unexpected GET URL: {url}")
        payload = self._routes[url]
        return JsonFetchResult(
            status=200,
            data=payload,
            final_url=url,
            raw_bytes_len=len(json.dumps(payload)),
        )

    def post_json_with_meta(
        self, url: str, payload: Mapping[str, Any]
    ) -> JsonFetchResult:
        pkg = payload.get("package") if isinstance(payload, Mapping) else {}
        key = (
            f"POST:{url}:{pkg.get('ecosystem','')}:{pkg.get('name','')}:{payload.get('version','')}"
            if isinstance(pkg, Mapping) and pkg
            else f"POST:{url}"
        )
        if key not in self._routes:
            raise AssertionError(f"Unexpected POST key: {key}")
        resp_payload = self._routes[key]
        return JsonFetchResult(
            status=200,
            data=resp_payload,
            final_url=url,
            raw_bytes_len=len(json.dumps(resp_payload)),
        )


def _build_default_routes() -> Dict[str, Any]:
    return {
        # library/nginx:latest
        "https://hub.docker.com/v2/repositories/library/nginx/": {
            "user": "library",
            "name": "nginx",
            "namespace": "library",
            "status": 1,
            "is_private": False,
            "is_automated": False,
            "star_count": 21446,
            "pull_count": 13709256141,
            "date_registered": "2014-06-05T19:14:45Z",
            "last_updated": "2026-12-10T01:53:21Z",
        },
        "https://hub.docker.com/v2/repositories/library/nginx/tags/latest": {
            "name": "latest",
            "full_size": 79055477,
            "digest": "sha256:aaaa111111111111111111111111111111111111111111111111111111111111",
            "tag_last_pushed": "2026-12-09T22:52:14Z",
            "tag_last_pulled": "2026-12-11T06:24:46Z",
            "images": [
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "size": 79055477,
                    "status": "active",
                    "digest": "sha256:amd64nginx0000",
                },
                {
                    "architecture": "arm64",
                    "variant": "v8",
                    "os": "linux",
                    "size": 76123456,
                    "status": "active",
                    "digest": "sha256:arm64nginx0000",
                },
            ],
        },
        "https://hub.docker.com/v2/repositories/library/nginx/tags?page_size=25": {
            "count": 500,
            "results": [
                {
                    "name": "latest",
                    "digest": "sha256:aaaa111111111111111111111111111111111111111111111111111111111111",
                },
                {"name": "1.27-alpine"},
            ],
        },
        # library/python:3.12-slim
        "https://hub.docker.com/v2/repositories/library/python/": {
            "user": "library",
            "name": "python",
            "namespace": "library",
            "status": 1,
            "is_private": False,
            "star_count": 11000,
            "pull_count": 9000000000,
            "date_registered": "2014-06-05T19:14:45Z",
            "last_updated": "2026-12-05T12:00:00Z",
        },
        "https://hub.docker.com/v2/repositories/library/python/tags/3.12-slim": {
            "name": "3.12-slim",
            "full_size": 45000000,
            "digest": "sha256:bbbb222222222222222222222222222222222222222222222222222222222222",
            "tag_last_pushed": "2026-12-04T10:00:00Z",
            "images": [
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "size": 45000000,
                    "status": "active",
                    "digest": "sha256:amd64py312",
                },
                {
                    "architecture": "arm64",
                    "os": "linux",
                    "size": 43000000,
                    "status": "active",
                    "digest": "sha256:arm64py312",
                },
            ],
        },
        "https://hub.docker.com/v2/repositories/library/python/tags?page_size=25": {
            "count": 800,
            "results": [
                {"name": "3.12-slim"},
                {
                    "name": "latest",
                    "digest": "sha256:cccc333333333333333333333333333333333333333333333333333333333333",
                },
            ],
        },
        # community/legacy-app:1.0 (stale, single-arch, large, non-official)
        "https://hub.docker.com/v2/repositories/community/legacy-app/": {
            "user": "community",
            "name": "legacy-app",
            "namespace": "community",
            "status": 1,
            "is_private": False,
            "star_count": 12,
            "pull_count": 5000,
            "date_registered": "2020-01-01T00:00:00Z",
            "last_updated": "2024-01-01T00:00:00Z",
        },
        "https://hub.docker.com/v2/repositories/community/legacy-app/tags/1.0": {
            "name": "1.0",
            "full_size": 650000000,
            "digest": "sha256:dddd444444444444444444444444444444444444444444444444444444444444",
            "tag_last_pushed": "2024-01-01T00:00:00Z",
            "images": [
                {
                    "architecture": "amd64",
                    "os": "linux",
                    "size": 650000000,
                    "status": "active",
                    "digest": "sha256:amd64legacy",
                }
            ],
        },
        "https://hub.docker.com/v2/repositories/community/legacy-app/tags?page_size=25": {
            "count": 3,
            "results": [
                {
                    "name": "latest",
                    "digest": "sha256:eeee555555555555555555555555555555555555555555555555555555555555",
                }
            ],
        },
        # OSV & CISA KEV fixtures
        "POST:https://api.osv.dev/v1/query:PyPI:requests:2.31.0": {
            "vulns": [
                {
                    "id": "GHSA-9hjg-9r4m-mvj7",
                    "aliases": ["CVE-2024-47081"],
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        }
                    ],
                    "summary": "Requests credential leak contact admin@example.org",
                    "affected": [
                        {
                            "package": {"name": "requests", "ecosystem": "PyPI"},
                            "ranges": [
                                {"events": [{"introduced": "0"}, {"fixed": "2.32.4"}]}
                            ],
                        }
                    ],
                }
            ]
        },
        "POST:https://api.osv.dev/v1/query:Alpine:v3.18:openssl:3.1.4-r0": {
            "vulns": [
                {
                    "id": "ALPINE-CVE-2024-99999",
                    "database_specific": {"severity": "CRITICAL"},
                    "summary": "Critical OpenSSL vulnerability",
                }
            ]
        },
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": {
            "title": "CISA KEV",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-99999",
                    "vendorProject": "OpenSSL",
                    "product": "OpenSSL",
                    "dateAdded": "2024-10-01",
                    "dueDate": "2024-10-22",
                    "knownRansomwareCampaignUse": "Known",
                }
            ],
        },
    }


class EngineAndScoringTests(unittest.TestCase):
    def test_image_ref_parsing_and_ssrf_blocking(self) -> None:
        ref1, err1 = parse_container_image_ref("nginx")
        self.assertIsNone(err1)
        self.assertEqual(ref1.canonical_ref, "library/nginx:latest")

        ref2, err2 = parse_container_image_ref("docker.io/bitnami/nginx:1.27.3")
        self.assertIsNone(err2)
        self.assertEqual(ref2.canonical_ref, "bitnami/nginx:1.27.3")

        for bad in (
            "ghcr.io/org/app:1.0",
            "localhost:5000/myimg:latest",
            "169.254.169.254/secret:latest",
            "https://hub.docker.com/nginx",
            "library/../etc/passwd:latest",
        ):
            ref, err = parse_container_image_ref(bad)
            self.assertIsNone(ref)
            self.assertIsNotNone(err)

    def test_dockerfile_and_cyclonedx_sbom_parsing(self) -> None:
        dockerfile = """
        ARG PY_VER=3.12
        FROM python:${PY_VER}-slim AS builder
        RUN pip install --no-cache-dir requests==2.31.0
        FROM builder AS final
        FROM nginx:latest
        """
        base_imgs, pkgs = parse_dockerfile(dockerfile)
        self.assertEqual(base_imgs, ["python:3.12-slim", "nginx:latest"])
        self.assertEqual(len(pkgs), 1)
        self.assertEqual(pkgs[0].label, "PyPI:requests@2.31.0")

        cdx = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {"name": "openssl", "purl": "pkg:apk/alpine/openssl@3.1.4-r0?distro=alpine-3.18"},
                    {"name": "lodash", "purl": "pkg:npm/lodash@4.17.20"},
                ],
            }
        )
        sbom_specs = extract_sbom_packages_from_json(cdx)
        self.assertEqual(len(sbom_specs), 2)
        self.assertEqual(sbom_specs[0].ecosystem, "Alpine:v3.18")
        self.assertEqual(sbom_specs[1].label, "npm:lodash@4.17.20")

        spec = parse_sbom_package_spec("Debian:12:openssl@3.0.11-1~deb12u2")
        self.assertIsNotNone(spec)
        self.assertEqual(spec.ecosystem, "Debian:12")
        self.assertEqual(spec.version, "3.0.11-1~deb12u2")

    def test_engine_scores_multi_arch_drift_and_cisa_kev_escalation(self) -> None:
        engine = ContainerOsvRadarEngine(
            fetcher=_StubFetcher(_build_default_routes()),  # type: ignore[arg-type]
            now_fn=_fixed_now,
        )
        config = ContainerRadarConfig.from_input(
            {
                "images": [
                    "python:3.12-slim",
                    "nginx:latest",
                    "community/legacy-app:1.0",
                    "ghcr.io/blocked/internal:latest",
                ],
                "sbomPackages": [
                    "PyPI:requests==2.31.0",
                    "Alpine:v3.18:openssl@3.1.4-r0",
                ],
            }
        )
        result = engine.run(config)
        self.assertEqual(len(result.blocked_targets), 1)
        self.assertEqual(result.blocked_targets[0]["target"], "ghcr.io/blocked/internal:latest")
        self.assertEqual(result.total_returned, 3)
        self.assertEqual(result.total_osv_vulns, 2)
        self.assertEqual(result.total_cisa_kev_matches, 1)

        by_ref = {p.image_ref: p for p in result.profiles}
        py = by_ref["library/python:3.12-slim"]
        self.assertTrue(py.multi_arch_supported)
        self.assertEqual(py.digest_drift_vs_latest, "DRIFTED_FROM_LATEST")
        self.assertIn("DIGEST_DRIFT_FROM_LATEST", py.risk_flags)
        self.assertIn("CISA_KEV_EXPLOITED", py.risk_flags)
        self.assertEqual(py.risk_tier, "CRITICAL_RISK")

        # Zero-PII scrubbing verified on OSV summary
        summary_text = json.dumps(result.to_summary_dict())
        self.assertNotIn("admin@example.org", summary_text)
        self.assertIn("[redacted-email]", summary_text)

        self.assertIn("CONTAINER_OSV_BRIEF.md", result.markdown_brief)
        self.assertIn("CISA KEV Actively Exploited CVE Alerts", result.markdown_brief)
        self.assertIn("CVE-2024-99999", result.markdown_brief)

        legacy = by_ref["community/legacy-app:1.0"]
        self.assertFalse(legacy.multi_arch_supported)
        self.assertIn("MISSING_ARM64_MANIFEST", legacy.risk_flags)
        self.assertIn("STALE_IMAGE", legacy.risk_flags)
        self.assertIn("LARGE_IMAGE_FOOTPRINT", legacy.risk_flags)


if __name__ == "__main__":
    unittest.main()
