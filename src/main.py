"""Apify Actor and local CLI / MCP entrypoint for Docker Hub + Google OSV & CISA KEV Radar."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.engine import ContainerOsvRadarEngine
from src.mcp_server import run_mcp_http, run_mcp_stdio
from src.models import DEFAULT_IMAGES, SUPPORTED_SORT_MODES, ContainerRadarConfig


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="container-image-osv-dockerhub-radar-mcp",
        description=(
            "Query strictly official unauthenticated Docker Hub v2, Google OSV (/v1/query), "
            "and CISA KEV JSON APIs to audit container image freshness, multi-arch coverage, "
            "compressed size/digest drift, Dockerfile base images, and SBOM CVE/KEV risk."
        ),
    )
    parser.add_argument(
        "--images",
        type=str,
        default=None,
        help="Comma-separated Docker Hub image refs (default: nginx:latest,python:3.12-slim,node:20-alpine).",
    )
    parser.add_argument(
        "--dockerfile",
        type=str,
        default=None,
        help="Optional path to a Dockerfile to extract FROM base images and pinned packages.",
    )
    parser.add_argument(
        "--sbom-packages",
        type=str,
        default="",
        help="Comma-separated SBOM package/version specs (e.g. 'PyPI:requests==2.31.0,Alpine:v3.18:openssl@3.1.4-r0').",
    )
    parser.add_argument(
        "--sbom-json",
        type=str,
        default=None,
        help="Optional path to a CycloneDX or SPDX SBOM JSON file.",
    )
    parser.add_argument(
        "--skip-drift-check",
        action="store_true",
        help="Skip comparing pinned tags against :latest digest.",
    )
    parser.add_argument(
        "--skip-osv",
        action="store_true",
        help="Skip Google OSV vulnerability lookups.",
    )
    parser.add_argument(
        "--skip-kev",
        action="store_true",
        help="Skip CISA KEV catalog cross-referencing.",
    )
    parser.add_argument(
        "--require-multi-arch",
        action="store_true",
        help="Filter to images publishing both linux/amd64 and linux/arm64 manifests.",
    )
    parser.add_argument(
        "--stale-days-threshold",
        type=int,
        default=180,
        help="Days since last push before classifying an image as STALE (30-730).",
    )
    parser.add_argument(
        "--min-trust-score",
        type=float,
        default=0.0,
        help="Minimum Security Trust Score filter (0-100).",
    )
    parser.add_argument(
        "--sort-by",
        choices=SUPPORTED_SORT_MODES,
        default="trust_score_desc",
        help="Ranking sort order.",
    )
    parser.add_argument(
        "--max-results",
        type=int,
        default=25,
        help="Maximum normalized profiles emitted (1-50).",
    )
    parser.add_argument(
        "--user-agent",
        type=str,
        default="",
        help="Optional descriptive User-Agent header.",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=None,
        help="Optional finite PPE budget cap in USD.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format for local CLI execution.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the full JSON report.",
    )
    parser.add_argument(
        "--output-md",
        type=str,
        default=None,
        help="Optional file path to write CONTAINER_OSV_BRIEF.md.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.",
    )
    parser.add_argument(
        "--mcp-http",
        action="store_true",
        help="Run as a Hosted JSON-RPC 2.0 HTTP MCP server (default 127.0.0.1:8080).",
    )
    parser.add_argument(
        "--http-host",
        type=str,
        default="127.0.0.1",
        help="Bind host for --mcp-http mode.",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=8080,
        help="Bind port for --mcp-http mode.",
    )
    return parser


def _config_from_cli_args(args: argparse.Namespace) -> ContainerRadarConfig:
    dockerfile_text = ""
    if args.dockerfile:
        dockerfile_text = Path(args.dockerfile).read_text(encoding="utf-8")

    sbom_json_text = ""
    if args.sbom_json:
        sbom_json_text = Path(args.sbom_json).read_text(encoding="utf-8")

    raw: Dict[str, Any] = {
        "dockerfile_content": dockerfile_text,
        "sbom_packages": args.sbom_packages,
        "sbom_json": sbom_json_text,
        "include_digest_drift_check": not args.skip_drift_check,
        "include_osv": not args.skip_osv,
        "include_cisa_kev": not args.skip_kev,
        "require_multi_arch": args.require_multi_arch,
        "stale_days_threshold": args.stale_days_threshold,
        "min_trust_score": args.min_trust_score,
        "sort_by": args.sort_by,
        "max_results": args.max_results,
        "user_agent": args.user_agent,
    }
    if args.images is not None:
        raw["images"] = args.images
    elif not dockerfile_text and not args.sbom_packages and not sbom_json_text:
        raw["images"] = list(DEFAULT_IMAGES)
    else:
        raw["images"] = []

    if args.max_budget_usd is not None:
        raw["max_budget_usd"] = args.max_budget_usd

    return ContainerRadarConfig.from_input(
        raw,
        env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
        env_user_agent=os.environ.get("CONTAINER_OSV_RADAR_USER_AGENT"),
    )


def run_cli(
    argv: Optional[Sequence[str]] = None,
    engine: Optional[ContainerOsvRadarEngine] = None,
) -> int:
    """Execute the standalone CLI, stdio MCP server, or HTTP MCP server."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio(engine=engine)
    if args.mcp_http:
        return run_mcp_http(host=args.http_host, port=args.http_port, engine=engine)

    config = _config_from_cli_args(args)
    active_engine = engine or ContainerOsvRadarEngine()
    result = active_engine.run(config)
    summary = result.to_summary_dict()

    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(result.markdown_brief, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(result.markdown_brief)
    else:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


async def run_apify_actor() -> None:
    """Run inside the Apify platform runtime (Batch Actor or Standby Hosted MCP)."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        if os.environ.get("APIFY_META_ORIGIN", "").strip().upper() == "STANDBY":
            standby_port = int(os.environ.get("ACTOR_STANDBY_PORT", "8080"))
            Actor.log.info(
                f"Starting Docker Hub + OSV & CISA KEV Container Radar Hosted MCP HTTP server on 0.0.0.0:{standby_port}"
            )
            await asyncio.to_thread(
                run_mcp_http, "0.0.0.0", standby_port, ContainerOsvRadarEngine()
            )
            return

        raw_input = await Actor.get_input() or {}
        config = ContainerRadarConfig.from_input(
            raw_input,
            env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
            env_user_agent=os.environ.get("CONTAINER_OSV_RADAR_USER_AGENT"),
        )
        engine = ContainerOsvRadarEngine()
        result = await asyncio.to_thread(engine.run, config)

        charge_fn = getattr(Actor, "charge", None)
        if callable(charge_fn):
            for event_name, count in result.billing.get("events", {}).items():
                if count > 0:
                    try:
                        await charge_fn(event_name=event_name, count=int(count))
                    except Exception as exc:  # pragma: no cover - platform SDK fallback
                        Actor.log.warning(
                            f"PPE charge warning for {event_name} x{count}: {exc}"
                        )

        dataset_items = result.dataset_items()
        if dataset_items:
            await Actor.push_data(dataset_items)

        await Actor.set_value("OUTPUT", result.to_summary_dict())
        await Actor.set_value(
            "CONTAINER_OSV_BRIEF.md",
            result.markdown_brief,
            content_type="text/markdown",
        )
        Actor.log.info(
            f"Completed Container OSV Radar run: scanned={result.total_raw_scanned}, "
            f"returned={result.total_returned}, osv_vulns={result.total_osv_vulns}, "
            f"kev_matches={result.total_cisa_kev_matches}, total_usd={result.billing.get('total_usd')}"
        )


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())
