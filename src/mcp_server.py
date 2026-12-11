"""Hosted HTTP and JSON-RPC 2.0 stdio MCP Server for Docker Hub + Google OSV & CISA KEV Radar."""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.billing import get_pricing_plan_dict
from src.engine import ContainerOsvRadarEngine
from src.models import ContainerRadarConfig
from src.sources import get_supported_sources_catalog

MCP_PROTOCOL_VERSION: str = "2024-11-05"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return get_pricing_plan_dict()


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "analyze_container_images",
        "description": (
            "Query strictly official unauthenticated Docker Hub v2 Repositories & Tags API, "
            "Google OSV API (/v1/query, /v1/querybatch), and CISA KEV catalog with DNS-pinned "
            "HTTPS SSRF protection and Zero-PII scrubbing. Audits image freshness, multi-arch "
            "(linux/amd64, linux/arm64) coverage, compressed size & digest drift vs :latest, "
            "optional Dockerfile base images, and SBOM OSV CVE / CISA KEV risk (0-100)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "images": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Docker Hub image refs (e.g., ['nginx:latest', 'python:3.12-slim', 'node:20-alpine']).",
                },
                "dockerfile_content": {"type": "string"},
                "sbom_packages": {"type": "array", "items": {"type": "string"}},
                "sbom_json": {"type": "string"},
                "include_digest_drift_check": {"type": "boolean", "default": True},
                "include_osv": {"type": "boolean", "default": True},
                "include_cisa_kev": {"type": "boolean", "default": True},
                "require_multi_arch": {"type": "boolean", "default": False},
                "stale_days_threshold": {"type": "integer", "default": 180},
                "min_trust_score": {"type": "number", "default": 0.0},
                "sort_by": {
                    "type": "string",
                    "default": "trust_score_desc",
                    "description": "trust_score_desc, risk_score_desc, freshness_days_asc, or size_mb_asc.",
                },
                "max_results": {"type": "integer", "default": 25},
                "max_budget_usd": {"type": "number"},
            },
        },
    },
    {
        "name": "inspect_dockerhub_image_tags",
        "description": (
            "Inspect a single Docker Hub official or community container image for tag push "
            "freshness, linux/amd64 and linux/arm64 manifest coverage, compressed size (MB), "
            "recent tags, and digest drift vs :latest."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "image": {
                    "type": "string",
                    "description": "Docker Hub image reference (e.g., 'python:3.12-slim' or 'bitnami/nginx:latest').",
                },
                "include_digest_drift_check": {"type": "boolean", "default": True},
                "max_budget_usd": {"type": "number"},
            },
            "required": ["image"],
        },
    },
    {
        "name": "lookup_osv_kev_packages",
        "description": (
            "Query Google OSV (/v1/query & /v1/querybatch) and cross-reference CISA KEV for "
            "SBOM packages (e.g. 'PyPI:requests==2.31.0', 'Debian:12:openssl@3.0.11-1~deb12u2', "
            "or CycloneDX/SPDX SBOM JSON)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom_packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Package/version specs or PURLs (e.g. ['PyPI:requests==2.31.0', 'Alpine:v3.18:openssl@3.1.4-r0']).",
                },
                "sbom_json": {
                    "type": "string",
                    "description": "Optional CycloneDX or SPDX JSON string.",
                },
                "include_cisa_kev": {"type": "boolean", "default": True},
                "max_budget_usd": {"type": "number"},
            },
        },
    },
    {
        "name": "audit_dockerfile_supply_chain",
        "description": (
            "Parse FROM base images and pinned pip/npm/apk dependencies from a Dockerfile and "
            "audit freshness, multi-arch coverage, floating tag usage, OSV CVEs, and CISA KEV hits."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dockerfile_content": {
                    "type": "string",
                    "description": "Raw Dockerfile content to inspect.",
                },
                "include_osv": {"type": "boolean", "default": True},
                "include_cisa_kev": {"type": "boolean", "default": True},
                "max_budget_usd": {"type": "number"},
            },
            "required": ["dockerfile_content"],
        },
    },
    {
        "name": "get_container_osv_brief",
        "description": (
            "Generate CONTAINER_OSV_BRIEF.md executive Markdown report ranking container images "
            "and SBOMs by Security Trust Score (0-100), multi-arch coverage, digest drift, and CISA KEV alerts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "images": {"type": "array", "items": {"type": "string"}},
                "dockerfile_content": {"type": "string"},
                "sbom_packages": {"type": "array", "items": {"type": "string"}},
                "sort_by": {"type": "string", "default": "trust_score_desc"},
                "max_results": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "list_container_osv_sources",
        "description": (
            "List official Docker Hub v2, Google OSV, and CISA KEV endpoints, DNS-pinned HTTPS "
            "SSRF allowlist rules, Zero-PII controls, 0-100 security trust pillars, and Apify PPE rates."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "container-osv://sources",
        "name": "Official Docker Hub, Google OSV & CISA KEV Endpoints",
        "description": "Allowlisted endpoints, DNS-pinned SSRF controls, Zero-PII controls, and scoring pillars.",
        "mimeType": "application/json",
    },
    {
        "uri": "container-osv://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event definitions and USD rates.",
        "mimeType": "application/json",
    },
]


class ContainerOsvRadarMcpServer:
    """Stateless JSON-RPC 2.0 MCP Server wrapping ContainerOsvRadarEngine (stdio + HTTP)."""

    def __init__(self, engine: Optional[ContainerOsvRadarEngine] = None) -> None:
        self._engine = engine or ContainerOsvRadarEngine()

    def handle_request(self, request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(request, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "container-image-osv-dockerhub-radar-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        env_ua = os.environ.get("CONTAINER_OSV_RADAR_USER_AGENT")

        if tool_name == "list_container_osv_sources":
            return self._tool_ok(req_id, get_supported_sources_catalog())

        if tool_name == "analyze_container_images":
            config = ContainerRadarConfig.from_input(arguments, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "inspect_dockerhub_image_tags":
            image = str(arguments.get("image") or "").strip()
            if not image:
                return self._error(req_id, -32602, "Missing required argument: image.")
            merged = dict(arguments)
            merged["images"] = [image]
            merged["max_results"] = 1
            config = ContainerRadarConfig.from_input(merged, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "lookup_osv_kev_packages":
            has_pkgs = bool(arguments.get("sbom_packages") or arguments.get("sbom_json"))
            if not has_pkgs:
                return self._error(
                    req_id,
                    -32602,
                    "Missing required argument: sbom_packages or sbom_json.",
                )
            merged = dict(arguments)
            merged["images"] = []
            merged["include_osv"] = True
            config = ContainerRadarConfig.from_input(merged, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "audit_dockerfile_supply_chain":
            df = str(arguments.get("dockerfile_content") or "").strip()
            if not df:
                return self._error(
                    req_id, -32602, "Missing required argument: dockerfile_content."
                )
            merged = dict(arguments)
            merged["images"] = []
            config = ContainerRadarConfig.from_input(merged, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "get_container_osv_brief":
            config = ContainerRadarConfig.from_input(arguments, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": result.markdown_brief}],
                    "structuredContent": {
                        "run_timestamp": result.run_timestamp,
                        "total_returned": result.total_returned,
                        "billing": result.billing,
                        "markdown_brief": result.markdown_brief,
                    },
                    "isError": False,
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

    def _tool_ok(self, req_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(payload, indent=2, ensure_ascii=True),
                    }
                ],
                "structuredContent": payload,
                "isError": False,
            },
        )

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "container-osv://sources":
            text = json.dumps(
                get_supported_sources_catalog(), indent=2, ensure_ascii=True
            )
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        if uri == "container-osv://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
                out_stream.flush()

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def make_mcp_http_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[ContainerOsvRadarEngine] = None,
) -> ThreadingHTTPServer:
    """Create a Hosted/Streamable JSON-RPC 2.0 HTTP server wrapping ContainerOsvRadarMcpServer."""
    mcp = ContainerOsvRadarMcpServer(engine=engine)

    class _McpHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/health", "/healthz"):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "server": "container-image-osv-dockerhub-radar-mcp",
                        "version": __version__,
                        "mcp_endpoint": "/mcp",
                    },
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > 1_048_576:
                self._send_json(400, {"error": "Invalid request body size"})
                return
            raw = self.rfile.read(length)
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    },
                )
                return
            resp = mcp.handle_request(req_obj)
            if resp is None:
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(200, resp)

    return ThreadingHTTPServer((host, port), _McpHttpHandler)


def run_mcp_stdio(engine: Optional[ContainerOsvRadarEngine] = None) -> int:
    server = ContainerOsvRadarMcpServer(engine=engine)
    server.serve_stdio()
    return 0


def run_mcp_http(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[ContainerOsvRadarEngine] = None,
) -> int:
    httpd = make_mcp_http_server(host=host, port=port, engine=engine)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
