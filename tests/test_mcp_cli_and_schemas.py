"""Unit tests for MCP stdio/HTTP server, CLI, and Apify schema contracts."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from src.engine import ContainerOsvRadarEngine
from src.main import run_cli
from src.mcp_server import ContainerOsvRadarMcpServer, make_mcp_http_server
from tests.test_engine_and_scoring import _StubFetcher, _build_default_routes, _fixed_now

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


class McpCliAndSchemaTests(unittest.TestCase):
    def _stub_engine(self) -> ContainerOsvRadarEngine:
        return ContainerOsvRadarEngine(
            fetcher=_StubFetcher(_build_default_routes()),  # type: ignore[arg-type]
            now_fn=_fixed_now,
        )

    def test_mcp_stdio_protocol_and_all_tools(self) -> None:
        server = ContainerOsvRadarMcpServer(engine=self._stub_engine())
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "container-osv://pricing"},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "analyze_container_images",
                    "arguments": {"images": ["nginx:latest", "python:3.12-slim"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "inspect_dockerhub_image_tags",
                    "arguments": {"image": "python:3.12-slim"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "lookup_osv_kev_packages",
                    "arguments": {"sbom_packages": ["PyPI:requests==2.31.0"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "audit_dockerfile_supply_chain",
                    "arguments": {
                        "dockerfile_content": "FROM python:3.12-slim\nRUN pip install requests==2.31.0\n"
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "get_container_osv_brief",
                    "arguments": {"images": ["nginx:latest"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "list_container_osv_sources", "arguments": {}},
            },
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()
        server.serve_stdio(stdin=stdin, stdout=stdout)

        responses = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 10)
        self.assertEqual(
            responses[0]["result"]["serverInfo"]["name"],
            "container-image-osv-dockerhub-radar-mcp",
        )
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "analyze_container_images",
                "inspect_dockerhub_image_tags",
                "lookup_osv_kev_packages",
                "audit_dockerfile_supply_chain",
                "get_container_osv_brief",
                "list_container_osv_sources",
            ],
        )

        pricing = json.loads(responses[3]["result"]["contents"][0]["text"])
        self.assertEqual(pricing["pricingModel"], "PAY_PER_EVENT")

        analyzed = responses[4]["result"]["structuredContent"]
        self.assertEqual(analyzed["total_returned"], 2)

        single_img = responses[5]["result"]["structuredContent"]
        self.assertEqual(single_img["profiles"][0]["image_ref"], "library/python:3.12-slim")

        sbom_only = responses[6]["result"]["structuredContent"]
        self.assertEqual(sbom_only["profiles"][0]["profile_kind"], "sbom_audit")
        self.assertEqual(sbom_only["total_osv_vulns"], 1)

        df_audit = responses[7]["result"]["structuredContent"]
        self.assertEqual(df_audit["dockerfile_base_images"], ["python:3.12-slim"])
        self.assertEqual(df_audit["total_osv_vulns"], 1)

        brief_text = responses[8]["result"]["content"][0]["text"]
        self.assertIn("CONTAINER_OSV_BRIEF.md", brief_text)

        catalog = responses[9]["result"]["structuredContent"]
        self.assertEqual(len(catalog["official_apis"]), 3)
        self.assertEqual(
            sorted(catalog["ssrf_allowlist"].keys()),
            ["api.osv.dev", "hub.docker.com", "www.cisa.gov"],
        )

    def test_mcp_http_server_health_and_rpc(self) -> None:
        httpd = make_mcp_http_server(host="127.0.0.1", port=0, engine=self._stub_engine())
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(
                    health["server"], "container-image-osv-dockerhub-radar-mcp"
                )

            payload = json.dumps(
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}}
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                rpc = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(rpc["result"]["tools"]), 6)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cli_export_and_actor_schemas_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = Path(tmpdir) / "out.json"
            out_md = Path(tmpdir) / "brief.md"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = run_cli(
                    [
                        "--images",
                        "nginx:latest,python:3.12-slim",
                        "--sbom-packages",
                        "PyPI:requests==2.31.0",
                        "--format",
                        "markdown",
                        "--output-json",
                        str(out_json),
                        "--output-md",
                        str(out_md),
                    ],
                    engine=self._stub_engine(),
                )
            self.assertEqual(code, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            parsed_json = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["total_returned"], 2)
            self.assertIn("CONTAINER_OSV_BRIEF.md", buf.getvalue())

        for schema_name in (
            "actor.json",
            "input_schema.json",
            "output_schema.json",
            "dataset_schema.json",
            "pay_per_event_plan.json",
        ):
            data = json.loads((PACKAGE_ROOT / ".actor" / schema_name).read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)


if __name__ == "__main__":
    unittest.main()
