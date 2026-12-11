"""Guarded live network smoke test for Docker Hub + Google OSV + CISA KEV."""

from __future__ import annotations

import os
import unittest

from src.engine import ContainerOsvRadarEngine
from src.models import ContainerRadarConfig


@unittest.skipUnless(
    os.environ.get("RUN_LIVE_TESTS") == "1",
    "Set RUN_LIVE_TESTS=1 to execute live network smoke checks.",
)
class LiveNetworkSmokeTests(unittest.TestCase):
    def test_live_dockerhub_osv_and_kev_smoke(self) -> None:
        engine = ContainerOsvRadarEngine()
        config = ContainerRadarConfig.from_input(
            {
                "images": ["nginx:latest", "python:3.12-slim"],
                "sbomPackages": ["PyPI:requests==2.31.0"],
            }
        )
        result = engine.run(config)
        self.assertEqual(result.total_returned, 2)
        self.assertGreaterEqual(result.total_osv_vulns, 1)
        by_ref = {p.image_ref: p for p in result.profiles}
        self.assertTrue(by_ref["library/nginx:latest"].multi_arch_supported)
        self.assertGreater(by_ref["library/nginx:latest"].pull_count, 1_000_000)
        self.assertTrue(by_ref["library/python:3.12-slim"].tag_digest.startswith("sha256:"))


if __name__ == "__main__":
    unittest.main()
