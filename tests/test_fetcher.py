"""Unit tests for DNS-pinned SSRF protection, bounded reads, and HTTP error handling."""

from __future__ import annotations

import gzip
import io
import json
import unittest
import urllib.error
import urllib.request

from src.fetcher import (
    EndpointBlockedError,
    FetchError,
    HttpNotFoundError,
    RateLimitError,
    SSRFBlockedError,
    SafeContainerOsvFetcher,
    _decode_bounded_response,
    validate_and_resolve_url,
)


def _public_dns(_host: str, _port: int):
    return ["93.184.216.34"]


class _FakeResponse:
    def __init__(
        self,
        body: bytes,
        status: int = 200,
        url: str = "https://hub.docker.com/v2/repositories/library/nginx/",
        headers: dict | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self._url = url
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_args) -> None:
        return None


class FetcherSsrfTests(unittest.TestCase):
    def test_allows_exact_official_endpoints(self) -> None:
        for url in [
            "https://hub.docker.com/v2/repositories/library/nginx/tags/latest",
            "https://api.osv.dev/v1/query",
            "https://api.osv.dev/v1/querybatch",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ]:
            cleaned, host, ips = validate_and_resolve_url(
                url, resolve_dns=True, dns_resolver=_public_dns
            )
            self.assertEqual(cleaned, url)
            self.assertIn(host, ("hub.docker.com", "api.osv.dev", "www.cisa.gov"))
            self.assertEqual(ips, ["93.184.216.34"])

    def test_blocks_off_allowlist_hosts_schemes_paths_and_private_ips(self) -> None:
        bad_urls = [
            "http://hub.docker.com/v2/repositories/library/nginx/",
            "https://hub.docker.com:8443/v2/repositories/library/nginx/",
            "https://ghcr.io/v2/org/repo/tags/latest",
            "https://169.254.169.254/latest/meta-data/",
            "https://localhost/v2/repositories/library/nginx/",
            "https://hub.docker.com/v2/users/admin/",
            "https://hub.docker.com/v2/repositories/library/../secret/",
            "https://api.osv.dev/v1/vulns/CVE-2024-0001",
            "https://user:pass@hub.docker.com/v2/repositories/library/nginx/",
        ]
        for url in bad_urls:
            with self.assertRaises(SSRFBlockedError, msg=f"Should block: {url}"):
                validate_and_resolve_url(url, resolve_dns=True, dns_resolver=_public_dns)

        for private_ip in ("127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "::1"):
            with self.assertRaises(SSRFBlockedError):
                validate_and_resolve_url(
                    "https://hub.docker.com/v2/repositories/library/nginx/",
                    resolve_dns=True,
                    dns_resolver=lambda _h, _p, ip=private_ip: [ip],
                )

    def test_gzip_decompression_ceiling(self) -> None:
        raw = gzip.compress(b'{"ok": true}' * 50)
        decoded = _decode_bounded_response(raw, "gzip", max_bytes=1024)
        self.assertTrue(decoded.startswith(b'{"ok": true}'))

        big_raw = gzip.compress(b"A" * 5000)
        with self.assertRaises(FetchError):
            _decode_bounded_response(big_raw, "gzip", max_bytes=1024)

    def test_post_json_and_429_retry_after_and_non_bypass_errors(self) -> None:
        calls = {"count": 0}
        sleeps = []

        class _Opener:
            def open(self, req: urllib.request.Request, timeout: float = 10.0):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise urllib.error.HTTPError(
                        req.full_url, 429, "Too Many Requests", {"Retry-After": "0.25"}, None
                    )
                return _FakeResponse(
                    json.dumps({"vulns": [{"id": "GHSA-1234"}]}).encode("utf-8"),
                    url=req.full_url,
                )

        ticks = iter([1.0, 2.0, 3.0, 4.0, 5.0])
        fetcher = SafeContainerOsvFetcher(
            max_retries=2,
            dns_resolver=_public_dns,
            sleep_fn=sleeps.append,
            clock_fn=lambda: next(ticks),
            opener_factory=lambda: _Opener(),  # type: ignore[return-value]
        )
        res = fetcher.post_json_with_meta(
            "https://api.osv.dev/v1/query",
            {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"},
        )
        self.assertEqual(res.data["vulns"][0]["id"], "GHSA-1234")
        self.assertEqual(calls["count"], 2)
        self.assertEqual(sleeps, [0.25])

        class _ErrOpener:
            def __init__(self, code: int) -> None:
                self._code = code

            def open(self, req: urllib.request.Request, timeout: float = 10.0):
                raise urllib.error.HTTPError(req.full_url, self._code, "Err", {}, None)

        f404 = SafeContainerOsvFetcher(
            dns_resolver=_public_dns,
            opener_factory=lambda: _ErrOpener(404),  # type: ignore[return-value]
        )
        with self.assertRaises(HttpNotFoundError):
            f404.get_json_with_meta("https://hub.docker.com/v2/repositories/library/missing/")

        f403 = SafeContainerOsvFetcher(
            dns_resolver=_public_dns,
            opener_factory=lambda: _ErrOpener(403),  # type: ignore[return-value]
        )
        with self.assertRaises(EndpointBlockedError):
            f403.get_json_with_meta("https://hub.docker.com/v2/repositories/library/private/")

        f429 = SafeContainerOsvFetcher(
            max_retries=0,
            dns_resolver=_public_dns,
            opener_factory=lambda: _ErrOpener(429),  # type: ignore[return-value]
        )
        with self.assertRaises(RateLimitError):
            f429.get_json_with_meta("https://hub.docker.com/v2/repositories/library/nginx/")


if __name__ == "__main__":
    unittest.main()
