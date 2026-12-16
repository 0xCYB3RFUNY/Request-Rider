"""Regression tests for BB-04 in browser-worker/worker.py."""

import asyncio
import unittest
from unittest.mock import MagicMock

import worker


class BB04BrowserWorkerSecurityTests(unittest.TestCase):
    def test_headless_probe_rejects_non_http_schemes(self) -> None:
        for bad_url in ("file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "ftp://example.com/a"):
            ans = asyncio.run(
                worker.run_headless_probe(bad_url, timeout_ms=1000, dialog_timeout_ms=0, wait_load=False)
            )
            self.assertIn("INVALID_URL_SCHEME", ans["error"], f"expected refusal for {bad_url}")
            self.assertEqual(ans["body"], "")

    def test_internal_request_ok_handles_ipv4_localhost_and_ipv6_loopback(self) -> None:
        def check(host_header: str) -> bool:
            h = worker.Handler.__new__(worker.Handler)
            h.headers = {"Host": host_header}
            h.send_json = MagicMock()
            return h._internal_request_ok()

        self.assertTrue(check("127.0.0.1:8090"))
        self.assertTrue(check("localhost:8090"))
        self.assertTrue(check("[::1]:8090"))
        self.assertTrue(check("[::1]"))
        self.assertFalse(check("evil.example:8090"))
        self.assertFalse(check("127.0.0.1.evil.example:8090"))
        self.assertFalse(check(""))


if __name__ == "__main__":
    unittest.main()
