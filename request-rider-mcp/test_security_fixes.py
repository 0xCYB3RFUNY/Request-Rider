"""Regression tests for BB-02 and BB-07 in request-rider-mcp/server.py."""

import asyncio
import os
import tempfile
import unittest

import server as srv


class BB02AndBB07MCPSecurityTests(unittest.TestCase):
    def test_report_ingest_rejects_arbitrary_local_files(self) -> None:
        for bad_path in ("/etc/passwd", "/etc/hosts", "/tmp/demo.key"):
            res = asyncio.run(srv.report_ingest(path=bad_path))
            self.assertFalse(res.get("ok"), f"expected refusal for {bad_path}: {res}")
            self.assertEqual(res.get("reason"), "REPORT_PATH_FORBIDDEN")

    def test_report_ingest_allows_valid_report_in_temp_dir(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", encoding="utf-8", delete=False) as fh:
            fh.write('{"findings": [{"title": "sample"}]}')
            tmp_path = fh.name
        try:
            res = asyncio.run(srv.report_ingest(path=tmp_path))
            self.assertTrue(res.get("ok"), f"expected success for valid temp json: {res}")
        finally:
            os.unlink(tmp_path)

    def test_harness2_run_demo_rejects_outside_output_dir(self) -> None:
        for bad_dir in ("/etc/rr_mcp_bad", "/tmp/harness2_runs/../../etc/bad"):
            res = asyncio.run(srv.harness2_run_demo(k=1, output_dir=bad_dir))
            self.assertFalse(res.get("ok"), f"expected refusal for {bad_dir}: {res}")
            self.assertEqual(res.get("reason"), "INVALID_OUTPUT_DIR")


if __name__ == "__main__":
    unittest.main()
