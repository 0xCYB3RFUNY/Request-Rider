"""Regression tests for verified bug-bounty fixes BB-02, BB-03, BB-07, BB-08, BB-09."""

import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from lab.agent_security import classify_tool_risk
from lab.agent_tools_p1 import tool_harness2_run_demo, tool_report_ingest
from lab.fusion_report import generate_fusion_html_report
from lab.xml_exports import import_xml_into_metasploit


class BB02ReportIngestContainmentTests(SimpleTestCase):
    def test_rejects_arbitrary_host_files_and_disallowed_extensions(self) -> None:
        for bad_path in ("/etc/passwd", "/etc/hosts", "/tmp/secret.key", "/tmp/private.pem"):
            res = tool_report_ingest({"path": bad_path})
            self.assertEqual(res["status"], "error", f"expected refusal for {bad_path}")

    def test_accepts_valid_report_inside_temp_directory(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", encoding="utf-8", delete=False) as fh:
            fh.write('{"findings": [{"title": "demo", "url": "https://example.test/a"}]}')
            tmp_path = fh.name
        try:
            res = tool_report_ingest({"path": tmp_path})
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["findings_count"], 1)
        finally:
            os.unlink(tmp_path)


class BB03FusionReportXSSTests(SimpleTestCase):
    def test_escapes_script_breakout_and_html_tags_across_all_sections(self) -> None:
        marker_tag = "<img src=x onerror=alert(1)>"
        breakout = "</script><script>alert(2)</script>"
        fusion_data = {
            "project": {"name": f"Proj {marker_tag}", "target": f"https://example.test/{marker_tag}"},
            "generated_at": "2026-11-30T20:00:00Z",
            "security_score": 80,
            "grade": "B",
            "severity_summary": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "total": 1},
            "levels_summary": {
                "level1_active_scan": 1,
                "level2_corpus": 0,
                "level3_dom_and_assets": 0,
                "level4_ai_compound_chains": 1,
            },
            "owasp_breakdown": {f"A03 {marker_tag}": 1},
            "network_hosts": [
                {
                    "ip_address": f"10.0.0.1 {marker_tag}",
                    "hostname": f"host-{marker_tag}",
                    "os_name": f"Linux {marker_tag}",
                    "os_accuracy": 95,
                    "services": [
                        {
                            "port": 443,
                            "protocol": "tcp",
                            "state": "open",
                            "name": f"https {marker_tag}",
                            "product": f"nginx {marker_tag}",
                            "version": "1.25",
                            "vulns": [{"cve": f"CVE-2026-0001 {marker_tag}", "cvss": 9.8}],
                        }
                    ],
                }
            ],
            "compound_chains": [
                {
                    "title": f"Chain {marker_tag}",
                    "severity": "CRITICAL",
                    "mechanism": f"Mech {marker_tag}",
                    "endpoint": f"https://example.test/{marker_tag}",
                    "participating_levels": ["L1"],
                    "remediation": f"Fix {marker_tag}",
                }
            ],
            "unified_findings": [
                {
                    "severity": "CRITICAL",
                    "level": "L1: Active",
                    "module": "xss",
                    "title": f"Title {breakout}",
                    "method": "GET",
                    "endpoint": f"https://example.test/?q={marker_tag}",
                    "owasp_category": "A03:2021-Injection",
                    "description": f"Desc {marker_tag}",
                    "remediation": f"Rem {marker_tag}",
                    "evidence": f"Ev {breakout}",
                    "poc_curl": f"curl 'https://example.test/?q={marker_tag}'",
                }
            ],
        }
        rendered = generate_fusion_html_report(fusion_data, lang="en")
        self.assertNotIn(marker_tag, rendered)
        self.assertNotIn(breakout, rendered)
        self.assertIn("\\u003c/script\\u003e", rendered)
        self.assertIn("function escapeHtml(", rendered)


class BB07Harness2OutputDirAndRiskTests(SimpleTestCase):
    def test_harness2_run_demo_classified_as_destructive(self) -> None:
        self.assertEqual(classify_tool_risk("harness2_run_demo"), "destructive")

    def test_rejects_output_dir_outside_sandbox(self) -> None:
        for bad_dir in ("/etc/rr_bad", "/tmp/harness2_runs/../../etc/rr_bad", "/var/tmp/outside"):
            res = tool_harness2_run_demo({"k": 1, "output_dir": bad_dir})
            self.assertEqual(res["status"], "error", f"expected refusal for {bad_dir}")
            self.assertIn("must reside inside", res["message"])


class BB08ComparerRestoreNoRawInnerHTMLTests(SimpleTestCase):
    def test_comparer_restore_does_not_assign_raw_state_output_to_innerhtml(self) -> None:
        tpl_path = Path(__file__).resolve().parents[1] / "templates" / "lab" / "includes" / "_active_scanner_logic.html"
        source = tpl_path.read_text(encoding="utf-8")
        self.assertNotIn(": state.output;", source)


class BB09MetasploitWorkspaceSanitizationTests(SimpleTestCase):
    def test_strips_leading_dash_and_quotes_msfconsole_arguments(self) -> None:
        fake_proc = MagicMock(returncode=0, stdout="Imported", stderr="")
        with patch("lab.xml_exports.subprocess.run", return_value=fake_proc) as mocked_run:
            result = import_xml_into_metasploit("<MetasploitV4/>", workspace="--delete-all")
        self.assertTrue(result["ok"])
        self.assertEqual(result["workspace"], "delete-all")
        cmd = mocked_run.call_args[0][0]
        self.assertIn('workspace -a "delete-all"; db_import "', cmd[3])
