"""Tests for the Habblaud-inspired Local CLI Agents bridge, API views, and UI."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from django.test import RequestFactory

from lab.local_cli_agents import (
    CLI_AGENT_SPECS,
    LocalCLIAgentError,
    LocalCLIAgentManager,
    append_timeline_event,
    build_agent_command,
    detect_permission_prompt,
    read_timeline_events,
    strip_ansi,
    validate_model_name,
    validate_resume_session_id,
    validate_working_dir,
)
from lab.local_cli_views import (
    local_cli_agents_list,
    local_cli_session_control,
    local_cli_session_detail,
    local_cli_session_message,
    local_cli_session_permission,
    local_cli_sessions,
    local_cli_timeline,
)


ROOT = Path(__file__).resolve().parents[1]


class LocalCLIAgentsValidationTests(unittest.TestCase):
    def test_strip_ansi_removes_escape_sequences(self):
        raw = "\x1b[32mHello\x1b[0m \x1b]0;title\x07World\r\n"
        self.assertEqual(strip_ansi(raw), "Hello World\n")
        spinner = "pulling ⠋\rpulling ⠙\rDone!\n"
        self.assertEqual(strip_ansi(spinner), "Done!\n")

    def test_detect_permission_prompt_recognizes_common_cli_prompts(self):
        self.assertIsNotNone(
            detect_permission_prompt("Tool bash: ls -la\nDo you want to proceed? [y/n]")
        )
        self.assertIsNotNone(
            detect_permission_prompt("Permission required: Allow this command to run?")
        )
        self.assertIsNone(detect_permission_prompt("Compiling TypeScript project...\nDone in 1.2s."))

    def test_model_and_resume_id_reject_flag_injection(self):
        self.assertEqual(validate_model_name("qwen2.5:3b"), "qwen2.5:3b")
        self.assertEqual(validate_resume_session_id("abc-123_xyz"), "abc-123_xyz")
        with self.assertRaises(LocalCLIAgentError):
            validate_model_name("--evil-flag")
        with self.assertRaises(LocalCLIAgentError):
            validate_resume_session_id("-rf")

    def test_build_agent_command_builds_expected_argv_without_shell(self):
        codex_turn = build_agent_command(
            CLI_AGENT_SPECS["codex"], "/usr/bin/codex", mode="turn", model="o3", prompt="audit"
        )
        self.assertEqual(codex_turn, ["/usr/bin/codex", "exec", "-m", "o3", "audit"])

        claude_resume = build_agent_command(
            CLI_AGENT_SPECS["claude"],
            "/usr/bin/claude",
            mode="pty",
            resume_session_id="sess_42",
        )
        self.assertEqual(claude_resume, ["/usr/bin/claude", "--resume", "sess_42"])

        agy_turn = build_agent_command(
            CLI_AGENT_SPECS["agy"], "/usr/bin/agy", mode="turn", model="gemini", prompt="hi"
        )
        self.assertEqual(agy_turn, ["/usr/bin/agy", "--model", "gemini", "-p", "hi"])

        ollama_turn = build_agent_command(
            CLI_AGENT_SPECS["ollama"], "/usr/bin/ollama", mode="turn", model="llama3.1", prompt="ping"
        )
        self.assertEqual(ollama_turn, ["/usr/bin/ollama", "run", "llama3.1", "ping"])

    def test_validate_working_dir_enforces_allowed_roots_when_set(self):
        with tempfile.TemporaryDirectory() as allowed_dir, tempfile.TemporaryDirectory() as outside_dir:
            with mock.patch.dict(os.environ, {"RR_CLI_AGENT_ALLOWED_ROOTS": allowed_dir}):
                self.assertEqual(validate_working_dir(allowed_dir), os.path.realpath(allowed_dir))
                with self.assertRaises(LocalCLIAgentError):
                    validate_working_dir(outside_dir)

    def test_timeline_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            append_timeline_event(
                "message_sent",
                session_id="s1",
                agent_id="claude",
                summary="Authorization: Bearer super_secret_token_1234567890",
                timeline_dir=tdir,
            )
            events = read_timeline_events(limit=10, timeline_dir=tdir)
            self.assertEqual(len(events), 1)
            self.assertIn("[REDACTED]", events[0]["summary"])
            self.assertNotIn("super_secret_token_1234567890", events[0]["summary"])


class LocalCLIAgentsLivePTYAndTurnTests(unittest.TestCase):
    def _create_fake_cli_script(self, directory: Path, name: str, body: str) -> Path:
        py_path = directory / f"{name}.py"
        py_path.write_text(body, encoding="utf-8")
        wrapper = directory / name
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        return wrapper

    def test_pty_session_chat_permission_and_control(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            fake_claude = self._create_fake_cli_script(
                tdir,
                "fake_claude.py",
                (
                    "import sys\n"
                    "if '--version' in sys.argv:\n"
                    "    print('claude 1.2.3-test')\n"
                    "    sys.exit(0)\n"
                    "print('Claude ready', flush=True)\n"
                    "while True:\n"
                    "    line = sys.stdin.readline()\n"
                    "    if not line:\n"
                    "        break\n"
                    "    cmd = line.strip()\n"
                    "    if cmd == 'need_perm':\n"
                    "        print('Do you want to proceed? [y/n]', flush=True)\n"
                    "    elif cmd == 'y':\n"
                    "        print('APPROVED_OK', flush=True)\n"
                    "    elif cmd == 'quit':\n"
                    "        break\n"
                    "    elif cmd:\n"
                    "        print(f'ECHO:{cmd}', flush=True)\n"
                ),
            )
            manager = LocalCLIAgentManager(timeline_dir=tdir / "tl")
            with mock.patch.dict(os.environ, {"RR_CLI_AGENT_CLAUDE_BIN": str(fake_claude)}):
                listing = manager.list_agents(include_external_sessions=False)
                claude_entry = next(a for a in listing["agents"] if a["agent_id"] == "claude")
                self.assertTrue(claude_entry["available"])
                self.assertEqual(claude_entry["version"], "claude 1.2.3-test")

                session = manager.create_session(agent_id="claude", mode="pty", cwd=tmpdir)
                try:
                    # Wait for initial banner
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        if "Claude ready" in session.get_terminal_tail():
                            break
                        time.sleep(0.05)
                    self.assertIn("Claude ready", session.get_terminal_tail())

                    # Send normal message
                    session.send_message("hello_world")
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        if "ECHO:hello_world" in session.get_terminal_tail():
                            break
                        time.sleep(0.05)
                    self.assertIn("ECHO:hello_world", session.get_terminal_tail())

                    # Trigger Habblaud-style permission prompt
                    session.send_message("need_perm")
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        if session.state == "awaiting_permission":
                            break
                        time.sleep(0.05)
                    self.assertEqual(session.state, "awaiting_permission")
                    self.assertIsNotNone(session.pending_permission)

                    # Approve permission via API method
                    session.respond_permission("approve")
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        if "APPROVED_OK" in session.get_terminal_tail():
                            break
                        time.sleep(0.05)
                    self.assertIn("APPROVED_OK", session.get_terminal_tail())
                finally:
                    manager.close_session(session.session_id, remove=True)

    def test_turn_mode_executes_and_collects_reply(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            fake_ollama = self._create_fake_cli_script(
                tdir,
                "fake_ollama.py",
                (
                    "import sys\n"
                    "if '--version' in sys.argv:\n"
                    "    print('ollama version 0.5.0')\n"
                    "    sys.exit(0)\n"
                    "if 'list' in sys.argv:\n"
                    "    print('NAME ID SIZE\\nllama3.1 abc 4GB')\n"
                    "    sys.exit(0)\n"
                    "prompt = sys.argv[-1]\n"
                    "print(f'REPLY:{prompt}', flush=True)\n"
                ),
            )
            manager = LocalCLIAgentManager(timeline_dir=tdir / "tl")
            with mock.patch.dict(os.environ, {"RR_CLI_AGENT_OLLAMA_BIN": str(fake_ollama)}):
                session = manager.create_session(
                    agent_id="ollama", mode="turn", model="llama3.1", cwd=tmpdir
                )
                session.send_message("check headers")
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    detail = session.to_detail()
                    if any("REPLY:check headers" in m.get("content", "") for m in detail["messages"]):
                        break
                    time.sleep(0.05)
                detail = session.to_detail()
                self.assertTrue(
                    any("REPLY:check headers" in m.get("content", "") for m in detail["messages"])
                )
                manager.close_session(session.session_id, remove=True)


class LocalCLIViewsAndUITests(unittest.TestCase):
    def setUp(self):
        self.rf = RequestFactory()

    def test_views_crud_and_error_handling(self):
        req = self.rf.get("/api/agent/local-cli/agents?include_external=0")
        resp = local_cli_agents_list(req)
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.content)
        self.assertTrue(body["ok"])
        self.assertEqual([a["agent_id"] for a in body["agents"]], ["codex", "claude", "agy", "ollama"])

        # Unknown agent returns 400
        bad_req = self.rf.post(
            "/api/agent/local-cli/sessions",
            data=json.dumps({"agent_id": "unknown_cli"}),
            content_type="application/json",
        )
        bad_req._dont_enforce_csrf_checks = True
        bad_resp = local_cli_sessions(bad_req)
        self.assertEqual(bad_resp.status_code, 400)

        # Missing session returns 404
        miss_req = self.rf.get("/api/agent/local-cli/sessions/doesnotexist")
        miss_resp = local_cli_session_detail(miss_req, "doesnotexist")
        self.assertEqual(miss_resp.status_code, 404)

        # Timeline endpoint returns 200
        tl_req = self.rf.get("/api/agent/local-cli/timeline?limit=10")
        tl_resp = local_cli_timeline(tl_req)
        self.assertEqual(tl_resp.status_code, 200)

    def test_ui_template_logic_and_styles_have_local_cli_office(self):
        ai_html = (ROOT / "templates" / "lab" / "tabs" / "_ai.html").read_text(encoding="utf-8")
        index_html = (ROOT / "templates" / "lab" / "index.html").read_text(encoding="utf-8")
        logic_js = (ROOT / "templates" / "lab" / "includes" / "_active_scanner_logic.html").read_text(
            encoding="utf-8"
        )
        # Clean dropdown integration: no separate office pane cluttering the UI
        self.assertNotIn('id="ai-local-cli-pane"', ai_html)
        self.assertNotIn('value="cli_ollama"', ai_html)
        self.assertNotIn('value="cli_ollama"', index_html)
        for cli_provider in ("cli_codex", "cli_claude", "cli_agy"):
            self.assertIn(f'value="{cli_provider}"', ai_html)
            self.assertIn(f'value="{cli_provider}"', index_html)
            self.assertIn(cli_provider, logic_js)

    def test_generate_agent_chat_routes_cli_providers_to_local_cli(self):
        from lab.agent_services import generate_agent_chat

        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            py_path = tdir / "fake_claude_chat.py"
            py_path.write_text(
                "import sys\nprint('CLI_CHAT_OK:' + sys.argv[-1], flush=True)\n",
                encoding="utf-8",
            )
            wrapper = tdir / "claude_bin"
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)

            with mock.patch.dict(os.environ, {"RR_CLI_AGENT_CLAUDE_BIN": str(wrapper)}):
                res = generate_agent_chat(
                    [{"role": "user", "content": "check auth"}],
                    provider="cli_claude",
                )
            self.assertIn("CLI_CHAT_OK:check auth", res["message"])

    def test_cli_ollama_auto_selects_installed_model(self):
        from lab.local_cli_agents import run_cli_chat_turn

        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            py_path = tdir / "fake_ollama_auto.py"
            py_path.write_text(
                (
                    "import sys\n"
                    "if sys.argv[1] == 'list':\n"
                    "    print('NAME ID SIZE\\nllama3.2:3b abc 2GB')\n"
                    "    sys.exit(0)\n"
                    "print('MODEL=' + sys.argv[2] + ':' + sys.argv[-1], flush=True)\n"
                ),
                encoding="utf-8",
            )
            wrapper = tdir / "ollama_bin"
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)

            with mock.patch.dict(os.environ, {"RR_CLI_AGENT_OLLAMA_BIN": str(wrapper)}):
                with mock.patch("urllib.request.urlopen", side_effect=OSError("no daemon")):
                    res = run_cli_chat_turn(
                        "ollama",
                        [{"role": "user", "content": "hello"}],
                        model="",
                    )
                    res_cached = run_cli_chat_turn(
                        "ollama",
                        [{"role": "user", "content": "hello2"}],
                        model="llama3.1",
                    )
            self.assertIn("MODEL=llama3.2:3b:hello", res["message"])
            self.assertIn("MODEL=llama3.2:3b:hello2", res_cached["message"])

    def test_views_full_session_lifecycle_sse_and_evidence(self):
        from lab.local_cli_views import local_cli_session_stream

        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            py_path = tdir / "fake_codex.py"
            py_path.write_text(
                (
                    "import sys\n"
                    "if '--version' in sys.argv:\n"
                    "    print('codex 0.1.0-test')\n"
                    "    sys.exit(0)\n"
                    "print('CODEX_READY', flush=True)\n"
                    "for line in sys.stdin:\n"
                    "    s = line.strip()\n"
                    "    if s == 'exit_now':\n"
                    "        break\n"
                    "    if s:\n"
                    "        print('ACK:' + s, flush=True)\n"
                ),
                encoding="utf-8",
            )
            wrapper = tdir / "codex_bin"
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)

            with mock.patch.dict(os.environ, {"RR_CLI_AGENT_CODEX_BIN": str(wrapper)}):
                create_req = self.rf.post(
                    "/api/agent/local-cli/sessions",
                    data=json.dumps({"agent_id": "codex", "mode": "pty", "cwd": tmpdir}),
                    content_type="application/json",
                )
                create_req._dont_enforce_csrf_checks = True
                create_resp = local_cli_sessions(create_req)
                self.assertEqual(create_resp.status_code, 201)
                sid = json.loads(create_resp.content)["session"]["session_id"]

                try:
                    # Send message with attached evidence
                    msg_req = self.rf.post(
                        f"/api/agent/local-cli/sessions/{sid}/message",
                        data=json.dumps({
                            "text": "analyze_target",
                            "context": {"attached_evidence": {"repeater": {"url": "https://example.test"}}},
                        }),
                        content_type="application/json",
                    )
                    msg_req._dont_enforce_csrf_checks = True
                    msg_resp = local_cli_session_message(msg_req, sid)
                    self.assertEqual(msg_resp.status_code, 200)
                    self.assertTrue(json.loads(msg_resp.content)["ok"])

                    # Verify SSE stream emits snapshot event
                    stream_req = self.rf.get(f"/api/agent/local-cli/sessions/{sid}/stream")
                    stream_resp = local_cli_session_stream(stream_req, sid)
                    self.assertEqual(stream_resp.status_code, 200)
                    self.assertEqual(stream_resp["Content-Type"], "text/event-stream")
                    self.assertEqual(stream_resp["Cache-Control"], "no-cache")
                    first_chunk = next(iter(stream_resp.streaming_content)).decode("utf-8")
                    self.assertIn("event: snapshot", first_chunk)
                    self.assertIn(sid, first_chunk)
                    stream_resp.close()

                    # Verify control resize & terminate
                    resize_req = self.rf.post(
                        f"/api/agent/local-cli/sessions/{sid}/control",
                        data=json.dumps({"action": "resize", "cols": 100, "rows": 30}),
                        content_type="application/json",
                    )
                    resize_req._dont_enforce_csrf_checks = True
                    self.assertEqual(local_cli_session_control(resize_req, sid).status_code, 200)
                finally:
                    del_req = self.rf.delete(f"/api/agent/local-cli/sessions/{sid}?remove=1")
                    del_req._dont_enforce_csrf_checks = True
                    del_resp = local_cli_session_detail(del_req, sid)
                    self.assertEqual(del_resp.status_code, 200)

    def test_discover_external_sessions_skips_unsafe_ids(self):
        from lab.local_cli_agents import discover_external_sessions

        with tempfile.TemporaryDirectory() as fake_home:
            proj = Path(fake_home) / ".claude" / "projects" / "demo-app"
            proj.mkdir(parents=True)
            (proj / "safe-session-1.jsonl").write_text("{}\n", encoding="utf-8")
            (proj / "--evil-flag.jsonl").write_text("{}\n", encoding="utf-8")

            with mock.patch("pathlib.Path.home", return_value=Path(fake_home)):
                found = discover_external_sessions(limit=10)
            sids = [item["session_id"] for item in found]
            self.assertIn("safe-session-1", sids)
            self.assertNotIn("--evil-flag", sids)

    def test_ui_no_duplicate_ids_and_xss_escaped_in_js(self):
        import re

        ai_html = (ROOT / "templates" / "lab" / "tabs" / "_ai.html").read_text(encoding="utf-8")
        ids = re.findall(r'\bid="([^"]+)"', ai_html)
        self.assertEqual(len(ids), len(set(ids)), f"Duplicate IDs found in _ai.html: {ids}")


if __name__ == "__main__":
    unittest.main()
