"""Local CLI Agents Bridge (Habblaud-inspired) for Request-Rider.

Allows operators to discover, launch, resume, monitor, and chat with local
terminal-based AI CLI agents directly from the Request-Rider UX/UI:
- Codex CLI (`codex`)
- Claude Code CLI (`claude`)
- Agy / Antigravity CLI (`agy` / `antigravity`)
- Ollama CLI (`ollama`)

Key capabilities inspired by marmottajr/habblaud:
1. Auto-discovery of installed local CLI agents, versions, local Ollama models,
   and resumable external Claude/Codex sessions on disk (read-only metadata).
2. Interactive PTY sessions (`pty.openpty()` + `subprocess.Popen(..., shell=False)`)
   with live streaming output, ANSI stripping for chat rendering, terminal view,
   permission prompt detection (raised-hand approve/always/deny), and raw signal
   controls (Ctrl+C, Enter, EOF, resize).
3. Structured Turn-based chat sessions (non-interactive prompt turns) with live
   streaming stdout/stderr and optional attached Request-Rider evidence context.
4. Lightweight JSONL activity timeline (`data/cli_agents/timeline-YYYYMMDD.jsonl`).

Security invariants (AGENTS.md):
- NEVER uses `shell=True`. Every subprocess uses explicit argv lists.
- Strict allowlist of agent IDs (`codex`, `claude`, `agy`, `ollama`).
- Strict regex validation for `model` and `resume_session_id` (rejects leading `-`).
- Working directory validation and optional root containment (`RR_CLI_AGENT_ALLOWED_ROOTS`).
- Secret redaction before writing timeline previews.
- Clean process group termination and `atexit` cleanup (zero orphan processes).
"""

from __future__ import annotations

import atexit
import fcntl
import json
import logging
import os
import pty
import queue
import re
import select
import shutil
import signal
import struct
import subprocess
import termios
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .agent_security import redact_sensitive_text

logger = logging.getLogger(__name__)

# ---- Configuration & Security Constants -------------------------------------

LOCAL_CLI_ENABLED_ENV = "RR_LOCAL_CLI_AGENTS_ENABLED"
ALLOWED_ROOTS_ENV = "RR_CLI_AGENT_ALLOWED_ROOTS"

REPO_ROOT = Path(__file__).resolve().parents[2]
TIMELINE_DIR = REPO_ROOT / "data" / "cli_agents"

_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# ANSI CSI / OSC / single-char escape stripper for clean chat rendering.
_ANSI_ESCAPE_RE = re.compile(
    r"\x1B(?:"
    r"\[[0-?]*[ -/]*[@-~]"       # CSI sequences
    r"|\][^\x07\x1B]*(?:\x07|\x1B\\)"  # OSC sequences
    r"|[@-Z\\-_]"                # 2-byte Fe/Fs sequences
    r"|\([0-9A-Za-z]"            # charset selection
    r")"
)
_CONTROL_CLEAN_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Habblaud-inspired permission / approval prompt detector patterns.
_PERMISSION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("confirm_proceed", re.compile(r"(?i)\b(?:do you want to|would you like to|shall i)\s+(?:proceed|continue|run|execute|allow|apply)\b")),
    ("allow_tool_command", re.compile(r"(?i)\b(?:allow|approve|permit)\s+(?:this\s+)?(?:command|tool|action|edit|bash|shell|execution)\b")),
    ("yes_no_prompt", re.compile(r"(?i)(?:\[\s*y\s*/\s*n\s*\]|\(\s*y\s*/\s*n\s*\)|\(\s*yes\s*/\s*no\s*\)|approve\s*/\s*deny)")),
    ("permission_required", re.compile(r"(?i)\b(?:permission\s+required|requires?\s+(?:your\s+)?(?:approval|confirmation)|waiting\s+for\s+approval)\b")),
    ("claude_codex_choice", re.compile(r"(?i)(?:1\.\s*yes|allow\s+once.*allow\s+always|press\s+y\s+to\s+confirm)")),
)

MAX_TERMINAL_CHARS = 120_000
MAX_TRANSCRIPT_MESSAGES = 250
IDLE_QUIET_SECONDS = 2.0


class LocalCLIAgentError(ValueError):
    """Raised on invalid local CLI agent requests or execution failures."""


@dataclass(frozen=True)
class CLIAgentSpec:
    agent_id: str
    display_name: str
    short_name: str
    vendor: str
    description_uk: str
    description_en: str
    bin_candidates: Tuple[str, ...]
    env_bin_var: str
    accent: str
    icon: str
    default_model: str = ""
    supports_resume: bool = False
    supports_model_flag: bool = True
    version_args: Tuple[str, ...] = ("--version",)


CLI_AGENT_SPECS: Dict[str, CLIAgentSpec] = {
    "codex": CLIAgentSpec(
        agent_id="codex",
        display_name="OpenAI Codex CLI",
        short_name="Codex",
        vendor="OpenAI",
        description_uk="Локальний термінальний coding-агент OpenAI Codex (PTY, resume, queue/exec).",
        description_en="Local OpenAI Codex terminal coding agent (PTY, resume, exec).",
        bin_candidates=("codex",),
        env_bin_var="RR_CLI_AGENT_CODEX_BIN",
        accent="emerald",
        icon="⚡",
        default_model="",
        supports_resume=True,
        supports_model_flag=True,
    ),
    "claude": CLIAgentSpec(
        agent_id="claude",
        display_name="Claude Code CLI",
        short_name="Claude",
        vendor="Anthropic",
        description_uk="Локальний агент Claude Code із інтерактивними дозволами, PTY та --resume.",
        description_en="Local Claude Code CLI agent with interactive permissions, PTY, and --resume.",
        bin_candidates=("claude",),
        env_bin_var="RR_CLI_AGENT_CLAUDE_BIN",
        accent="amber",
        icon="🟠",
        default_model="",
        supports_resume=True,
        supports_model_flag=True,
    ),
    "agy": CLIAgentSpec(
        agent_id="agy",
        display_name="Agy CLI (Antigravity)",
        short_name="Agy",
        vendor="Antigravity",
        description_uk="Локальний CLI-агент Antigravity (agy) для інтерактивного чату та задач.",
        description_en="Local Antigravity (agy) CLI agent for interactive chat and engineering tasks.",
        bin_candidates=("agy", "antigravity"),
        env_bin_var="RR_CLI_AGENT_AGY_BIN",
        accent="purple",
        icon="✦",
        default_model="",
        supports_resume=False,
        supports_model_flag=True,
    ),
    "ollama": CLIAgentSpec(
        agent_id="ollama",
        display_name="Ollama CLI (Local)",
        short_name="Ollama",
        vendor="Ollama",
        description_uk="Локальний раннер LLM Ollama напряму через `ollama run` із автопідбором моделей.",
        description_en="Local Ollama LLM runner directly via `ollama run` with automatic model discovery.",
        bin_candidates=("ollama",),
        env_bin_var="RR_CLI_AGENT_OLLAMA_BIN",
        accent="cyan",
        icon="🦙",
        default_model="llama3.1",
        supports_resume=False,
        supports_model_flag=True,
    ),
}

AGENT_ORDER: Tuple[str, ...] = ("codex", "claude", "agy", "ollama")


# ---- Helper & Validation Functions ------------------------------------------


def is_local_cli_enabled() -> bool:
    """Return True unless explicitly disabled via RR_LOCAL_CLI_AGENTS_ENABLED=0."""
    raw = os.environ.get(LOCAL_CLI_ENABLED_ENV, "1").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def strip_ansi(text: str) -> str:
    """Remove ANSI terminal escape codes, carriage-return spinner overwrites, and control chars."""
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = cleaned.replace("\r\n", "\n")
    if "\r" in cleaned:
        cleaned = "\n".join(part.rsplit("\r", 1)[-1] for part in cleaned.split("\n"))
    cleaned = _CONTROL_CLEAN_RE.sub("", cleaned)
    return cleaned


def detect_permission_prompt(text: str) -> Optional[Dict[str, str]]:
    """Detect whether terminal output is asking the operator for approval/permission."""
    if not text:
        return None
    tail = strip_ansi(text)[-1200:]
    lines = [line.strip() for line in tail.splitlines() if line.strip()]
    if not lines:
        return None
    recent = "\n".join(lines[-8:])
    for kind, pattern in _PERMISSION_PATTERNS:
        if pattern.search(recent):
            snippet = "\n".join(lines[-4:])
            return {
                "kind": kind,
                "prompt": snippet[:500],
            }
    return None


def validate_agent_id(agent_id: str) -> CLIAgentSpec:
    key = str(agent_id or "").strip().lower()
    if key not in CLI_AGENT_SPECS:
        allowed = ", ".join(AGENT_ORDER)
        raise LocalCLIAgentError(f"unsupported local CLI agent {agent_id!r}; allowed: {allowed}")
    return CLI_AGENT_SPECS[key]


def validate_model_name(model: Optional[str]) -> str:
    cleaned = str(model or "").strip()
    if not cleaned:
        return ""
    if not _SAFE_MODEL_RE.match(cleaned):
        raise LocalCLIAgentError(
            "invalid model name: must start with alphanumeric and contain only safe characters"
        )
    return cleaned


def validate_resume_session_id(resume_id: Optional[str]) -> str:
    cleaned = str(resume_id or "").strip()
    if not cleaned:
        return ""
    if not _SAFE_SESSION_ID_RE.match(cleaned):
        raise LocalCLIAgentError(
            "invalid resume_session_id: must start with alphanumeric and contain only [A-Za-z0-9._-]"
        )
    return cleaned


def _path_within(candidate: str, root: str) -> bool:
    try:
        real_root = os.path.realpath(root)
        real_cand = os.path.realpath(candidate)
        return os.path.commonpath([real_root, real_cand]) == real_root
    except (ValueError, OSError):
        return False


def validate_working_dir(raw_cwd: Optional[str]) -> str:
    """Validate and resolve a working directory for a local CLI agent."""
    cleaned = str(raw_cwd or "").strip()
    if not cleaned:
        return str(REPO_ROOT)
    if "\x00" in cleaned:
        raise LocalCLIAgentError("invalid working directory")
    expanded = os.path.expanduser(cleaned)
    real_dir = os.path.realpath(expanded)
    if not os.path.isdir(real_dir):
        raise LocalCLIAgentError(f"working directory does not exist: {cleaned}")

    extra_roots = os.environ.get(ALLOWED_ROOTS_ENV, "").strip()
    if extra_roots:
        allowed = [os.path.expanduser(p.strip()) for p in extra_roots.split(os.pathsep) if p.strip()]
        if allowed and not any(_path_within(real_dir, root) for root in allowed):
            raise LocalCLIAgentError(
                f"working directory {cleaned!r} is outside RR_CLI_AGENT_ALLOWED_ROOTS"
            )
    return real_dir


def resolve_agent_binary(spec: CLIAgentSpec) -> Optional[str]:
    """Resolve executable path from explicit env override or PATH lookup."""
    override = os.environ.get(spec.env_bin_var, "").strip()
    if override:
        if "\x00" in override:
            return None
        expanded = os.path.expanduser(override)
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return os.path.realpath(expanded)
        found = shutil.which(expanded)
        if found:
            return found
        return None
    for candidate in spec.bin_candidates:
        found = shutil.which(candidate)
        if found:
            return found

    # Fallback: check common user/local bin directories in case the server PATH is minimal.
    extra_dirs = (
        Path.home() / ".local" / "bin",
        Path.home() / ".npm-global" / "bin",
        Path.home() / ".bun" / "bin",
        Path("/usr/local/bin"),
    )
    for directory in extra_dirs:
        if not directory.is_dir():
            continue
        for candidate in spec.bin_candidates:
            candidate_path = directory / candidate
            if candidate_path.is_file() and os.access(candidate_path, os.X_OK):
                return str(candidate_path.resolve())
    return None


def _probe_binary_version(binary_path: str, version_args: Tuple[str, ...]) -> str:
    """Best-effort version probe with strict timeout and shell=False."""
    try:
        proc = subprocess.run(
            [binary_path, *version_args],
            capture_output=True,
            text=True,
            timeout=2.5,
            shell=False,
        )
        raw = (proc.stdout or proc.stderr or "").strip()
        lines = [line.strip() for line in raw.splitlines() if line.strip()]
        for line in lines:
            if not line.lower().startswith("warning:"):
                return line[:120]
        return lines[0][:120] if lines else ""
    except Exception:
        return ""


def discover_ollama_models(binary_path: Optional[str] = None) -> List[str]:
    """Discover locally installed Ollama models via loopback API and/or `ollama list`."""
    models: List[str] = []
    # 1. Fast loopback tags check (no subprocess needed if daemon is running).
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=1.2) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                for item in payload.get("models") or []:
                    name = str((item or {}).get("name") or "").strip()
                    if name and name not in models:
                        models.append(name)
    except Exception:
        pass

    if models or not binary_path:
        return models

    # 2. Fallback to `ollama list` with shell=False and short timeout.
    try:
        proc = subprocess.run(
            [binary_path, "list"],
            capture_output=True,
            text=True,
            timeout=2.5,
            shell=False,
        )
        if proc.returncode == 0 and proc.stdout:
            for idx, line in enumerate(proc.stdout.splitlines()):
                line = line.strip()
                if not line:
                    continue
                if idx == 0 and line.upper().startswith("NAME"):
                    continue
                name = line.split()[0].strip()
                if name and name not in models:
                    models.append(name)
    except Exception:
        pass
    return models


def discover_external_sessions(limit: int = 12) -> List[Dict[str, Any]]:
    """Read-only discovery of recent local Claude Code and Codex CLI sessions on disk.

    Mirrors Habblaud's session discovery so operators can 'Take over / Resume'
    existing local sessions right from the Request-Rider UX/UI.
    """
    discovered: List[Dict[str, Any]] = []
    home = Path.home()

    # Claude Code sessions: ~/.claude/projects/<encoded-project>/<session-id>.jsonl
    claude_root = home / ".claude" / "projects"
    if claude_root.is_dir():
        try:
            files = sorted(
                claude_root.glob("*/*.jsonl"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )[:limit]
            for path in files:
                sid = path.stem
                if not _SAFE_SESSION_ID_RE.match(sid):
                    continue
                project_slug = path.parent.name
                mtime = path.stat().st_mtime
                discovered.append({
                    "agent_id": "claude",
                    "session_id": sid,
                    "project": project_slug,
                    "updated_at": datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(),
                    "mtime": mtime,
                })
        except OSError:
            pass

    # Codex CLI sessions: ~/.codex/sessions/**/rollout-*.jsonl or *.jsonl
    codex_root = home / ".codex" / "sessions"
    if codex_root.is_dir():
        try:
            files = sorted(
                codex_root.rglob("*.jsonl"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )[:limit]
            for path in files:
                sid = path.stem
                if not _SAFE_SESSION_ID_RE.match(sid):
                    continue
                mtime = path.stat().st_mtime
                discovered.append({
                    "agent_id": "codex",
                    "session_id": sid,
                    "project": path.parent.name,
                    "updated_at": datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(),
                    "mtime": mtime,
                })
        except OSError:
            pass

    discovered.sort(key=lambda item: item.get("mtime", 0), reverse=True)
    for item in discovered:
        item.pop("mtime", None)
    return discovered[:limit]


def build_agent_command(
    spec: CLIAgentSpec,
    binary_path: str,
    *,
    mode: str,
    model: str = "",
    resume_session_id: str = "",
    prompt: str = "",
) -> List[str]:
    """Construct an explicit, injection-safe argv list for an allowlisted CLI agent."""
    argv: List[str] = [binary_path]

    if spec.agent_id == "claude":
        if mode == "turn":
            argv.extend(["-p", prompt])
            if model:
                argv.extend(["--model", model])
            if resume_session_id:
                argv.extend(["--resume", resume_session_id])
        else:
            if resume_session_id:
                argv.extend(["--resume", resume_session_id])
            if model:
                argv.extend(["--model", model])

    elif spec.agent_id == "codex":
        if mode == "turn":
            argv.append("exec")
            if model:
                argv.extend(["-m", model])
            argv.append(prompt)
        else:
            if resume_session_id:
                argv.extend(["resume", resume_session_id])
            if model:
                argv.extend(["-m", model])

    elif spec.agent_id == "agy":
        if mode == "turn":
            if model:
                argv.extend(["--model", model])
            argv.extend(["-p", prompt])
        else:
            if model:
                argv.extend(["--model", model])

    elif spec.agent_id == "ollama":
        effective_model = model or spec.default_model or "llama3.1"
        argv.extend(["run", effective_model])
        if mode == "turn":
            argv.append(prompt)

    else:
        raise LocalCLIAgentError(f"unsupported agent_id: {spec.agent_id}")

    return argv


def _format_evidence_preamble(evidence_context: Optional[Dict[str, Any]]) -> str:
    """Format explicitly attached Request-Rider evidence for a local CLI agent."""
    if not isinstance(evidence_context, dict) or not evidence_context:
        return ""
    attached = evidence_context.get("attached_evidence") or {}
    project_ctx = evidence_context.get("project_context") or {}
    if not attached and not project_ctx:
        return ""
    blocks: List[str] = []
    if project_ctx:
        summary = str(project_ctx.get("summary_markdown") or "").strip()
        if summary:
            blocks.append(f"[Request-Rider Active Project Context]\n{summary}")
    if attached:
        serialized = json.dumps(attached, ensure_ascii=False, indent=2)
        blocks.append(f"[Request-Rider Attached Evidence]\n{serialized}")
    if not blocks:
        return ""
    return "\n\n".join(blocks) + "\n\n---\nOperator message:\n"


# ---- Timeline Persistence (Habblaud ~/.habblaud/timeline/ style) ------------


def append_timeline_event(
    event_type: str,
    *,
    session_id: str,
    agent_id: str,
    summary: str = "",
    extra: Optional[Dict[str, Any]] = None,
    timeline_dir: Path = TIMELINE_DIR,
) -> Dict[str, Any]:
    """Append a redacted JSONL event to today's local CLI agent timeline file."""
    now = datetime.now(timezone.utc)
    safe_summary, _ = redact_sensitive_text(str(summary or "")[:400])
    record: Dict[str, Any] = {
        "ts": now.isoformat(),
        "event": str(event_type),
        "session_id": str(session_id),
        "agent_id": str(agent_id),
        "summary": safe_summary,
    }
    if extra:
        record["meta"] = extra
    try:
        timeline_dir.mkdir(parents=True, exist_ok=True)
        path = timeline_dir / f"timeline-{now.strftime('%Y%m%d')}.jsonl"
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.debug("Could not write local CLI agent timeline: %s", exc)
    return record


def read_timeline_events(limit: int = 80, timeline_dir: Path = TIMELINE_DIR) -> List[Dict[str, Any]]:
    """Read the most recent local CLI agent timeline entries across daily JSONL logs."""
    limit = max(1, min(int(limit or 80), 500))
    if not timeline_dir.is_dir():
        return []
    files = sorted(timeline_dir.glob("timeline-*.jsonl"), reverse=True)
    events: List[Dict[str, Any]] = []
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
            if len(events) >= limit:
                return events
    return events


# ---- Live Managed Session (PTY + Turn Modes) --------------------------------


class LocalCLISession:
    """One live local CLI agent session bridged to the Request-Rider UX/UI."""

    def __init__(
        self,
        *,
        session_id: str,
        spec: CLIAgentSpec,
        binary_path: str,
        mode: str,
        cwd: str,
        model: str = "",
        resume_session_id: str = "",
        title: str = "",
        timeline_dir: Path = TIMELINE_DIR,
    ) -> None:
        self.session_id = session_id
        self.spec = spec
        self.agent_id = spec.agent_id
        self.binary_path = binary_path
        self.mode = mode  # "pty" | "turn"
        self.cwd = cwd
        self.model = model or spec.default_model
        self.resume_session_id = resume_session_id
        self.title = title.strip() or f"{spec.short_name} · {Path(cwd).name or cwd}"
        self.timeline_dir = timeline_dir

        self.created_at = datetime.now(timezone.utc).isoformat()
        self.updated_at = self.created_at
        self.state = "starting" if mode == "pty" else "idle"
        self.exit_code: Optional[int] = None
        self.pending_permission: Optional[Dict[str, Any]] = None

        self._lock = threading.RLock()
        self._terminal_chunks: deque[str] = deque()
        self._terminal_size = 0
        self._messages: List[Dict[str, Any]] = []
        self._subscribers: List[queue.Queue[Dict[str, Any]]] = []
        self._last_output_monotonic = time.monotonic()

        # Process handles
        self._process: Optional[subprocess.Popen[Any]] = None
        self._master_fd: Optional[int] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._turn_thread: Optional[threading.Thread] = None
        self._active_turn_proc: Optional[subprocess.Popen[Any]] = None
        self._closed = False
        self._current_pty_assistant_idx: Optional[int] = None
        self._last_sent_echo = ""

    # ---- Subscriber / Event Bus ---------------------------------------------

    def subscribe(self) -> queue.Queue[Dict[str, Any]]:
        q: queue.Queue[Dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[Dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _emit(self, event_type: str, data: Dict[str, Any]) -> None:
        event = {
            "event": event_type,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "ts": datetime.now(timezone.utc).isoformat(),
            **data,
        }
        with self._lock:
            self.updated_at = event["ts"]
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait(event)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except Exception:
                    pass

    def _set_state(self, new_state: str) -> None:
        with self._lock:
            if self.state == new_state:
                return
            self.state = new_state
        self._emit("state", {"state": new_state, "exit_code": self.exit_code})

    def _append_terminal(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            self._terminal_chunks.append(text)
            self._terminal_size += len(text)
            while self._terminal_size > MAX_TERMINAL_CHARS and self._terminal_chunks:
                dropped = self._terminal_chunks.popleft()
                self._terminal_size -= len(dropped)

    def _append_message(self, role: str, content: str, *, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        msg: Dict[str, Any] = {
            "id": uuid.uuid4().hex[:10],
            "role": role,
            "content": content,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        if meta:
            msg["meta"] = meta
        with self._lock:
            self._messages.append(msg)
            if len(self._messages) > MAX_TRANSCRIPT_MESSAGES:
                self._messages = self._messages[-MAX_TRANSCRIPT_MESSAGES:]
        self._emit("message", {"message": msg})
        return msg

    # ---- PTY Lifecycle ------------------------------------------------------

    def start_pty(self, cols: int = 120, rows: int = 32) -> None:
        if self.mode != "pty":
            return
        argv = build_agent_command(
            self.spec,
            self.binary_path,
            mode="pty",
            model=self.model,
            resume_session_id=self.resume_session_id,
        )
        master_fd, slave_fd = pty.openpty()
        try:
            self._set_winsize_fd(slave_fd, cols=cols, rows=rows)
            env = os.environ.copy()
            env["TERM"] = "xterm-256color"
            env["COLORTERM"] = "truecolor"
            env["COLUMNS"] = str(cols)
            env["LINES"] = str(rows)

            proc = subprocess.Popen(
                argv,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=self.cwd,
                env=env,
                shell=False,
                start_new_session=True,
                close_fds=True,
            )
        except Exception as exc:
            os.close(master_fd)
            os.close(slave_fd)
            self.exit_code = -1
            self._set_state("exited")
            raise LocalCLIAgentError(f"failed to start {self.spec.display_name}: {exc}") from exc
        finally:
            try:
                os.close(slave_fd)
            except OSError:
                pass

        # Set master_fd non-blocking for safe select/read.
        flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
        fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

        with self._lock:
            self._master_fd = master_fd
            self._process = proc
            self.state = "idle"

        append_timeline_event(
            "session_started",
            session_id=self.session_id,
            agent_id=self.agent_id,
            summary=f"Started {self.spec.display_name} (PTY) in {self.cwd}",
            extra={"mode": "pty", "model": self.model, "cwd": self.cwd},
            timeline_dir=self.timeline_dir,
        )
        self._emit("state", {"state": "idle", "exit_code": None})

        self._reader_thread = threading.Thread(
            target=self._pty_reader_loop,
            name=f"rr-cli-pty-{self.session_id[:8]}",
            daemon=True,
        )
        self._reader_thread.start()

    @staticmethod
    def _set_winsize_fd(fd: int, cols: int, rows: int) -> None:
        cols = max(40, min(int(cols), 300))
        rows = max(10, min(int(rows), 120))
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
        except OSError:
            pass

    def resize(self, cols: int, rows: int) -> None:
        with self._lock:
            fd = self._master_fd
            proc = self._process
        if fd is not None:
            self._set_winsize_fd(fd, cols=cols, rows=rows)
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGWINCH)
                except OSError:
                    pass

    def _pty_reader_loop(self) -> None:
        while True:
            with self._lock:
                fd = self._master_fd
                proc = self._process
                closed = self._closed
            if closed or fd is None:
                break

            try:
                ready, _, _ = select.select([fd], [], [], 0.25)
            except (OSError, ValueError):
                break

            if ready:
                try:
                    raw = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                except OSError:
                    raw = b""
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace")
                clean_text = strip_ansi(text)
                self._append_terminal(clean_text)
                self._last_output_monotonic = time.monotonic()

                if clean_text.strip():
                    self._update_pty_assistant_message(clean_text)

                self._emit("output", {"chunk": clean_text})

                # Detect Habblaud-style permission request prompts.
                perm = detect_permission_prompt(self.get_terminal_tail(1600))
                if perm is not None:
                    with self._lock:
                        already = (
                            self.pending_permission
                            and self.pending_permission.get("prompt") == perm["prompt"]
                        )
                        if not already:
                            self.pending_permission = {
                                **perm,
                                "detected_at": datetime.now(timezone.utc).isoformat(),
                            }
                            is_new = True
                        else:
                            is_new = False
                    if is_new:
                        self._set_state("awaiting_permission")
                        self._emit("permission_request", {"permission": self.pending_permission})
                        append_timeline_event(
                            "permission_prompt",
                            session_id=self.session_id,
                            agent_id=self.agent_id,
                            summary=perm["prompt"][:200],
                            timeline_dir=self.timeline_dir,
                        )
                elif self.state not in {"awaiting_permission", "exited"}:
                    self._set_state("working")
            else:
                if proc is not None and proc.poll() is not None:
                    # Drain any remaining bytes once process exits.
                    try:
                        leftover = os.read(fd, 8192)
                        if leftover:
                            clean = strip_ansi(leftover.decode("utf-8", errors="replace"))
                            self._append_terminal(clean)
                            if clean.strip():
                                self._update_pty_assistant_message(clean)
                            self._emit("output", {"chunk": clean})
                    except OSError:
                        pass
                    break
                # Transition back to idle after quiet window if working.
                with self._lock:
                    is_working = self.state == "working" and self.pending_permission is None
                    elapsed = time.monotonic() - self._last_output_monotonic
                if is_working and elapsed >= IDLE_QUIET_SECONDS:
                    self._set_state("idle")

        # Finalize exit state
        exit_code = None
        with self._lock:
            proc = self._process
            if proc is not None:
                exit_code = proc.poll()
                if exit_code is None:
                    try:
                        exit_code = proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        exit_code = None
            self.exit_code = exit_code
            self.pending_permission = None
            self._current_pty_assistant_idx = None
        self._set_state("exited")
        self._emit("exit", {"exit_code": exit_code})
        append_timeline_event(
            "session_ended",
            session_id=self.session_id,
            agent_id=self.agent_id,
            summary=f"Session exited (code={exit_code})",
            extra={"exit_code": exit_code},
            timeline_dir=self.timeline_dir,
        )

    def _update_pty_assistant_message(self, clean_chunk: str) -> None:
        """Group live PTY output chunks into a readable assistant bubble in chat view."""
        with self._lock:
            text = clean_chunk
            # Strip immediate local TTY echo of the user's own sent line.
            if self._last_sent_echo and text.lstrip().startswith(self._last_sent_echo):
                idx = text.find(self._last_sent_echo)
                text = text[idx + len(self._last_sent_echo):].lstrip("\n")
                self._last_sent_echo = ""
            if not text.strip():
                return
            if (
                self._current_pty_assistant_idx is not None
                and 0 <= self._current_pty_assistant_idx < len(self._messages)
                and self._messages[self._current_pty_assistant_idx]["role"] == "assistant"
            ):
                msg = self._messages[self._current_pty_assistant_idx]
                msg["content"] = (msg["content"] + text)[-40_000:]
                msg["ts"] = datetime.now(timezone.utc).isoformat()
                updated = dict(msg)
            else:
                msg = {
                    "id": uuid.uuid4().hex[:10],
                    "role": "assistant",
                    "content": text[-40_000:],
                    "ts": datetime.now(timezone.utc).isoformat(),
                }
                self._messages.append(msg)
                if len(self._messages) > MAX_TRANSCRIPT_MESSAGES:
                    self._messages = self._messages[-MAX_TRANSCRIPT_MESSAGES:]
                self._current_pty_assistant_idx = len(self._messages) - 1
                updated = dict(msg)
        self._emit("message_update", {"message": updated})

    # ---- Sending Messages, Permissions & Controls ---------------------------

    def send_message(
        self,
        text: str,
        *,
        evidence_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        cleaned = str(text or "").strip()
        if not cleaned:
            raise LocalCLIAgentError("message text is required")

        preamble = _format_evidence_preamble(evidence_context)
        full_prompt = f"{preamble}{cleaned}" if preamble else cleaned

        with self._lock:
            if self.state == "exited" and self.mode == "pty":
                raise LocalCLIAgentError("CLI session has already exited; start a new session")
            self.pending_permission = None
            self._current_pty_assistant_idx = None

        user_msg = self._append_message(
            "user",
            cleaned,
            meta={"has_evidence": bool(preamble)},
        )
        append_timeline_event(
            "message_sent",
            session_id=self.session_id,
            agent_id=self.agent_id,
            summary=cleaned[:200],
            extra={"mode": self.mode, "has_evidence": bool(preamble)},
            timeline_dir=self.timeline_dir,
        )

        if self.mode == "pty":
            self._write_pty(full_prompt + "\r", track_echo=cleaned.splitlines()[0] if cleaned else "")
            self._set_state("working")
            return {"ok": True, "queued": True, "message": user_msg, "state": self.state}

        # Turn mode: run allowlisted non-interactive command in background thread.
        self._start_turn_execution(full_prompt)
        return {"ok": True, "queued": True, "message": user_msg, "state": self.state}

    def _write_pty(self, data: str, track_echo: str = "") -> None:
        with self._lock:
            fd = self._master_fd
            if fd is None or self._closed:
                raise LocalCLIAgentError("PTY channel is not open")
            if track_echo:
                self._last_sent_echo = track_echo
        encoded = data.encode("utf-8", errors="replace")
        try:
            os.write(fd, encoded)
        except OSError as exc:
            raise LocalCLIAgentError(f"failed to write to CLI PTY: {exc}") from exc

    def _start_turn_execution(self, full_prompt: str) -> None:
        with self._lock:
            if self._active_turn_proc is not None and self._active_turn_proc.poll() is None:
                raise LocalCLIAgentError("another turn is currently running; wait or interrupt it first")

        argv = build_agent_command(
            self.spec,
            self.binary_path,
            mode="turn",
            model=self.model,
            resume_session_id=self.resume_session_id,
            prompt=full_prompt,
        )
        self._set_state("working")

        def _worker() -> None:
            output_parts: List[str] = []
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    cwd=self.cwd,
                    shell=False,
                    start_new_session=True,
                )
                with self._lock:
                    self._active_turn_proc = proc

                assistant_msg = self._append_message("assistant", "")
                assistant_id = assistant_msg["id"]

                assert proc.stdout is not None
                try:
                    for raw_line in iter(proc.stdout.readline, b""):
                        chunk = strip_ansi(raw_line.decode("utf-8", errors="replace"))
                        if not chunk:
                            continue
                        output_parts.append(chunk)
                        self._append_terminal(chunk)
                        self._emit("output", {"chunk": chunk})
                        with self._lock:
                            for item in reversed(self._messages):
                                if item["id"] == assistant_id:
                                    item["content"] = "".join(output_parts)[-40_000:]
                                    item["ts"] = datetime.now(timezone.utc).isoformat()
                                    updated = dict(item)
                                    break
                            else:
                                updated = None
                        if updated:
                            self._emit("message_update", {"message": updated})
                finally:
                    proc.stdout.close()

                exit_code = proc.wait()
                final_text = "".join(output_parts).strip()
                if not final_text:
                    final_text = (
                        f"({self.spec.short_name} exited with code {exit_code} and no text output)"
                    )
                    with self._lock:
                        for item in reversed(self._messages):
                            if item["id"] == assistant_id:
                                item["content"] = final_text
                                self._emit("message_update", {"message": dict(item)})
                                break
                append_timeline_event(
                    "turn_completed",
                    session_id=self.session_id,
                    agent_id=self.agent_id,
                    summary=final_text[:200],
                    extra={"exit_code": exit_code},
                    timeline_dir=self.timeline_dir,
                )
            except Exception as exc:
                err_text = f"Error running {self.spec.display_name}: {exc}"
                self._append_terminal(err_text + "\n")
                self._append_message("system", err_text)
                self._emit("output", {"chunk": err_text + "\n"})
            finally:
                with self._lock:
                    self._active_turn_proc = None
                    closed = self._closed
                if not closed:
                    self._set_state("idle")

        self._turn_thread = threading.Thread(
            target=_worker,
            name=f"rr-cli-turn-{self.session_id[:8]}",
            daemon=True,
        )
        self._turn_thread.start()

    def respond_permission(self, decision: str) -> Dict[str, Any]:
        """Approve, always-approve, or deny a pending permission prompt (Habblaud style)."""
        normalized = str(decision or "").strip().lower()
        mapping = {
            "approve": "y\r",
            "yes": "y\r",
            "allow": "y\r",
            "always": "a\r",
            "deny": "n\r",
            "no": "n\r",
            "reject": "n\r",
        }
        if normalized not in mapping:
            raise LocalCLIAgentError("decision must be one of: approve, always, deny")

        if self.mode != "pty":
            raise LocalCLIAgentError("interactive permission replies require PTY mode")

        self._write_pty(mapping[normalized])
        with self._lock:
            prev_prompt = (self.pending_permission or {}).get("prompt", "")
            self.pending_permission = None
        self._set_state("working")
        self._append_message("system", f"Permission decision: {normalized}")
        append_timeline_event(
            "permission_decision",
            session_id=self.session_id,
            agent_id=self.agent_id,
            summary=f"{normalized}: {prev_prompt[:140]}",
            extra={"decision": normalized},
            timeline_dir=self.timeline_dir,
        )
        return {"ok": True, "decision": normalized, "state": self.state}

    def send_control(self, action: str, *, cols: Optional[int] = None, rows: Optional[int] = None) -> Dict[str, Any]:
        """Send low-level safe terminal controls (interrupt, enter, eof, yes, no, resize, terminate)."""
        act = str(action or "").strip().lower()
        if act == "terminate":
            self.terminate()
            return {"ok": True, "action": "terminate", "state": self.state}
        if act == "resize":
            if cols is None or rows is None:
                raise LocalCLIAgentError("cols and rows are required for resize")
            self.resize(int(cols), int(rows))
            return {"ok": True, "action": "resize", "cols": int(cols), "rows": int(rows)}
        if act == "interrupt":
            if self.mode == "pty":
                self._write_pty("\x03")
                with self._lock:
                    self.pending_permission = None
                return {"ok": True, "action": "interrupt", "state": self.state}
            with self._lock:
                proc = self._active_turn_proc
            if proc is not None and proc.poll() is None:
                self._terminate_process_group(proc)
            self._set_state("idle")
            return {"ok": True, "action": "interrupt", "state": self.state}
        key_map = {
            "enter": "\r",
            "eof": "\x04",
            "yes": "y\r",
            "no": "n\r",
        }
        if act in key_map:
            if self.mode != "pty":
                raise LocalCLIAgentError(f"control {act!r} is only supported in PTY mode")
            self._write_pty(key_map[act])
            return {"ok": True, "action": act, "state": self.state}
        raise LocalCLIAgentError(f"unsupported control action: {action!r}")

    @staticmethod
    def _terminate_process_group(proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass

    def terminate(self) -> None:
        with self._lock:
            self._closed = True
            proc = self._process
            turn_proc = self._active_turn_proc
            fd = self._master_fd
            self._master_fd = None

        if proc is not None:
            self._terminate_process_group(proc)
            with self._lock:
                self.exit_code = proc.poll()
        if turn_proc is not None:
            self._terminate_process_group(turn_proc)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

        with self._lock:
            self.pending_permission = None
        self._set_state("exited")

    # ---- Serialization ------------------------------------------------------

    def get_terminal_tail(self, max_chars: int = 16000) -> str:
        with self._lock:
            full = "".join(self._terminal_chunks)
        return full[-max_chars:] if max_chars > 0 else full

    def to_summary(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "session_id": self.session_id,
                "agent_id": self.agent_id,
                "agent_name": self.spec.display_name,
                "short_name": self.spec.short_name,
                "icon": self.spec.icon,
                "accent": self.spec.accent,
                "title": self.title,
                "mode": self.mode,
                "model": self.model,
                "cwd": self.cwd,
                "resume_session_id": self.resume_session_id,
                "state": self.state,
                "exit_code": self.exit_code,
                "pending_permission": self.pending_permission,
                "message_count": len(self._messages),
                "created_at": self.created_at,
                "updated_at": self.updated_at,
            }

    def to_detail(self) -> Dict[str, Any]:
        with self._lock:
            summary = self.to_summary()
            summary["messages"] = list(self._messages)
            summary["terminal_tail"] = self.get_terminal_tail(24000)
            return summary


# ---- Global Session Manager -------------------------------------------------


class LocalCLIAgentManager:
    """Thread-safe registry managing all active local CLI agent sessions."""

    def __init__(self, timeline_dir: Path = TIMELINE_DIR) -> None:
        self._lock = threading.RLock()
        self._sessions: Dict[str, LocalCLISession] = {}
        self.timeline_dir = timeline_dir

    def list_agents(self, *, include_external_sessions: bool = True) -> Dict[str, Any]:
        enabled = is_local_cli_enabled()
        agents: List[Dict[str, Any]] = []
        for key in AGENT_ORDER:
            spec = CLI_AGENT_SPECS[key]
            binary = resolve_agent_binary(spec)
            available = bool(binary)
            version = _probe_binary_version(binary, spec.version_args) if binary else ""
            models: List[str] = []
            if key == "ollama":
                models = discover_ollama_models(binary)
            with self._lock:
                active_count = sum(
                    1
                    for sess in self._sessions.values()
                    if sess.agent_id == key and sess.state != "exited"
                )
            agents.append({
                "agent_id": spec.agent_id,
                "display_name": spec.display_name,
                "short_name": spec.short_name,
                "vendor": spec.vendor,
                "description_uk": spec.description_uk,
                "description_en": spec.description_en,
                "icon": spec.icon,
                "accent": spec.accent,
                "available": available,
                "binary_path": binary or "",
                "version": version,
                "default_model": models[0] if models else spec.default_model,
                "models": models,
                "supports_resume": spec.supports_resume,
                "supports_model_flag": spec.supports_model_flag,
                "active_sessions": active_count,
                "env_bin_var": spec.env_bin_var,
            })

        sessions = self.list_sessions()
        external = discover_external_sessions() if include_external_sessions else []
        pending_permissions = sum(
            1 for s in sessions if s.get("state") == "awaiting_permission"
        )
        return {
            "enabled": enabled,
            "default_cwd": str(REPO_ROOT),
            "agents": agents,
            "sessions": sessions,
            "external_sessions": external,
            "pending_permissions": pending_permissions,
        }

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = [s.to_summary() for s in self._sessions.values()]
        items.sort(key=lambda item: item.get("updated_at", ""), reverse=True)
        return items

    def get_session(self, session_id: str) -> LocalCLISession:
        sid = str(session_id or "").strip()
        with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            raise LocalCLIAgentError(f"local CLI session not found: {sid}")
        return sess

    def create_session(
        self,
        *,
        agent_id: str,
        mode: str = "pty",
        model: Optional[str] = None,
        cwd: Optional[str] = None,
        resume_session_id: Optional[str] = None,
        title: Optional[str] = None,
        cols: int = 120,
        rows: int = 32,
    ) -> LocalCLISession:
        if not is_local_cli_enabled():
            raise LocalCLIAgentError(
                f"local CLI agents are disabled ({LOCAL_CLI_ENABLED_ENV}=0)"
            )
        spec = validate_agent_id(agent_id)
        normalized_mode = str(mode or "pty").strip().lower()
        if normalized_mode not in {"pty", "turn"}:
            raise LocalCLIAgentError("mode must be 'pty' or 'turn'")

        safe_model = validate_model_name(model)
        safe_resume = validate_resume_session_id(resume_session_id)
        if safe_resume and not spec.supports_resume:
            raise LocalCLIAgentError(f"{spec.display_name} does not support session resume")
        safe_cwd = validate_working_dir(cwd)

        binary_path = resolve_agent_binary(spec)
        if not binary_path:
            raise LocalCLIAgentError(
                f"{spec.display_name} binary ({', '.join(spec.bin_candidates)}) is not installed "
                f"on PATH (or set {spec.env_bin_var})"
            )

        if spec.agent_id == "ollama" and not safe_model:
            detected = discover_ollama_models(binary_path)
            safe_model = detected[0] if detected else spec.default_model

        session_id = uuid.uuid4().hex[:12]
        session = LocalCLISession(
            session_id=session_id,
            spec=spec,
            binary_path=binary_path,
            mode=normalized_mode,
            cwd=safe_cwd,
            model=safe_model,
            resume_session_id=safe_resume,
            title=str(title or ""),
            timeline_dir=self.timeline_dir,
        )

        with self._lock:
            self._sessions[session_id] = session

        if normalized_mode == "pty":
            try:
                session.start_pty(cols=cols, rows=rows)
            except Exception:
                with self._lock:
                    self._sessions.pop(session_id, None)
                raise
        else:
            append_timeline_event(
                "session_started",
                session_id=session_id,
                agent_id=spec.agent_id,
                summary=f"Started {spec.display_name} (Turn mode) in {safe_cwd}",
                extra={"mode": "turn", "model": safe_model, "cwd": safe_cwd},
                timeline_dir=self.timeline_dir,
            )

        return session

    def close_session(self, session_id: str, *, remove: bool = False) -> Dict[str, Any]:
        sess = self.get_session(session_id)
        sess.terminate()
        if remove:
            with self._lock:
                self._sessions.pop(sess.session_id, None)
        return sess.to_summary()

    def terminate_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for sess in sessions:
            try:
                sess.terminate()
            except Exception:
                pass


_MANAGER = LocalCLIAgentManager()


def get_local_cli_manager() -> LocalCLIAgentManager:
    return _MANAGER


def run_cli_chat_turn(
    agent_id: str,
    messages: List[Dict[str, Any]],
    *,
    context: Optional[Dict[str, Any]] = None,
    model: Optional[str] = None,
    cwd: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
    timeout: float = 180.0,
) -> Dict[str, str]:
    """Execute one synchronous chat turn against a local CLI agent (shell=False)."""
    if not is_local_cli_enabled():
        raise LocalCLIAgentError(
            f"local CLI agents are disabled ({LOCAL_CLI_ENABLED_ENV}=0)"
        )
    spec = validate_agent_id(agent_id)
    safe_model = validate_model_name(model)
    safe_cwd = validate_working_dir(cwd)
    binary_path = resolve_agent_binary(spec)
    if not binary_path:
        raise LocalCLIAgentError(
            f"{spec.display_name} binary ({', '.join(spec.bin_candidates)}) is not installed "
            f"on PATH (or set {spec.env_bin_var})"
        )
    if spec.agent_id == "ollama":
        detected = discover_ollama_models(binary_path)
        if not detected:
            raise LocalCLIAgentError(
                "No local Ollama models found (or Ollama server is not running). "
                "Start `ollama serve`, pull a model, or check `ollama list`."
            )
        if not safe_model or safe_model not in detected:
            prefix_match = (
                next((m for m in detected if m.split(":")[0] == safe_model), "")
                if safe_model
                else ""
            )
            safe_model = prefix_match or detected[0]

    clean_msgs = [
        m for m in (messages or [])
        if isinstance(m, dict) and str(m.get("content") or "").strip()
    ]
    if not clean_msgs:
        raise LocalCLIAgentError("chat messages are required")

    if len(clean_msgs) == 1:
        conversation_text = str(clean_msgs[0].get("content") or "").strip()
    else:
        history_lines = [
            f"{str(m.get('role') or 'user').upper()}: {str(m.get('content') or '').strip()}"
            for m in clean_msgs[-8:-1]
        ]
        latest = str(clean_msgs[-1].get("content") or "").strip()
        conversation_text = (
            "Previous conversation:\n"
            + "\n".join(history_lines)
            + "\n\nLatest user message:\n"
            + latest
        )

    preamble = _format_evidence_preamble(context)
    full_prompt = f"{preamble}{conversation_text}" if preamble else conversation_text

    argv = build_agent_command(
        spec,
        binary_path,
        mode="turn",
        model=safe_model,
        prompt=full_prompt,
    )

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=safe_cwd,
        shell=False,
        start_new_session=True,
    )
    deadline = time.monotonic() + max(5.0, float(timeout))
    chunks: List[str] = []
    try:
        assert proc.stdout is not None
        while True:
            if cancel_event is not None and cancel_event.is_set():
                LocalCLISession._terminate_process_group(proc)
                raise LocalCLIAgentError("CLI request cancelled")
            if time.monotonic() > deadline:
                LocalCLISession._terminate_process_group(proc)
                raise LocalCLIAgentError(f"{spec.display_name} timed out after {int(timeout)}s")
            ready, _, _ = select.select([proc.stdout], [], [], 0.2)
            if ready:
                raw = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
                if not raw:
                    break
                chunks.append(strip_ansi(raw.decode("utf-8", errors="replace")))
            elif proc.poll() is not None:
                rem = proc.stdout.read()
                if rem:
                    chunks.append(strip_ansi(rem.decode("utf-8", errors="replace")))
                break
        exit_code = proc.wait(timeout=2.0)
    finally:
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.poll() is None:
            LocalCLISession._terminate_process_group(proc)

    final_text = "".join(chunks).strip()
    if exit_code != 0 and not final_text:
        raise LocalCLIAgentError(f"{spec.display_name} exited with code {exit_code}")
    if not final_text:
        final_text = f"({spec.short_name} returned empty output)"

    append_timeline_event(
        "chat_turn",
        session_id="chat",
        agent_id=spec.agent_id,
        summary=final_text[:200],
        extra={"exit_code": exit_code, "model": safe_model},
    )
    return {"message": final_text}


atexit.register(_MANAGER.terminate_all)
