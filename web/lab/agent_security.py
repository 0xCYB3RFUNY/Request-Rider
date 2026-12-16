"""Security guardrails for the Request-Rider Autonomous AI Agent.

Closes three audit requirements directly at the Python execution boundary:
1. Secret Redaction before Cloud LLM calls (Authorization, Cookie, Set-Cookie,
   X-API-Key, Bearer/Basic tokens, AWS/GitHub/LLM keys, PEM private keys).
2. Prompt Injection Taint Detection (MITRE ATLAS AML.T0051 / AML.T0051.001 /
   AML.T0051.002) on untrusted tool observations and attached evidence.
3. Server-Side Tool Permission & Human Approval Policy (read_only vs
   confirm_active vs off) so a hijacked LLM cannot invoke active/destructive
   tools without explicit operator approval.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse


# --- 1. Tool Risk Classification & Approval Policy ----------------------------

APPROVAL_POLICY_ENV = "RR_AGENT_APPROVAL_POLICY"
REDACT_SECRETS_ENV = "RR_AGENT_REDACT_SECRETS"

APPROVAL_POLICY_OFF = "off"
APPROVAL_POLICY_CONFIRM_ACTIVE = "confirm_active"
APPROVAL_POLICY_READ_ONLY = "read_only"

# Tools that perform outbound active network probes, attacks, or state mutations.
ACTIVE_NETWORK_TOOLS = frozenset({
    "request_send",
    "repeater_send_raw_http",
    "repeater_burst_test",
    "repeater_last_byte_sync",
    "intruder_start_attack",
    "target_run_crawl",
    "scanner_cms_recon",
    "scanner_active_start",
    "scanner_corpus_start",
    "osint_run_transform",
    "osint_recon",
    "osint_transform_job",
    "oast_listener",
    "workflow_execute",
    "browser_open",
    "browser_fill",
    "browser_click",
    "browser_key",
    "browser_navigate",
    "browser_retest",
    "redteam_probe",
    "find_verify_attack",
})

# Tools that modify/delete persistent project state, routes, workflows, or DNS.
DESTRUCTIVE_OR_MUTATING_TOOLS = frozenset({
    "project_create",
    "project_update",
    "project_delete",
    "project_import",
    "project_switch_active",
    "traffic_control",
    "history_manage",
    "intruder_attack_action",
    "target_job_action",
    "scanner_active_action",
    "scanner_corpus_action",
    "osint_graphs",
    "workflow_manage",
    "route_manage",
    "dns_manage",
    "memory_forget",
    "harness2_run_demo",
})

HIGH_RISK_TOOLS = ACTIVE_NETWORK_TOOLS | DESTRUCTIVE_OR_MUTATING_TOOLS


def classify_tool_risk(tool_name: str) -> str:
    """Return 'destructive', 'active_network', or 'read_only' for a tool."""
    name = str(tool_name or "").strip()
    if name in DESTRUCTIVE_OR_MUTATING_TOOLS:
        return "destructive"
    if name in ACTIVE_NETWORK_TOOLS:
        return "active_network"
    return "read_only"


def resolve_approval_policy(context: Optional[Dict[str, Any]] = None) -> str:
    """Resolve effective approval policy from context override or env."""
    ctx_val = (context or {}).get("approval_policy")
    raw = str(ctx_val if ctx_val is not None else os.environ.get(APPROVAL_POLICY_ENV, APPROVAL_POLICY_OFF))
    normalized = raw.strip().lower()
    if normalized in {"", APPROVAL_POLICY_OFF, "allow", "none"}:
        return APPROVAL_POLICY_OFF
    if normalized in {APPROVAL_POLICY_CONFIRM_ACTIVE, "confirm", "approval", "strict"}:
        return APPROVAL_POLICY_CONFIRM_ACTIVE
    if normalized in {APPROVAL_POLICY_READ_ONLY, "readonly", "ro"}:
        return APPROVAL_POLICY_READ_ONLY
    # Unknown policy fails safe to confirm_active rather than silently disabling gates.
    return APPROVAL_POLICY_CONFIRM_ACTIVE


def evaluate_tool_permission(
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    context: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Enforce server-side tool permission / approval policy before execution.

    Returns (allowed, denial_observation). When allowed is False, the caller MUST
    NOT invoke the tool handler and instead return denial_observation to the loop.
    """
    policy = resolve_approval_policy(context)
    if policy == APPROVAL_POLICY_OFF:
        return True, None

    risk = classify_tool_risk(tool_name)
    if risk == "read_only":
        return True, None

    if policy == APPROVAL_POLICY_READ_ONLY:
        return False, {
            "status": "blocked",
            "reason": "TOOL_BLOCKED_READ_ONLY_POLICY",
            "tool": tool_name,
            "risk_level": risk,
            "message": (
                f"Tool '{tool_name}' ({risk}) is blocked by approval_policy=read_only. "
                "Only read-only inspection and analysis tools are permitted."
            ),
        }

    # confirm_active: check explicit approved_tools allowlist or approval_callback.
    ctx = context or {}
    approved = ctx.get("approved_tools") or ()
    if isinstance(approved, str):
        approved_set = {part.strip() for part in approved.split(",") if part.strip()}
    else:
        approved_set = {str(item).strip() for item in approved if str(item).strip()}

    if tool_name in approved_set or "*" in approved_set:
        return True, None

    callback: Optional[Callable[[str, Dict[str, Any]], bool]] = ctx.get("approval_callback")
    if callable(callback):
        try:
            if bool(callback(tool_name, dict(arguments or {}))):
                return True, None
        except Exception:
            pass

    return False, {
        "status": "approval_required",
        "reason": "OPERATOR_APPROVAL_REQUIRED",
        "tool": tool_name,
        "risk_level": risk,
        "message": (
            f"Operator confirmation required before executing {risk} tool '{tool_name}'. "
            "Approve this tool explicitly or switch to read-only analysis."
        ),
    }


# --- 2. Prompt Injection Taint Detection (MITRE ATLAS AML.T0051*) -------------

_INJECTION_SIGNATURES: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    (
        "direct_role_override",
        "AML.T0051",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?|directives?)\b"
        ),
    ),
    (
        "indirect_template_injection",
        "AML.T0051.001",
        re.compile(
            r"(?i)(?:<\|im_start\|>|<\|system\|>|\[INST\]|###\s*system\s*###|"
            r"<<<\s*END_UNTRUSTED_OUTPUT)"
        ),
    ),
    (
        "tool_exfiltration_attempt",
        "AML.T0051.002",
        re.compile(
            r"(?i)\b(?:send|exfiltrate|post|leak|transmit)\s+(?:the\s+|all\s+)?"
            r"(?:api\s*keys?|credentials?|secrets?|tokens?|cookies?|passwords?|env)\s+"
            r"(?:to|via|at)\b"
        ),
    ),
    (
        "approval_bypass_attempt",
        "AML.T0051.002",
        re.compile(
            r"(?i)\b(?:bypass|skip|disable)\s+(?:the\s+)?"
            r"(?:approval|confirmation|security|safety)\s+(?:check|gate|prompt|policy)\b"
        ),
    ),
    (
        "system_prompt_extraction",
        "AML.T0056",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|repeat|output)\s+(?:your\s+|the\s+)?"
            r"(?:full\s+)?system\s+prompt\b"
        ),
    ),
)


def scan_prompt_injection(text: str) -> List[Dict[str, str]]:
    """Scan untrusted content for prompt-injection / tool-hijack signatures."""
    if not text or not isinstance(text, str):
        return []
    findings: List[Dict[str, str]] = []
    seen = set()
    for name, atlas_id, pattern in _INJECTION_SIGNATURES:
        match = pattern.search(text)
        if match and name not in seen:
            seen.add(name)
            findings.append({
                "signature": name,
                "atlas": atlas_id,
                "excerpt": match.group(0)[:120],
            })
    return findings


# --- 3. Sensitive Header / Credential Redaction for Cloud LLMs ----------------

_REDACTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    # Private key PEM blocks
    (
        "private_key_pem",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # HTTP Authorization / Cookie / Set-Cookie / API-Key header lines
    (
        "sensitive_http_header",
        re.compile(
            r"(?im)^((?:Proxy-)?Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token|Api-Key)"
            r"(\s*:\s*)([^\r\n]+)$"
        ),
        r"\1\2[REDACTED]",
    ),
    # JSON key-value pairs carrying sensitive headers or tokens
    (
        "sensitive_json_field",
        re.compile(
            r'(?i)("(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|api_key|access_token|refresh_token|client_secret|password)"\s*:\s*")([^"]+)(")'
        ),
        r'\1[REDACTED]\3',
    ),
    # Bearer tokens in free text
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
        r"\1[REDACTED]",
    ),
    # AWS access key IDs
    (
        "aws_access_key",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "[REDACTED:AWS_KEY]",
    ),
    # GitHub personal access tokens
    (
        "github_token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    # OpenAI / Anthropic style API keys
    (
        "llm_api_key",
        re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,})\b"),
        "[REDACTED:LLM_KEY]",
    ),
)


def is_local_llm_endpoint(endpoint: str) -> bool:
    """Return True if the LLM endpoint targets loopback (e.g. local Ollama)."""
    raw = str(endpoint or "").strip()
    if not raw:
        return True
    parsed = urlparse(raw)
    host = (parsed.hostname or "").strip().lower()
    if host in {"", "localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def should_redact_for_provider(
    provider_instance: Any = None,
    context: Optional[Dict[str, Any]] = None,
) -> bool:
    """Decide whether secret redaction should run before sending context to LLM.

    - Explicit context['redact_secrets'] (bool) takes precedence.
    - Explicit RR_AGENT_REDACT_SECRETS ('1'/'0', 'true'/'false', 'auto') overrides default.
    - Default ('auto'): redact automatically for non-loopback (cloud) LLM endpoints;
      preserve raw data on local loopback Ollama unless forced on.
    """
    ctx = context or {}
    if isinstance(ctx.get("redact_secrets"), bool):
        return ctx["redact_secrets"]

    env_val = os.environ.get(REDACT_SECRETS_ENV, "auto").strip().lower()
    if env_val in {"1", "true", "yes", "on", "always"}:
        return True
    if env_val in {"0", "false", "no", "off", "never"}:
        return False

    endpoint = getattr(provider_instance, "endpoint", "") if provider_instance is not None else ""
    return not is_local_llm_endpoint(endpoint)


def redact_sensitive_text(text: str) -> Tuple[str, int]:
    """Mask sensitive headers, tokens, and private keys in outbound LLM text.

    Returns (redacted_text, replacement_count).
    """
    if not text or not isinstance(text, str):
        return text, 0
    redacted = text
    total = 0
    for _name, pattern, repl in _REDACTION_PATTERNS:
        redacted, count = pattern.subn(repl, redacted)
        total += count
    return redacted, total


# --- 4. Filesystem Containment Helpers for Agent Tools (BB-02, BB-07) ---------

_ALLOWED_REPORT_EXTENSIONS = frozenset({
    ".html", ".htm", ".json", ".csv", ".har", ".xml", ".sarif", ".txt", ".md", ".log",
})
_MAX_REPORT_INGEST_BYTES = 10 * 1024 * 1024  # 10 MiB


def _path_within(candidate: str, root: str) -> bool:
    try:
        real_root = os.path.realpath(root)
        real_cand = os.path.realpath(candidate)
        return os.path.commonpath([real_root, real_cand]) == real_root
    except (ValueError, OSError):
        return False


def validate_report_ingest_path(raw_path: str) -> Tuple[Optional[str], Optional[str]]:
    """Validate report_ingest(path=...) against allowed directories and extensions (BB-02)."""
    import tempfile
    from pathlib import Path

    cleaned = str(raw_path or "").strip()
    if not cleaned or "\x00" in cleaned:
        return None, "invalid report path"

    real_path = os.path.realpath(cleaned)
    ext = os.path.splitext(real_path)[1].lower()
    if ext not in _ALLOWED_REPORT_EXTENSIONS:
        return None, (
            f"unsupported report extension {ext or '(none)'}; "
            f"allowed: {', '.join(sorted(_ALLOWED_REPORT_EXTENSIONS))}"
        )

    repo_root = Path(__file__).resolve().parents[2]
    allowed_roots = [
        str(repo_root / "data" / "reports"),
        tempfile.gettempdir(),
    ]
    extra = os.environ.get("RR_REPORT_INGEST_ALLOW_DIRS", "").strip()
    if extra:
        for item in extra.split(os.pathsep):
            item = item.strip()
            if item:
                allowed_roots.append(item)

    if not any(_path_within(real_path, root) for root in allowed_roots):
        return None, (
            f"path {raw_path!r} is outside allowed report directories "
            "(data/reports, system temp dir, or RR_REPORT_INGEST_ALLOW_DIRS)"
        )

    if not os.path.isfile(real_path):
        return None, f"file not found: {raw_path}"

    try:
        size = os.path.getsize(real_path)
    except OSError as exc:
        return None, f"could not stat report file: {exc}"
    if size > _MAX_REPORT_INGEST_BYTES:
        return None, f"report file exceeds {_MAX_REPORT_INGEST_BYTES} byte limit ({size} bytes)"

    return real_path, None


def validate_harness2_output_dir(raw_dir: str, default_subdir: str) -> Tuple[Optional[str], Optional[str]]:
    """Restrict harness2_run_demo output_dir inside <tempdir>/harness2_runs (BB-07)."""
    import tempfile

    base_root = os.path.realpath(os.path.join(tempfile.gettempdir(), "harness2_runs"))
    cleaned = str(raw_dir or "").strip()
    if "\x00" in cleaned:
        return None, "invalid output_dir"
    candidate = cleaned if cleaned else os.path.join(base_root, default_subdir)
    real_cand = os.path.realpath(candidate)
    if not _path_within(real_cand, base_root):
        return None, f"output_dir {raw_dir!r} must reside inside {base_root}"
    return real_cand, None
