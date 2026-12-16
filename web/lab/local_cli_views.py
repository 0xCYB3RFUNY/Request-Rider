"""Django API and SSE streaming views for Local CLI Agents (Habblaud-style bridge)."""

from __future__ import annotations

import json
import queue
import time

from django.http import JsonResponse, StreamingHttpResponse
from django.views.decorators.csrf import csrf_protect

from .local_cli_agents import (
    LocalCLIAgentError,
    get_local_cli_manager,
    read_timeline_events,
)


def _cli_error(message: str, reason: str = "LOCAL_CLI_ERROR", status: int = 400) -> JsonResponse:
    return JsonResponse({"ok": False, "error": str(message), "reason": reason}, status=status)


def _parse_json_body(request) -> dict:
    raw = request.body or b"{}"
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("request body must be a JSON object")
    return payload


def local_cli_agents_list(request):
    """GET /api/agent/local-cli/agents — discover installed CLI agents and sessions."""
    if request.method != "GET":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    include_external = request.GET.get("include_external", "1").strip() not in {"0", "false", "no"}
    data = get_local_cli_manager().list_agents(include_external_sessions=include_external)
    return JsonResponse({"ok": True, **data})


@csrf_protect
def local_cli_sessions(request):
    """GET / POST /api/agent/local-cli/sessions."""
    manager = get_local_cli_manager()
    if request.method == "GET":
        return JsonResponse({"ok": True, "sessions": manager.list_sessions()})
    if request.method != "POST":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    try:
        payload = _parse_json_body(request)
        session = manager.create_session(
            agent_id=payload.get("agent_id", ""),
            mode=payload.get("mode", "pty"),
            model=payload.get("model"),
            cwd=payload.get("cwd"),
            resume_session_id=payload.get("resume_session_id"),
            title=payload.get("title"),
            cols=int(payload.get("cols") or 120),
            rows=int(payload.get("rows") or 32),
        )
        return JsonResponse({"ok": True, "session": session.to_detail()}, status=201)
    except (json.JSONDecodeError, TypeError, ValueError, LocalCLIAgentError) as exc:
        return _cli_error(str(exc), "INVALID_LOCAL_CLI_SESSION", 400)


@csrf_protect
def local_cli_session_detail(request, session_id: str):
    """GET / DELETE /api/agent/local-cli/sessions/<session_id>."""
    manager = get_local_cli_manager()
    try:
        if request.method == "GET":
            session = manager.get_session(session_id)
            return JsonResponse({"ok": True, "session": session.to_detail()})
        if request.method == "DELETE":
            remove = request.GET.get("remove", "0").strip() in {"1", "true", "yes"}
            summary = manager.close_session(session_id, remove=remove)
            return JsonResponse({"ok": True, "session": summary})
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    except LocalCLIAgentError as exc:
        status = 404 if "not found" in str(exc).lower() else 400
        return _cli_error(str(exc), "LOCAL_CLI_SESSION_ERROR", status)


@csrf_protect
def local_cli_session_message(request, session_id: str):
    """POST /api/agent/local-cli/sessions/<session_id>/message."""
    if request.method != "POST":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    manager = get_local_cli_manager()
    try:
        session = manager.get_session(session_id)
        payload = _parse_json_body(request)
        text = str(payload.get("text") or payload.get("message") or "").strip()
        if not text:
            raise LocalCLIAgentError("message text is required")

        supplied_context = payload.get("context")
        if supplied_context is None:
            supplied_context = {}
        if not isinstance(supplied_context, dict):
            raise LocalCLIAgentError("context must be an object")
        attached_evidence = supplied_context.get("attached_evidence", {})
        if not isinstance(attached_evidence, dict):
            raise LocalCLIAgentError("attached_evidence must be an object")

        include_project_context = bool(payload.get("include_project_context", False))
        project_context = {}
        if include_project_context:
            active_project = getattr(request, "active_project", None)
            if active_project is None:
                return _cli_error(
                    "select an active Project before including Project context",
                    "PROJECT_CONTEXT_REQUIRED",
                    400,
                )
            try:
                from .project_context import ProjectContextBuilder, ProjectContextError
                summary_markdown = ProjectContextBuilder(active_project.id).build_summary_markdown()
            except ProjectContextError as exc:
                raise LocalCLIAgentError(f"Project context is unavailable: {exc}") from exc
            project_context = {
                "project_id": active_project.id,
                "summary_markdown": summary_markdown,
            }

        evidence_context = {}
        if attached_evidence or project_context:
            evidence_context = {
                "attached_evidence": attached_evidence,
                "project_context": project_context,
            }

        result = session.send_message(text, evidence_context=evidence_context)
        return JsonResponse({**result, "session": session.to_summary()})
    except (json.JSONDecodeError, TypeError, ValueError, LocalCLIAgentError) as exc:
        status = 404 if "not found" in str(exc).lower() else 400
        return _cli_error(str(exc), "LOCAL_CLI_MESSAGE_ERROR", status)


@csrf_protect
def local_cli_session_permission(request, session_id: str):
    """POST /api/agent/local-cli/sessions/<session_id>/permission."""
    if request.method != "POST":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    manager = get_local_cli_manager()
    try:
        session = manager.get_session(session_id)
        payload = _parse_json_body(request)
        decision = str(payload.get("decision") or "").strip()
        result = session.respond_permission(decision)
        return JsonResponse({**result, "session": session.to_summary()})
    except (json.JSONDecodeError, TypeError, ValueError, LocalCLIAgentError) as exc:
        status = 404 if "not found" in str(exc).lower() else 400
        return _cli_error(str(exc), "LOCAL_CLI_PERMISSION_ERROR", status)


@csrf_protect
def local_cli_session_control(request, session_id: str):
    """POST /api/agent/local-cli/sessions/<session_id>/control."""
    if request.method != "POST":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    manager = get_local_cli_manager()
    try:
        session = manager.get_session(session_id)
        payload = _parse_json_body(request)
        action = str(payload.get("action") or "").strip()
        cols = payload.get("cols")
        rows = payload.get("rows")
        result = session.send_control(
            action,
            cols=int(cols) if cols is not None else None,
            rows=int(rows) if rows is not None else None,
        )
        return JsonResponse({**result, "session": session.to_summary()})
    except (json.JSONDecodeError, TypeError, ValueError, LocalCLIAgentError) as exc:
        status = 404 if "not found" in str(exc).lower() else 400
        return _cli_error(str(exc), "LOCAL_CLI_CONTROL_ERROR", status)


def local_cli_session_stream(request, session_id: str):
    """GET /api/agent/local-cli/sessions/<session_id>/stream — SSE live updates."""
    if request.method != "GET":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    manager = get_local_cli_manager()
    try:
        session = manager.get_session(session_id)
    except LocalCLIAgentError as exc:
        return _cli_error(str(exc), "LOCAL_CLI_SESSION_NOT_FOUND", 404)

    sub_queue = session.subscribe()

    def event_stream():
        deadline = time.monotonic() + 3600.0
        try:
            snapshot = json.dumps(session.to_detail(), ensure_ascii=False)
            yield f"event: snapshot\ndata: {snapshot}\n\n".encode("utf-8")
            while time.monotonic() < deadline:
                try:
                    ev = sub_queue.get(timeout=15.0)
                    ev_name = str(ev.get("event") or "message")
                    body = json.dumps(ev, ensure_ascii=False)
                    yield f"event: {ev_name}\ndata: {body}\n\n".encode("utf-8")
                    if ev_name == "exit":
                        break
                except queue.Empty:
                    yield b": keepalive\n\n"
                    if session.state == "exited" and session.mode == "pty":
                        break
        except (GeneratorExit, OSError):
            return
        finally:
            session.unsubscribe(sub_queue)

    response = StreamingHttpResponse(event_stream(), content_type="text/event-stream")
    response["Cache-Control"] = "no-cache"
    response["X-Accel-Buffering"] = "no"
    return response


def local_cli_timeline(request):
    """GET /api/agent/local-cli/timeline — recent local CLI activity events."""
    if request.method != "GET":
        return _cli_error("method not allowed", "METHOD_NOT_ALLOWED", 405)
    try:
        limit = int(request.GET.get("limit", "60"))
    except ValueError:
        limit = 60
    events = read_timeline_events(limit=limit)
    return JsonResponse({"ok": True, "events": events})
