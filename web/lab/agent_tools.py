"""Tool Registry and JSON Schemas for the Request-Rider Autonomous AI Agent.

Implements MCP / OpenAI-compatible tool specifications and execution handlers
connecting the agent loop with Request-Rider proxy, traffic history, intruder, and project hub.
"""

import base64
import logging
import os
import secrets
import string
import sys
import urllib.parse
from urllib.parse import urlsplit

from django.utils import timezone

logger = logging.getLogger(__name__)

# --- Tool JSON Schemas (MCP / OpenAI function calling standard) ---

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "history_get_record",
            "description": "Return the complete API exchange (request/response bodies) for a record id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "record_id": {"type": "integer", "description": "id from history_search or traffic."}
                },
                "required": ["record_id"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "history_search",
            "description": "Пошук перехоплених HTTP-запитів та відповідей у базі історії трафіку проекту за ключовими словами, методом або статусом.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Рядок для пошуку в URL, заголовках чи тілі запиту/відповіді."
                    },
                    "method": {
                        "type": "string",
                        "description": "HTTP метод (GET, POST, PUT, DELETE тощо)."
                    },
                    "status_code": {
                        "type": "integer",
                        "description": "HTTP статус-код (наприклад 200, 302, 401, 500)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Максимальна кількість результатів (за замовчуванням 10, максимум 50).",
                        "default": 10
                    }
                },
                "required": []
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "request_send",
            "description": "Відправка сирого HTTP-запиту через рушій Request-Rider та збереження відповіді в історії. Чутлива дія.",
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "HTTP метод (GET, POST, PUT тощо).",
                        "default": "GET"
                    },
                    "url": {
                        "type": "string",
                        "description": "Повний цільовий URL (наприклад https://example.com/api/v1/user)."
                    },
                    "headers": {
                        "type": "object",
                        "description": "Словник HTTP-заголовків (наприклад {'Authorization': 'Bearer ...'}).",
                        "additionalProperties": {"type": "string"}
                    },
                    "body": {
                        "type": "string",
                        "description": "Тіло запиту (POST/PUT payload).",
                        "default": ""
                    }
                },
                "required": ["url"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "finding_record",
            "description": "Фіксація підтвердженої або потенційної вразливості в Project Hub / Findings.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {
                        "type": "string",
                        "description": "Коротка та чітка назва знахідки (наприклад 'IDOR in /api/user/profile' або 'Missing Rate Limiting')."
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                        "description": "Рівень критичності вразливості."
                    },
                    "description": {
                        "type": "string",
                        "description": "Детальний опис виявленої проблеми, вектор атаки та спостережувана аномалія."
                    },
                    "evidence_url": {
                        "type": "string",
                        "description": "URL або ендпоінт, де підтверджено вразливість."
                    },
                    "remediation": {
                        "type": "string",
                        "description": "Рекомендації щодо усунення вразливості."
                    }
                },
                "required": ["title", "severity", "description"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "url_encode",
            "description": "URL-кодування тексту або спецсимволів пейлоаду.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "Текст для кодування"},
                    "plus": {"type": "boolean", "description": "Використовувати '+' замість '%20'", "default": False}
                },
                "required": ["text"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "url_decode",
            "description": "URL-декодування рядка або пейлоаду.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "URL-закодований рядок"},
                    "plus": {"type": "boolean", "description": "Декодувати '+' як пробіл", "default": False}
                },
                "required": ["text"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "base64_encode",
            "description": "Base64 кодування тексту або пейлоаду.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "Текст для кодування"},
                    "url_safe": {"type": "boolean", "description": "Використовувати URL-безпечний Base64", "default": False}
                },
                "required": ["text"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "base64_decode",
            "description": "Base64 декодування рядка в текст.",
            "parameters": {
                "type": "object",
                "properties": {
                    "encoded": {"type": "string", "description": "Base64 рядок"},
                    "url_safe": {"type": "boolean", "description": "Чи закодовано в URL-безпечному форматі", "default": False}
                },
                "required": ["encoded"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "random_string",
            "description": "Генерація криптостійкого випадкового рядка потрібної довжини (токени, маркери ін'єкцій).",
            "parameters": {
                "type": "object",
                "properties": {
                    "length": {"type": "integer", "description": "Довжина рядка", "default": 16},
                    "charset": {
                        "type": "string",
                        "enum": ["alphanumeric", "hex", "alpha", "digits", "special"],
                        "description": "Символьний набір",
                        "default": "alphanumeric"
                    }
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "normalize_http",
            "description": "Нормалізація сирого HTTP запиту: заголовки отримують правильні CRLF переноси, а тіло зберігається без спотворень.",
            "parameters": {
                "type": "object",
                "properties": {
                    "raw_http": {"type": "string", "description": "Сирий текст HTTP запиту"}
                },
                "required": ["raw_http"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "oob_generate",
            "description": "Генерація Out-of-Band (OOB) колбека та пейлоадів для виявлення Blind SSRF/XXE/RCE.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tag": {"type": "string", "description": "Мітка тесту"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "oob_poll",
            "description": "Перевірка зворотних викликів (interactions) в історії трафіку для вказаного OOB-токена.",
            "parameters": {
                "type": "object",
                "properties": {
                    "token": {"type": "string", "description": "OOB токен"}
                },
                "required": ["token"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "skills_list",
            "description": "Пошук та список доступних інженерних навичок тестування безпеки (540+ скілів: sql-injection, idor, ssrf, xss, auth, recon тощо).",
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "description": "Ключове слово для фільтрації скілів (наприклад 'xss', 'idor', 'jwt', 'burp', 'recon')."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Кількість скілів у відповіді (за замовчуванням 50).",
                        "default": 50
                    }
                },
                "required": []
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "skills_read",
            "description": "Читання повної інструкції та методології конкретного скіла (SKILL.md) з каталогу навичок.",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Точна назва скіла із результату skills_list (наприклад 'idor-testing', 'sql-injection')."
                    }
                },
                "required": ["name"]
            }
        }
    }
]


# --- Tool Implementation Handlers ---

def tool_history_search(arguments, context=None):
    """Search traffic records in the database."""
    from .models import TrafficRecord, ProjectExchange

    query = str(arguments.get("query") or "").strip()
    method = str(arguments.get("method") or "").strip().upper()
    status_code = arguments.get("status_code")
    limit = min(max(1, int(arguments.get("limit") or 10)), 50)

    if isinstance(context, dict):
        project = context.get("active_project")
    else:
        project = getattr(context, "active_project", None) if context else None

    # Filter TrafficRecord
    qs = TrafficRecord.objects.all()
    if project:
        qs = qs.filter(project=project)
    if method:
        qs = qs.filter(method=method)
    if status_code is not None:
        try:
            qs = qs.filter(status_code=int(status_code))
        except (TypeError, ValueError):
            pass
    if query:
        from django.db.models import Q
        qs = qs.filter(Q(url__icontains=query) | Q(host__icontains=query) | Q(request_body__icontains=query))

    records = list(qs.order_by("-timestamp", "-id")[:limit])

    results = []
    for r in records:
        results.append({
            "id": r.id,
            "method": r.method,
            "url": r.url,
            "status_code": r.status_code,
            "latency_ms": r.latency_ms,
            "response_size": r.response_size,
            "host": r.host,
            "timestamp": r.timestamp.isoformat() if r.timestamp else None,
        })

    return {
        "status": "success",
        "count": len(results),
        "results": results,
    }


def tool_request_send(arguments, context=None):
    """Execute raw HTTP request via Request-Rider engine and record traffic."""
    from .models import TrafficRecord
    from .views import call_engine, normalize_payload, InvalidRequestPayload

    url = str(arguments.get("url") or "").strip()
    if not url:
        return {"status": "error", "message": "URL is required"}

    method = str(arguments.get("method") or "GET").strip().upper()
    headers = arguments.get("headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    body = str(arguments.get("body") or "")

    raw_payload = {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
    }

    try:
        normalized = normalize_payload(raw_payload)
        if isinstance(context, dict):
            project = context.get("active_project")
        else:
            project = getattr(context, "active_project", None) if context else None

        status, engine_res = call_engine("/proxy/request", normalized)
        if not isinstance(engine_res, dict):
            return {"status": "error", "engine_status": status, "message": "Engine returned non-dict response"}

        # Persist response in TrafficRecord if status present
        if status == 200 and engine_res.get("status") is not None:
            TrafficRecord.objects.create(
                project=project,
                source="tool",
                origin="client_supplied",
                host=urlsplit(url).netloc,
                method=method,
                url=url,
                request_headers=normalized.get("headers", {}),
                request_body=normalized.get("body", ""),
                source_ip=engine_res.get("source_ip") or None,
                response_headers=engine_res.get("headers", {}),
                response_body=engine_res.get("body", ""),
                response_body_encoding=engine_res.get("body_encoding", "utf8"),
                status_code=engine_res.get("status"),
                latency_ms=engine_res.get("time"),
                response_size=engine_res.get("size"),
            )

        return {
            "status": "success",
            "http_status": engine_res.get("status"),
            "latency_ms": engine_res.get("time"),
            "size": engine_res.get("size"),
            "headers": engine_res.get("headers", {}),
            "body": engine_res.get("body", ""),
            "body_encoding": engine_res.get("body_encoding", "utf8"),
            "body_base64": engine_res.get("body_base64", ""),
            "body_content_type": (engine_res.get("headers") or {}).get("Content-Type", ""),
        }
    except Exception as exc:
        logger.exception("Error executing agent tool request_send: %s", exc)
        return {"status": "error", "message": str(exc)}


def tool_finding_record(arguments, context=None):
    """Record a finding into Project / Scanner findings."""
    from .models import ScannerRun, compute_finding_identity

    title = str(arguments.get("title") or "").strip()
    severity = str(arguments.get("severity") or "INFO").strip().upper()
    description = str(arguments.get("description") or "").strip()
    evidence_url = str(arguments.get("evidence_url") or "").strip()
    remediation = str(arguments.get("remediation") or "").strip()

    if not title or not description:
        return {"status": "error", "message": "title and description are required"}

    if isinstance(context, dict):
        project = context.get("active_project")
    else:
        project = getattr(context, "active_project", None) if context else None

    finding_data = {
        "title": title,
        "severity": severity,
        "description": description,
        "url": evidence_url,
        "evidence": description,
        "remediation": remediation,
        "source": "AI Agent",
        "created_at": timezone.now().isoformat(),
    }
    identity_hash = compute_finding_identity(finding_data, evidence_url)
    finding_data["identity_hash"] = identity_hash

    # Save to or update the latest Project ScannerRun if project exists
    if project:
        run = ScannerRun.objects.filter(project=project).order_by("-created_at").first()
        if not run:
            run = ScannerRun.objects.create(
                project=project,
                engine="builtin",
                url=evidence_url or project.target or "",
                findings=[],
                summary={"findings_count": 0, "highest_severity": severity},
            )
        run.upsert_findings([finding_data])

    return {
        "status": "success",
        "identity_hash": identity_hash,
        "title": title,
        "severity": severity,
        "saved_to_project": bool(project),
    }


def tool_history_record(arguments, context=None):
    """Return the complete persisted exchange, including full request/response bodies."""
    try:
        record_id = int(arguments.get("record_id"))
    except (TypeError, ValueError):
        return {"status": "error", "message": "record_id must be an integer"}

    from .models import TrafficRecord
    record = TrafficRecord.objects.select_related("capture_context").filter(id=record_id).first()
    if not record:
        return {"status": "error", "message": f"No TrafficRecord with id {record_id}"}

    return {
        "status": "success",
        "id": record.id,
        "timestamp": record.timestamp.isoformat() if record.timestamp else None,
        "source": record.source,
        "host": record.host,
        "source_ip": record.source_ip or None,
        "method": record.method,
        "url": record.url,
        "request_headers": record.request_headers or {},
        "request_body": record.request_body or "",
        "request_body_encoding": record.request_body_encoding,
        "request_body_base64": record.request_body_base64 or "",
        "status_code": record.status_code,
        "latency_ms": record.latency_ms,
        "response_size": record.response_size,
        "response_content_type": record.response_content_type,
        "response_headers": record.response_headers or {},
        "response_body": record.response_body or "",
        "response_body_encoding": record.response_body_encoding,
        "response_body_base64": record.response_body_base64 or "",
        "tags": record.tags or [],
        "notes": record.notes or "",
    }


def tool_url_encode(arguments, context=None):
    text = str(arguments.get("text") or "")
    plus = bool(arguments.get("plus", False))
    encoded = urllib.parse.quote_plus(text) if plus else urllib.parse.quote(text)
    return {"status": "success", "text": text, "encoded": encoded, "plus": plus}


def tool_url_decode(arguments, context=None):
    text = str(arguments.get("text") or "")
    plus = bool(arguments.get("plus", False))
    decoded = urllib.parse.unquote_plus(text) if plus else urllib.parse.unquote(text)
    return {"status": "success", "encoded": text, "decoded": decoded, "plus": plus}


def tool_base64_encode(arguments, context=None):
    text = str(arguments.get("text") or "")
    url_safe = bool(arguments.get("url_safe", False))
    raw = text.encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii") if url_safe else base64.b64encode(raw).decode("ascii")
    return {"status": "success", "text": text, "encoded": encoded, "url_safe": url_safe}


def tool_base64_decode(arguments, context=None):
    encoded = str(arguments.get("encoded") or "")
    url_safe = bool(arguments.get("url_safe", False))
    try:
        pad_len = len(encoded) % 4
        padded = encoded + ("=" * (4 - pad_len) if pad_len else "")
        raw = base64.urlsafe_b64decode(padded) if url_safe else base64.b64decode(padded)
        return {"status": "success", "encoded": encoded, "decoded": raw.decode("utf-8", errors="replace"), "url_safe": url_safe}
    except Exception as exc:
        return {"status": "error", "message": f"Base64 decode error: {exc}"}


def tool_random_string(arguments, context=None):
    length = max(1, min(int(arguments.get("length") or 16), 1024))
    charset = str(arguments.get("charset") or "alphanumeric")
    if charset == "hex":
        chars = string.hexdigits.lower()
    elif charset == "digits":
        chars = string.digits
    elif charset == "alpha":
        chars = string.ascii_letters
    elif charset == "special":
        chars = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
    else:
        chars = string.ascii_letters + string.digits
    res = "".join(secrets.choice(chars) for _ in range(length))
    return {"status": "success", "length": length, "charset": charset, "random_string": res}


def tool_normalize_http(arguments, context=None):
    content = str(arguments.get("raw_http") or "")
    if not content:
        return {"status": "success", "normalized": ""}

    if "\r\n\r\n" in content:
        head, body = content.split("\r\n\r\n", 1)
        delim = True
    elif "\n\n" in content:
        head, body = content.split("\n\n", 1)
        delim = True
    elif "\\r\\n\\r\\n" in content:
        head, body = content.split("\\r\\n\\r\\n", 1)
        head = head.replace("\\r\\n", "\n")
        delim = True
    else:
        head, body = content, ""
        delim = False

    head = head.replace("\\r\\n", "\n")
    lines = [line.strip("\r\n") for line in head.splitlines() if line.strip("\r\n")]
    normalized_prelude = "\r\n".join(lines)
    result = f"{normalized_prelude}\r\n\r\n{body}" if delim or body else f"{normalized_prelude}\r\n"
    return {"status": "success", "normalized": result}


def tool_oob_generate(arguments, context=None):
    tag = str(arguments.get("tag") or "default")
    token = f"rroob_{secrets.token_hex(6)}"
    base_cb = f"http://127.0.0.1:8000/?oob={token}"
    return {
        "status": "success",
        "token": token,
        "tag": tag,
        "http_callback_url": base_cb,
        "payload_templates": {
            "ssrf_url": base_cb,
            "xxe_external_entity": f'<!DOCTYPE test [ <!ENTITY % xxe SYSTEM "{base_cb}"> %xxe; ]>',
            "command_injection_curl": f"curl -s {base_cb}"
        }
    }


def tool_oob_poll(arguments, context=None):
    from .models import TrafficRecord
    token = str(arguments.get("token") or "").strip()
    if not token:
        return {"status": "error", "message": "token is required"}
    qs = TrafficRecord.objects.filter(url__icontains=token).order_by("-timestamp", "-id")[:20]
    interactions = []
    for r in qs:
        interactions.append({
            "id": r.id,
            "timestamp": r.timestamp.isoformat() if r.timestamp else None,
            "method": r.method,
            "url": r.url,
            "source_ip": r.source_ip,
            "status_code": r.status_code
        })
    return {
        "status": "success",
        "token": token,
        "interactions_count": len(interactions),
        "triggered": len(interactions) > 0,
        "interactions": interactions
    }


def _find_skills_dir():
    """Locate the Request-Rider skills library directory."""
    candidates = [
        os.path.join(os.path.dirname(__file__), "..", "..", "request-rider-mcp", "skills"),
        os.path.join(os.path.dirname(__file__), "..", "..", ".agents", "skills"),
        "/home/kali/Desktop/Request-Rider/request-rider-mcp/skills",
        "/home/kali/Desktop/Request-Rider/.agents/skills",
    ]
    for c in candidates:
        if os.path.isdir(c):
            return os.path.abspath(c)
    return None


def tool_skills_list(arguments, context=None):
    """List available security skills with optional keyword filter."""
    directory = _find_skills_dir()
    if not directory:
        return {"status": "error", "message": "Skills directory not found"}
    category = str(arguments.get("category") or arguments.get("query") or "").strip().lower()
    limit = max(1, min(int(arguments.get("limit") or 50), 500))
    names = []
    for name in sorted(os.listdir(directory)):
        if not os.path.isdir(os.path.join(directory, name)):
            continue
        if category and category not in name.lower():
            continue
        names.append(name)
    return {
        "status": "success",
        "total_found": len(names),
        "filter": category or "all",
        "skills": names[:limit],
        "truncated": len(names) > limit,
        "hint": "Викликай skills_read(name=...) для завантаження повної інструкції та чеклиста скіла.",
    }


def tool_skills_read(arguments, context=None):
    """Read the full SKILL.md guide for a named skill."""
    name = str(arguments.get("name") or arguments.get("skill") or "").strip()
    if not name or "/" in name or "\\" in name or ".." in name:
        return {"status": "error", "message": "name must be a valid skill directory name"}
    directory = _find_skills_dir()
    if not directory:
        return {"status": "error", "message": "Skills directory not found"}
    path = os.path.join(directory, name, "SKILL.md")
    if not os.path.isfile(path):
        return {"status": "error", "message": f"Skill '{name}' not found in skills catalog"}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        return {
            "status": "success",
            "skill": name,
            "content": content[:24000],
            "length": len(content),
        }
    except Exception as e:
        return {"status": "error", "message": f"Failed to read skill '{name}': {e}"}


TOOL_HANDLERS = {
    "history_search": tool_history_search,
    "history_get_record": tool_history_record,
    "request_send": tool_request_send,
    "finding_record": tool_finding_record,
    "url_encode": tool_url_encode,
    "url_decode": tool_url_decode,
    "base64_encode": tool_base64_encode,
    "base64_decode": tool_base64_decode,
    "random_string": tool_random_string,
    "normalize_http": tool_normalize_http,
    "oob_generate": tool_oob_generate,
    "oob_poll": tool_oob_poll,
    "skills_list": tool_skills_list,
    "skills_read": tool_skills_read,
}

# Register the P1 MCP-parity tools at import time so the in-app Security AI
# agent no longer reports them as "Unknown tool". Imported here by relative path
# because this module and its parity twin ship in the same package.
try:
    from .agent_tools_p1 import SCHEMAS as _P1_SCHEMAS, HANDLERS as _P1_HANDLERS, register_into as _p1_register
    _p1_register(sys.modules[__name__])
    import logging
    logging.getLogger(__name__).info("P1 tools registered: %d", len(_P1_HANDLERS))
except Exception as _p1_err:  # pragma: no cover - boot must not fail on import
    import logging
    logging.getLogger(__name__).warning("P1 tools not registered: %s", _p1_err)

try:
    from .agent_tools_ext import EXT_SCHEMAS as _EXT_SCHEMAS, EXT_HANDLERS as _EXT_HANDLERS, register_into as _ext_register
    _ext_register(sys.modules[__name__])
    import logging
    logging.getLogger(__name__).info("Extended tools registered: %d", len(_EXT_HANDLERS))
except Exception as _ext_err:  # pragma: no cover - boot must not fail on import
    import logging
    logging.getLogger(__name__).warning("Extended tools not registered: %s", _ext_err)

# Typed browser tools for the in-app agent. They reuse browser-driven Target
# and are fail-closed unless the operator grants browser consent for the run.
try:
    from .agent_tools_browser import SCHEMAS as _BROWSER_SCHEMAS, HANDLERS as _BROWSER_HANDLERS, register_into as _browser_register
    _browser_register(sys.modules[__name__])
    import logging
    logging.getLogger(__name__).info("Browser tools registered: %d", len(_BROWSER_HANDLERS))
except Exception as _browser_err:  # pragma: no cover - boot must not fail on import
    import logging
    logging.getLogger(__name__).warning("Browser tools not registered: %s", _browser_err)

# Reference-driven tools: provider discovery, AI red team, knowledge lookup.
try:
    from .agent_ref_tools import SCHEMAS as _REF_SCHEMAS, HANDLERS as _REF_HANDLERS, register_into as _ref_register
    _ref_register(sys.modules[__name__])
    import logging
    logging.getLogger(__name__).info("Reference tools registered: %d", len(_REF_HANDLERS))
except Exception as _ref_err:  # pragma: no cover - boot must not fail on import
    import logging
    logging.getLogger(__name__).warning("Reference tools not registered: %s", _ref_err)

# Continuity tools: durable project memory + three-gate finding verification.
try:
    from .agent_tools_continuity import SCHEMAS as _CONT_SCHEMAS, HANDLERS as _CONT_HANDLERS, register_into as _cont_register
    _cont_register(sys.modules[__name__])
    import logging
    logging.getLogger(__name__).info("Continuity tools registered: %d", len(_CONT_HANDLERS))
except Exception as _cont_err:  # pragma: no cover - boot must not fail on import
    import logging
    logging.getLogger(__name__).warning("Continuity tools not registered: %s", _cont_err)


def get_available_tools():
    """Return JSON schema definitions for all registered tools."""
    return TOOL_DEFINITIONS


TOOL_GROUPS = {
    "core": (
        "history_search",
        "history_get_record",
        "request_send",
        "finding_record",
        "url_encode",
        "url_decode",
        "base64_encode",
        "base64_decode",
        "random_string",
        "normalize_http",
        "data_transform",
        "platform_status",
        "skills_list",
        "skills_read",
    ),
    "project": (
        "project_list",
        "project_create",
        "project_switch_active",
        "project_get_knowledge_hub",
        "project_update",
        "project_delete",
        "project_export",
        "project_import",
        "project_fusion_report",
        "project_hub_task_action",
    ),
    "traffic": (
        "history_get_records",
        "history_get_transaction_raw",
        "kebab_send_to_tool",
        "traffic_control",
        "traffic_capture_contexts",
        "history_manage",
    ),
    "target": (
        "target_run_crawl",
        "target_get_sitemap",
        "target_job_action",
        "target_browsers_list",
        "target_js_analyze",
        "bypass_forms_list",
    ),
    "repeater": (
        "repeater_send_raw_http",
        "repeater_burst_test",
        "repeater_last_byte_sync",
        "repeater_burst_status",
        "repeater_last_byte_status",
    ),
    "intruder": (
        "intruder_start_attack",
        "intruder_get_attack_results",
        "intruder_attack_action",
        "intruder_saved_attacks",
    ),
    "scanner": (
        "scanner_cms_recon",
        "scanner_active_start",
        "scanner_get_findings",
        "scanner_job_status",
        "report_ingest",
        "scanner_active_action",
        "scanner_corpus_stats",
        "scanner_corpus_start",
        "scanner_corpus_action",
        "scanner_report_generate",
        "fingerprint_corpus",
    ),
    "osint": (
        "osint_transform_list",
        "osint_run_transform",
        "osint_recon",
        "osint_graphs",
        "osint_transform_job",
    ),
    "oast": (
        "oob_generate",
        "oob_poll",
        "oast_listener",
    ),
    "workflow": (
        "workflow_catalog",
        "workflow_manage",
        "workflow_execute",
    ),
    "network": (
        "route_manage",
        "dns_manage",
    ),
    "browser": (
        "browser_open",
        "browser_fill",
        "browser_click",
        "browser_key",
        "browser_navigate",
        "browser_read_dom",
        "browser_screenshot",
        "browser_close",
        "browser_finding_record",
        "browser_coverage",
        "goal_plan",
        "intent_claim",
        "intent_complete",
        "worker_trace_search",
        "browser_retest",
    ),
    "continuity": (
        "memory_remember",
        "memory_recall",
        "memory_propose_promotions",
        "memory_adopt_promotion",
        "memory_forget",
        "find_verify_start",
        "find_verify_attack",
        "find_verify_conclude",
    ),
    "redteam": (
        "harness2_status",
        "harness2_run_demo",
        "harness_pipeline_info",
        "probe_model_availability",
        "redteam_probe",
        "redteam_assert",
        "knowledge_lookup",
    ),
}

TOOL_GROUP_KEYWORDS = {
    "project": ("project", "проєкт", "проект", "fusion", "knowledge hub", "knowledge_hub", "база"),
    "traffic": ("traffic", "трафік", "трафик", "capture", "перехоп", "kebab", "raw transaction", "історія", "история"),
    "target": ("crawl", "краул", "sitemap", "карта ціл", "карта цел", "target", "js_analyze", "403", "bypass", "site", "сайт", "структур", "карта"),
    "repeater": ("repeater", "повтор", "burst", "race", "гонк", "last_byte", "last-byte", "raw http", "запит", "запрос"),
    "intruder": ("intruder", "fuzz", "фаз", "brute", "перебір", "перебор", "payload", "пейлоад", "атак", "attack"),
    "scanner": ("scan", "скан", "nuclei", "cms", "finding", "знахідк", "находк", "corpus", "report", "звіт", "отчет", "openvas", "вразлив", "уязвим", "vuln"),
    "osint": ("osint", "розвід", "развед", "recon", "subdomain", "піддомен", "поддомен", "whois", "graph", "граф", "transform", "трансформ", "entity", "сутність", "сущность", "shodan", "breach", "виток", "утечка"),
    "oast": ("oob", "oast", "ssrf", "blind", "callback", "interactsh"),
    "workflow": ("workflow", "воркфлоу", "dag", "automat", "автомат", "пайплайн", "сценарій", "сценарий"),
    "network": ("tor", "socks", "route", "маршрут", "dns", "doh", "kill switch", "proxy", "проксі", "прокси"),
    "browser": ("browser", "браузер", "dom", "screenshot", "скрін", "скрин", "click", "клік", "playwright"),
    "continuity": ("memory", "пам'ят", "памят", "remember", "recall", "verify", "вериф", "підтверд", "подтверд"),
    "redteam": ("redteam", "red team", "harness", "probe_model", "knowledge_lookup"),
}

TOOLS_LOAD_SCHEMA = {
    "type": "function",
    "function": {
        "name": "tools_load",
        "description": (
            "Load additional Request-Rider tool schemas into the active session by category name "
            "(project, traffic, target, repeater, intruder, scanner, osint, oast, workflow, "
            "network, browser, continuity, redteam, or all)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "categories": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Category names to load (e.g. ['scanner', 'osint'] or ['all']).",
                }
            },
            "required": ["categories"],
        },
    },
}


def _schemas_by_name():
    return {
        item.get("function", {}).get("name"): item
        for item in TOOL_DEFINITIONS
        if isinstance(item, dict) and item.get("function", {}).get("name")
    }


def resolve_tool_schemas_for_categories(categories, allow_browser_tools=False):
    """Return tool schemas for the requested category names (or 'all')."""
    if isinstance(categories, str):
        requested = [part.strip().lower() for part in categories.split(",") if part.strip()]
    elif isinstance(categories, (list, tuple, set)):
        requested = [str(part).strip().lower() for part in categories if str(part).strip()]
    else:
        raise ValueError("categories must be a list of category names")

    by_name = _schemas_by_name()
    if "all" in requested:
        names = [
            item["function"]["name"]
            for item in TOOL_DEFINITIONS
            if allow_browser_tools or item["function"]["name"] not in TOOL_GROUPS["browser"]
        ]
        return [by_name[n] for n in names if n in by_name], sorted(TOOL_GROUPS.keys())

    invalid = [cat for cat in requested if cat not in TOOL_GROUPS]
    if invalid:
        raise ValueError(
            f"unknown tool category: {', '.join(invalid)}. "
            f"Available categories: {', '.join(sorted(TOOL_GROUPS.keys()))}, all"
        )

    selected = []
    seen = set()
    loaded_categories = []
    for cat in requested:
        if cat == "browser" and not allow_browser_tools:
            continue
        loaded_categories.append(cat)
        for name in TOOL_GROUPS[cat]:
            if name not in seen and name in by_name:
                seen.add(name)
                selected.append(by_name[name])
    return selected, loaded_categories


def select_tools_for_run(
    provider="ollama",
    user_prompt="",
    tool_profile=None,
    allow_browser_tools=False,
):
    """Select tool schemas for a ReAct run according to explicit or automatic profile.

    - 'full' / 'all': all registered tools (identical to get_available_tools()).
    - 'compact' / 'local': core tools + prompt-matched domain groups + tools_load.
    - 'auto' (default): 'compact' for local Ollama runs, 'full' for cloud providers.
    - comma-separated group names (e.g. 'core,scanner,osint'): those groups + tools_load.
    """
    raw_profile = tool_profile
    if raw_profile is None or str(raw_profile).strip() == "":
        raw_profile = os.environ.get("RR_AGENT_TOOL_PROFILE", "auto")
    normalized = str(raw_profile).strip().lower() or "auto"

    if normalized == "auto":
        effective = "compact" if str(provider or "").strip().lower() == "ollama" else "full"
    else:
        effective = normalized

    if effective in {"full", "all"}:
        return list(TOOL_DEFINITIONS), {
            "tool_profile": "full",
            "categories": sorted(TOOL_GROUPS.keys()),
            "dynamic_loader": False,
        }

    if effective in {"compact", "local"}:
        prompt_lower = str(user_prompt or "").lower()
        categories = ["core"]
        for cat, keywords in TOOL_GROUP_KEYWORDS.items():
            if cat == "browser" and not allow_browser_tools:
                continue
            if any(kw in prompt_lower for kw in keywords):
                categories.append(cat)
        schemas, loaded_cats = resolve_tool_schemas_for_categories(
            categories,
            allow_browser_tools=allow_browser_tools,
        )
        schemas.append(TOOLS_LOAD_SCHEMA)
        return schemas, {
            "tool_profile": "compact",
            "categories": loaded_cats,
            "dynamic_loader": True,
        }

    requested = [part.strip() for part in effective.split(",") if part.strip()]
    schemas, loaded_cats = resolve_tool_schemas_for_categories(
        requested,
        allow_browser_tools=allow_browser_tools,
    )
    schemas.append(TOOLS_LOAD_SCHEMA)
    return schemas, {
        "tool_profile": ",".join(loaded_cats),
        "categories": loaded_cats,
        "dynamic_loader": True,
    }


def execute_agent_tool(name: str, arguments: dict, context=None):
    """Execute a single agent tool by name with arguments."""
    from .agent_security import evaluate_tool_permission

    allowed, denial = evaluate_tool_permission(name, arguments, context=context)
    if not allowed and denial is not None:
        return denial

    handler = TOOL_HANDLERS.get(name)
    if not handler:
        return {
            "status": "error",
            "message": f"Unknown tool: {name}. Available tools: {list(TOOL_HANDLERS.keys())}",
        }
    try:
        return handler(arguments, context=context)
    except Exception as exc:
        logger.exception("Error executing tool %s: %s", name, exc)
        return {"status": "error", "message": f"Execution error in {name}: {str(exc)}"}
