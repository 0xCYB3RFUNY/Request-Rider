"""Unified Multi-Engine Security Fusion & Correlation Engine for Request-Rider.

This module consolidates security findings across 4 distinct inspection levels:
  Level 1: Go Active Scan Engine (heuristic probes, SQLi, XSS, SSRF, Cache Poisoning, CORS, JWT, etc.)
  Level 2: Corpus Engine (declarative CVE & security checks, misconfigurations, exposed services)
  Level 3: DOM Taint & Asset Map (client-side DOM vectors, unauthenticated endpoints, secret observations)
  Level 4: ReAct AI Agent (architectural insights, compound attack chains, context analysis)

It correlates findings by surface, detects Compound Attack Chains, maps vulnerabilities
to OWASP Top 10 2021, computes an Executive Security Posture Score, and renders
standalone Dark-Glassmorphic interactive HTML reports and SARIF 2.1.0 exports.
"""

import html as html_lib
import json
from collections import defaultdict
from django.utils import timezone


def _html_esc(value) -> str:
    return html_lib.escape(str(value if value is not None else ""), quote=True)


def _safe_script_json(value) -> str:
    """Serialize JSON safely for inline <script> blocks (prevents </script> breakout)."""
    return (
        json.dumps(value, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )

from lab.models import Project, ScannerRun, ProjectSecret, ProjectHost
from lab.project_context import ProjectContextBuilder
from lab.report_localization import (
    localize_finding,
    localize_compound_chain,
    localize_owasp,
)


OWASP_CATEGORIES = {
    "sqli": ("A03:2021-Injection", "CWE-89: SQL Injection"),
    "xss": ("A03:2021-Injection", "CWE-79: Cross-Site Scripting"),
    "cmdi": ("A03:2021-Injection", "CWE-78: OS Command Injection"),
    "codeinj": ("A03:2021-Injection", "CWE-94: Code Injection"),
    "csti": ("A03:2021-Injection", "CWE-1336: Template Injection (SSTI/CSTI)"),
    "ssti": ("A03:2021-Injection", "CWE-1336: Server-Side Template Injection"),
    "ssrf": ("A10:2021-Server-Side Request Forgery", "CWE-918: Server-Side Request Forgery"),
    "cors": ("A01:2021-Broken Access Control", "CWE-942: Overly Permissive CORS Policy"),
    "jwt": ("A07:2021-Identification and Authentication Failures", "CWE-287: Improper Authentication"),
    "authbypass": ("A07:2021-Identification and Authentication Failures", "CWE-288: Authentication Bypass"),
    "cache-deception": ("A05:2021-Security Misconfiguration", "CWE-524: Web Cache Deception"),
    "cache-poisoning": ("A05:2021-Security Misconfiguration", "CWE-444: HTTP Request / Cache Poisoning"),
    "smuggling": ("A05:2021-Security Misconfiguration", "CWE-444: HTTP Request Smuggling"),
    "graphql": ("A05:2021-Security Misconfiguration", "CWE-200: Information Exposure (GraphQL Introspection)"),
    "openapi": ("A05:2021-Security Misconfiguration", "CWE-200: Information Exposure (Swagger/OpenAPI Spec)"),
    "csp": ("A05:2021-Security Misconfiguration", "CWE-1021: Weak Content Security Policy"),
    "crossdomain": ("A05:2021-Security Misconfiguration", "CWE-942: Permissive Crossdomain Policy"),
    "form-hijack": ("A01:2021-Broken Access Control", "CWE-345: Insecure Form Target"),
    "css-injection": ("A03:2021-Injection", "CWE-1021: CSS Injection"),
    "serialized-object": ("A08:2021-Software and Data Integrity Failures", "CWE-502: Deserialization of Untrusted Data"),
    "proto-pollution": ("A08:2021-Software and Data Integrity Failures", "CWE-1321: Prototype Pollution"),
    "cve": ("A06:2021-Vulnerable and Outdated Components", "CWE-1035: Known Vulnerability"),
    "secret": ("A02:2021-Cryptographic Failures", "CWE-798: Hardcoded Credentials / Secrets"),
    "general": ("A05:2021-Security Misconfiguration", "CWE-693: Protection Mechanism Failure"),
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 10.0,
    "HIGH": 7.5,
    "MEDIUM": 4.5,
    "LOW": 2.0,
    "INFO": 0.5,
}


def map_to_owasp(module_name, title, cve_list=None):
    """Categorize finding into OWASP Top 10 2021 category and CWE."""
    if cve_list and len(cve_list) > 0:
        return OWASP_CATEGORIES["cve"]
    
    key = str(module_name or "").lower().strip()
    for pattern, val in OWASP_CATEGORIES.items():
        if pattern in key:
            return val
            
    title_lower = str(title or "").lower()
    for pattern, val in OWASP_CATEGORIES.items():
        if pattern in title_lower:
            return val
            
    return OWASP_CATEGORIES["general"]


def build_unified_fusion(project):
    """Aggregate, correlate and fuse all 4 levels of findings for the project."""
    fusion = {
        "project": {
            "id": project.id,
            "name": project.name,
            "target": project.target,
            "environment": project.environment,
            "tech_stack": project.tech_stack or {},
        },
        "generated_at": timezone.now().isoformat(),
        "levels_summary": {
            "level1_active_scan": 0,
            "level2_corpus": 0,
            "level3_dom_and_assets": 0,
            "level4_ai_compound_chains": 0,
        },
        "severity_summary": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
            "total": 0,
        },
        "owasp_breakdown": defaultdict(int),
        "compound_chains": [],
        "unified_findings": [],
        "security_score": 100,
        "grade": "A",
    }

    surface_groups = defaultdict(list)
    raw_findings = []

    # Level 1 & Level 2: Scanner Runs (Go Engine Active Scanner & Corpus Scanner)
    runs = ScannerRun.objects.filter(project=project).order_by("-created_at")
    for run in runs:
        engine = str(run.engine or "generic").lower()
        is_active = (engine == "active")
        is_corpus = (engine in ("corpus", "templates"))
        
        for item in (run.findings or []):
            if not isinstance(item, dict):
                continue
            
            finding_id = str(item.get("id") or item.get("template_id") or "FINDING")
            title = str(item.get("title") or item.get("name") or finding_id)
            severity = str(item.get("severity") or "INFO").upper()
            if severity not in SEVERITY_WEIGHTS:
                severity = "INFO"
                
            endpoint = str(item.get("endpoint") or item.get("matched_at") or run.url or project.target or "")
            method = str(item.get("method") or "GET").upper()
            module = str(item.get("module") or item.get("template_id") or engine)
            tier = str(item.get("tier") or ("verified" if is_corpus and severity in ("CRITICAL", "HIGH") else "potential"))
            evidence = str(item.get("evidence") or item.get("extracted_results") or "")
            poc_curl = str(item.get("poc_curl") or item.get("curl") or "")
            desc = str(item.get("description") or "")
            remediation = str(item.get("recommendation") or item.get("remediation") or "")
            cve_list = item.get("cve") or []
            if isinstance(cve_list, str):
                cve_list = [cve_list]

            owasp_cat, cwe = map_to_owasp(module, title, cve_list)

            level_name = "Level 1: Go Active Engine" if is_active else ("Level 2: Corpus Scanner" if is_corpus else "Scanner")
            if is_active:
                fusion["levels_summary"]["level1_active_scan"] += 1
            elif is_corpus:
                fusion["levels_summary"]["level2_corpus"] += 1
            else:
                fusion["levels_summary"]["level1_active_scan"] += 1

            finding_obj = {
                "id": finding_id,
                "level": level_name,
                "level_num": 1 if is_active else (2 if is_corpus else 1),
                "engine": engine,
                "tier": tier,
                "title": title,
                "severity": severity,
                "endpoint": endpoint,
                "method": method,
                "module": module,
                "owasp_category": owasp_cat,
                "cwe": cwe,
                "cve": cve_list,
                "evidence": evidence,
                "poc_curl": poc_curl,
                "description": desc,
                "remediation": remediation,
                "created_at": run.created_at.isoformat(),
            }
            raw_findings.append(finding_obj)
            surface_groups[endpoint].append(finding_obj)

    # Level 2 / Network Hosts & Ports (Nmap, Metasploit, GVM scans)
    hosts = list(ProjectHost.objects.filter(project=project).order_by("ip_address"))
    fusion["network_hosts"] = [h.to_dict() for h in hosts]
    for host in hosts:
        ip = host.ip_address
        hostname = host.hostname or ""
        endpoint_display = f"{ip} ({hostname})" if hostname else ip

        all_vulns = list(host.vulns or [])
        for svc in (host.services or []):
            port = svc.get("port")
            proto = svc.get("protocol", "tcp")
            prod = svc.get("product") or svc.get("name") or "service"
            ver = svc.get("version", "")
            svc_desc = f"{prod} {ver}".strip()

            for v in (svc.get("vulns") or []):
                v_copy = dict(v)
                v_copy["_port"] = port
                v_copy["_svc"] = svc_desc
                v_copy["_proto"] = proto
                all_vulns.append(v_copy)

        for v in all_vulns:
            if not isinstance(v, dict):
                continue
            cve_id = str(v.get("cve") or v.get("id") or "").strip()
            title = str(v.get("name") or v.get("title") or cve_id or "Host Vulnerability")
            raw_sev = str(v.get("severity") or "HIGH").upper()
            try:
                cvss = float(v.get("cvss") or 0.0)
            except (ValueError, TypeError):
                cvss = 0.0
            if raw_sev not in SEVERITY_WEIGHTS:
                if cvss >= 9.0:
                    raw_sev = "CRITICAL"
                elif cvss >= 7.0:
                    raw_sev = "HIGH"
                elif cvss >= 4.0:
                    raw_sev = "MEDIUM"
                elif cvss > 0:
                    raw_sev = "LOW"
                else:
                    raw_sev = "INFO"

            cve_list = [cve_id] if cve_id else []
            owasp_cat, cwe = map_to_owasp("vulners", title, cve_list)

            port_val = v.get("_port") or v.get("port")
            svc_val = v.get("_svc") or ""
            target_ep = f"{endpoint_display}:{port_val}" if port_val else endpoint_display

            fusion["levels_summary"]["level2_corpus"] += 1
            finding_obj = {
                "id": f"HOST-{host.id}-{cve_id or abs(hash(title)) % 100000}",
                "level": "Level 2: Network & Service CVEs",
                "level_num": 2,
                "engine": "network_scanner",
                "tier": "verified",
                "title": f"[{cve_id}] {title}" if cve_id and cve_id not in title else title,
                "severity": raw_sev,
                "endpoint": target_ep,
                "method": f"PORT-{port_val}" if port_val else "HOST",
                "module": "network-cve",
                "owasp_category": owasp_cat,
                "cwe": cwe,
                "cve": cve_list,
                "evidence": f"Host {ip} running {svc_val} (CVSS: {cvss})" if svc_val else f"Host {ip} (CVSS: {cvss})",
                "poc_curl": f"# Port: {port_val}/{v.get('_proto', 'tcp')}" if port_val else "",
                "description": str(v.get("description") or f"Vulnerability {cve_id} detected on {ip}:{port_val} ({svc_val})"),
                "remediation": str(v.get("solution") or v.get("remediation") or f"Update {svc_val} or apply vendor patch for {cve_id}"),
                "created_at": host.updated_at.isoformat() if host.updated_at else timezone.now().isoformat(),
            }
            raw_findings.append(finding_obj)
            surface_groups[target_ep].append(finding_obj)

    # Level 3: DOM Taint & Asset Observations (Secrets & Endpoints)
    secrets = ProjectSecret.objects.filter(project=project)
    for sec in secrets:
        fusion["levels_summary"]["level3_dom_and_assets"] += 1
        secret_finding = {
            "id": f"SEC-{sec.id}",
            "level": "Level 3: DOM & Secret Assets",
            "level_num": 3,
            "engine": "secret_observer",
            "tier": "verified",
            "title": f"Hardcoded Secret Reference: {sec.secret_type} ({sec.key_name})",
            "severity": "HIGH",
            "endpoint": sec.source_url or project.target or "",
            "method": "CLIENT-DOM",
            "module": "secret-leak",
            "owasp_category": OWASP_CATEGORIES["secret"][0],
            "cwe": OWASP_CATEGORIES["secret"][1],
            "cve": [],
            "evidence": f"Secret reference observed: {sec.value_ref}",
            "poc_curl": f"# Inspect DOM source at: {sec.source_url}",
            "description": f"A potential secret or token reference of type {sec.secret_type} was observed in client assets or traffic.",
            "remediation": "Remove secret keys, API tokens, and credentials from client-facing scripts and code.",
            "created_at": sec.created_at.isoformat(),
        }
        raw_findings.append(secret_finding)
        surface_groups[secret_finding["endpoint"]].append(secret_finding)

    # Level 4: ReAct AI Compound Attack Chains Synthesis
    # Correlate vulnerabilities affecting the same endpoint or domain into Compound Chains
    chain_counter = 1
    for ep, f_list in surface_groups.items():
        if len(f_list) >= 2:
            modules = {f["module"] for f in f_list}
            severities = {f["severity"] for f in f_list}
            
            # Detect CORS + Auth/Token exposure
            if any("cors" in m for m in modules) and any("jwt" in m or "secret" in m or "auth" in m for m in modules):
                chain = {
                    "chain_id": f"CHAIN-0{chain_counter}",
                    "title": "Compound Attack Chain: Cross-Origin Token Theft & Account Compromise",
                    "severity": "CRITICAL",
                    "endpoint": ep,
                    "participating_levels": sorted(list({f["level"] for f in f_list})),
                    "mechanism": "Permissive CORS access control headers combined with vulnerable token/credential handling permits an external malicious domain to exfiltrate victim session tokens via authenticated cross-origin requests.",
                    "remediation": "Restrict Access-Control-Allow-Origin to trusted explicit origins, disallow wildcard credentials, and implement strict SameSite cookie protection.",
                    "findings_included": [f["id"] for f in f_list],
                }
                fusion["compound_chains"].append(chain)
                chain_counter += 1
                
            # Detect Cache Deception + Dynamic Endpoint
            elif any("cache" in m for m in modules):
                chain = {
                    "chain_id": f"CHAIN-0{chain_counter}",
                    "title": "Compound Attack Chain: Web Cache Deception & Public Response Leaking",
                    "severity": "HIGH",
                    "endpoint": ep,
                    "participating_levels": sorted(list({f["level"] for f in f_list})),
                    "mechanism": "Dynamic responses cached by intermediary CDN/proxy nodes using static file suffixes allow unauthenticated third parties to retrieve cached sensitive user records.",
                    "remediation": "Configure Cache-Control headers with no-store or private for user-dependent endpoints and disallow path suffix extension rewriting on reverse proxies.",
                    "findings_included": [f["id"] for f in f_list],
                }
                fusion["compound_chains"].append(chain)
                chain_counter += 1

    fusion["levels_summary"]["level4_ai_compound_chains"] = len(fusion["compound_chains"])

    # Calculate Totals & OWASP Breakdown
    for f in raw_findings:
        sev = f["severity"]
        fusion["severity_summary"][sev] += 1
        fusion["severity_summary"]["total"] += 1
        fusion["owasp_breakdown"][f["owasp_category"]] += 1

    # Deduplicate findings by identity
    seen_ids = set()
    deduped = []
    for f in raw_findings:
        if f["id"] not in seen_ids:
            seen_ids.add(f["id"])
            deduped.append(f)
            
    # Sort: CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    deduped.sort(key=lambda x: sev_order.get(x["severity"], 9))
    fusion["unified_findings"] = deduped
    fusion["owasp_breakdown"] = dict(sorted(fusion["owasp_breakdown"].items(), key=lambda x: x[1], reverse=True))

    # Calculate Unified Security Score: 100 base, deductions for findings
    penalty = (
        fusion["severity_summary"]["CRITICAL"] * 15.0 +
        fusion["severity_summary"]["HIGH"] * 8.0 +
        fusion["severity_summary"]["MEDIUM"] * 2.5 +
        fusion["severity_summary"]["LOW"] * 0.8 +
        len(fusion["compound_chains"]) * 10.0
    )
    score = max(5, int(round(100.0 - penalty)))
    fusion["security_score"] = score
    if score >= 90:
        fusion["grade"] = "A"
    elif score >= 75:
        fusion["grade"] = "B"
    elif score >= 60:
        fusion["grade"] = "C"
    elif score >= 40:
        fusion["grade"] = "D"
    else:
        fusion["grade"] = "F"

    # AI Executive Snapshot Analysis
    try:
        fusion["ai_executive_summary"] = ProjectContextBuilder(project).build_summary_markdown()
    except Exception:
        fusion["ai_executive_summary"] = "AI context summary unavailable."

    return fusion


def generate_fusion_sarif(fusion_data, lang="uk"):
    """Serialize the consolidated multi-engine findings into OASIS SARIF 2.1.0 JSON format."""
    rules = []
    results = []
    rule_indices = {}
    raw_findings = fusion_data.get("unified_findings", [])
    findings = [localize_finding(f, lang="uk") for f in raw_findings] if lang == "uk" else raw_findings

    for finding in findings:
        rule_id = finding["module"] or finding["id"]
        if rule_id not in rule_indices:
            rule_indices[rule_id] = len(rules)
            rules.append({
                "id": rule_id,
                "name": finding["title"],
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {"text": finding.get("description") or finding["title"]},
                "defaultConfiguration": {
                    "level": "error" if finding["severity"] in ("CRITICAL", "HIGH") else ("warning" if finding["severity"] == "MEDIUM" else "note")
                },
                "properties": {
                    "owasp": finding["owasp_category"],
                    "cwe": finding["cwe"],
                    "engine": finding["engine"],
                    "level": finding["level"],
                }
            })

        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_indices[rule_id],
            "level": "error" if finding["severity"] in ("CRITICAL", "HIGH") else ("warning" if finding["severity"] == "MEDIUM" else "note"),
            "message": {"text": f"[{finding['level']}] {finding['title']}: {finding.get('evidence', '')}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding["endpoint"]},
                        "region": {"startLine": 1}
                    }
                }
            ],
            "properties": {
                "poc_curl": finding.get("poc_curl", ""),
                "remediation": finding.get("remediation", ""),
                "tier": finding.get("tier", "potential"),
            }
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Request-Rider Multi-Engine Fusion",
                        "semanticVersion": "2.0.0",
                        "informationUri": "https://github.com/request-rider",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ]
    }


def generate_fusion_html_report(fusion_data, lang="uk"):
    """Generate a self-contained, interactive Dark-Glassmorphic HTML Security Report."""
    is_uk = (lang == "uk")
    p = fusion_data["project"]
    summary = fusion_data["severity_summary"]
    levels = fusion_data["levels_summary"]
    score = fusion_data["security_score"]
    grade = fusion_data["grade"]
    grade_color = "#10b981" if grade in ("A", "B") else ("#fbbf24" if grade == "C" else "#ef4444")

    raw_findings = fusion_data.get("unified_findings", [])
    findings_list = [localize_finding(f, lang=lang) for f in raw_findings] if is_uk else raw_findings
    raw_chains = fusion_data.get("compound_chains", [])
    chains_list = [localize_compound_chain(c, lang=lang) for c in raw_chains] if is_uk else raw_chains

    # Serialize unified findings safely for inline <script> (BB-03).
    findings_json = _safe_script_json(findings_list)

    safe_project_name = _html_esc(p.get("name", ""))
    safe_project_target = _html_esc(p.get("target", ""))
    report_title = f"Зведений мультирушійний звіт безпеки · {safe_project_name}" if is_uk else f"Unified Multi-Engine Security Fusion Report · {safe_project_name}"
    kicker_txt = "Request-Rider · Мультирушійний звіт безпеки (Fusion)" if is_uk else "Request-Rider · Multi-Engine Fusion Security Report"
    target_lbl = "Ціль:" if is_uk else "Target:"
    generated_lbl = "Створено:" if is_uk else "Generated:"
    protocol_lbl = "Протокол:" if is_uk else "Protocol:"
    export_sarif_lbl = "Експорт SARIF 2.1.0" if is_uk else "Export SARIF 2.1.0"
    export_json_lbl = "Експорт сирого JSON" if is_uk else "Export Raw JSON"
    print_lbl = "Друк / Зберегти PDF" if is_uk else "Print / Save PDF"
    posture_lbl = "Рейтинг безпеки" if is_uk else "Posture Score"

    l1_name = "Рівень 1: Активний рушій Go" if is_uk else "Level 1: Go Active Engine"
    l1_desc = "Евристичні та zero-day проби" if is_uk else "Heuristic & zero-day probes"
    l2_name = "Рівень 2: Набір перевірок корпусу" if is_uk else "Level 2: Corpus Suite"
    l2_desc = "Декларативний аудит за шаблонами" if is_uk else "Declarative template audit"
    l3_name = "Рівень 3: DOM Taint та Активи" if is_uk else "Level 3: DOM Taint & Assets"
    l3_desc = "Клієнтські DOM-витоки та секрети" if is_uk else "Client DOM sinks & secrets"
    l4_name = "Рівень 4: Складені ланцюжки атак" if is_uk else "Level 4: Compound Chains"
    l4_desc = "Корельовані крос-рушійні вектори" if is_uk else "Cross-engine correlated vectors"

    sev_breakdown_title = f"Розподіл за критичністю ({summary['total']} всього)" if is_uk else f"Severity Breakdown ({summary['total']} total findings)"
    crit_lbl = "Критичні" if is_uk else "Critical"
    high_lbl = "Високі" if is_uk else "High"
    med_lbl = "Середні" if is_uk else "Medium"
    low_lbl = "Низькі" if is_uk else "Low"
    info_lbl = "Інфо" if is_uk else "Info"
    agg_note = "Агреговано з Go Active Scanner, запусків Corpus Scanner та аналізу секретів клієнтського коду з дедуплікацією." if is_uk else "Aggregated across Go Active Scanner, Corpus runs, and client-side secret observers with deduplication."

    top_owasp_title = "Головні виявлені категорії OWASP 2021" if is_uk else "Top OWASP 2021 Categories Observed"
    no_owasp_note = "Жодних стандартних категорій не виявлено." if is_uk else "No standard vulnerabilities categorized."

    chain_header = f"⚡ Виявлені складені ланцюжки атак ({len(chains_list)})" if is_uk else f"⚡ Detected Compound Attack Chains ({len(chains_list)})"
    chain_endpoint_lbl = "Ендпоинт:" if is_uk else "Endpoint:"
    chain_engines_lbl = "Рушії:" if is_uk else "Engines:"
    chain_remediation_lbl = "Рекомендації:" if is_uk else "Remediation:"

    ledger_title = f"Зведений реєстр виявлених вразливостей ({len(findings_list)})" if is_uk else f"Unified Vulnerability Ledger ({len(findings_list)})"
    search_placeholder = "Фільтр за ендпоинтом, назвою, модулем або CWE..." if is_uk else "Filter by endpoint, title, module, or CWE..."
    all_btn = "Усі" if is_uk else "All"
    th_sev = "Серйозність" if is_uk else "Severity"
    th_eng = "Рівень / Рушій" if is_uk else "Engine / Level"
    th_title = "Назва вразливості" if is_uk else "Vulnerability Title"
    th_endpoint = "Ендпоинт / Поверхня" if is_uk else "Endpoint / Surface"
    th_owasp = "Категорія OWASP" if is_uk else "OWASP Category"
    empty_findings_note = "Жодної вразливості не знайдено за заданими фільтрами." if is_uk else "No findings matching filters."

    lbl_desc = "Опис:" if is_uk else "Description:"
    lbl_rem = "Рекомендації:" if is_uk else "Remediation:"
    lbl_ev = "Докази:" if is_uk else "Evidence:"
    lbl_poc = "PoC cURL:" if is_uk else "PoC cURL:"
    lbl_copy = "Копіювати cURL" if is_uk else "Copy cURL"
    lbl_copied = "Скопійовано!" if is_uk else "Copied!"
    details_lbl_click = "▾ Натисніть для перегляду опису та рекомендацій" if is_uk else "▾ Click to expand details"

    # Build Network Infrastructure & Open Ports section if hosts exist
    hosts_list = fusion_data.get("network_hosts") or []
    hosts_html = ""
    if hosts_list:
        hosts_title = "🖥️ Мережева інфраструктура, хости та відкриті порти" if is_uk else "🖥️ Network Infrastructure, Hosts & Open Ports"
        hosts_subtitle = f"Виявлено {len(hosts_list)} хостів через Nmap / Metasploit / GVM бази сканування." if is_uk else f"Detected {len(hosts_list)} hosts via Nmap / Metasploit / GVM scan databases."
        th_port = "Порт / Протокол" if is_uk else "Port / Protocol"
        th_svc = "Сервіс" if is_uk else "Service"
        th_ver = "Версія / Банер" if is_uk else "Version / Banner"
        th_vulns = "Уразливості (CVE)" if is_uk else "Vulnerabilities (CVE)"
        no_ports_msg = "Відкритих портів не виявлено" if is_uk else "No open ports recorded"

        host_cards = []
        for h in hosts_list:
            ip = _html_esc(h.get("ip_address") or "Unknown IP")
            host_name = _html_esc(h.get("hostname") or "")
            os_name = h.get("os_name") or ""
            os_acc = h.get("os_accuracy") or 0
            os_display = _html_esc(f"{os_name} ({os_acc}%)" if os_name and os_acc else (os_name or "OS Undetected"))
            services = h.get("services") or []

            rows = []
            for s in services:
                p_num = _html_esc(s.get("port"))
                p_proto = _html_esc(s.get("protocol", "tcp"))
                p_state = _html_esc(s.get("state", "open"))
                p_name = _html_esc(s.get("name", "unknown"))
                p_prod = s.get("product", "")
                p_ver = s.get("version", "")
                p_banner = s.get("banner", "")
                ver_display = _html_esc(f"{p_prod} {p_ver}".strip() or p_banner or "—")

                vuln_chips = []
                for v in (s.get("vulns") or []):
                    cve = _html_esc(v.get("cve") or v.get("id") or "VULN")
                    cvss = v.get("cvss")
                    v_sev = str(v.get("severity") or ("CRITICAL" if cvss and float(cvss) >= 9 else ("HIGH" if cvss and float(cvss) >= 7 else "MEDIUM"))).upper()
                    chip_cls = "chip-crit" if v_sev == "CRITICAL" else ("chip-high" if v_sev == "HIGH" else "chip-med")
                    cvss_txt = _html_esc(f" ({cvss})") if cvss else ""
                    vuln_chips.append(f'<span class="chip {chip_cls}" style="margin:2px">{cve}{cvss_txt}</span>')
                vulns_cell = "".join(vuln_chips) or '<span class="meta">—</span>'

                rows.append(f'''<tr style="transition:background .12s ease">
                  <td class="mono" style="padding:6px 12px;border-bottom:1px solid rgba(255,255,255,0.05);white-space:nowrap"><strong style="color:#38bdf8">{p_num}</strong><span style="color:var(--muted);font-size:11px">/{p_proto}</span> <span class="chip chip-low" style="font-size:9px;padding:1px 5px;margin-left:4px">{p_state}</span></td>
                  <td style="padding:6px 12px;border-bottom:1px solid rgba(255,255,255,0.05);white-space:nowrap;overflow:hidden;text-overflow:ellipsis"><strong>{p_name}</strong></td>
                  <td class="mono" style="padding:6px 12px;font-size:11px;border-bottom:1px solid rgba(255,255,255,0.05);white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="{ver_display}">{ver_display}</td>
                  <td style="padding:6px 12px;border-bottom:1px solid rgba(255,255,255,0.05);vertical-align:middle">{vulns_cell}</td>
                </tr>''')

            table_body = "".join(rows) if rows else f'<tr><td colspan="4" class="meta" style="text-align:center;padding:12px">{no_ports_msg}</td></tr>'
            host_header_extra = f'<span class="meta" style="margin-left:8px">({host_name})</span>' if host_name else ''
            host_cards.append(f'''
            <div style="background:rgba(15,23,42,0.6);border:1px solid var(--line);border-radius:8px;padding:14px;margin-bottom:12px">
              <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
                <div>
                  <span class="mono" style="font-size:16px;font-weight:700;color:#38bdf8">{ip}</span>
                  {host_header_extra}
                </div>
                <div style="display:flex;gap:6px;align-items:center">
                  <span class="chip chip-info">{os_display}</span>
                  <span class="chip chip-low">{len(services)} ports</span>
                </div>
              </div>
              <div style="overflow-x:auto">
                <table style="width:100%;table-layout:fixed;border-collapse:separate;border-spacing:0;margin-top:6px;background:rgba(0,0,0,0.2);border-radius:6px">
                  <thead>
                    <tr>
                      <th style="width:130px;padding:8px 12px;font-size:11px;background:rgba(15,23,42,0.85);border-bottom:1px solid var(--line)">{th_port}</th>
                      <th style="width:120px;padding:8px 12px;font-size:11px;background:rgba(15,23,42,0.85);border-bottom:1px solid var(--line)">{th_svc}</th>
                      <th style="width:28%;padding:8px 12px;font-size:11px;background:rgba(15,23,42,0.85);border-bottom:1px solid var(--line)">{th_ver}</th>
                      <th style="padding:8px 12px;font-size:11px;background:rgba(15,23,42,0.85);border-bottom:1px solid var(--line)">{th_vulns}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {table_body}
                  </tbody>
                </table>
              </div>
            </div>''')

        all_host_cards = "".join(host_cards)
        hosts_html = f'''
        <div class="card">
          <div class="card-k" style="margin-bottom:4px;color:#38bdf8">{hosts_title}</div>
          <p class="meta" style="margin-bottom:14px">{hosts_subtitle}</p>
          {all_host_cards}
        </div>'''

    html = f"""<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <title>{report_title}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    :root {{
      --bg:#080d14; --card:rgba(18,28,42,0.75); --line:rgba(255,255,255,0.08);
      --text:#f1f5f9; --muted:#94a3b8; --accent:#10b981; --crit:#ef4444; --high:#f97316;
      --med:#f59e0b; --low:#3b82f6; --info:#64748b;
    }}
    * {{ box-sizing:border-box; margin:0; padding:0 }}
    body {{ background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; line-height:1.5; padding:24px }}
    .container {{ max-width:1200px; margin:0 auto; display:flex; flex-direction:column; gap:20px }}
    header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; padding:20px; border-radius:12px; background:linear-gradient(135deg,#0f1a29,#09101a); border:1px solid var(--line) }}
    .kicker {{ color:var(--accent); font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:.12em }}
    h1 {{ font-size:24px; margin:4px 0 }}
    .meta {{ font-size:12px; color:var(--muted) }}
    .score-badge {{ display:flex; align-items:center; gap:14px; padding:12px 20px; border-radius:10px; background:rgba(0,0,0,0.4); border:1px solid var(--line) }}
    .grade {{ font-size:38px; font-weight:900; color:{grade_color}; line-height:1 }}
    .score-label {{ font-size:11px; text-transform:uppercase; color:var(--muted) }}
    .score-val {{ font-size:18px; font-weight:700 }}
    
    .grid-4 {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px }}
    .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:16px }}
    .card {{ background:var(--card); backdrop-filter:blur(8px); border:1px solid var(--line); border-radius:10px; padding:16px }}
    .card-k {{ font-size:11px; text-transform:uppercase; color:var(--muted); font-weight:600 }}
    .card-v {{ font-size:24px; font-weight:700; margin-top:4px }}
    
    .chip {{ display:inline-block; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:.04em }}
    .chip-crit {{ background:rgba(239,68,68,0.2); color:#f87171; border:1px solid rgba(239,68,68,0.4) }}
    .chip-high {{ background:rgba(249,115,22,0.2); color:#fb923c; border:1px solid rgba(249,115,22,0.4) }}
    .chip-med {{ background:rgba(245,158,11,0.2); color:#fbbf24; border:1px solid rgba(245,158,11,0.4) }}
    .chip-low {{ background:rgba(59,130,246,0.2); color:#60a5fa; border:1px solid rgba(59,130,246,0.4) }}
    .chip-info {{ background:rgba(100,116,139,0.2); color:#94a3b8; border:1px solid rgba(100,116,139,0.4) }}
    
    .chain-box {{ border-left:4px solid var(--crit); background:rgba(239,68,68,0.06); padding:14px; border-radius:0 8px 8px 0; margin-bottom:10px }}
    .chain-title {{ font-weight:700; font-size:14px; color:#f87171; display:flex; justify-content:space-between }}
    .chain-desc {{ font-size:12px; color:#cbd5e1; margin-top:6px }}
    
    .toolbar {{ display:flex; gap:10px; flex-wrap:wrap; margin:10px 0 }}
    input[type="search"] {{ flex:1; min-width:240px; padding:8px 12px; border-radius:6px; background:#0f172a; border:1px solid var(--line); color:var(--text); font-size:13px }}
    .btn {{ padding:6px 12px; border-radius:6px; background:rgba(255,255,255,0.08); border:1px solid var(--line); color:var(--text); font-size:12px; cursor:pointer }}
    .btn.active {{ background:#14634e; border-color:var(--accent); color:#fff }}
    
    table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:12px }}
    th, td {{ padding:10px 12px; text-align:left; border-bottom:1px solid var(--line) }}
    th {{ background:rgba(15,23,42,0.8); color:var(--muted); text-transform:uppercase; font-size:11px }}
    tr:hover {{ background:rgba(255,255,255,0.02) }}
    .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px }}
    
    .owasp-bar {{ display:flex; flex-direction:column; gap:6px }}
    .owasp-row {{ display:flex; justify-content:space-between; align-items:center; font-size:12px }}
    .owasp-prog {{ width:100%; height:6px; background:rgba(255,255,255,0.05); border-radius:3px; overflow:hidden }}
    .owasp-fill {{ height:100%; background:linear-gradient(90deg,#0ea5e9,#10b981) }}
    
    pre {{ background:#090d14; padding:10px; border-radius:6px; border:1px solid var(--line); overflow-x:auto; font-family:monospace; font-size:11px; margin-top:4px }}
    @media (max-width:900px) {{ .grid-4 {{ grid-template-columns:1fr 1fr }} .grid-2 {{ grid-template-columns:1fr }} }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <p class="kicker">{kicker_txt}</p>
        <h1>{safe_project_name}</h1>
        <p class="meta">{target_lbl} <span class="mono">{safe_project_target}</span> · {generated_lbl} {_html_esc(fusion_data['generated_at'][:19].replace('T', ' '))} · {protocol_lbl} MCP 2.0</p>
        <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">
          <a href="?format=sarif&download=1" class="btn" style="text-decoration:none;display:inline-flex;align-items:center;gap:6px"><span>📥</span> {export_sarif_lbl}</a>
          <a href="?format=json&download=1" class="btn" style="text-decoration:none;display:inline-flex;align-items:center;gap:6px"><span>📥</span> {export_json_lbl}</a>
          <button type="button" onclick="window.print()" class="btn" style="display:inline-flex;align-items:center;gap:6px"><span>🖨️</span> {print_lbl}</button>
        </div>
      </div>
      <div class="score-badge">
        <div class="grade" style="color:{grade_color}">{grade}</div>
        <div>
          <div class="score-label">{posture_lbl}</div>
          <div class="score-val">{score} / 100</div>
        </div>
      </div>
    </header>

    <!-- 4 Inspection Levels Grid -->
    <div class="grid-4">
      <div class="card">
        <div class="card-k">{l1_name}</div>
        <div class="card-v" style="color:#38bdf8">{levels['level1_active_scan']}</div>
        <p class="meta" style="margin-top:4px">{l1_desc}</p>
      </div>
      <div class="card">
        <div class="card-k">{l2_name}</div>
        <div class="card-v" style="color:#a855f7">{levels['level2_corpus']}</div>
        <p class="meta" style="margin-top:4px">{l2_desc}</p>
      </div>
      <div class="card">
        <div class="card-k">{l3_name}</div>
        <div class="card-v" style="color:#f59e0b">{levels['level3_dom_and_assets']}</div>
        <p class="meta" style="margin-top:4px">{l3_desc}</p>
      </div>
      <div class="card">
        <div class="card-k">{l4_name}</div>
        <div class="card-v" style="color:#f43f5e">{levels['level4_ai_compound_chains']}</div>
        <p class="meta" style="margin-top:4px">{l4_desc}</p>
      </div>
    </div>

    <!-- Severity Distribution & OWASP Top 10 -->
    <div class="grid-2">
      <div class="card">
        <div class="card-k" style="margin-bottom:12px">{sev_breakdown_title}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <span class="chip chip-crit">{summary['CRITICAL']} {crit_lbl}</span>
          <span class="chip chip-high">{summary['HIGH']} {high_lbl}</span>
          <span class="chip chip-med">{summary['MEDIUM']} {med_lbl}</span>
          <span class="chip chip-low">{summary['LOW']} {low_lbl}</span>
          <span class="chip chip-info">{summary['INFO']} {info_lbl}</span>
        </div>
        <p class="meta" style="margin-top:14px">{agg_note}</p>
      </div>

      <div class="card">
        <div class="card-k" style="margin-bottom:12px">{top_owasp_title}</div>
        <div class="owasp-bar">
          {"".join(f'''<div class="owasp-row"><span>{_html_esc(localize_owasp(cat, lang=lang))}</span><strong>{int(cnt)}</strong></div><div class="owasp-prog"><div class="owasp-fill" style="width:{min(100, int(cnt) * 8)}%"></div></div>''' for cat, cnt in list(fusion_data['owasp_breakdown'].items())[:4]) or f'<p class="meta">{no_owasp_note}</p>'}
        </div>
      </div>
    </div>

    <!-- Network Infrastructure & Open Ports Section -->
    {hosts_html}

    <!-- Compound Attack Chains Section -->
    {"".join(f'''<div class="card"><div class="card-k" style="margin-bottom:12px;color:#f87171">{chain_header}</div>''' + "".join(f'''<div class="chain-box"><div class="chain-title"><span>{_html_esc(c.get('title', ''))}</span><span class="chip chip-crit">{_html_esc(c.get('severity', ''))}</span></div><p class="chain-desc">{_html_esc(c.get('mechanism', ''))}</p><p class="meta" style="margin-top:6px">{chain_endpoint_lbl} <span class="mono">{_html_esc(c.get('endpoint', ''))}</span> · {chain_engines_lbl} {_html_esc(", ".join(c.get('participating_levels') or []))}</p><p class="meta" style="color:#6ee7b7;margin-top:4px">{chain_remediation_lbl} {_html_esc(c.get('remediation', ''))}</p></div>''' for c in chains_list) + '</div>') if chains_list else ''}

    <!-- Interactive Filterable Table of Consolidated Findings -->
    <div class="card">
      <div class="card-k">{ledger_title}</div>
      <div class="toolbar">
        <input type="search" id="q-search" placeholder="{search_placeholder}" oninput="filterTable()">
        <button type="button" class="btn active" data-sev="ALL" onclick="setSevFilter('ALL', this)">{all_btn}</button>
        <button type="button" class="btn" data-sev="CRITICAL" onclick="setSevFilter('CRITICAL', this)">{crit_lbl}</button>
        <button type="button" class="btn" data-sev="HIGH" onclick="setSevFilter('HIGH', this)">{high_lbl}</button>
        <button type="button" class="btn" data-sev="MEDIUM" onclick="setSevFilter('MEDIUM', this)">{med_lbl}</button>
        <button type="button" class="btn" data-sev="LOW" onclick="setSevFilter('LOW', this)">{low_lbl}</button>
      </div>

      <div style="overflow-x:auto">
        <table id="findings-table">
          <thead>
            <tr>
              <th style="width:100px">{th_sev}</th>
              <th style="width:140px">{th_eng}</th>
              <th>{th_title}</th>
              <th>{th_endpoint}</th>
              <th style="width:200px">{th_owasp}</th>
            </tr>
          </thead>
          <tbody id="findings-body"></tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    const allFindings = {findings_json};
    const isUk = {str(is_uk).lower()};
    const sevLabels = isUk ? {{'CRITICAL':'КРИТИЧНА','HIGH':'ВИСОКА','MEDIUM':'СЕРЕДНЯ','LOW':'НИЗЬКА','INFO':'ІНФО'}} : {{'CRITICAL':'CRITICAL','HIGH':'HIGH','MEDIUM':'MEDIUM','LOW':'LOW','INFO':'INFO'}};
    let activeSev = 'ALL';

    function escapeHtml(value) {{
      return String(value == null ? '' : value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }}

    function renderTable(items) {{
      const tbody = document.getElementById('findings-body');
      if (!items.length) {{
        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--muted)">{empty_findings_note}</td></tr>';
        return;
      }}
      tbody.innerHTML = items.map((item, idx) => {{
        const sevClass = item.severity === 'CRITICAL' ? 'chip-crit' : item.severity === 'HIGH' ? 'chip-high' : item.severity === 'MEDIUM' ? 'chip-med' : item.severity === 'LOW' ? 'chip-low' : 'chip-info';
        const sevText = escapeHtml(sevLabels[item.severity] || item.severity);
        const levelText = escapeHtml(item.level ? item.level.split(':')[0] : '');
        const owaspText = escapeHtml(item.owasp_category ? item.owasp_category.split(':')[0] : '');
        const modText = escapeHtml(item.module || item.engine || '');
        const titleText = escapeHtml(item.title || '');
        const methodText = escapeHtml(item.method || '');
        const endpointText = escapeHtml(item.endpoint || '');
        const descText = escapeHtml(item.description || '');
        const remText = escapeHtml(item.remediation || '');
        const evText = escapeHtml(item.evidence || '');
        const pocText = escapeHtml(item.poc_curl || '');
        return `<tr class="row-finding" onclick="toggleDetail(${{idx}})" style="cursor:pointer">
          <td><span class="chip ${{sevClass}}">${{sevText}}</span></td>
          <td><span class="mono" style="font-size:10px">${{levelText}}</span><br><span class="meta">${{modText}}</span></td>
          <td>
            <strong>${{titleText}}</strong>
            <div style="font-size:11px;color:var(--muted);margin-top:2px">{details_lbl_click}</div>
          </td>
          <td class="mono" style="word-break:break-all">${{methodText ? `<strong>${{methodText}}</strong> ` : ''}}${{endpointText}}</td>
          <td><span style="font-size:11px">${{owaspText}}</span></td>
        </tr>
        <tr id="detail-${{idx}}" class="row-detail" style="display:none;background:rgba(15,23,42,0.9);border-bottom:2px solid var(--line)">
          <td colspan="5" style="padding:16px 20px">
            <div style="display:flex;flex-direction:column;gap:10px;font-size:12px">
              ${{item.description ? `<div style="display:grid;grid-template-columns:140px 1fr;gap:8px"><span style="color:var(--muted);font-weight:600;text-transform:uppercase;font-size:11px">{lbl_desc}</span><div>${{descText}}</div></div>` : ''}}
              ${{item.remediation ? `<div style="display:grid;grid-template-columns:140px 1fr;gap:8px"><span style="color:#6ee7b7;font-weight:600;text-transform:uppercase;font-size:11px">{lbl_rem}</span><div style="color:#a7f3d0">${{remText}}</div></div>` : ''}}
              ${{item.evidence ? `<div style="display:grid;grid-template-columns:140px 1fr;gap:8px"><span style="color:var(--muted);font-weight:600;text-transform:uppercase;font-size:11px">{lbl_ev}</span><div class="mono" style="word-break:break-all;color:#cbd5e1">${{evText}}</div></div>` : ''}}
              ${{item.poc_curl ? `<div style="display:grid;grid-template-columns:140px 1fr;gap:8px"><span style="color:var(--muted);font-weight:600;text-transform:uppercase;font-size:11px">{lbl_poc}</span><div><pre style="margin:0 0 6px 0">${{pocText}}</pre><button type="button" class="btn" style="padding:3px 8px;font-size:11px" onclick="copyCurl(event, ${{idx}})">📋 {lbl_copy}</button></div></div>` : ''}}
            </div>
          </td>
        </tr>`;
      }}).join('');
    }}

    function toggleDetail(idx) {{
      const el = document.getElementById('detail-' + idx);
      if (el) {{
        el.style.display = (el.style.display === 'none' || !el.style.display) ? 'table-row' : 'none';
      }}
    }}

    function copyCurl(e, idx) {{
      e.stopPropagation();
      const item = allFindings[idx];
      if (item && item.poc_curl) {{
        navigator.clipboard.writeText(item.poc_curl);
        const originalText = e.target.textContent;
        e.target.textContent = "✅ {lbl_copied}";
        setTimeout(() => {{ e.target.textContent = originalText; }}, 2000);
      }}
    }}

    function filterTable() {{
      const q = document.getElementById('q-search').value.toLowerCase().trim();
      let filtered = allFindings;
      if (activeSev !== 'ALL') {{
        filtered = filtered.filter(f => f.severity === activeSev);
      }}
      if (q) {{
        filtered = filtered.filter(f => 
          (f.title || '').toLowerCase().includes(q) ||
          (f.endpoint || '').toLowerCase().includes(q) ||
          (f.module || '').toLowerCase().includes(q) ||
          (f.owasp_category || '').toLowerCase().includes(q) ||
          (f.description || '').toLowerCase().includes(q) ||
          (f.remediation || '').toLowerCase().includes(q)
        );
      }}
      renderTable(filtered);
    }}

    function setSevFilter(sev, btn) {{
      activeSev = sev;
      document.querySelectorAll('.toolbar .btn').forEach(b => b.classList.toggle('active', b === btn));
      filterTable();
    }}

    // Initial render
    renderTable(allFindings);
  </script>
</body>
</html>
"""
    return html
