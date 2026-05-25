import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import textwrap
import time
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import urllib.error
import urllib.request

from .util import *
from .observe import *
from .replay import *
from .proof import *
from .policy import *
from .executor import *


def doc_to_html(markdown_text):
    lines = markdown_text.splitlines()
    output = []
    in_code = False
    in_list = False
    code_lines = []
    for raw in lines:
        line = raw.rstrip()
        if line.startswith("```"):
            if in_code:
                output.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                code_lines = []
                in_code = False
            else:
                if in_list:
                    output.append("</ul>")
                    in_list = False
                in_code = True
            continue
        if in_code:
            code_lines.append(raw)
            continue
        if not line:
            if in_list:
                output.append("</ul>")
                in_list = False
            continue
        if line.startswith("#"):
            if in_list:
                output.append("</ul>")
                in_list = False
            level = min(len(line) - len(line.lstrip("#")), 4)
            text = html.escape(line[level:].strip())
            output.append(f"<h{level}>{text}</h{level}>")
        elif line.startswith("- "):
            if not in_list:
                output.append("<ul>")
                in_list = True
            output.append(f"<li>{inline_md(line[2:].strip())}</li>")
        else:
            if in_list:
                output.append("</ul>")
                in_list = False
            output.append(f"<p>{inline_md(line)}</p>")
    if in_list:
        output.append("</ul>")
    if in_code:
        output.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
    return "\n".join(output)


def inline_md(text):
    escaped = html.escape(text)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>', escaped)
    return escaped


def change_brain_page():
    if not CHANGE_BRAIN_DOC.exists():
        return b"Document not found"
    content = CHANGE_BRAIN_DOC.read_text(encoding="utf-8")
    body = f"""
    <!doctype html>
    <html lang="zh-CN">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Dify Change Brain</title>
      <style>
        body {{ margin: 0; font: 15px/1.65 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #17202a; background: #f5f7f9; }}
        header {{ padding: 22px 28px; background: #18232f; color: white; }}
        main {{ max-width: 980px; margin: 0 auto; padding: 28px 24px 56px; }}
        article {{ background: white; border: 1px solid #d9e1e8; border-radius: 8px; padding: 28px; }}
        h1 {{ font-size: 28px; margin: 0 0 14px; letter-spacing: 0; }}
        h2 {{ font-size: 22px; margin: 30px 0 12px; border-top: 1px solid #e7edf2; padding-top: 24px; }}
        h3 {{ font-size: 18px; margin: 22px 0 8px; }}
        h4 {{ font-size: 16px; margin: 18px 0 6px; }}
        p {{ margin: 10px 0; }}
        a {{ color: #0b63b6; text-decoration: none; }}
        code {{ background: #edf2f6; padding: 1px 5px; border-radius: 4px; }}
        pre {{ overflow: auto; padding: 12px; background: #101820; color: #e5edf5; border-radius: 6px; }}
        pre code {{ background: transparent; padding: 0; }}
        li {{ margin: 4px 0; }}
        .toplink {{ color: #d8e6f3; }}
      </style>
    </head>
    <body>
      <header><a class="toplink" href="../">Dify Doctor Lab</a><h1>Dify Change Brain</h1><div>Agent 操作层改造文档</div></header>
      <main><article>{doc_to_html(content)}</article></main>
    </body>
    </html>
    """
    return body.encode("utf-8")


def html_page():
    status = status_payload()
    snapshot = snapshot_payload()
    schema = schema_payload()
    body = f"""
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Dify Doctor Lab</title>
      <style>
        body {{ margin: 0; font: 14px/1.45 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #17202a; background: #f5f7f9; }}
        header {{ padding: 22px 28px; background: #18232f; color: white; }}
        main {{ max-width: 1180px; margin: 0 auto; padding: 24px; display: grid; gap: 18px; }}
        h1 {{ margin: 0; font-size: 24px; letter-spacing: 0; }}
        h2 {{ margin: 0 0 10px; font-size: 17px; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }}
        .card {{ background: white; border: 1px solid #d9e1e8; border-radius: 8px; padding: 16px; }}
        .pill {{ display: inline-flex; align-items: center; padding: 3px 8px; border-radius: 999px; background: #e8f2ee; color: #166243; font-weight: 650; }}
        a {{ color: #0b63b6; text-decoration: none; }}
        table {{ width: 100%; border-collapse: collapse; }}
        td, th {{ padding: 6px 8px; border-bottom: 1px solid #e7edf2; text-align: left; vertical-align: top; }}
        pre {{ overflow: auto; max-height: 460px; padding: 12px; background: #101820; color: #e5edf5; border-radius: 6px; }}
      </style>
    </head>
    <body>
      <header><h1>Dify Doctor Lab</h1><div>Generated {html.escape(status["generated_at"])} · isolated read-only probe service</div></header>
      <main>
        <section class="grid">
          <div class="card"><h2>Status</h2><span class="pill">{html.escape(status["score"])}</span><p>{len(status["containers"])} Dify-related containers detected.</p><p><a href="api/status">api/status</a></p></div>
          <div class="card"><h2>Snapshot</h2><p>Redacted config snapshot from env and selected containers.</p><p><a href="api/snapshot">api/snapshot</a></p></div>
          <div class="card"><h2>Schema Map</h2><p>{len(schema["tables"])} focused tables mapped from Postgres.</p><p><a href="api/schema">api/schema</a></p></div>
          <div class="card"><h2>Plugin Diagnose</h2><p>Use <code>api/plugin-diagnose?path=/abs/pkg.difypkg</code> for package checks.</p><p><a href="api/plugin-diagnose">api/plugin-diagnose</a></p></div>
          <div class="card"><h2>Change Brain</h2><p>Agent 操作层改造文档：resource graph、semantic diff、replay harness。</p><p><a href="docs/change-brain">docs/change-brain</a> · <a href="docs/dify-change-brain.md">markdown</a></p></div>
          <div class="card"><h2>Operation Layer MVP</h2><p>只读控制平面原型：resource graph、semantic diff、IO check、operation contracts。</p><p><a href="api/graph">api/graph</a> · <a href="api/contracts">api/contracts</a></p></div>
          <div class="card"><h2>Preflight</h2><p>只读操作前检查：publish_app、update_workflow。</p><p><a href="api/preflight?operation=publish_app">api/preflight</a></p></div>
          <div class="card"><h2>Observability</h2><p>Report、profile、health timeline、logs、state inventory、run trace、risk、drift、fingerprint。</p><p><a href="api/observe/report">report</a> · <a href="api/observe/profile">profile</a> · <a href="api/observe/risk">risk</a></p></div>
        </section>
        <section class="card"><h2>Containers</h2>{containers_table(status["containers"])}</section>
        <section class="card"><h2>Latest JSON</h2><pre>{html.escape(json.dumps(status, ensure_ascii=False, indent=2))}</pre></section>
      </main>
    </body>
    </html>
    """
    return body.encode("utf-8")


def containers_table(containers):
    rows = ["<table><tr><th>Name</th><th>Image</th><th>Status</th><th>Health</th><th>Ports</th></tr>"]
    for c in containers:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(c.get('name', '')))}</td>"
            f"<td>{html.escape(str(c.get('image', '')))}</td>"
            f"<td>{html.escape(str(c.get('status', '')))}</td>"
            f"<td>{html.escape(str(c.get('health', '')))}</td>"
            f"<td>{html.escape(str(c.get('ports', '')))}</td>"
            "</tr>"
        )
    rows.append("</table>")
    return "".join(rows)


def agent_context_metadata_payload():
    return {
        "ok": True,
        "method": "POST",
        "service": "dify-doctor",
        "port": 10086,
        "description": "Submit question, optional history_context, attachments, and page_context to get a Dify Doctor operation context payload.",
        "returns": [
            "rendered_answer",
            "answer_contract",
            "sources",
            "task_ledger",
            "events",
            "resource_plan",
            "performance_trace",
        ],
    }


def agent_context_payload(question="", history_context="", top_k=8, attachments=None, page_context=None):
    started = time.time()
    question = str(question or "").strip()
    history_context = str(history_context or "")[:3000]
    attachments = attachments or []
    page_context = page_context or {}
    if not question:
        return {"ok": False, "errors": {"question": "question is required"}, "rendered_answer": "Question is required."}

    health = sidecar_health_payload()

    app_id = page_context.get("app") if isinstance(page_context, dict) else None
    app_state_context = ""
    if app_id:
        try:
            snapshot = fast_snapshot_payload(app_id, "cached", update_state=False)
            lite = preflight_lite_payload("publish_app", app_id, "cached")
            state = snapshot.get("state") or {}
            lite_decision = lite.get("decision") or {}
            blocking = lite_decision.get("blocking_checks") or []
            non_pass = [c for c in (lite.get("checks") or []) if c.get("status") != "pass"]
            app_state_context = json.dumps({
                "app": app_id,
                "preflight_status": lite_decision.get("status"),
                "can_auto_execute": lite_decision.get("can_auto_execute"),
                "blocking_checks": blocking,
                "non_pass_checks": [{"name": c["name"], "status": c["status"]} for c in non_pass],
                "state": {k: v for k, v in state.items() if v is not None},
            }, ensure_ascii=False)
        except Exception:
            pass

    problem_definition = {
        "question": question,
        "intent": "dify_agent_operation_context",
        "path_class": "dify_doctor_10086",
        "risk_level": "low",
        "needs_canonical_evidence": False,
        "needs_team_judgment": False,
        "work_context": {
            "service": "dify-doctor",
            "port": 10086,
            "db_container": DB_CONTAINER,
            "api_base": DIFY_API_BASE,
            "api_host": DIFY_API_HOST,
            "history_context_present": bool(history_context),
            "attachment_count": len(attachments) if isinstance(attachments, list) else 0,
            "page_context_keys": sorted(page_context.keys()) if isinstance(page_context, dict) else [],
        },
    }
    resource_plan = {
        "required": ["dify_doctor_10086"],
        "used": ["dify_doctor_context_endpoint", "sidecar_health"],
        "skipped": ["legacy_external_context_dependency"],
        "failed": [],
        "notes": [
            "This context is served by Dify Doctor on 10086.",
            "The env-b workflow must depend on the 10086 operation-layer context endpoint.",
        ],
    }
    sources = [
        {
            "type": "runtime",
            "title": "Dify Doctor 10086",
            "url": SAFE_BRIDGE_ORIGINAL_URL or f"http://127.0.0.1:{REQUIRED_CONTEXT_PORT}",
            "claim_scope": "agent operation layer runtime context",
        },
        {
            "type": "runtime",
            "title": "Dify Doctor Health",
            "url": "/api/ready",
            "claim_scope": "sidecar readiness",
        },
    ]
    evidence_records = [
        {
            "source_type": "runtime",
            "authority": "local_control_plane",
            "title": "Dify Doctor is the 10086 operation-layer service",
            "reason": "The user requires all needed agent-operation services to use 10086.",
            "claim_scope": "service routing and operational context",
        }
    ]
    rendered_answer = (
        "Dify Doctor 10086 context is active. "
        "This response is generated by the agent operation layer on port 10086."
        + (f" App state: {app_state_context}" if app_state_context else "")
    )
    answer_contract = {
        "answerable": True,
        "source_count": len(sources),
        "source_mix": {"runtime": len(sources)},
        "allowed_claims": [
            "10086 is the Dify Doctor operation-layer endpoint for this test path",
            "This response is generated by the 10086 operation-layer context endpoint",
        ],
        "required_caveats": [
            "This context endpoint is an operation-layer test context, not the full demo catalog agent."
        ],
        "blocked_claims": [
            "Do not claim this response used an external context service."
        ],
    }
    elapsed_ms = int((time.time() - started) * 1000)
    return {
        "ok": True,
        "question": question,
        "intent": problem_definition["intent"],
        "local_context": rendered_answer,
        "demo_context": "",
        "knowledge_context": app_state_context,
        "collaboration_judgment_context": "",
        "problem_definition": problem_definition,
        "resource_plan": resource_plan,
        "resource_plan_summary": {
            "used": resource_plan["used"],
            "skipped": resource_plan["skipped"],
            "failed": resource_plan["failed"],
        },
        "evidence_records": evidence_records,
        "answer_contract": answer_contract,
        "rendered_answer": rendered_answer,
        "task_ledger": [],
        "sources": sources,
        "source_groups": {"runtime": sources},
        "performance_trace": {
            "latency_ms_total": elapsed_ms,
            "service": "dify-doctor",
            "port": 10086,
            "health_status": health.get("status"),
            "top_k": int(top_k or 8),
        },
        "events": [
            {"type": "context_generated", "status": "completed", "at": now(), "service": "dify-doctor-10086"}
        ],
        "errors": {},
    }


class Handler(BaseHTTPRequestHandler):
    def send_json(self, payload, status=200):
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        request_started = time.time()
        metric_path = None
        had_error = False
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/dify-doctor":
            path = "/dify-doctor/"
        if path.startswith("/dify-doctor/"):
            path = path[len("/dify-doctor"):] or "/"
        metric_path = path
        qs = parse_qs(parsed.query)
        try:
            if path == "/":
                data = html_page()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif path in ("/ready", "/healthz", "/api/ready", "/api/healthz"):
                self.send_json(sidecar_health_payload())
            elif path == "/api/agent/context":
                if (qs.get("question") or qs.get("query")):
                    self.send_json(agent_context_payload(
                        question=(qs.get("question") or qs.get("query") or [""])[0],
                        history_context=(qs.get("history_context") or [""])[0],
                        top_k=(qs.get("top_k") or ["8"])[0],
                        attachments=[],
                        page_context={},
                    ))
                else:
                    self.send_json(agent_context_metadata_payload())
            elif path == "/api/status":
                self.send_json(status_payload())
            elif path == "/api/snapshot":
                self.send_json(snapshot_payload())
            elif path == "/api/schema":
                self.send_json(schema_payload())
            elif path == "/api/plugin-diagnose":
                self.send_json(plugin_diagnose_payload(path=(qs.get("path") or [None])[0]))
            elif path == "/api/resolve":
                self.send_json(resolve_resource_payload((qs.get("target") or [""])[0]))
            elif path == "/api/graph":
                self.send_json(resource_graph_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/context/app":
                self.send_json(resource_graph_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/diff/workflow":
                self.send_json(semantic_diff_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/check/io":
                self.send_json(io_check_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/contracts":
                self.send_json(contract_payload(name=(qs.get("name") or [None])[0]))
            elif path == "/api/preflight":
                self.send_json(preflight_payload(
                    operation=(qs.get("operation") or [""])[0],
                    app=(qs.get("app") or [None])[0],
                    mode=(qs.get("mode") or ["cached"])[0],
                ))
            elif path == "/api/preflight-lite":
                self.send_json(preflight_lite_payload(
                    operation=(qs.get("operation") or [""])[0],
                    app=(qs.get("app") or [None])[0],
                    mode=(qs.get("mode") or ["cached"])[0],
                ))
            elif path == "/api/policy":
                self.send_json(policy_decision_payload(
                    operation=(qs.get("operation") or [""])[0],
                    app=(qs.get("app") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                    mode=(qs.get("mode") or ["cached"])[0],
                    proof_file=(qs.get("proof") or [None])[0],
                ))
            elif path == "/api/operation/dry-run":
                self.send_json(dry_run_operation_payload(
                    operation=(qs.get("operation") or [""])[0],
                    app=(qs.get("app") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                ))
            elif path == "/api/operation/lifecycle":
                self.send_json(lifecycle_payload((qs.get("id") or [""])[0]))
            elif path == "/api/rollback/plan":
                self.send_json(rollback_plan_payload(
                    (qs.get("operation_id") or qs.get("artifact") or qs.get("source") or [""])[0]
                ))
            elif path == "/api/operation-state":
                self.send_json(operation_state_payload(
                    app=(qs.get("app") or [None])[0],
                    refresh=((qs.get("refresh") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/observe/profile":
                self.send_json(profile_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/sample":
                self.send_json(observe_sample_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/timeline":
                self.send_json(observe_tail_payload(limit=int((qs.get("limit") or ["50"])[0])))
            elif path == "/api/observe/logs":
                self.send_json(logs_payload(
                    service=(qs.get("service") or ["api"])[0],
                    since=(qs.get("since") or ["10m"])[0],
                    grep=(qs.get("grep") or [None])[0],
                    tail=int((qs.get("tail") or ["200"])[0]),
                ))
            elif path == "/api/observe/bundle":
                self.send_json(bundle_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/state":
                self.send_json(state_inventory_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/run":
                self.send_json(workflow_run_trace_payload((qs.get("run_id") or [""])[0]))
            elif path == "/api/observe/datasets":
                self.send_json(dataset_state_payload(dataset=(qs.get("dataset") or [None])[0], app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/plugins":
                self.send_json(plugin_state_payload())
            elif path == "/api/observe/risk":
                self.send_json(risk_scan_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/drift-sample":
                self.send_json(drift_sample_payload(app=(qs.get("app") or [None])[0]))
            elif path == "/api/observe/drift":
                self.send_json(drift_detect_payload(app=(qs.get("app") or [None])[0], limit=int((qs.get("limit") or ["20"])[0])))
            elif path == "/api/observe/fingerprint":
                self.send_json(failure_fingerprint_payload((qs.get("run_id") or [""])[0]))
            elif path == "/api/observe/report":
                self.send_json(app_observability_report_payload(
                    app=(qs.get("app") or [None])[0],
                    mode=(qs.get("mode") or ["fresh"])[0],
                ))
            elif path == "/api/observe/fast-snapshot":
                self.send_json(fast_snapshot_payload(
                    app=(qs.get("app") or [None])[0],
                    mode=(qs.get("mode") or ["cached"])[0],
                ))
            elif path == "/api/observe/sidecar":
                self.send_json(sidecar_metrics_payload())
            elif path == "/api/observe/trend":
                self.send_json(app_trend_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["24h"])[0],
                ))
            elif path == "/api/diagnostics/node":
                self.send_json(node_diagnostic_payload(
                    app=(qs.get("app") or [None])[0],
                    node_id=(qs.get("node_id") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                ))
            elif path == "/api/diagnostics/hotspots":
                self.send_json(hotspots_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                    limit=int((qs.get("limit") or ["10"])[0]),
                ))
            elif path == "/api/diagnostics/http-nodes":
                self.send_json(http_node_report_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                ))
            elif path == "/api/diagnostics/compare-runs":
                self.send_json(compare_runs_payload(
                    failed_run_id=(qs.get("failed") or [""])[0],
                    success_run_id=(qs.get("success") or ["latest"])[0],
                    app=(qs.get("app") or [None])[0],
                ))
            elif path == "/api/diagnostics/http-node-probe":
                self.send_json(http_node_probe_payload(
                    app=(qs.get("app") or [None])[0],
                    node_id=(qs.get("node_id") or [None])[0],
                    timeout=int((qs.get("timeout") or ["5"])[0]),
                ))
            elif path == "/api/diagnostics/endpoints":
                self.send_json(endpoint_map_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                    probe=((qs.get("probe") or ["false"])[0].lower() in ("1", "true", "yes")),
                    timeout=int((qs.get("timeout") or ["3"])[0]),
                    deep=((qs.get("deep") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/diagnostics/retrieval":
                self.send_json(retrieval_map_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                    deep=((qs.get("deep") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/diagnostics/drift-source":
                self.send_json(drift_source_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                ))
            elif path == "/api/replay/cases":
                self.send_json(replay_cases_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                    limit=int((qs.get("limit") or ["20"])[0]),
                    save=((qs.get("save") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/replay/env-check":
                self.send_json(replay_env_check_payload(
                    app=(qs.get("app") or [None])[0],
                    api_base=(qs.get("api_base") or [None])[0],
                    require_safe_bridge=((qs.get("require_safe_bridge") or ["false"])[0].lower() in ("1", "true", "yes")),
                    bridge_report=(qs.get("bridge_report") or [None])[0],
                ))
            elif path == "/api/port-guard":
                self.send_json(port_guard_payload(
                    app=(qs.get("app") or [None])[0],
                    text=(qs.get("text") or [None])[0],
                    scan_active=((qs.get("scan_active") or ["true"])[0].lower() in ("1", "true", "yes")),
                    include_workflow=((qs.get("include_workflow") or ["true"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/safe-bridge/check":
                self.send_json(safe_bridge_check_payload(
                    app=(qs.get("app") or [None])[0],
                    bridge_report=(qs.get("bridge_report") or [None])[0],
                    run_live_checks=((qs.get("live") or ["true"])[0].lower() not in ("0", "false", "no")),
                    required=True,
                ))
            elif path == "/api/replay/run":
                self.send_json(replay_run_payload(
                    app=(qs.get("app") or [None])[0],
                    limit=int((qs.get("limit") or ["5"])[0]),
                    window=(qs.get("window") or ["30d"])[0],
                    timeout=int((qs.get("timeout") or ["150"])[0]),
                    case_ids=qs.get("case_id") or [],
                    case_set_file=(qs.get("case_set") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                    mode=(qs.get("mode") or ["real_replay"])[0],
                    parallel=int((qs.get("parallel") or ["1"])[0]),
                ))
            elif path == "/api/resource/proof":
                self.send_json(resource_proof_payload(
                    app=(qs.get("app") or [None])[0],
                    resource_type=(qs.get("type") or [None])[0],
                    resource_id=(qs.get("id") or [None])[0],
                    surface=(qs.get("surface") or ["full"])[0],
                ))
            elif path == "/api/resource/impact":
                self.send_json(resource_impact_payload(
                    resource_type=(qs.get("type") or [None])[0],
                    resource_id=(qs.get("id") or [None])[0],
                ))
            elif path == "/api/capability/map":
                self.send_json(capability_map_payload(
                    app=(qs.get("app") or [None])[0],
                ))
            elif path == "/api/resource/readiness":
                self.send_json(resource_readiness_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                ))
            elif path == "/api/resource/repair-plan":
                self.send_json(resource_repair_plan_payload(
                    app=(qs.get("app") or [None])[0],
                    surface=(qs.get("surface") or ["full"])[0],
                ))
            elif path == "/api/resource/repair-run":
                self.send_json(resource_repair_run_payload(
                    app=(qs.get("app") or [None])[0],
                    surface=(qs.get("surface") or ["full"])[0],
                    execute_env_b=((qs.get("execute_env_b") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/resource/executor/status":
                operation_id = (qs.get("id") or [None])[0]
                payload = read_json_file(resource_execution_path_for(operation_id)) if operation_id else None
                self.send_json(payload or {"generated_at": now(), "kind": "dify-resource-executor-status", "status": "missing", "operation_id": operation_id})
            elif path == "/api/proof/bundle":
                self.send_json(proof_bundle_payload(
                    app=(qs.get("app") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                    replay_file=(qs.get("replay") or [None])[0],
                    resource_proof_file=(qs.get("resource_proof") or [None])[0],
                    judge_result_file=(qs.get("judge_result") or [None])[0],
                ))
            elif path == "/api/judge/bundle":
                self.send_json(judge_bundle_payload(
                    app=(qs.get("app") or [None])[0],
                    replay_file=(qs.get("replay") or [None])[0],
                    proof_file=(qs.get("proof") or [None])[0],
                    resource_proof_file=(qs.get("resource_proof") or [None])[0],
                    gate_file=(qs.get("gate") or [None])[0],
                    max_cases=int((qs.get("max_cases") or ["5"])[0]),
                ))
            elif path == "/api/isolated/judge":
                self.send_json(isolated_judge_payload(
                    bundle_file=(qs.get("bundle") or [None])[0],
                    judge=(qs.get("judge") or ["subagent"])[0],
                    timeout=int((qs.get("timeout") or ["300"])[0]),
                ))
            elif path == "/api/proof/run-candidate":
                self.send_json(proof_run_candidate_payload(
                    app=(qs.get("app") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                    case_set_file=(qs.get("case_set") or [None])[0],
                    parallel=int((qs.get("parallel") or ["2"])[0]),
                    timeout=int((qs.get("timeout") or ["150"])[0]),
                    api_base=(qs.get("api_base") or [None])[0],
                    resource_surface=(qs.get("resource_surface") or [None])[0],
                    judge=(qs.get("judge") or [None])[0],
                ))
            elif path == "/api/proof/refresh":
                self.send_json(proof_refresh_payload(
                    app=(qs.get("app") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                    case_set_file=(qs.get("case_set") or [None])[0],
                    case_limit=int((qs.get("case_limit") or ["5"])[0]),
                    parallel=int((qs.get("parallel") or ["2"])[0]),
                    timeout=int((qs.get("timeout") or ["150"])[0]),
                    api_base=(qs.get("api_base") or [None])[0],
                    resource_surface=(qs.get("resource_surface") or [None])[0],
                    judge=(qs.get("judge") or [None])[0],
                ))
            elif path == "/api/publication/gate":
                self.send_json(publication_gate_payload(
                    app=(qs.get("app") or [None])[0],
                    candidate_file=(qs.get("candidate") or [None])[0],
                    proof_file=(qs.get("proof") or [None])[0],
                    resource_proof_file=(qs.get("resource_proof") or [None])[0],
                    judge_result_file=(qs.get("judge_result") or [None])[0],
                ))
            elif path == "/api/envb/plugin-repair":
                self.send_json(envb_plugin_repair_payload(
                    plugin=(qs.get("plugin") or [None])[0],
                    execute_env_b=((qs.get("execute_env_b") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/envb/provider-runtime-repair":
                self.send_json(envb_provider_runtime_repair_payload(
                    provider=(qs.get("provider") or [None])[0],
                    execute_env_b=((qs.get("execute_env_b") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/envb/safe-bridge-repair-check":
                self.send_json(envb_safe_bridge_repair_check_payload(
                    app=(qs.get("app") or [None])[0],
                    execute_env_b=((qs.get("execute_env_b") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/envb/dataset-index-check":
                self.send_json(envb_dataset_index_check_payload(
                    dataset=(qs.get("dataset") or [None])[0],
                    execute_env_b=((qs.get("execute_env_b") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/shadow/clone":
                self.send_json(shadow_clone_payload(
                    app=(qs.get("app") or [None])[0],
                    window=(qs.get("window") or ["30d"])[0],
                    replay_limit=int((qs.get("replay_limit") or ["5"])[0]),
                ))
            elif path == "/api/shadow/inspect":
                self.send_json(shadow_inspect_payload(
                    app=(qs.get("app") or [None])[0],
                    shadow_id=(qs.get("shadow_id") or [None])[0],
                ))
            elif path == "/api/shadow/candidate":
                self.send_json(shadow_candidate_payload(
                    app=(qs.get("app") or [None])[0],
                    shadow_id=(qs.get("shadow_id") or [None])[0],
                    patch_file=(qs.get("patch") or [None])[0],
                    name=(qs.get("name") or [None])[0],
                ))
            elif path == "/api/candidate/safe":
                self.send_json(canonical_safe_candidate_payload(
                    app=(qs.get("app") or [None])[0],
                    name=(qs.get("name") or [None])[0],
                    node_id=(qs.get("node_id") or [None])[0],
                ))
            elif path == "/api/apply-candidate-to-draft":
                self.send_json(apply_candidate_to_draft_payload(
                    candidate_file=(qs.get("candidate") or [None])[0],
                    auto_rollback=((qs.get("auto_rollback") or ["true"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/rollback-draft":
                self.send_json(rollback_draft_payload(
                    rollback_file=(qs.get("rollback") or [None])[0],
                    force=((qs.get("force") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/publish/app":
                self.send_json(publish_app_controlled_payload(
                    app=(qs.get("app") or [None])[0],
                    marked_name=(qs.get("marked_name") or [""])[0],
                    marked_comment=(qs.get("marked_comment") or [""])[0],
                    allow_review=((qs.get("allow_review") or ["false"])[0].lower() in ("1", "true", "yes")),
                    proof_file=(qs.get("proof") or [None])[0],
                ))
            elif path == "/api/rollback/publish":
                self.send_json(rollback_publish_payload(
                    rollback_file=(qs.get("rollback") or [None])[0],
                    force=((qs.get("force") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/api/recovery/check":
                self.send_json(recovery_check_payload(
                    app=(qs.get("app") or [None])[0],
                    since=(qs.get("since") or [None])[0],
                ))
            elif path == "/api/recovery/proof":
                self.send_json(recovery_proof_payload(
                    app=(qs.get("app") or [None])[0],
                    mode=(qs.get("mode") or ["cached"])[0],
                    ttl_seconds=int((qs.get("ttl") or [str(RECOVERY_PROOF_TTL_SECONDS)])[0]),
                ))
            elif path == "/api/recovery/proof/validate":
                self.send_json(recovery_proof_validation_payload(
                    app=(qs.get("app") or [None])[0],
                    mode=(qs.get("mode") or ["cached"])[0],
                ))
            elif path == "/api/smoke/run":
                self.send_json(smoke_run_payload(
                    app=(qs.get("app") or [None])[0],
                    case_id=(qs.get("case") or ["auto"])[0],
                    timeout=int((qs.get("timeout") or ["120"])[0]),
                ))
            elif path == "/api/ledger":
                self.send_json(ledger_tail_payload(limit=int((qs.get("limit") or ["50"])[0])))
            elif path == "/api/ledger/inspect":
                self.send_json(ledger_inspect_payload((qs.get("id") or [""])[0]))
            elif path == "/api/verify/publish":
                self.send_json(verify_publish_payload(
                    app=(qs.get("app") or [None])[0],
                    expected_workflow_id=(qs.get("workflow_id") or [None])[0],
                    expected_hash=(qs.get("hash") or [None])[0],
                ))
            elif path == "/api/verify/plugin-ready":
                self.send_json(verify_plugin_ready_payload(
                    plugin=(qs.get("plugin") or [None])[0],
                    tenant_id=(qs.get("tenant_id") or [None])[0],
                ))
            elif path == "/api/envb/import-workflow":
                self.send_json(envb_import_workflow_payload(
                    app=(qs.get("app") or [None])[0],
                    workflow_file=(qs.get("workflow_file") or [None])[0],
                    execute_env_b=((qs.get("execute_env_b") or ["false"])[0].lower() in ("1", "true", "yes")),
                ))
            elif path == "/docs/change-brain":
                data = change_brain_page()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif path == "/docs/dify-change-brain.md":
                data = CHANGE_BRAIN_DOC.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                had_error = True
                self.send_json({"error": "not found"}, 404)
        except Exception as exc:
            had_error = True
            SELF_METRICS["last_error"] = {"path": metric_path, "type": type(exc).__name__, "message": str(exc), "at": now()}
            self.send_json({"error": type(exc).__name__, "message": str(exc)}, 500)
        finally:
            record_self_metric(metric_path or parsed.path, int((time.time() - request_started) * 1000), had_error)

    def do_POST(self):
        request_started = time.time()
        metric_path = None
        had_error = False
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/dify-doctor":
            path = "/dify-doctor/"
        if path.startswith("/dify-doctor/"):
            path = path[len("/dify-doctor"):] or "/"
        metric_path = path
        try:
            if path == "/api/agent/context":
                length = int(self.headers.get("content-length", "0") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else "{}"
                payload = parse_json_text(raw, {})
                self.send_json(agent_context_payload(
                    question=payload.get("question") or payload.get("query") or "",
                    history_context=payload.get("history_context") or "",
                    top_k=payload.get("top_k") or 8,
                    attachments=payload.get("attachments") or [],
                    page_context=payload.get("page_context") or {},
                ))
            else:
                had_error = True
                self.send_json({"error": "not found"}, 404)
        except Exception as exc:
            had_error = True
            SELF_METRICS["last_error"] = {"path": metric_path, "type": type(exc).__name__, "message": str(exc), "at": now()}
            self.send_json({"error": type(exc).__name__, "message": str(exc)}, 500)
        finally:
            record_self_metric(metric_path or parsed.path, int((time.time() - request_started) * 1000), had_error)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (now(), fmt % args))


def serve(host, port):
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Dify Doctor Lab listening on http://{host}:{port}", flush=True)
    httpd.serve_forever()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only local Dify doctor toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("snapshot")
    sub.add_parser("schema")
    resolve = sub.add_parser("resolve")
    resolve.add_argument("target")
    graph = sub.add_parser("graph")
    graph.add_argument("app", nargs="?")
    context_app = sub.add_parser("context-app")
    context_app.add_argument("app")
    diff = sub.add_parser("diff-workflow")
    diff.add_argument("app")
    io_check = sub.add_parser("check-io")
    io_check.add_argument("app")
    contract = sub.add_parser("contract")
    contract.add_argument("name", nargs="?")
    profile = sub.add_parser("profile")
    profile.add_argument("app", nargs="?")
    observe_sample = sub.add_parser("observe-sample")
    observe_sample.add_argument("app", nargs="?")
    observe_tail = sub.add_parser("observe-tail")
    observe_tail.add_argument("--limit", type=int, default=50)
    logs = sub.add_parser("logs")
    logs.add_argument("--service", default="api")
    logs.add_argument("--since", default="10m")
    logs.add_argument("--grep")
    logs.add_argument("--tail", type=int, default=200)
    bundle = sub.add_parser("bundle")
    bundle.add_argument("app", nargs="?")
    state = sub.add_parser("state")
    state.add_argument("app", nargs="?")
    run_trace = sub.add_parser("trace-run")
    run_trace.add_argument("run_id")
    datasets_state = sub.add_parser("datasets")
    datasets_state.add_argument("--dataset")
    datasets_state.add_argument("--app")
    sub.add_parser("plugins")
    risk = sub.add_parser("risk")
    risk.add_argument("app", nargs="?")
    drift_sample = sub.add_parser("drift-sample")
    drift_sample.add_argument("app", nargs="?")
    drift = sub.add_parser("drift")
    drift.add_argument("app", nargs="?")
    drift.add_argument("--limit", type=int, default=20)
    fingerprint = sub.add_parser("fingerprint-run")
    fingerprint.add_argument("run_id")
    report = sub.add_parser("report")
    report.add_argument("app")
    report.add_argument("--mode", choices=("fresh", "cached"), default="fresh")
    fast_snapshot = sub.add_parser("fast-snapshot")
    fast_snapshot.add_argument("app")
    fast_snapshot.add_argument("--mode", choices=("fresh", "cached"), default="cached")
    preflight = sub.add_parser("preflight")
    preflight.add_argument("operation")
    preflight.add_argument("--app", required=True)
    preflight.add_argument("--mode", choices=("fresh", "cached"), default="cached")
    preflight_lite = sub.add_parser("preflight-lite")
    preflight_lite.add_argument("operation")
    preflight_lite.add_argument("--app", required=True)
    preflight_lite.add_argument("--mode", choices=("fresh", "cached"), default="cached")
    policy = sub.add_parser("policy")
    policy.add_argument("operation")
    policy.add_argument("--app")
    policy.add_argument("--candidate")
    policy.add_argument("--mode", choices=("fresh", "cached"), default="cached")
    policy.add_argument("--proof")
    dry_run = sub.add_parser("dry-run")
    dry_run.add_argument("operation")
    dry_run.add_argument("--app")
    dry_run.add_argument("--candidate")
    lifecycle = sub.add_parser("lifecycle")
    lifecycle.add_argument("operation_id")
    rollback_plan = sub.add_parser("rollback-plan")
    rollback_plan.add_argument("source")
    operation_state = sub.add_parser("operation-state")
    operation_state.add_argument("app")
    operation_state.add_argument("--refresh", action="store_true")
    sub.add_parser("ready")
    sub.add_parser("sidecar")
    trend = sub.add_parser("trend")
    trend.add_argument("app")
    trend.add_argument("--window", default="24h")
    node_report = sub.add_parser("node-report")
    node_report.add_argument("app")
    node_report.add_argument("node_id")
    node_report.add_argument("--window", default="30d")
    hotspots = sub.add_parser("hotspots")
    hotspots.add_argument("app")
    hotspots.add_argument("--window", default="30d")
    hotspots.add_argument("--limit", type=int, default=10)
    http_nodes = sub.add_parser("http-node-report")
    http_nodes.add_argument("app")
    http_nodes.add_argument("--window", default="30d")
    compare_runs = sub.add_parser("compare-runs")
    compare_runs.add_argument("--failed", required=True)
    compare_runs.add_argument("--success", default="latest")
    compare_runs.add_argument("--app")
    http_probe = sub.add_parser("http-node-probe")
    http_probe.add_argument("app")
    http_probe.add_argument("node_id")
    http_probe.add_argument("--timeout", type=int, default=5)
    endpoint_map = sub.add_parser("endpoint-map")
    endpoint_map.add_argument("app")
    endpoint_map.add_argument("--window", default="30d")
    endpoint_map.add_argument("--probe", action="store_true")
    endpoint_map.add_argument("--timeout", type=int, default=3)
    endpoint_map.add_argument("--deep", action="store_true")
    retrieval_map = sub.add_parser("retrieval-map")
    retrieval_map.add_argument("app")
    retrieval_map.add_argument("--window", default="30d")
    retrieval_map.add_argument("--deep", action="store_true")
    drift_source = sub.add_parser("drift-source")
    drift_source.add_argument("app")
    drift_source.add_argument("--window", default="30d")
    replay_cases = sub.add_parser("replay-cases")
    replay_cases.add_argument("app")
    replay_cases.add_argument("--window", default="30d")
    replay_cases.add_argument("--limit", type=int, default=20)
    replay_cases.add_argument("--save", action="store_true")
    replay_env_check = sub.add_parser("replay-env-check")
    replay_env_check.add_argument("--app", required=True)
    replay_env_check.add_argument("--api-base")
    replay_env_check.add_argument("--require-safe-bridge", action="store_true")
    replay_env_check.add_argument("--bridge-report")
    port_guard = sub.add_parser("port-guard")
    port_guard.add_argument("--app")
    port_guard.add_argument("--text")
    port_guard.add_argument("--no-active-scan", action="store_true")
    port_guard.add_argument("--no-workflow", action="store_true")
    safe_bridge_check = sub.add_parser("safe-bridge-check")
    safe_bridge_check.add_argument("--app", required=True)
    safe_bridge_check.add_argument("--bridge-report")
    safe_bridge_check.add_argument("--skip-live-checks", action="store_true")
    replay_run = sub.add_parser("replay-run")
    replay_run.add_argument("app")
    replay_run.add_argument("--window", default="30d")
    replay_run.add_argument("--limit", type=int, default=5)
    replay_run.add_argument("--timeout", type=int, default=150)
    replay_run.add_argument("--case-id", action="append", default=[])
    replay_run.add_argument("--case-set")
    replay_run.add_argument("--candidate")
    replay_run.add_argument("--mode", choices=("real_replay",), default="real_replay")
    replay_run.add_argument("--parallel", type=int, default=1)
    resource_proof = sub.add_parser("resource-proof")
    resource_proof.add_argument("--app")
    resource_proof.add_argument("--surface", default="full")
    resource_proof.add_argument("--type", choices=("workflow", "plugin", "dataset", "credential", "provider", "tool"))
    resource_proof.add_argument("--id")
    impact = sub.add_parser("impact")
    impact.add_argument("type", choices=("workflow", "plugin", "dataset", "credential", "provider", "tool"))
    impact.add_argument("id")
    capability_map = sub.add_parser("capability-map")
    capability_map.add_argument("--app", required=True)
    resource_readiness = sub.add_parser("resource-readiness")
    resource_readiness.add_argument("--app", required=True)
    resource_readiness.add_argument("--window", default="30d")
    resource_repair_plan = sub.add_parser("resource-repair-plan")
    resource_repair_plan.add_argument("--app", required=True)
    resource_repair_plan.add_argument("--surface", default="full")
    resource_repair_run = sub.add_parser("resource-repair-run")
    resource_repair_run.add_argument("--app", required=True)
    resource_repair_run.add_argument("--surface", default="full")
    resource_repair_run.add_argument("--execute-env-b", action="store_true")
    proof_bundle = sub.add_parser("proof-bundle")
    proof_bundle.add_argument("--app", required=True)
    proof_bundle.add_argument("--candidate", required=True)
    proof_bundle.add_argument("--replay", required=True)
    proof_bundle.add_argument("--resource-proof")
    proof_bundle.add_argument("--judge-result")
    judge_bundle = sub.add_parser("judge-bundle")
    judge_bundle.add_argument("--app", required=True)
    judge_bundle.add_argument("--replay", required=True)
    judge_bundle.add_argument("--proof")
    judge_bundle.add_argument("--resource-proof")
    judge_bundle.add_argument("--gate")
    judge_bundle.add_argument("--max-cases", type=int, default=5)
    isolated_judge = sub.add_parser("isolated-judge")
    isolated_judge.add_argument("--bundle", required=True)
    isolated_judge.add_argument("--judge", choices=("subagent", "bundle-only"), default="subagent")
    isolated_judge.add_argument("--timeout", type=int, default=300)
    proof_run_candidate = sub.add_parser("proof-run-candidate")
    proof_run_candidate.add_argument("--app", required=True)
    proof_run_candidate.add_argument("--candidate", required=True)
    proof_run_candidate.add_argument("--case-set", required=True)
    proof_run_candidate.add_argument("--parallel", type=int, default=2)
    proof_run_candidate.add_argument("--timeout", type=int, default=150)
    proof_run_candidate.add_argument("--api-base")
    proof_run_candidate.add_argument("--resource-surface", choices=("full",), default=None)
    proof_run_candidate.add_argument("--judge", choices=("subagent", "bundle-only"), default=None)
    proof_refresh = sub.add_parser("proof-refresh")
    proof_refresh.add_argument("--app", required=True)
    proof_refresh.add_argument("--candidate")
    proof_refresh.add_argument("--case-set")
    proof_refresh.add_argument("--case-limit", type=int, default=5)
    proof_refresh.add_argument("--parallel", type=int, default=2)
    proof_refresh.add_argument("--timeout", type=int, default=150)
    proof_refresh.add_argument("--api-base")
    proof_refresh.add_argument("--resource-surface", choices=("full",), default=None)
    proof_refresh.add_argument("--judge", choices=("subagent", "bundle-only"), default=None)
    publication_gate = sub.add_parser("publication-gate")
    publication_gate.add_argument("--app", required=True)
    publication_gate.add_argument("--candidate")
    publication_gate.add_argument("--proof")
    publication_gate.add_argument("--resource-proof")
    publication_gate.add_argument("--judge-result")
    envb_plugin_repair = sub.add_parser("envb-plugin-repair")
    envb_plugin_repair.add_argument("--plugin", required=True)
    envb_plugin_repair.add_argument("--execute-env-b", action="store_true")
    envb_provider_runtime_repair = sub.add_parser("envb-provider-runtime-repair")
    envb_provider_runtime_repair.add_argument("--provider", required=True)
    envb_provider_runtime_repair.add_argument("--execute-env-b", action="store_true")
    envb_safe_bridge_repair_check = sub.add_parser("envb-safe-bridge-repair-check")
    envb_safe_bridge_repair_check.add_argument("--app", required=True)
    envb_safe_bridge_repair_check.add_argument("--execute-env-b", action="store_true")
    envb_dataset_index_check = sub.add_parser("envb-dataset-index-check")
    envb_dataset_index_check.add_argument("--dataset", required=True)
    envb_dataset_index_check.add_argument("--execute-env-b", action="store_true")
    replay_plan = sub.add_parser("replay-plan")
    replay_plan.add_argument("app")
    replay_plan.add_argument("--window", default="30d")
    replay_plan.add_argument("--limit", type=int, default=20)
    shadow_clone = sub.add_parser("shadow-clone")
    shadow_clone.add_argument("app")
    shadow_clone.add_argument("--window", default="30d")
    shadow_clone.add_argument("--replay-limit", type=int, default=5)
    shadow_inspect = sub.add_parser("shadow-inspect")
    shadow_inspect.add_argument("app")
    shadow_inspect.add_argument("--shadow-id")
    shadow_candidate = sub.add_parser("shadow-candidate")
    shadow_candidate.add_argument("app")
    shadow_candidate.add_argument("--shadow-id")
    shadow_candidate.add_argument("--patch", required=True)
    shadow_candidate.add_argument("--name")
    safe_candidate = sub.add_parser("safe-candidate")
    safe_candidate.add_argument("--app", required=True)
    safe_candidate.add_argument("--name")
    safe_candidate.add_argument("--node-id")
    apply_candidate = sub.add_parser("apply-candidate-to-draft")
    apply_candidate.add_argument("candidate")
    apply_candidate.add_argument("--no-auto-rollback", action="store_true")
    rollback_draft = sub.add_parser("rollback-draft")
    rollback_draft.add_argument("rollback")
    rollback_draft.add_argument("--force", action="store_true")
    publish_app_controlled = sub.add_parser("publish-app-controlled")
    publish_app_controlled.add_argument("--app", required=True)
    publish_app_controlled.add_argument("--marked-name", default="")
    publish_app_controlled.add_argument("--marked-comment", default="")
    publish_app_controlled.add_argument("--allow-review", action="store_true")
    publish_app_controlled.add_argument("--proof")
    rollback_publish = sub.add_parser("rollback-publish")
    rollback_publish.add_argument("rollback")
    rollback_publish.add_argument("--force", action="store_true")
    recovery_check = sub.add_parser("recovery-check")
    recovery_check.add_argument("app")
    recovery_check.add_argument("--since")
    recovery_proof = sub.add_parser("recovery-proof")
    recovery_proof.add_argument("app")
    recovery_proof.add_argument("--mode", choices=["cached", "fresh"], default="cached")
    recovery_proof.add_argument("--ttl", type=int, default=RECOVERY_PROOF_TTL_SECONDS)
    recovery_proof_validate = sub.add_parser("recovery-proof-validate")
    recovery_proof_validate.add_argument("app")
    recovery_proof_validate.add_argument("--mode", choices=["cached", "fresh"], default="cached")
    smoke_run = sub.add_parser("smoke-run")
    smoke_run.add_argument("app")
    smoke_run.add_argument("--case", default="auto")
    smoke_run.add_argument("--timeout", type=int, default=120)
    ledger = sub.add_parser("ledger")
    ledger.add_argument("--limit", type=int, default=50)
    ledger_append = sub.add_parser("ledger-append")
    ledger_append.add_argument("event_type")
    ledger_append.add_argument("--target")
    ledger_append.add_argument("--intent")
    plugin = sub.add_parser("plugin-diagnose")
    plugin.add_argument("path", nargs="?")
    plugin.add_argument("--install", action="store_true", help="Mutating: install package through plugin daemon")
    plugin.add_argument("--tenant-id")
    envb_import_workflow = sub.add_parser("envb-import-workflow")
    envb_import_workflow.add_argument("--app", required=True)
    envb_import_workflow.add_argument("--workflow-file", required=True)
    envb_import_workflow.add_argument("--execute-env-b", action="store_true")
    verify_publish = sub.add_parser("verify-publish")
    verify_publish.add_argument("app")
    verify_publish.add_argument("--workflow-id")
    verify_publish.add_argument("--hash")
    verify_plugin_ready = sub.add_parser("verify-plugin-ready")
    verify_plugin_ready.add_argument("plugin")
    verify_plugin_ready.add_argument("--tenant-id")
    ledger_inspect = sub.add_parser("ledger-inspect")
    ledger_inspect.add_argument("operation_id")
    srv = sub.add_parser("serve")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8894)
    args = parser.parse_args(argv)

    if args.cmd == "status":
        json_print(status_payload())
    elif args.cmd == "snapshot":
        json_print(snapshot_payload())
    elif args.cmd == "schema":
        json_print(schema_payload())
    elif args.cmd == "resolve":
        json_print(resolve_resource_payload(args.target))
    elif args.cmd == "graph":
        json_print(resource_graph_payload(args.app))
    elif args.cmd == "context-app":
        json_print(resource_graph_payload(args.app))
    elif args.cmd == "diff-workflow":
        json_print(semantic_diff_payload(args.app))
    elif args.cmd == "check-io":
        json_print(io_check_payload(args.app))
    elif args.cmd == "contract":
        json_print(contract_payload(args.name))
    elif args.cmd == "profile":
        json_print(profile_payload(args.app))
    elif args.cmd == "observe-sample":
        json_print(observe_sample_payload(args.app))
    elif args.cmd == "observe-tail":
        json_print(observe_tail_payload(args.limit))
    elif args.cmd == "logs":
        json_print(logs_payload(args.service, args.since, args.grep, args.tail))
    elif args.cmd == "bundle":
        json_print(bundle_payload(args.app))
    elif args.cmd == "state":
        json_print(state_inventory_payload(args.app))
    elif args.cmd == "trace-run":
        json_print(workflow_run_trace_payload(args.run_id))
    elif args.cmd == "datasets":
        json_print(dataset_state_payload(args.dataset, args.app))
    elif args.cmd == "plugins":
        json_print(plugin_state_payload())
    elif args.cmd == "risk":
        json_print(risk_scan_payload(args.app))
    elif args.cmd == "drift-sample":
        json_print(drift_sample_payload(args.app))
    elif args.cmd == "drift":
        json_print(drift_detect_payload(args.app, args.limit))
    elif args.cmd == "fingerprint-run":
        json_print(failure_fingerprint_payload(args.run_id))
    elif args.cmd == "report":
        json_print(app_observability_report_payload(args.app, args.mode))
    elif args.cmd == "fast-snapshot":
        json_print(fast_snapshot_payload(args.app, args.mode))
    elif args.cmd == "preflight":
        json_print(preflight_payload(args.operation, args.app, args.mode))
    elif args.cmd == "preflight-lite":
        json_print(preflight_lite_payload(args.operation, args.app, args.mode))
    elif args.cmd == "policy":
        json_print(policy_decision_payload(args.operation, args.app, args.candidate, args.mode, args.proof))
    elif args.cmd == "dry-run":
        json_print(dry_run_operation_payload(args.operation, args.app, args.candidate))
    elif args.cmd == "lifecycle":
        json_print(lifecycle_payload(args.operation_id))
    elif args.cmd == "rollback-plan":
        json_print(rollback_plan_payload(args.source))
    elif args.cmd == "operation-state":
        json_print(operation_state_payload(args.app, args.refresh))
    elif args.cmd == "ready":
        json_print(sidecar_health_payload())
    elif args.cmd == "sidecar":
        json_print(sidecar_metrics_payload())
    elif args.cmd == "trend":
        json_print(app_trend_payload(args.app, args.window))
    elif args.cmd == "node-report":
        json_print(node_diagnostic_payload(args.app, args.node_id, args.window))
    elif args.cmd == "hotspots":
        json_print(hotspots_payload(args.app, args.window, args.limit))
    elif args.cmd == "http-node-report":
        json_print(http_node_report_payload(args.app, args.window))
    elif args.cmd == "compare-runs":
        json_print(compare_runs_payload(args.failed, args.success, args.app))
    elif args.cmd == "http-node-probe":
        json_print(http_node_probe_payload(args.app, args.node_id, args.timeout))
    elif args.cmd == "endpoint-map":
        json_print(endpoint_map_payload(args.app, args.window, args.probe, args.timeout, args.deep))
    elif args.cmd == "retrieval-map":
        json_print(retrieval_map_payload(args.app, args.window, args.deep))
    elif args.cmd == "drift-source":
        json_print(drift_source_payload(args.app, args.window))
    elif args.cmd == "replay-cases":
        json_print(replay_cases_payload(args.app, args.window, args.limit, args.save))
    elif args.cmd == "replay-env-check":
        json_print(replay_env_check_payload(args.app, args.api_base, args.require_safe_bridge, args.bridge_report))
    elif args.cmd == "port-guard":
        json_print(port_guard_payload(args.app, args.text, not args.no_active_scan, not args.no_workflow))
    elif args.cmd == "safe-bridge-check":
        json_print(safe_bridge_check_payload(args.app, args.bridge_report, not args.skip_live_checks, required=True))
    elif args.cmd == "replay-run":
        json_print(replay_run_payload(args.app, args.limit, args.window, args.timeout, args.case_id, args.case_set, args.candidate, args.mode, args.parallel))
    elif args.cmd == "resource-proof":
        json_print(resource_proof_payload(args.app, args.type, args.id, args.surface))
    elif args.cmd == "impact":
        json_print(resource_impact_payload(args.type, args.id))
    elif args.cmd == "capability-map":
        json_print(capability_map_payload(args.app))
    elif args.cmd == "resource-readiness":
        json_print(resource_readiness_payload(args.app, args.window))
    elif args.cmd == "resource-repair-plan":
        json_print(resource_repair_plan_payload(args.app, args.surface))
    elif args.cmd == "resource-repair-run":
        json_print(resource_repair_run_payload(args.app, args.surface, args.execute_env_b))
    elif args.cmd == "proof-bundle":
        json_print(proof_bundle_payload(args.app, args.candidate, args.replay, resource_proof_file=args.resource_proof, judge_result_file=args.judge_result))
    elif args.cmd == "judge-bundle":
        json_print(judge_bundle_payload(args.app, args.replay, args.proof, args.resource_proof, args.gate, max_cases=args.max_cases))
    elif args.cmd == "isolated-judge":
        json_print(isolated_judge_payload(args.bundle, args.judge, args.timeout))
    elif args.cmd == "proof-run-candidate":
        json_print(proof_run_candidate_payload(args.app, args.candidate, args.case_set, args.parallel, args.timeout, args.api_base, args.resource_surface, args.judge))
    elif args.cmd == "proof-refresh":
        json_print(proof_refresh_payload(args.app, args.candidate, args.case_set, args.case_limit, args.parallel, args.timeout, args.api_base, args.resource_surface, args.judge))
    elif args.cmd == "publication-gate":
        json_print(publication_gate_payload(args.app, args.candidate, args.proof, args.resource_proof, args.judge_result))
    elif args.cmd == "envb-plugin-repair":
        json_print(envb_plugin_repair_payload(args.plugin, args.execute_env_b))
    elif args.cmd == "envb-provider-runtime-repair":
        json_print(envb_provider_runtime_repair_payload(args.provider, args.execute_env_b))
    elif args.cmd == "envb-safe-bridge-repair-check":
        json_print(envb_safe_bridge_repair_check_payload(args.app, args.execute_env_b))
    elif args.cmd == "envb-dataset-index-check":
        json_print(envb_dataset_index_check_payload(args.dataset, args.execute_env_b))
    elif args.cmd == "replay-plan":
        json_print(replay_cases_payload(args.app, args.window, args.limit))
    elif args.cmd == "shadow-clone":
        json_print(shadow_clone_payload(args.app, args.window, args.replay_limit))
    elif args.cmd == "shadow-inspect":
        json_print(shadow_inspect_payload(args.app, args.shadow_id))
    elif args.cmd == "shadow-candidate":
        json_print(shadow_candidate_payload(args.app, args.shadow_id, args.patch, args.name))
    elif args.cmd == "safe-candidate":
        json_print(canonical_safe_candidate_payload(args.app, args.name, args.node_id))
    elif args.cmd == "apply-candidate-to-draft":
        json_print(apply_candidate_to_draft_payload(args.candidate, not args.no_auto_rollback))
    elif args.cmd == "rollback-draft":
        json_print(rollback_draft_payload(args.rollback, args.force))
    elif args.cmd == "publish-app-controlled":
        json_print(publish_app_controlled_payload(args.app, args.marked_name, args.marked_comment, args.allow_review, args.proof))
    elif args.cmd == "rollback-publish":
        json_print(rollback_publish_payload(args.rollback, args.force))
    elif args.cmd == "recovery-check":
        json_print(recovery_check_payload(args.app, args.since))
    elif args.cmd == "recovery-proof":
        json_print(recovery_proof_payload(args.app, args.mode, args.ttl))
    elif args.cmd == "recovery-proof-validate":
        json_print(recovery_proof_validation_payload(args.app, args.mode))
    elif args.cmd == "smoke-run":
        json_print(smoke_run_payload(args.app, args.case, args.timeout))
    elif args.cmd == "ledger":
        json_print(ledger_tail_payload(args.limit))
    elif args.cmd == "ledger-append":
        json_print(ledger_append_payload(args.event_type, args.target, args.intent))
    elif args.cmd == "plugin-diagnose":
        json_print(plugin_diagnose_payload(args.path, args.install, args.tenant_id))
    elif args.cmd == "envb-import-workflow":
        json_print(envb_import_workflow_payload(args.app, args.workflow_file, args.execute_env_b))
    elif args.cmd == "verify-publish":
        json_print(verify_publish_payload(args.app, args.workflow_id, args.hash))
    elif args.cmd == "verify-plugin-ready":
        json_print(verify_plugin_ready_payload(args.plugin, args.tenant_id))
    elif args.cmd == "ledger-inspect":
        json_print(ledger_inspect_payload(args.operation_id))
    elif args.cmd == "serve":
        serve(args.host, args.port)

