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


def replay_cases_payload(app=None, window="30d", limit=20, save=False):
    if not app:
        return {"generated_at": now(), "kind": "dify-replay-cases", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-replay-cases", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    limit = max(int(limit), 5) if save else int(limit)
    interval = normalize_window(window)
    run_rows, _ = psql_rows(f"""
        select r.id, r.workflow_id, r.status, regexp_replace(coalesce(r.error, ''), E'[\\n\\r\\x1f]+', ' ', 'g'), coalesce(r.elapsed_time, 0)::text,
               coalesce(r.total_tokens, 0)::text, coalesce(r.total_steps, 0)::text,
               r.created_at::text, coalesce(r.finished_at::text, ''),
               length(coalesce(r.inputs, ''))::text, length(coalesce(r.outputs, ''))::text,
               coalesce(count(n.id), 0)::text,
               coalesce(count(n.id) filter (where n.status='failed'), 0)::text,
               coalesce(string_agg(n.node_id, '>' order by n.index, n.created_at), '') as node_path,
               coalesce(string_agg(distinct n.node_type, ','), '') as node_types,
               coalesce(max(n.elapsed_time), 0)::text
        from workflow_runs r
        left join workflow_node_executions n on n.workflow_run_id=r.id
        where r.app_id={sql_quote(app_id)}
          and r.created_at >= now() - interval {sql_quote(interval)}
        group by r.id, r.workflow_id, r.status, r.error, r.elapsed_time, r.total_tokens, r.total_steps, r.created_at, r.finished_at, r.inputs, r.outputs
        order by r.created_at desc
        limit 300;
    """, timeout=60)
    runs = [replay_run_candidate(row) for row in run_rows]
    if not runs:
        return {
            "generated_at": now(),
            "kind": "dify-replay-cases",
            "app": app_obj,
            "window": window,
            "limit": int(limit),
            "summary": {"candidate_count": 0, "selected_count": 0, "coverage": {}},
            "cases": [],
        }
    annotate_replay_candidates(runs)
    selected = enrich_replay_case_set_cases(select_replay_cases(runs, int(limit))) if save else select_replay_cases(runs, int(limit))
    payload = {
        "generated_at": now(),
        "kind": "dify-replay-cases",
        "app": app_obj,
        "runtime": {
            "db_container": DB_CONTAINER,
            "api_base": DIFY_API_BASE,
            "api_host": DIFY_API_HOST,
        },
        "window": window,
        "limit": int(limit),
        "summary": replay_case_summary(runs, selected),
        "cases": selected,
        "plan": {
            "mode": "case_mining_only",
            "next_step": "Use these run_ids as golden inputs before and after workflow changes.",
            "replay_command_placeholder": f"dify-brain replay-cases {app_id} --window {window} --limit {int(limit)}",
        },
        "source": ["workflow_runs", "workflow_node_executions"],
    }
    if save:
        case_set_material = {
            "app_id": app_id,
            "window": window,
            "limit": int(limit),
            "run_ids": [case.get("run_id") for case in selected],
            "coverage": (payload.get("summary") or {}).get("coverage"),
        }
        case_set_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash(case_set_material)[:8]
        payload.update({
            "artifact_role": "replay_case_set",
            "case_set_id": case_set_id,
            "coverage": (payload.get("summary") or {}).get("coverage"),
            "coverage_requirements": replay_coverage_requirements(app_id=app_id),
        })
        path = replay_case_set_path_for(app_id, case_set_id)
        write_json_file(path, payload)
        payload["stored_at"] = str(path)
        payload["artifact"] = artifact_ref(path)
        ledger_append_payload("replay_case_set_created", app_id, f"replay case set {case_set_id}", {
            "case_set_id": case_set_id,
            "case_count": len(selected),
            "stored_at": str(path),
            "coverage": payload.get("coverage"),
        })
    return payload


def replay_run_candidate(row):
    row = row + [""] * (16 - len(row))
    node_types = sorted({item for item in row[14].split(",") if item})
    node_path = [item for item in row[13].split(">") if item]
    return {
        "run_id": row[0],
        "workflow_id": row[1],
        "status": row[2],
        "error": row[3],
        "elapsed_time": float(row[4] or 0),
        "total_tokens": int(float(row[5] or 0)),
        "total_steps": int(float(row[6] or 0)),
        "created_at": row[7],
        "finished_at": row[8],
        "inputs_summary": {"chars": int(row[9] or 0)},
        "outputs_summary": {"chars": int(row[10] or 0)},
        "node_count": int(row[11] or 0),
        "failed_node_count": int(row[12] or 0),
        "node_path": node_path,
        "node_path_hash": stable_hash(node_path),
        "node_types": node_types,
        "uses_endpoint": "http-request" in node_types,
        "uses_retrieval": bool({"knowledge-retrieval", "retrieval"} & set(node_types)),
        "max_node_elapsed_time": float(row[15] or 0),
        "why_selected": [],
        "selection_score": 0,
    }


def annotate_replay_candidates(runs):
    elapsed_values = sorted(run.get("elapsed_time", 0) for run in runs)
    token_values = sorted(run.get("total_tokens", 0) for run in runs)
    slow_threshold = percentile_value(elapsed_values, 0.9)
    token_threshold = percentile_value(token_values, 0.9)
    latest_success_seen = False
    latest_failed_seen = False
    path_seen = set()
    for run in sorted(runs, key=lambda item: item.get("created_at") or "", reverse=True):
        reasons = []
        status = run.get("status")
        if status in ("succeeded", "success") and not latest_success_seen:
            reasons.append("latest_success")
            latest_success_seen = True
        if status == "failed" and not latest_failed_seen:
            reasons.append("latest_failure")
            latest_failed_seen = True
        if status == "failed":
            reasons.append("historical_failure")
        if run.get("elapsed_time", 0) >= slow_threshold and slow_threshold > 0:
            reasons.append("high_latency")
        if run.get("total_tokens", 0) >= token_threshold and token_threshold > 0:
            reasons.append("high_token")
        if run.get("uses_endpoint"):
            reasons.append("endpoint_coverage")
        if run.get("uses_retrieval"):
            reasons.append("retrieval_coverage")
        path_hash = run.get("node_path_hash")
        if path_hash and path_hash not in path_seen:
            reasons.append("path_diversity")
            path_seen.add(path_hash)
        run["why_selected"] = sorted(set(reasons))
        run["selection_score"] = replay_selection_score(run)


def percentile_value(values, fraction):
    if not values:
        return 0
    index = min(len(values) - 1, max(0, int(round((len(values) - 1) * fraction))))
    return values[index]


def replay_selection_score(run):
    weights = {
        "latest_success": 30,
        "latest_failure": 35,
        "historical_failure": 20,
        "high_latency": 12,
        "high_token": 10,
        "endpoint_coverage": 8,
        "retrieval_coverage": 8,
        "path_diversity": 14,
    }
    return sum(weights.get(reason, 0) for reason in run.get("why_selected", []))


def select_replay_cases(runs, limit):
    selected = []
    selected_ids = set()
    reason_order = [
        "latest_failure",
        "latest_success",
        "historical_failure",
        "endpoint_coverage",
        "retrieval_coverage",
        "high_latency",
        "high_token",
        "path_diversity",
    ]
    sorted_runs = sorted(runs, key=lambda item: (item.get("selection_score", 0), item.get("created_at") or ""), reverse=True)
    for reason in reason_order:
        for run in sorted_runs:
            if len(selected) >= limit:
                break
            if run.get("run_id") in selected_ids or reason not in run.get("why_selected", []):
                continue
            selected.append(replay_case_shape(run))
            selected_ids.add(run.get("run_id"))
            break
    for run in sorted_runs:
        if len(selected) >= limit:
            break
        if run.get("run_id") in selected_ids or not run.get("why_selected"):
            continue
        selected.append(replay_case_shape(run))
        selected_ids.add(run.get("run_id"))
    return selected


def replay_case_shape(run):
    keys = [
        "run_id", "workflow_id", "status", "error", "elapsed_time", "total_tokens", "total_steps",
        "created_at", "finished_at", "inputs_summary", "outputs_summary", "node_count",
        "failed_node_count", "node_path", "node_path_hash", "node_types", "uses_endpoint",
        "uses_retrieval", "max_node_elapsed_time", "why_selected", "selection_score",
    ]
    return {key: run.get(key) for key in keys}


def enrich_replay_case_set_cases(cases):
    enriched = []
    for case in cases:
        shaped = dict(case)
        smoke = smoke_case_payload(case.get("run_id"))
        query = smoke.get("query") if not smoke.get("error") else None
        inputs = smoke.get("inputs") if isinstance(smoke.get("inputs"), dict) else {}
        shaped["selection_reason"] = list(shaped.get("why_selected") or [])
        shaped["source"] = {
            "run_id": shaped.get("run_id"),
            "workflow_id": shaped.get("workflow_id"),
            "status": shaped.get("status"),
            "created_at": shaped.get("created_at"),
        }
        shaped["query_summary"] = {
            "chars": len(query or ""),
            "hash": stable_hash(query or "") if query is not None else None,
            "available": query is not None,
        }
        shaped["input_summary"] = {
            "keys": sorted(inputs.keys()),
            "key_count": len(inputs),
        }
        enriched.append(shaped)
    return enriched


def replay_case_summary(runs, selected):
    reason_counts = {}
    for case in selected:
        for reason in case.get("why_selected", []):
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
    status_counts = {}
    for run in runs:
        status_counts[run.get("status", "unknown")] = status_counts.get(run.get("status", "unknown"), 0) + 1
    selected_status_counts = {}
    for case in selected:
        selected_status_counts[case.get("status", "unknown")] = selected_status_counts.get(case.get("status", "unknown"), 0) + 1
    return {
        "candidate_count": len(runs),
        "selected_count": len(selected),
        "status_counts": status_counts,
        "selected_status_counts": selected_status_counts,
        "coverage": {
            "endpoint_cases": sum(1 for case in selected if case.get("uses_endpoint")),
            "retrieval_cases": sum(1 for case in selected if case.get("uses_retrieval")),
            "failed_cases": sum(1 for case in selected if case.get("status") == "failed"),
            "successful_cases": sum(1 for case in selected if case.get("status") in ("succeeded", "success")),
            "distinct_paths": len({case.get("node_path_hash") for case in selected if case.get("node_path_hash")}),
        },
        "reason_counts": reason_counts,
    }


def load_replay_case_set(case_set_file):
    case_set, path = load_json_artifact(case_set_file)
    if not case_set:
        return None, path, {"error": "case set artifact unreadable", "case_set": str(path) if path else None}
    if case_set.get("kind") != "dify-replay-cases":
        return None, path, {"error": "artifact is not a replay case set", "kind": case_set.get("kind"), "case_set": str(path)}
    return case_set, path, None


def candidate_artifact_summary(candidate_file):
    if not candidate_file:
        return None
    candidate, path = load_json_artifact(candidate_file)
    if not candidate:
        return {"path": str(path) if path else candidate_file, "error": "candidate artifact unreadable"}
    plan = candidate.get("promote_plan") or {}
    hashes = plan.get("state_hashes") or {}
    diff = candidate.get("diff") or {}
    paths = candidate.get("paths") or {}
    return {
        "candidate_id": candidate.get("candidate_id"),
        "path": str(path),
        "artifact_hash": stable_hash(candidate),
        "target": plan.get("target"),
        "baseline_graph_hash": hashes.get("before_graph_hash") or ((candidate.get("base_workflow") or {}).get("graph_hash")),
        "candidate_graph_hash": hashes.get("candidate_graph_hash"),
        "semantic_diff_hash": stable_hash(diff),
        "semantic_diff_summary": {
            "change_count": diff.get("change_count"),
            "risk": diff.get("risk"),
            "changes": summarize_payload(diff.get("changes") or []),
        },
        "io_summary": candidate.get("io_contract"),
        "artifact_refs": {
            "semantic_diff": artifact_ref(paths.get("semantic_diff")) if paths.get("semantic_diff") else candidate.get("semantic_diff_artifact"),
            "io_contract": artifact_ref(paths.get("io_contract")) if paths.get("io_contract") else ((candidate.get("io_contract") or {}).get("artifact")),
            "candidate_graph": artifact_ref(paths.get("candidate_graph")) if paths.get("candidate_graph") else None,
            "base_graph": artifact_ref(paths.get("base_graph")) if paths.get("base_graph") else None,
        },
    }


def workflow_model_requirements(graph):
    requirements = []
    seen = set()
    for node in graph.get("nodes") or []:
        data = node.get("data") or {}
        model = data.get("model") if isinstance(data.get("model"), dict) else {}
        provider = (model.get("provider") or "").strip()
        model_name = (model.get("name") or model.get("model") or "").strip()
        model_type = (model.get("mode") or model.get("model_type") or "").strip()
        if not provider:
            continue
        key = (provider, model_name, model_type, node.get("id"))
        if key in seen:
            continue
        seen.add(key)
        requirements.append({
            "provider": provider,
            "model": model_name,
            "model_type": model_type,
            "node_id": node.get("id"),
            "title": data.get("title") or node.get("id"),
        })
    return requirements


def app_model_requirements(app):
    ctx = publish_context(app)
    if ctx.get("error"):
        return [], ctx
    workflow = ctx.get("draft") or ctx.get("live")
    graph = parse_json_text((workflow or {}).get("graph"), {"nodes": [], "edges": []})
    return workflow_model_requirements(graph), ctx


def workflow_http_endpoint_summary(app_id):
    workflows = fetch_workflows(app_id)
    urls = []
    raw_url_rows = 0
    bridge_url_rows = 0
    legacy_url_rows = 0
    http_node_count = 0
    for workflow in workflows:
        graph_text = workflow.get("graph") or ""
        if SAFE_BRIDGE_ORIGINAL_URL in graph_text:
            raw_url_rows += 1
        if SAFE_BRIDGE_URL in graph_text:
            bridge_url_rows += 1
        if LEGACY_CONTEXT_HOST in graph_text or f":{LEGACY_CONTEXT_PORT}" in graph_text:
            legacy_url_rows += 1
        graph = parse_json_text(graph_text, {"nodes": [], "edges": []})
        for node in graph.get("nodes") or []:
            data = node.get("data") or {}
            url = str(data.get("url") or "").strip()
            if data.get("type") == "http-request" or url:
                http_node_count += 1
            if url:
                urls.append({
                    "workflow_id": workflow.get("id"),
                    "workflow_version": workflow.get("version"),
                    "node_id": node.get("id"),
                    "title": data.get("title") or node.get("id"),
                    "url": url,
                    "is_safe_bridge_url": url == SAFE_BRIDGE_URL,
                    "is_raw_private_context_url": url == SAFE_BRIDGE_ORIGINAL_URL,
                    "uses_legacy_context_port": LEGACY_CONTEXT_HOST in url or f":{LEGACY_CONTEXT_PORT}" in url,
                })
    return {
        "workflow_count": len(workflows),
        "http_node_count": http_node_count,
        "urls": urls,
        "raw_url_rows": raw_url_rows,
        "bridge_url_rows": bridge_url_rows,
        "legacy_url_rows": legacy_url_rows,
        "legacy_urls": [item for item in urls if item.get("uses_legacy_context_port")],
        "requires_safe_bridge": raw_url_rows > 0 or bridge_url_rows > 0 or legacy_url_rows > 0,
        "original_url": SAFE_BRIDGE_ORIGINAL_URL,
        "bridge_url": SAFE_BRIDGE_URL,
        "required_context_port": REQUIRED_CONTEXT_PORT,
    }


def port_guard_payload(app=None, text=None, scan_active=True, include_workflow=True):
    checks = []

    def add_check(name, status, reason, evidence=None):
        checks.append({"name": name, "status": status, "reason": reason, "evidence": evidence or {}})

    active_scan = active_port_guard_scan() if scan_active else {"scanned_files": 0, "findings": [], "unreadable": []}
    active_findings = active_scan.get("findings") or []
    add_check(
        "active_code_docs_config",
        "block" if active_findings else "pass",
        "active files reference the legacy context port" if active_findings else "active files do not reference the legacy context port",
        active_scan,
    )

    text_findings = legacy_port_findings_in_text(text or "", "inline_text") if text else []
    if text is not None:
        add_check(
            "inline_text",
            "block" if text_findings else "pass",
            "inline text references the legacy context port" if text_findings else "inline text does not reference the legacy context port",
            {"findings": text_findings},
        )

    app_obj = None
    workflow_summary = None
    if app and include_workflow:
        app_obj, out = fetch_app(app)
        if not app_obj:
            add_check("workflow_urls", "block", "app not found for workflow URL guard", {"query": app, "db_error": out.get("stderr", "")})
        else:
            workflow_summary = workflow_http_endpoint_summary(app_obj.get("id"))
            legacy_rows = int(workflow_summary.get("legacy_url_rows") or 0)
            add_check(
                "workflow_urls",
                "block" if legacy_rows else "pass",
                "workflow contains endpoint URLs on the legacy context port" if legacy_rows else "workflow endpoint URLs stay on the 10086-safe-bridge path",
                workflow_summary,
            )

    statuses = [item.get("status") for item in checks]
    status = "block" if "block" in statuses else "review" if "review" in statuses else "pass"
    return {
        "generated_at": now(),
        "kind": "dify-port-guard-10086-only",
        "status": status,
        "decision": {
            "status": status,
            "reason": next((f"{item['name']}={item['status']}: {item['reason']}" for item in checks if item.get("status") in ("block", "review")), "10086-only guard passed"),
            "can_use_agent_operation_layer": status == "pass",
        },
        "required_context_port": REQUIRED_CONTEXT_PORT,
        "forbidden_endpoint_patterns": [LEGACY_CONTEXT_HOST, f":{LEGACY_CONTEXT_PORT}"],
        "app": app_obj,
        "workflow_summary": workflow_summary,
        "checks": checks,
    }


def latest_safe_bridge_report_path():
    candidates = sorted(SAFE_BRIDGE_DIR.glob("*/safe-bridge-report.json"), key=lambda path: path.stat().st_mtime if path.exists() else 0, reverse=True)
    return candidates[0] if candidates else None


def safe_bridge_report_artifact(path=None):
    report_path = Path(path).expanduser() if path else latest_safe_bridge_report_path()
    payload = read_json_file(report_path) if report_path else None
    age = file_age_seconds(report_path) if report_path else None
    return payload, report_path, age


def container_python(container, script, timeout=30):
    return run(["sudo", "docker", "exec", container, "python3", "-c", script], timeout=timeout)


def safe_bridge_proxy_test(url, method="GET", payload=None, timeout=20):
    data_line = ""
    request_args = "urllib.request.Request(u, method=m)"
    if payload is not None:
        data_line = f"payload=json.dumps({json.dumps(payload, ensure_ascii=False)}).encode('utf-8')\n"
        request_args = "urllib.request.Request(u, data=payload, method=m, headers={'Content-Type':'application/json'})"
    script = (
        "import json, urllib.error, urllib.request\n"
        f"u={json.dumps(url)}\n"
        f"m={json.dumps(method)}\n"
        f"{data_line}"
        f"opener=urllib.request.build_opener(urllib.request.ProxyHandler({{'http':{json.dumps(SAFE_BRIDGE_SSRF_PROXY)}}}))\n"
        "try:\n"
        f"    with opener.open({request_args}, timeout={int(timeout)}) as r:\n"
        "        body=r.read(500).decode('utf-8','replace')\n"
        "        print(json.dumps({'ok': True, 'status': r.status, 'body': body[:500]}))\n"
        "except urllib.error.HTTPError as e:\n"
        "    body=e.read(500).decode('utf-8','replace')\n"
        "    print(json.dumps({'ok': False, 'status': e.code, 'error': body[:500]}))\n"
        "except Exception as e:\n"
        "    print(json.dumps({'ok': False, 'status': None, 'error': type(e).__name__ + ': ' + str(e)[:300]}))\n"
    )
    out = container_python(SAFE_BRIDGE_API_CONTAINER, script, timeout=timeout + 10)
    parsed = {}
    if out.get("stdout"):
        try:
            parsed = json.loads(out.get("stdout"))
        except json.JSONDecodeError:
            parsed = {"parse_error": out.get("stdout")[:500]}
    return {
        "command": {
            "ok": out.get("ok"),
            "returncode": out.get("returncode"),
            "elapsed_ms": out.get("elapsed_ms"),
            "stderr": (out.get("stderr") or "")[-500:],
        },
        "result": parsed,
    }


def safe_bridge_check_payload(app=None, bridge_report=None, run_live_checks=True, required=True):
    if not app:
        return {"generated_at": now(), "kind": "dify-safe-bridge-check", "status": "block", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-safe-bridge-check", "status": "block", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    checks = []

    def add_check(name, status, reason, evidence=None):
        checks.append({"name": name, "status": status, "reason": reason, "evidence": evidence or {}})

    port_guard = port_guard_payload(app_obj.get("id"), scan_active=True, include_workflow=True)
    add_check(
        "port_guard_10086_only",
        "pass" if port_guard.get("status") == "pass" else "block",
        "active operation-layer paths are constrained to 10086" if port_guard.get("status") == "pass" else "10086-only guard found a forbidden legacy port reference",
        port_guard,
    )

    endpoint_summary = port_guard.get("workflow_summary") or workflow_http_endpoint_summary(app_obj.get("id"))
    if endpoint_summary.get("legacy_url_rows"):
        add_check("workflow_url_policy", "block", "workflow still contains a legacy context-port URL", endpoint_summary)
    elif endpoint_summary.get("raw_url_rows"):
        add_check("workflow_url_policy", "block", "workflow still contains raw private context URL", endpoint_summary)
    elif endpoint_summary.get("requires_safe_bridge") and endpoint_summary.get("bridge_url_rows"):
        add_check("workflow_url_policy", "pass", "workflow uses safe bridge URL instead of raw private context URL", endpoint_summary)
    elif endpoint_summary.get("requires_safe_bridge"):
        add_check("workflow_url_policy", "block" if required else "review", "workflow endpoint dependency does not use the expected safe bridge URL", endpoint_summary)
    else:
        add_check("workflow_url_policy", "pass", "workflow does not require the agent context safe bridge", endpoint_summary)

    report, report_path, report_age = safe_bridge_report_artifact(bridge_report)
    report_exists = bool(report_path and report_path.exists() and report)
    report_evidence = {"path": str(report_path) if report_path else None, "age_seconds": report_age, "ttl_seconds": SAFE_BRIDGE_REPORT_TTL_SECONDS}
    if not endpoint_summary.get("requires_safe_bridge") and not required:
        add_check("bridge_report", "pass", "safe bridge report is not required for this workflow", report_evidence)
    elif not report_exists:
        add_check("bridge_report", "block", "safe bridge report is missing or unreadable", report_evidence)
    elif report.get("app_id") != app_obj.get("id"):
        # bridge is shared env-b infrastructure; app_id just records which app was active at setup time
        add_check("bridge_report", "warn", "safe bridge report was created during setup for a different app — bridge is shared infrastructure, this is expected", {**report_evidence, "report_app_id": report.get("app_id"), "app_id": app_obj.get("id")})
    elif report_age is not None and report_age > SAFE_BRIDGE_REPORT_TTL_SECONDS:
        add_check("bridge_report", "block", "safe bridge report is stale; rerun setup_env_b_agent_context_bridge.py --execute", report_evidence)
    elif report.get("status") != "pass":
        add_check("bridge_report", "block", "safe bridge report did not pass", {**report_evidence, "report_status": report.get("status")})
    else:
        add_check("bridge_report", "pass", "safe bridge report is present and fresh", {**report_evidence, "report_status": report.get("status")})

    report_tests = (report or {}).get("bridge_tests") or {}
    report_standard_errors = []
    if report:
        if report.get("original_url") != SAFE_BRIDGE_ORIGINAL_URL:
            report_standard_errors.append("original_url_mismatch")
        if report.get("bridge_url") != SAFE_BRIDGE_URL:
            report_standard_errors.append("bridge_url_mismatch")
        if "port_guard" not in report:
            report_standard_errors.append("port_guard_missing")
        elif ((report.get("port_guard") or {}).get("status")) != "pass":
            report_standard_errors.append("port_guard_not_pass")
        private_stdout = (report_tests.get("ssrf_proxy_private_ip_still_blocked") or {}).get("stdout") or ""
        bridge_get_stdout = (report_tests.get("ssrf_proxy_allowed_bridge") or {}).get("stdout") or ""
        bridge_post_stdout = (report_tests.get("ssrf_proxy_allowed_bridge_post") or {}).get("stdout") or ""
        denied_stdout = (report_tests.get("direct_blocked_path") or {}).get("stdout") or ""
        if "403" not in private_stdout:
            report_standard_errors.append("raw_10086_proxy_not_403")
        if "200" not in bridge_get_stdout:
            report_standard_errors.append("bridge_get_not_200")
        if "200" not in bridge_post_stdout:
            report_standard_errors.append("bridge_post_not_200")
        if "403" not in denied_stdout:
            report_standard_errors.append("denied_path_not_403")
    add_check(
        "bridge_report_standard",
        "block" if report_standard_errors else "pass",
        "safe bridge report does not match the 10086-only evidence standard" if report_standard_errors else "safe bridge report matches the 10086-only evidence standard",
        {
            "errors": report_standard_errors,
            "expected_original_url": SAFE_BRIDGE_ORIGINAL_URL,
            "expected_bridge_url": SAFE_BRIDGE_URL,
            "report_original_url": (report or {}).get("original_url"),
            "report_bridge_url": (report or {}).get("bridge_url"),
            "report_port_guard": (report or {}).get("port_guard"),
        },
    )

    work_dir = Path((report or {}).get("work_dir") or report_path.parent if report_path else SAFE_BRIDGE_DIR)
    rollback_path = (((report or {}).get("workflow_patch") or {}).get("rollback"))
    artifacts = {
        "rollback_workflow_url": rollback_path,
        "squid_backup": str(work_dir / "squid.conf.before") if work_dir else None,
        "debian_conf_backup": str(work_dir / "debian.conf.before") if work_dir else None,
        "nginx_conf": str(work_dir / "nginx.conf") if work_dir else None,
    }
    missing_artifacts = [name for name, path in artifacts.items() if path and not Path(path).exists()]
    nginx_mode_ok = False
    nginx_path = Path(artifacts["nginx_conf"]) if artifacts.get("nginx_conf") else None
    if nginx_path and nginx_path.exists():
        nginx_mode_ok = (nginx_path.stat().st_mode & 0o077) == 0
    if missing_artifacts:
        add_check("bridge_artifacts", "block", "safe bridge rollback or backup artifacts are missing", {"artifacts": artifacts, "missing": missing_artifacts})
    elif not nginx_mode_ok:
        add_check("bridge_artifacts", "block", "bridge nginx config permissions are too broad", {"artifacts": artifacts, "mode": oct(nginx_path.stat().st_mode & 0o777) if nginx_path and nginx_path.exists() else None})
    else:
        add_check("bridge_artifacts", "pass", "safe bridge rollback, backups, and protected config exist", {"artifacts": artifacts, "nginx_mode": oct(nginx_path.stat().st_mode & 0o777) if nginx_path else None})

    localnet = run(["sudo", "docker", "exec", SAFE_BRIDGE_SSRF_CONTAINER, "sh", "-lc", "grep -E '^http_access allow localnet' /etc/squid/conf.d/debian.conf || true"], timeout=8)
    add_check(
        "squid_localnet_policy",
        "block" if localnet.get("stdout") else "pass",
        "Squid still globally allows localnet" if localnet.get("stdout") else "Squid localnet allow is disabled",
        {"stdout": localnet.get("stdout"), "container": SAFE_BRIDGE_SSRF_CONTAINER},
    )

    if run_live_checks and (endpoint_summary.get("requires_safe_bridge") or required):
        private = safe_bridge_proxy_test(SAFE_BRIDGE_ORIGINAL_URL, "GET", timeout=8)
        bridge_get = safe_bridge_proxy_test(SAFE_BRIDGE_URL, "GET", timeout=8)
        bridge_post = safe_bridge_proxy_test(
            SAFE_BRIDGE_URL,
            "POST",
            payload={"question": "safe bridge readiness check", "history_context": "", "top_k": 2},
            timeout=70,
        )
        denied = safe_bridge_proxy_test(f"http://{SAFE_BRIDGE_ALIAS}/api/not-allowed", "GET", timeout=8)
        add_check("ssrf_private_ip_block", "pass" if ((private.get("result") or {}).get("status") == 403) else "block", "raw private IP remains blocked by SSRF proxy", private)
        add_check("bridge_get", "pass" if ((bridge_get.get("result") or {}).get("status") == 200) else "block", "safe bridge GET succeeds through SSRF proxy", bridge_get)
        post_status = "pass" if ((bridge_post.get("result") or {}).get("status") == 200) else "block"
        if post_status == "pass" and (bridge_post.get("command") or {}).get("elapsed_ms", 0) > SAFE_BRIDGE_POST_REVIEW_MS:
            post_status = "review"
        add_check("bridge_post", post_status, "safe bridge POST succeeds through SSRF proxy", bridge_post)
        add_check("bridge_path_denied", "pass" if ((denied.get("result") or {}).get("status") == 403) else "block", "disallowed bridge path is denied", denied)
    else:
        add_check("live_bridge_probe", "review" if required else "pass", "live bridge probe skipped", {"run_live_checks": run_live_checks})

    statuses = [item.get("status") for item in checks]
    status = "block" if "block" in statuses else "review" if "review" in statuses else "pass"
    return {
        "generated_at": now(),
        "kind": "dify-safe-bridge-check",
        "status": status,
        "decision": {
            "status": status,
            "reason": next((f"{item['name']}={item['status']}: {item['reason']}" for item in checks if item.get("status") in ("block", "review")), "safe bridge is ready"),
            "can_use_for_authoritative_replay": status == "pass",
        },
        "app": app_obj,
        "runtime": {"db_container": DB_CONTAINER, "api_base": DIFY_API_BASE, "api_host": DIFY_API_HOST},
        "endpoint_summary": endpoint_summary,
        "port_guard": port_guard,
        "bridge_report": artifact_ref(report_path, report) if report_path and report else {"path": str(report_path) if report_path else None, "exists": False},
        "checks": checks,
    }


def replay_evidence_context_payload(app_id, api_base=None, port_guard=None, safe_bridge=None, runtime_inventory=None):
    api_base = (api_base or DIFY_API_BASE).rstrip("/")
    app_obj, _ = fetch_app(app_id)
    runtime_inventory = runtime_inventory or plugin_daemon_runtime_inventory((app_obj or {}).get("tenant_id"))
    port_guard = port_guard or port_guard_payload(app_id, scan_active=True, include_workflow=True)
    endpoint_summary = workflow_http_endpoint_summary(app_id)
    safe_bridge_required = bool(endpoint_summary.get("requires_safe_bridge"))
    safe_bridge = safe_bridge or (
        safe_bridge_check_payload(app_id, run_live_checks=True, required=True)
        if safe_bridge_required else {"status": "pass", "endpoint_summary": endpoint_summary, "required": False}
    )
    bridge_report_ref = (safe_bridge or {}).get("bridge_report") or {}
    material = {
        "app_id": app_id,
        "db_container": DB_CONTAINER,
        "api_base": api_base,
        "api_host": DIFY_API_HOST,
        "runtime_fingerprint": runtime_inventory.get("runtime_fingerprint"),
        "plugin_model_inventory_hash": runtime_inventory.get("plugin_model_inventory_hash"),
        "port_guard_status": port_guard.get("status"),
        "safe_bridge_status": safe_bridge.get("status"),
        "safe_bridge_report_hash": bridge_report_ref.get("hash"),
        "required_context_port": REQUIRED_CONTEXT_PORT,
    }
    return {
        "generated_at": now(),
        "kind": "dify-replay-evidence-context",
        "status": "pass" if port_guard.get("status") == "pass" and safe_bridge.get("status") == "pass" else "block",
        "fingerprint": stable_hash(material),
        "material": material,
        "port_guard": port_guard,
        "safe_bridge": safe_bridge,
    }


def replay_report_match_diagnostics(app_id, api_base=None, runtime_inventory=None, port_guard=None, safe_bridge=None):
    api_base = (api_base or DIFY_API_BASE).rstrip("/")
    root = REPLAY_RUN_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id or "global")
    evidence_context = replay_evidence_context_payload(app_id, api_base, port_guard, safe_bridge, runtime_inventory)
    expected = evidence_context.get("material") or {}
    diagnostics = {
        "expected": expected,
        "evidence_fingerprint": evidence_context.get("fingerprint"),
        "checked_reports": 0,
        "mismatches": [],
        "recommended_command": (
            f"dify-brain proof-refresh --app {app_id} --case-limit 5 --parallel 2 "
            f"--api-base {api_base}"
        ),
    }
    if not root.exists():
        diagnostics["reason"] = "no replay report directory for app"
        return None, diagnostics
    files = sorted(root.glob("*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    for path in files:
        payload = read_json_file(path) or {}
        diagnostics["checked_reports"] += 1
        runtime = payload.get("runtime") or {}
        evidence = payload.get("evidence_context") or {}
        material = evidence.get("material") or {}
        reasons = []
        if (runtime.get("db_container") or "") != DB_CONTAINER:
            reasons.append("db_container_mismatch")
        if (runtime.get("api_base") or "").rstrip("/") != api_base:
            reasons.append("api_base_mismatch")
        if runtime.get("runtime_fingerprint") != expected.get("runtime_fingerprint"):
            reasons.append("runtime_fingerprint_mismatch")
        if material.get("safe_bridge_report_hash") != expected.get("safe_bridge_report_hash"):
            reasons.append("safe_bridge_report_hash_mismatch")
        if material.get("port_guard_status") != "pass" or evidence.get("port_guard", {}).get("status") != "pass":
            reasons.append("port_guard_not_pass_or_missing")
        if material.get("safe_bridge_status") != "pass" or evidence.get("safe_bridge", {}).get("status") != "pass":
            reasons.append("safe_bridge_not_pass_or_missing")
        if not evidence:
            reasons.append("evidence_context_missing")
        if reasons:
            diagnostics["mismatches"].append({
                "path": str(path),
                "replay_id": payload.get("replay_id"),
                "reasons": reasons[:8],
            })
            continue
        report = replay_report_from_file(str(path))
        diagnostics["matched"] = {"path": str(path), "replay_id": payload.get("replay_id")}
        return report, diagnostics
    diagnostics["reason"] = "no replay report matched current runtime, safe bridge, and 10086 port guard"
    diagnostics["mismatches"] = diagnostics["mismatches"][:8]
    return None, diagnostics


def provider_rows_for_requirements(requirements, tenant_id):
    providers = sorted({item.get("provider") for item in requirements if item.get("provider")})
    if not providers:
        return {}
    provider_sql = ",".join(sql_quote(item) for item in providers)
    tenant_filter = f" and tenant_id={sql_quote(tenant_id)}" if tenant_id else ""
    rows, _ = psql_rows(f"""
        select provider_name, is_valid::text, coalesce(credential_id::text, '')
        from providers
        where provider_name in ({provider_sql}) {tenant_filter};
    """)
    credentials, _ = psql_rows(f"""
        select provider_name, count(*)::text
        from provider_credentials
        where provider_name in ({provider_sql}) {tenant_filter}
        group by provider_name;
    """)
    credential_counts = {row[0]: int(row[1] or 0) for row in credentials}
    out = {}
    for row in rows:
        out[row[0]] = {
            "provider_name": row[0],
            "is_valid": row[1] == "true",
            "credential_id": row[2] or None,
            "credential_count": credential_counts.get(row[0], 0),
        }
    for provider in providers:
        out.setdefault(provider, {
            "provider_name": provider,
            "is_valid": False,
            "credential_id": None,
            "credential_count": credential_counts.get(provider, 0),
            "missing": True,
        })
    return out


def plugin_daemon_container_name():
    explicit = os.environ.get("DIFY_DOCTOR_PLUGIN_DAEMON_CONTAINER")
    if explicit:
        return explicit
    if DB_CONTAINER.endswith("-db_postgres-1"):
        return DB_CONTAINER.replace("-db_postgres-1", "-plugin_daemon-1")
    if DB_CONTAINER == "docker-db_postgres-1":
        return "docker-plugin_daemon-1"
    return "docker-plugin_daemon-1"


def plugin_daemon_request(tenant_id, path, timeout=12):
    container = plugin_daemon_container_name()
    path = path.lstrip("/")
    script = (
        "import json, os, urllib.request, urllib.error\n"
        f"url = 'http://localhost:5002/' + {path!r}\n"
        "req = urllib.request.Request(url, method='GET')\n"
        "req.add_header('X-Api-Key', os.environ.get('SERVER_KEY') or os.environ.get('PLUGIN_DAEMON_KEY') or '')\n"
        "try:\n"
        "    with urllib.request.urlopen(req, timeout=10) as response:\n"
        "        body = response.read().decode('utf-8', errors='replace')\n"
        "        payload = json.loads(body) if body else {}\n"
        "        payload['_http_status'] = response.status\n"
        "        print(json.dumps(payload))\n"
        "except urllib.error.HTTPError as exc:\n"
        "    body = exc.read().decode('utf-8', errors='replace')\n"
        "    print(json.dumps({'_http_status': exc.code, 'error': body[:2000]}))\n"
        "except Exception as exc:\n"
        "    print(json.dumps({'_http_status': None, 'error': str(exc)}))\n"
    )
    out = run(["sudo", "docker", "exec", container, "python3", "-c", script], timeout=timeout)
    payload = {}
    if out["stdout"]:
        try:
            payload = json.loads(out["stdout"])
        except json.JSONDecodeError:
            payload = {"error": "plugin daemon response was not JSON", "stdout": out["stdout"][:1000]}
    if not out["ok"] and not payload:
        payload = {"error": out.get("stderr") or out.get("stdout") or "plugin daemon request failed"}
    return {
        "ok": out["ok"] and not payload.get("error") and payload.get("_http_status") in (200, None),
        "container": container,
        "tenant_id": tenant_id,
        "path": path,
        "payload": payload,
        "error": payload.get("error"),
        "http_status": payload.get("_http_status"),
        "elapsed_ms": out.get("elapsed_ms"),
    }


def plugin_daemon_data_list(payload):
    data = (payload or {}).get("data")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("list", "items", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def plugin_daemon_runtime_inventory(tenant_id):
    if not tenant_id:
        return {"ok": False, "error": "tenant_id missing", "runtime_fingerprint": None}
    list_call = plugin_daemon_request(
        tenant_id,
        f"plugin/{tenant_id}/management/list?page=1&page_size=256&response_type=paged",
    )
    models_call = plugin_daemon_request(
        tenant_id,
        f"plugin/{tenant_id}/management/models?page=1&page_size=256",
    )
    installed = plugin_daemon_data_list(list_call.get("payload"))
    models = plugin_daemon_data_list(models_call.get("payload"))
    installed_plugins = []
    for item in installed:
        if not isinstance(item, dict):
            continue
        installed_plugins.append({
            "plugin_id": item.get("plugin_id") or item.get("id"),
            "plugin_unique_identifier": item.get("plugin_unique_identifier"),
            "name": item.get("name"),
            "version": item.get("version"),
        })
    model_providers = []
    model_provider_items = []
    for item in models:
        if not isinstance(item, dict):
            continue
        provider = item.get("provider") or item.get("provider_name") or ((item.get("declaration") or {}).get("provider") if isinstance(item.get("declaration"), dict) else None)
        plugin_identifier = item.get("plugin_unique_identifier")
        plugin_id = item.get("plugin_id")
        normalized_provider = f"{plugin_id}/{provider}" if plugin_id and provider and "/" in plugin_id and not str(provider).startswith(f"{plugin_id}/") else provider
        if provider:
            model_providers.append(provider)
        if normalized_provider:
            model_providers.append(normalized_provider)
        model_provider_items.append({
            "provider": provider,
            "normalized_provider": normalized_provider,
            "plugin_id": plugin_id,
            "plugin_unique_identifier": plugin_identifier,
        })
    installed_identifiers = sorted(filter(None, {item.get("plugin_unique_identifier") for item in installed_plugins}))
    model_providers = sorted(filter(None, set(model_providers)))
    inventory_core = {
        "db_container": DB_CONTAINER,
        "api_base": DIFY_API_BASE,
        "plugin_daemon_container": plugin_daemon_container_name(),
        "tenant_id": tenant_id,
        "installed_plugin_identifiers": installed_identifiers,
        "model_providers": model_providers,
    }
    ok = bool(list_call.get("ok") and models_call.get("ok"))
    return {
        "ok": ok,
        "container": plugin_daemon_container_name(),
        "tenant_id": tenant_id,
        "installed_plugin_count": len(installed_plugins),
        "model_provider_count": len(model_providers),
        "installed_plugins": installed_plugins,
        "model_providers": model_providers,
        "model_provider_items": model_provider_items,
        "calls": {
            "list": {"ok": list_call.get("ok"), "http_status": list_call.get("http_status"), "error": list_call.get("error"), "elapsed_ms": list_call.get("elapsed_ms")},
            "models": {"ok": models_call.get("ok"), "http_status": models_call.get("http_status"), "error": models_call.get("error"), "elapsed_ms": models_call.get("elapsed_ms")},
        },
        "plugin_model_inventory_hash": stable_hash({"installed_plugin_identifiers": installed_identifiers, "model_providers": model_providers}),
        "runtime_fingerprint": stable_hash(inventory_core),
    }


def default_tenant_id():
    explicit = os.environ.get("DIFY_DOCTOR_TENANT_ID")
    if explicit:
        return explicit
    row, _ = first_row("select tenant_id from apps order by updated_at desc nulls last limit 1;")
    return row[0] if row else None


def replay_env_check_payload(app=None, api_base=None, require_safe_bridge=False, bridge_report=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-replay-env-check", "error": "app is required", "status": "block"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-replay-env-check", "error": "app not found", "query": app, "db_error": out.get("stderr", ""), "status": "block"}
    app_id = app_obj.get("id")
    api_base = (api_base or DIFY_API_BASE).rstrip("/")
    checks = []

    def add_check(name, status, reason, evidence=None):
        checks.append({"name": name, "status": status, "reason": reason, "evidence": evidence or {}})

    port_guard = port_guard_payload(app_id, scan_active=True, include_workflow=True)
    add_check(
        "port_guard_10086_only",
        "pass" if port_guard.get("status") == "pass" else "block",
        "active operation-layer paths are constrained to 10086" if port_guard.get("status") == "pass" else "10086-only guard found a forbidden legacy port reference",
        port_guard,
    )

    token = app_api_token(app_id)
    add_check("api_token", "pass" if token else "block", "app API token exists" if token else "app API token missing", {"app_id": app_id})
    params = call_dify_get_api(api_base, "/v1/parameters", token, timeout=8) if token else {"error": "token missing"}
    add_check(
        "api_base",
        "pass" if params.get("_http_status") == 200 else "block",
        "Dify app API is reachable with this token" if params.get("_http_status") == 200 else "Dify app API is not reachable or token is rejected",
        {"api_base": api_base, "http_status": params.get("_http_status"), "error": params.get("error")},
    )
    requirements, ctx = app_model_requirements(app_id)
    if ctx.get("error"):
        add_check("target_app", "block", "could not inspect app workflow", ctx)
    else:
        add_check("target_app", "pass", "app and workflow resolved", {"workflow_id": app_obj.get("workflow_id"), "draft_id": ((ctx.get("draft") or {}).get("id"))})
    provider_rows = provider_rows_for_requirements(requirements, app_obj.get("tenant_id"))
    missing = []
    invalid = []
    for req in requirements:
        provider = req.get("provider")
        row = provider_rows.get(provider) or {}
        if row.get("missing"):
            missing.append(req)
        elif not row.get("is_valid") or not row.get("credential_count"):
            invalid.append({**req, "provider_state": row})
    db_provider_status = "pass"
    if missing:
        db_provider_status = "block"
        add_check("db_model_provider_config", "block", "workflow references missing DB provider rows", {"missing": missing, "provider_rows": provider_rows})
    elif invalid:
        db_provider_status = "block"
        add_check("db_model_provider_config", "block", "workflow DB model providers are missing valid credentials", {"invalid": invalid, "provider_rows": provider_rows})
    else:
        add_check("db_model_provider_config", "pass", "workflow provider rows and credentials exist in DB", {"requirements": requirements, "provider_rows": provider_rows})

    runtime_inventory = plugin_daemon_runtime_inventory(app_obj.get("tenant_id"))
    add_check(
        "plugin_daemon_inventory",
        "pass" if runtime_inventory.get("ok") else "block",
        "plugin daemon runtime inventory is reachable" if runtime_inventory.get("ok") else "plugin daemon runtime inventory is not reachable",
        runtime_inventory,
    )
    required_providers = sorted({item.get("provider") for item in requirements if item.get("provider")})
    runtime_providers = set(runtime_inventory.get("model_providers") or [])
    missing_runtime = [provider for provider in required_providers if provider not in runtime_providers]
    plugin_models_status = "pass"
    if not runtime_inventory.get("ok"):
        plugin_models_status = "block"
    elif missing_runtime:
        plugin_models_status = "block"
    add_check(
        "plugin_daemon_models",
        plugin_models_status,
        "required workflow model providers are available in plugin daemon runtime" if plugin_models_status == "pass" else "required workflow model providers are missing from plugin daemon runtime",
        {
            "required_providers": required_providers,
            "missing_providers": missing_runtime,
            "runtime_model_providers": runtime_inventory.get("model_providers"),
            "installed_plugin_count": runtime_inventory.get("installed_plugin_count"),
            "runtime_fingerprint": runtime_inventory.get("runtime_fingerprint"),
        },
    )
    add_check(
        "model_providers",
        "pass" if db_provider_status == "pass" and plugin_models_status == "pass" else "block",
        "workflow model providers are configured in DB and available in plugin daemon runtime" if db_provider_status == "pass" and plugin_models_status == "pass" else "workflow model providers are not fully usable at runtime",
        {"db_status": db_provider_status, "plugin_daemon_status": plugin_models_status, "runtime_fingerprint": runtime_inventory.get("runtime_fingerprint")},
    )

    endpoint_summary = workflow_http_endpoint_summary(app_id)
    safe_bridge = None
    if require_safe_bridge or endpoint_summary.get("requires_safe_bridge"):
        safe_bridge = safe_bridge_check_payload(app_id, bridge_report=bridge_report, run_live_checks=True, required=True)
        safe_status = safe_bridge.get("status")
        add_check(
            "safe_bridge",
            "pass" if safe_status == "pass" else "block" if safe_status == "block" else "review",
            "safe bridge evidence is valid for endpoint workflow" if safe_status == "pass" else "safe bridge evidence is not ready for authoritative replay",
            {
                "status": safe_status,
                "decision": safe_bridge.get("decision"),
                "endpoint_summary": safe_bridge.get("endpoint_summary"),
                "bridge_report": safe_bridge.get("bridge_report"),
            },
        )
    else:
        add_check("safe_bridge", "pass", "workflow does not require safe bridge evidence", {"endpoint_summary": endpoint_summary})

    replay, replay_match = replay_report_match_diagnostics(app_id, api_base, runtime_inventory, port_guard, safe_bridge)
    if replay:
        add_check("matching_replay_report", "pass", "fresh replay report matches current runtime, safe bridge, and 10086 port guard", replay_match)
    else:
        add_check("matching_replay_report", "review", "no fresh replay report matches current runtime, safe bridge, and 10086 port guard", replay_match)
    replay_payload = read_json_file(Path(replay.get("path"))) if replay and replay.get("path") else None
    provider_errors = replay_provider_errors(replay_payload)
    if provider_errors:
        replay_runtime = (replay_payload or {}).get("runtime") or {}
        replay_fingerprint = replay_runtime.get("runtime_fingerprint")
        current_fingerprint = runtime_inventory.get("runtime_fingerprint")
        if replay_fingerprint and current_fingerprint and replay_fingerprint == current_fingerprint:
            add_check("latest_replay_provider_errors", "block", "latest matching replay shows provider runtime errors for the current runtime fingerprint", {"errors": provider_errors, "replay": {"path": replay.get("path"), "replay_id": replay.get("replay_id")}, "runtime_fingerprint": current_fingerprint})
        else:
            add_check("latest_replay_provider_errors", "review", "latest replay provider errors are historical or lack current runtime fingerprint", {"errors": provider_errors, "replay_runtime_fingerprint": replay_fingerprint, "current_runtime_fingerprint": current_fingerprint, "replay": {"path": replay.get("path"), "replay_id": replay.get("replay_id")}})
    elif replay:
        add_check("latest_replay_provider_errors", "pass" if replay else "review", "no provider errors in latest matching replay" if replay else "no matching replay report yet", {"replay": replay})
    runtime = {
        "db_container": DB_CONTAINER,
        "api_base": api_base,
        "api_host": DIFY_API_HOST,
        "plugin_daemon_container": plugin_daemon_container_name(),
        "plugin_model_inventory_hash": runtime_inventory.get("plugin_model_inventory_hash"),
        "runtime_fingerprint": runtime_inventory.get("runtime_fingerprint"),
    }
    statuses = [item.get("status") for item in checks]
    status = "block" if "block" in statuses else "review" if "review" in statuses else "pass"
    return {
        "generated_at": now(),
        "kind": "dify-replay-env-check",
        "status": status,
        "decision": {
            "status": status,
            "reason": next((f"{item['name']}={item['status']}: {item['reason']}" for item in checks if item.get("status") in ("block", "review")), "replay environment is ready"),
            "can_replay": status == "pass",
        },
        "app": app_obj,
        "runtime": runtime,
        "port_guard": port_guard,
        "safe_bridge": safe_bridge or {"status": "pass", "endpoint_summary": endpoint_summary, "required": bool(require_safe_bridge)},
        "matching_replay_report": replay_match,
        "checks": checks,
    }


def replay_provider_errors(replay_payload):
    errors = []
    if not replay_payload:
        return errors
    for item in replay_payload.get("results") or []:
        response = item.get("response") or {}
        error = response.get("error") or item.get("error") or ""
        if "Provider " in error and " does not exist" in error:
            errors.append({
                "source_run_id": item.get("source_run_id"),
                "candidate_run_id": item.get("candidate_run_id"),
                "error": error[:1000],
            })
    return errors


def call_dify_get_api(api_base, path, token=None, timeout=8):
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}{path}",
        headers={
            "Authorization": f"Bearer {token}" if token else "",
            "Host": DIFY_API_HOST,
            "User-Agent": "dify-doctor-readiness/1.0",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=int(timeout)) as response:
            body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(body) if body else {}
            parsed["_http_status"] = response.status
            return parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"_http_status": exc.code, "error": body[:2000]}
    except Exception as exc:
        return {"_http_status": None, "error": str(exc)}


def replay_regression_list(results):
    regressions = []
    for item in results:
        comparison = item.get("comparison") or {}
        if comparison.get("regression"):
            regressions.append({
                "source_run_id": item.get("source_run_id"),
                "candidate_run_id": item.get("candidate_run_id"),
                "baseline_status": comparison.get("baseline_status"),
                "candidate_status": comparison.get("candidate_status"),
                "candidate_failing_nodes": item.get("candidate_failing_nodes"),
                "why_selected": item.get("why_selected", []),
            })
    return regressions


def replay_trace_integrity(results):
    missing = []
    response_only = []
    provider_errors = []
    http_errors = []
    for item in results or []:
        resolution = item.get("trace_resolution") or {}
        response = item.get("response") or {}
        if not item.get("candidate_run_id") or not resolution.get("candidate_trace_found"):
            missing.append({
                "index": item.get("index"),
                "source_run_id": item.get("source_run_id"),
                "trace_resolution_source": resolution.get("source"),
                "http_status": response.get("http_status"),
                "error": response.get("error"),
            })
        if response.get("http_status") == 200 and not item.get("candidate_run_id"):
            response_only.append({"index": item.get("index"), "source_run_id": item.get("source_run_id"), "message_id": response.get("message_id")})
        error = response.get("error") or ""
        if "Provider " in error and " does not exist" in error:
            provider_errors.append({"index": item.get("index"), "source_run_id": item.get("source_run_id"), "error": error[:1000]})
        status = response.get("http_status")
        if status and int(status) >= 400:
            http_errors.append({"index": item.get("index"), "source_run_id": item.get("source_run_id"), "http_status": status, "error": error[:1000]})
    return {
        "ok": not missing and not provider_errors and not http_errors,
        "candidate_trace_missing_count": len(missing),
        "response_only_count": len(response_only),
        "provider_error_count": len(provider_errors),
        "http_error_count": len(http_errors),
        "missing_candidate_traces": missing[:10],
        "response_only": response_only[:10],
        "provider_errors": provider_errors[:10],
        "http_errors": http_errors[:10],
    }


def replay_run_payload(app=None, limit=5, window="30d", timeout=150, case_ids=None, case_set_file=None, candidate_file=None, mode="real_replay", parallel=1):
    if not app:
        return {"generated_at": now(), "kind": "dify-replay-run", "error": "app is required"}
    if mode != "real_replay":
        return {"generated_at": now(), "kind": "dify-replay-run", "error": "unsupported replay mode", "mode": mode, "supported_modes": ["real_replay"]}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-replay-run", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    token = app_api_token(app_id)
    if not token:
        return {"generated_at": now(), "kind": "dify-replay-run", "app": app_obj, "error": "api token not found"}
    case_set = None
    case_set_path = None
    if case_set_file:
        case_set, case_set_path, err = load_replay_case_set(case_set_file)
        if err:
            return {"generated_at": now(), "kind": "dify-replay-run", "app": app_obj, **err}
        cases = case_set.get("cases") or []
        case_summary = case_set.get("summary") or {}
        case_limit = len(cases)
    elif case_ids:
        cases = [{"run_id": item, "why_selected": ["explicit"]} for item in case_ids]
        case_summary = {"selected_count": len(cases), "mode": "explicit"}
        case_limit = len(cases)
    else:
        mined = replay_cases_payload(app_id, window, int(limit))
        if mined.get("error"):
            return {"generated_at": now(), "kind": "dify-replay-run", "app": app_obj, "error": mined.get("error"), "cases": mined}
        cases = mined.get("cases") or []
        case_summary = mined.get("summary") or {}
        case_limit = int(limit)
    candidate_meta = candidate_artifact_summary(candidate_file)
    runtime_inventory = plugin_daemon_runtime_inventory(app_obj.get("tenant_id"))
    evidence_context = replay_evidence_context_payload(app_id, DIFY_API_BASE, runtime_inventory=runtime_inventory)
    replay_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash([app_id, [case.get("run_id") for case in cases], time.time()])[:8]
    started = time.time()
    selected_cases = cases[:case_limit]
    parallel = max(1, min(int(parallel or 1), len(selected_cases) or 1))
    if parallel == 1:
        results = [
            run_one_replay_case(app_obj, token, case, index, int(timeout))
            for index, case in enumerate(selected_cases, start=1)
        ]
    else:
        results = run_replay_cases_parallel(app_obj, token, selected_cases, int(timeout), parallel)
    summary = summarize_replay_results(results)
    regressions = replay_regression_list(results)
    coverage = summary.get("coverage") or replay_result_coverage(results)
    budget = summary.get("budget") or replay_budget_summary(results)
    trace_integrity = replay_trace_integrity(results)
    coverage_requirements = replay_coverage_requirements(app_id=app_id)
    baseline_hash = (candidate_meta or {}).get("baseline_graph_hash")
    candidate_hash = (candidate_meta or {}).get("candidate_graph_hash")
    payload = {
        "generated_at": now(),
        "kind": "dify-replay-run",
        "replay_id": replay_id,
        "mode": mode,
        "app": app_obj,
        "runtime": {
            "db_container": DB_CONTAINER,
            "api_base": DIFY_API_BASE,
            "api_host": DIFY_API_HOST,
            "plugin_daemon_container": plugin_daemon_container_name(),
            "plugin_model_inventory_hash": runtime_inventory.get("plugin_model_inventory_hash"),
            "runtime_fingerprint": runtime_inventory.get("runtime_fingerprint"),
            "plugin_daemon": {
                "ok": runtime_inventory.get("ok"),
                "installed_plugin_count": runtime_inventory.get("installed_plugin_count"),
                "model_provider_count": runtime_inventory.get("model_provider_count"),
                "model_providers": runtime_inventory.get("model_providers"),
            },
        },
        "evidence_context": evidence_context,
        "evidence_fingerprint": evidence_context.get("fingerprint"),
        "window": window,
        "limit": int(case_limit),
        "timeout": int(timeout),
        "parallel": parallel,
        "execution": {
            "strategy": "parallel" if parallel > 1 else "serial",
            "max_workers": parallel,
            "case_count": len(selected_cases),
        },
        "case_set": artifact_ref(case_set_path, case_set) if case_set_path else None,
        "case_summary": case_summary,
        "candidate": candidate_meta,
        "baseline": {"workflow_hash": baseline_hash},
        "candidate_state": {"workflow_hash": candidate_hash},
        "baseline_workflow_hash": baseline_hash,
        "candidate_workflow_hash": candidate_hash,
        "semantic_diff_hash": (candidate_meta or {}).get("semantic_diff_hash"),
        "summary": {**summary, "coverage": coverage, "budget": budget, "trace_integrity": trace_integrity},
        "coverage_result": {
            "coverage": coverage,
            "requirements": coverage_requirements,
            "missing": missing_replay_coverage(coverage, coverage_requirements),
        },
        "budget_summary": budget,
        "trace_integrity": trace_integrity,
        "regressions": regressions,
        "regression_list": regressions,
        "results": results,
        "decision_use": {
            "pre_publish_gate": "block on regressions or budget block; review on failures, stale replay, missing coverage, or budget review",
            "quality_scope": "hard metrics only; no semantic answer grading yet",
        },
        "evidence_source": {
            "cases": "case_set" if case_set_file else "explicit" if case_ids else "mined",
            "candidate": "candidate_file" if candidate_file else "current_app_api_only",
            "execution_scope": "real Dify app API; candidate refs are proof metadata and must match the environment under test",
            "execution_strategy": "parallel" if parallel > 1 else "serial",
            "runtime_fingerprint": runtime_inventory.get("runtime_fingerprint"),
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    path = replay_run_path_for(app_id, replay_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    ledger_append_payload("replay_run", app_id, f"replay run {replay_id}", {
        "replay_id": replay_id,
        "case_count": len(results),
        "passed_count": summary.get("passed_count"),
        "failed_count": summary.get("failed_count"),
        "regression_count": summary.get("regression_count"),
        "budget_status": ((summary.get("budget") or {}).get("status")),
        "stored_at": str(path),
    })
    write_operation_state(app_id, source="replay_run")
    return payload


def run_replay_cases_parallel(app_obj, token, cases, timeout, parallel):
    results = []
    with ThreadPoolExecutor(max_workers=parallel) as pool:
        future_map = {
            pool.submit(run_one_replay_case, app_obj, token, case, index, timeout): index
            for index, case in enumerate(cases, start=1)
        }
        for future in as_completed(future_map):
            index = future_map[future]
            try:
                results.append(future.result())
            except Exception as exc:
                results.append({
                    "index": index,
                    "ok": False,
                    "error": f"replay worker failed: {exc}",
                    "comparison": {"classification": "worker_error"},
                })
    return sorted(results, key=lambda item: item.get("index") or 0)


def run_one_replay_case(app_obj, token, case, index, timeout):
    app_id = app_obj.get("id")
    source_run_id = case.get("run_id")
    baseline_trace = workflow_run_trace_payload(source_run_id)
    smoke_case = smoke_case_payload(source_run_id)
    started = time.time()
    if smoke_case.get("error"):
        return {
            "index": index,
            "source_run_id": source_run_id,
            "ok": False,
            "error": smoke_case.get("error"),
            "baseline": run_compare_summary(baseline_trace) if not baseline_trace.get("error") else baseline_trace,
            "candidate": {},
            "comparison": {"classification": "case_unavailable"},
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    request_payload = {
        "inputs": smoke_case.get("inputs"),
        "query": smoke_case.get("query"),
        "response_mode": "blocking",
        "user": f"dify-doctor-replay-{app_id[:8]}",
    }
    request_started_at = now()
    response = call_dify_chat_api(token, request_payload, timeout)
    new_run_id = response.get("workflow_run_id") or ((response.get("metadata") or {}).get("workflow_run_id") if isinstance(response.get("metadata"), dict) else None)
    trace_resolution_source = "response.workflow_run_id" if new_run_id else None
    if not new_run_id:
        message_id = response.get("message_id") or response.get("id")
        new_run_id = workflow_run_id_for_message(app_id, message_id) if message_id else None
        trace_resolution_source = "messages.workflow_run_id" if new_run_id else trace_resolution_source
    if not new_run_id:
        new_run_id = latest_run_after(app_id, request_started_at)
        trace_resolution_source = "latest_run_after_request_started" if new_run_id else "missing"
    candidate_trace = workflow_run_trace_payload(new_run_id) if new_run_id else {"error": "new workflow run id not found"}
    baseline = run_compare_summary(baseline_trace) if not baseline_trace.get("error") else baseline_trace
    candidate = run_compare_summary(candidate_trace) if not candidate_trace.get("error") else candidate_trace
    comparison = compare_replay_candidate(baseline, candidate, baseline_trace, candidate_trace)
    return {
        "index": index,
        "source_run_id": source_run_id,
        "candidate_run_id": new_run_id,
        "ok": comparison.get("passed", False),
        "why_selected": case.get("why_selected", []),
        "request": {
            "query_chars": len(smoke_case.get("query") or ""),
            "input_keys": sorted((smoke_case.get("inputs") or {}).keys()),
        },
        "response": summarize_smoke_response(response),
        "trace_resolution": {
            "source": trace_resolution_source,
            "request_started_at": request_started_at,
            "candidate_trace_found": bool(new_run_id and not candidate_trace.get("error")),
        },
        "baseline": baseline,
        "candidate": candidate,
        "comparison": comparison,
        "candidate_failing_nodes": candidate_trace.get("failing_nodes", [])[:8] if not candidate_trace.get("error") else [],
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def compare_replay_candidate(baseline, candidate, baseline_trace, candidate_trace):
    candidate_status = candidate.get("status")
    baseline_status = baseline.get("status")
    candidate_failed_nodes = int(candidate.get("failing_node_count") or 0)
    baseline_failed_nodes = int(baseline.get("failing_node_count") or 0)
    candidate_ok = candidate_status in ("succeeded", "success", "completed") and candidate_failed_nodes == 0
    baseline_ok = baseline_status in ("succeeded", "success", "completed") and baseline_failed_nodes == 0
    regression = baseline_ok and not candidate_ok
    fixed_failure = (not baseline_ok) and candidate_ok
    try:
        token_delta = int(float(candidate.get("total_tokens") or 0)) - int(float(baseline.get("total_tokens") or 0))
    except Exception:
        token_delta = None
    token_delta_pct = percent_delta(candidate.get("total_tokens"), baseline.get("total_tokens"))
    try:
        elapsed_delta = float(candidate.get("elapsed_time") or 0) - float(baseline.get("elapsed_time") or 0)
    except Exception:
        elapsed_delta = None
    elapsed_delta_pct = percent_delta(candidate.get("elapsed_time"), baseline.get("elapsed_time"))
    output_schema_present = bool(((candidate_trace.get("run") or {}).get("outputs_summary") or {}).get("empty") is not True) if not candidate_trace.get("error") else False
    if regression:
        classification = "regression"
    elif fixed_failure:
        classification = "fixed_historical_failure"
    elif candidate_ok:
        classification = "passed"
    else:
        classification = "still_failing"
    return {
        "passed": candidate_ok,
        "classification": classification,
        "baseline_status": baseline_status,
        "candidate_status": candidate_status,
        "baseline_failing_node_count": baseline_failed_nodes,
        "candidate_failing_node_count": candidate_failed_nodes,
        "fixed_failure": fixed_failure,
        "regression": regression,
        "token_delta": token_delta,
        "token_delta_pct": token_delta_pct,
        "elapsed_time_delta": round(elapsed_delta, 6) if elapsed_delta is not None else None,
        "elapsed_time_delta_pct": elapsed_delta_pct,
        "output_schema_present": output_schema_present,
    }


def summarize_replay_results(results):
    classifications = {}
    for item in results:
        cls = ((item.get("comparison") or {}).get("classification")) or "unknown"
        classifications[cls] = classifications.get(cls, 0) + 1
    passed = sum(1 for item in results if item.get("ok"))
    failed = len(results) - passed
    regressions = classifications.get("regression", 0)
    return {
        "case_count": len(results),
        "passed_count": passed,
        "failed_count": failed,
        "regression_count": regressions,
        "fixed_failure_count": classifications.get("fixed_historical_failure", 0),
        "classification_counts": classifications,
        "status": "pass" if results and not failed and not regressions else "review" if results else "empty",
        "coverage": replay_result_coverage(results),
        "budget": replay_budget_summary(results),
    }


def replay_budget_thresholds():
    return {
        "token_review_pct": 30,
        "token_block_pct": 80,
        "elapsed_review_pct": 30,
        "elapsed_block_pct": 100,
        "max_review_case_ratio": 0.4,
        "max_block_case_ratio": 0.6,
    }


def replay_budget_summary(results):
    thresholds = replay_budget_thresholds()
    comparable = []
    review_cases = []
    block_cases = []
    total_baseline_tokens = 0.0
    total_candidate_tokens = 0.0
    total_baseline_elapsed = 0.0
    total_candidate_elapsed = 0.0
    for item in results:
        comparison = item.get("comparison") or {}
        if comparison.get("baseline_status") not in ("succeeded", "success", "completed"):
            continue
        if comparison.get("candidate_status") not in ("succeeded", "success", "completed"):
            continue
        baseline = item.get("baseline") or {}
        candidate = item.get("candidate") or {}
        baseline_tokens = number_or_none(baseline.get("total_tokens"))
        candidate_tokens = number_or_none(candidate.get("total_tokens"))
        baseline_elapsed = number_or_none(baseline.get("elapsed_time"))
        candidate_elapsed = number_or_none(candidate.get("elapsed_time"))
        token_pct = comparison.get("token_delta_pct")
        elapsed_pct = comparison.get("elapsed_time_delta_pct")
        case = {
            "source_run_id": item.get("source_run_id"),
            "candidate_run_id": item.get("candidate_run_id"),
            "token_delta": comparison.get("token_delta"),
            "token_delta_pct": token_pct,
            "elapsed_time_delta": comparison.get("elapsed_time_delta"),
            "elapsed_time_delta_pct": elapsed_pct,
            "why_selected": item.get("why_selected", []),
        }
        comparable.append(case)
        if baseline_tokens is not None and candidate_tokens is not None:
            total_baseline_tokens += baseline_tokens
            total_candidate_tokens += candidate_tokens
        if baseline_elapsed is not None and candidate_elapsed is not None:
            total_baseline_elapsed += baseline_elapsed
            total_candidate_elapsed += candidate_elapsed
        case_level = budget_case_status(token_pct, elapsed_pct, thresholds)
        if case_level == "block":
            block_cases.append(case)
        elif case_level == "review":
            review_cases.append(case)

    aggregate_token_pct = percent_delta(total_candidate_tokens, total_baseline_tokens)
    aggregate_elapsed_pct = percent_delta(total_candidate_elapsed, total_baseline_elapsed)
    aggregate_status = budget_case_status(aggregate_token_pct, aggregate_elapsed_pct, thresholds)
    comparable_count = len(comparable)
    review_ratio = (len(review_cases) + len(block_cases)) / comparable_count if comparable_count else 0
    block_ratio = len(block_cases) / comparable_count if comparable_count else 0
    status = "pass"
    reasons = []
    if not comparable_count:
        status = "review"
        reasons.append("no comparable successful baseline/candidate replay cases")
    if aggregate_status == "block":
        status = "block"
        reasons.append("aggregate token or latency growth exceeded block threshold")
    elif aggregate_status == "review" and status != "block":
        status = "review"
        reasons.append("aggregate token or latency growth exceeded review threshold")
    if comparable_count and block_ratio > thresholds["max_block_case_ratio"]:
        status = "block"
        reasons.append("too many comparable cases exceeded block threshold")
    elif comparable_count and review_ratio > thresholds["max_review_case_ratio"] and status != "block":
        status = "review"
        reasons.append("too many comparable cases exceeded review threshold")

    return {
        "status": status,
        "reason": "; ".join(reasons) if reasons else "budget within thresholds",
        "thresholds": thresholds,
        "comparable_case_count": comparable_count,
        "aggregate": {
            "baseline_tokens": int(total_baseline_tokens) if total_baseline_tokens else 0,
            "candidate_tokens": int(total_candidate_tokens) if total_candidate_tokens else 0,
            "token_delta": int(total_candidate_tokens - total_baseline_tokens) if comparable_count else None,
            "token_delta_pct": aggregate_token_pct,
            "baseline_elapsed_time": round(total_baseline_elapsed, 6) if total_baseline_elapsed else 0,
            "candidate_elapsed_time": round(total_candidate_elapsed, 6) if total_candidate_elapsed else 0,
            "elapsed_time_delta": round(total_candidate_elapsed - total_baseline_elapsed, 6) if comparable_count else None,
            "elapsed_time_delta_pct": aggregate_elapsed_pct,
        },
        "case_counts": {
            "review": len(review_cases),
            "block": len(block_cases),
            "review_or_block_ratio": round(review_ratio, 4),
            "block_ratio": round(block_ratio, 4),
        },
        "worst_cases": sorted(block_cases + review_cases, key=budget_case_sort_key, reverse=True)[:8],
    }


def budget_case_status(token_pct, elapsed_pct, thresholds):
    token_pct = token_pct if token_pct is not None else 0
    elapsed_pct = elapsed_pct if elapsed_pct is not None else 0
    if token_pct > thresholds["token_block_pct"] or elapsed_pct > thresholds["elapsed_block_pct"]:
        return "block"
    if token_pct > thresholds["token_review_pct"] or elapsed_pct > thresholds["elapsed_review_pct"]:
        return "review"
    return "pass"


def budget_case_sort_key(case):
    return max(
        number_or_none(case.get("token_delta_pct")) or 0,
        number_or_none(case.get("elapsed_time_delta_pct")) or 0,
    )


def replay_result_coverage(results):
    reason_counts = {}
    distinct_paths = set()
    baseline_failed = 0
    baseline_success = 0
    high_token = 0
    high_latency = 0
    endpoint = 0
    retrieval = 0
    for item in results:
        baseline = item.get("baseline") or {}
        status = baseline.get("status")
        if status == "failed":
            baseline_failed += 1
        if status in ("succeeded", "success", "completed"):
            baseline_success += 1
        for reason in item.get("why_selected") or []:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
        if "endpoint_coverage" in (item.get("why_selected") or []):
            endpoint += 1
        if "retrieval_coverage" in (item.get("why_selected") or []):
            retrieval += 1
        if "high_token" in (item.get("why_selected") or []):
            high_token += 1
        if "high_latency" in (item.get("why_selected") or []):
            high_latency += 1
        source_run_id = item.get("source_run_id")
        if source_run_id:
            distinct_paths.add(source_run_id)
    return {
        "case_count": len(results),
        "baseline_failed_cases": baseline_failed,
        "baseline_success_cases": baseline_success,
        "endpoint_cases": endpoint,
        "retrieval_cases": retrieval,
        "high_token_cases": high_token,
        "high_latency_cases": high_latency,
        "distinct_cases": len(distinct_paths),
        "reason_counts": reason_counts,
    }


def replay_surface_counts(surface):
    surface = surface or {}
    return {
        "endpoints": len(surface.get("endpoint_refs") or []),
        "retrieval": len(surface.get("retrieval_refs") or []),
        "dataset_refs": len(surface.get("dataset_refs") or []),
        "datasets": len(surface.get("datasets") or []),
        "tools": len(surface.get("tool_refs") or []),
        "providers": len(surface.get("providers") or {}),
        "credentials": len(surface.get("credentials") or []),
    }


def replay_coverage_requirements(surface=None, app_id=None):
    if surface is None and app_id:
        surface = app_resource_surface(app_id)
    if not surface or surface.get("error"):
        return {
            "min_cases": 5,
            "min_baseline_failed_cases": 1,
            "min_baseline_success_cases": 1,
            "min_endpoint_cases": 1,
            "min_retrieval_cases": 1,
            "min_distinct_cases": 3,
            "surface_aware": False,
            "surface_error": (surface or {}).get("error") if isinstance(surface, dict) else None,
            "required_surfaces": ["endpoint", "retrieval"],
            "waived_surfaces": [],
        }
    counts = replay_surface_counts(surface)
    has_endpoint = counts["endpoints"] > 0
    has_retrieval = counts["retrieval"] > 0 or counts["dataset_refs"] > 0 or counts["datasets"] > 0
    required_surfaces = []
    waived_surfaces = []
    if has_endpoint:
        required_surfaces.append("endpoint")
    else:
        waived_surfaces.append({"name": "endpoint", "reason": "app resource surface has no endpoint refs"})
    if has_retrieval:
        required_surfaces.append("retrieval")
    else:
        waived_surfaces.append({"name": "retrieval", "reason": "app resource surface has no retrieval or dataset refs"})
    return {
        "min_cases": 5,
        "min_baseline_failed_cases": 1,
        "min_baseline_success_cases": 1,
        "min_endpoint_cases": 1 if has_endpoint else 0,
        "min_retrieval_cases": 1 if has_retrieval else 0,
        "min_distinct_cases": 3,
        "surface_aware": True,
        "surface_counts": counts,
        "required_surfaces": required_surfaces,
        "waived_surfaces": waived_surfaces,
    }


def missing_replay_coverage(coverage, requirements=None):
    coverage = coverage or {}
    requirements = requirements or replay_coverage_requirements()
    missing = []
    checks = [
        ("case_count", "min_cases", "at least 5 replay cases"),
        ("baseline_failed_cases", "min_baseline_failed_cases", "at least one historical failure baseline"),
        ("baseline_success_cases", "min_baseline_success_cases", "at least one successful baseline"),
        ("endpoint_cases", "min_endpoint_cases", "endpoint node coverage"),
        ("retrieval_cases", "min_retrieval_cases", "retrieval node coverage"),
        ("distinct_cases", "min_distinct_cases", "at least three distinct source cases"),
    ]
    for key, req_key, label in checks:
        actual = int(coverage.get(key) or 0)
        required = int(requirements.get(req_key) or 0)
        if actual < required:
            missing.append({"name": key, "actual": actual, "required": required, "reason": label})
    return missing


def latest_replay_report(app_id, api_base=None):
    root = REPLAY_RUN_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id or "global")
    if not root.exists():
        return None
    files = sorted(root.glob("*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    api_base = (api_base or DIFY_API_BASE).rstrip("/")
    chosen = None
    payload = None
    for path in files:
        candidate = read_json_file(path) or {}
        runtime = candidate.get("runtime") or {}
        report_api_base = (runtime.get("api_base") or "").rstrip("/")
        if report_api_base and report_api_base != api_base:
            continue
        chosen = path
        payload = candidate
        break
    if not chosen:
        return None
    age = int(time.time() - chosen.stat().st_mtime)
    summary = payload.get("summary") or {}
    coverage = summary.get("coverage") or replay_result_coverage(payload.get("results") or [])
    budget = summary.get("budget") or replay_budget_summary(payload.get("results") or [])
    summary = {**summary, "coverage": coverage, "budget": budget}
    return {
        "path": str(chosen),
        "replay_id": payload.get("replay_id"),
        "generated_at": payload.get("generated_at"),
        "runtime": payload.get("runtime") or {},
        "summary": summary,
        "age_seconds": age,
        "stale": age > REPLAY_REPORT_TTL_SECONDS,
        "stale_after_seconds": REPLAY_REPORT_TTL_SECONDS,
    }


def replay_gate_from_report(report, app_id=None, surface=None):
    if not report:
        requirements = replay_coverage_requirements(surface=surface, app_id=app_id)
        return {
            "status": "review",
            "reason": "replay report missing",
            "replay_id": None,
            "age_seconds": None,
            "summary": None,
            "coverage_requirements": requirements,
            "missing_coverage": [],
        }
    summary = report.get("summary") or {}
    coverage = summary.get("coverage") or {}
    requirements = replay_coverage_requirements(surface=surface, app_id=app_id)
    missing_coverage = missing_replay_coverage(coverage, requirements)
    budget = summary.get("budget") or {}
    if report.get("stale"):
        status = "review"
        reason = "replay report is stale"
    elif int(summary.get("regression_count") or 0) > 0:
        status = "block"
        reason = "replay regressions detected"
    elif budget.get("status") == "block":
        status = "block"
        reason = f"replay budget blocked: {budget.get('reason') or 'token or latency growth exceeded threshold'}"
    elif int(summary.get("failed_count") or 0) > 0:
        status = "review"
        reason = "replay failures detected"
    elif budget.get("status") == "review":
        status = "review"
        reason = f"replay budget needs review: {budget.get('reason') or 'token or latency growth exceeded threshold'}"
    elif missing_coverage:
        status = "review"
        reason = "replay coverage is insufficient"
    elif summary.get("status") == "pass" and int(summary.get("case_count") or 0) > 0:
        status = "pass"
        reason = "latest replay report passed"
    else:
        status = "review"
        reason = f"replay status is {summary.get('status') or 'unknown'}"
    return {
        "status": status,
        "reason": reason,
        "replay_id": report.get("replay_id"),
        "generated_at": report.get("generated_at"),
        "age_seconds": report.get("age_seconds"),
        "stale_after_seconds": report.get("stale_after_seconds"),
        "summary": summary,
        "coverage": coverage,
        "coverage_requirements": requirements,
        "missing_coverage": missing_coverage,
        "budget": budget,
        "path": report.get("path"),
    }


def replay_report_from_file(replay_file):
    payload, path = load_json_artifact(replay_file)
    if not payload:
        return None
    age = file_age_seconds(path)
    summary = payload.get("summary") or {}
    coverage = summary.get("coverage") or replay_result_coverage(payload.get("results") or [])
    budget = summary.get("budget") or replay_budget_summary(payload.get("results") or [])
    return {
        "path": str(path),
        "replay_id": payload.get("replay_id"),
        "generated_at": payload.get("generated_at"),
        "runtime": payload.get("runtime") or {},
        "summary": {**summary, "coverage": coverage, "budget": budget},
        "age_seconds": age,
        "stale": age is None or age > REPLAY_REPORT_TTL_SECONDS,
        "stale_after_seconds": REPLAY_REPORT_TTL_SECONDS,
        "payload": payload,
    }

