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


def publication_gate_payload(app=None, candidate_file=None, proof_file=None, resource_proof_file=None, judge_result_file=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-publication-gate", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-publication-gate", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    candidate_meta = candidate_artifact_summary(candidate_file)
    proof = None
    proof_path = None
    replay_report = None
    resource_proof = None
    resource_proof_path = None
    judge_result = None
    judge_result_path = None
    if proof_file:
        proof, proof_path = load_json_artifact(proof_file)
        if proof:
            replay_path = (((proof.get("replay_report_ref") or {}).get("path")))
            replay_report = replay_report_from_file(replay_path) if replay_path else None
            if not candidate_meta and (proof.get("candidate") or {}).get("path"):
                candidate_meta = proof.get("candidate")
            proof_resource_path = (((proof.get("resource_proof_ref") or {}).get("path")))
            if proof_resource_path and not resource_proof_file:
                resource_proof_file = proof_resource_path
            proof_judge_path = (((proof.get("judge_review_ref") or {}).get("path")))
            if proof_judge_path and not judge_result_file:
                judge_result_file = proof_judge_path
    if resource_proof_file:
        resource_proof, resource_proof_path = load_json_artifact(resource_proof_file)
    if judge_result_file:
        judge_result, judge_result_path = load_json_artifact(judge_result_file)
    if not replay_report:
        replay_report = latest_replay_report(app_obj.get("id"))
    app_id = app_obj.get("id")
    preflight = preflight_payload("publish_app", app_id, "cached") if app_id else {"error": "app_id missing"}
    return publication_gate_from_material(app_id, candidate_meta, proof, replay_report, proof_path, resource_proof=resource_proof, resource_proof_path=resource_proof_path, judge_result=judge_result, judge_result_path=judge_result_path, preflight=preflight)


def preflight_payload(operation, app=None, mode="cached"):
    started = time.time()
    timings_ms = {}
    evidence_source = {}

    def timed(name, func):
        step_started = time.time()
        payload = func()
        timings_ms[name] = int((time.time() - step_started) * 1000)
        return payload

    def finish_error(error, extra=None):
        timings_ms["total"] = int((time.time() - started) * 1000)
        payload = {
            "generated_at": now(),
            "kind": "dify-preflight",
            "operation": operation,
            "error": error,
            "timings_ms": timings_ms,
            "evidence_source": evidence_source,
        }
        if extra:
            payload.update(extra)
        return payload

    operation = operation or ""
    supported = {"publish_app", "update_workflow"}
    if operation not in supported:
        return finish_error("unsupported operation", {"supported_operations": sorted(supported)})
    if not app:
        return finish_error("app is required")

    contract = timed("contract", lambda: contract_payload(operation).get("contract") or {})
    report = timed("observability_report", lambda: app_observability_report_payload(app, mode))
    evidence_source["report"] = "cached" if ((report.get("cache") or {}).get("hit")) else (report.get("mode") or mode)
    if report.get("error") and mode == "cached":
        report = timed("observability_report_fresh_fallback", lambda: app_observability_report_payload(app, "fresh"))
        evidence_source["report"] = "fresh_fallback"
    if report.get("error"):
        return finish_error(report.get("error"), {"report": report})

    def resolve_current_target():
        row, _ = fetch_app(app)
        return row or {}

    app_obj = timed("target_resolution", resolve_current_target)
    evidence_source["target"] = "fresh"
    app_id = app_obj.get("id")
    if not app_id:
        return finish_error("app not found", {"query": app})

    report_evidence = report.get("evidence") or {}
    report_state = report.get("state") or {}

    graph_summary = {
        "graph_nodes": report_evidence.get("graph_nodes"),
        "graph_edges": report_evidence.get("graph_edges"),
        "workflow_versions": report_evidence.get("workflow_versions"),
        "datasets": len(report_evidence.get("datasets") or []),
        "recent_runs": report_state.get("recent_failures"),
    }
    if graph_summary["graph_nodes"] is None or graph_summary["graph_edges"] is None:
        graph = timed("resource_graph_fallback", lambda: resource_graph_payload(app_id))
        graph_summary = {
            "graph_nodes": len((graph.get("graph") or {}).get("nodes", [])),
            "graph_edges": len((graph.get("graph") or {}).get("edges", [])),
            "workflow_versions": len(graph.get("workflows", [])),
            "datasets": len(graph.get("datasets", [])),
            "recent_runs": len(graph.get("recent_runs", [])),
        }
        evidence_source["resource_graph"] = "fresh_fallback"
    else:
        evidence_source["resource_graph"] = "report"

    diff_summary = report_evidence.get("semantic_diff") or {}
    if not diff_summary or diff_summary.get("risk") is None:
        diff = timed("semantic_diff_fallback", lambda: semantic_diff_payload(app_id))
        diff_summary = summarize_payload(diff)
        evidence_source["semantic_diff"] = "fresh_fallback"
    else:
        evidence_source["semantic_diff"] = "report"

    io_summary = report_evidence.get("io_check") or {}
    io_issues = []
    if not io_summary or io_summary.get("ok") is None:
        io = timed("io_check_fallback", lambda: io_check_payload(app_id))
        io_summary = summarize_payload(io)
        io_issues = io.get("issues", [])[:10] if isinstance(io, dict) else []
        evidence_source["io_check"] = "fresh_fallback"
    else:
        evidence_source["io_check"] = "report"

    recovery = report_evidence.get("recovery") or {}
    if not recovery.get("status"):
        endpoint_gate_from_state = report_state.get("endpoint_gate")
        recovery = {
            "status": report_state.get("recovery_status"),
            "endpoint_current": "pass" if endpoint_gate_from_state == "pass" else "fail" if endpoint_gate_from_state == "block" else "review" if endpoint_gate_from_state else None,
            "post_fix_runs": None,
            "post_fix_failures": None,
            "source": "report_state",
        }
        evidence_source["recovery"] = "report_state"
    else:
        evidence_source["recovery"] = "report"
    if not recovery.get("status") and not recovery.get("endpoint_current"):
        recovery = timed("recovery_check_fallback", lambda: recovery_check_payload(app_id))
        evidence_source["recovery"] = "fresh_fallback"

    if mode == "fresh":
        recovery_proof = timed("recovery_proof", lambda: recovery_proof_payload(app_id, "fresh"))
        proof_validation = timed("recovery_proof_validation", lambda: recovery_proof_validation_payload(app_id, "fresh"))
    else:
        recovery_proof = timed("recovery_proof", lambda: recovery_proof_cached_payload(app_id))
        proof_validation = timed("recovery_proof_validation", lambda: recovery_proof_validation_fast_payload(app_id, recovery_proof, report))
    evidence_source["recovery_proof"] = "fresh" if mode == "fresh" else "cached"
    evidence_source["recovery_proof_validation"] = "fresh" if mode == "fresh" else "cached_fast"

    checks = []
    add_check(checks, "target_resolved", "pass" if app_id else "block", {"app": app_obj})
    add_check(checks, "operation_contract", "pass" if contract else "block", {"rollback": contract.get("rollback"), "async": contract.get("async")})
    add_check(checks, "cached_or_fresh_report", "pass", {"mode_used": report.get("mode"), "cache": report.get("cache")})
    add_check(checks, "container_health", "pass" if report.get("health", {}).get("containers") == "ok" else "review", {"containers": report.get("health", {}).get("containers")})
    add_check(checks, "dataset_health", "pass" if report.get("health", {}).get("datasets") == "ok" else "review", {"datasets": report.get("health", {}).get("datasets")})
    add_check(checks, "plugin_health", "pass" if report.get("health", {}).get("plugins") == "ok" else "review", {"plugins": report.get("health", {}).get("plugins")})
    add_check(checks, "queue_health", "pass" if report.get("health", {}).get("queue") == "ok" else "review", {"queue": report.get("health", {}).get("queue")})
    add_check(checks, "io_contract", "pass" if io_summary.get("ok") else "block", {"issue_count": io_summary.get("issues"), "issues": io_issues})

    endpoint_summary = (((report.get("evidence") or {}).get("endpoints") or {}).get("summary") or {})
    endpoint_gate = endpoint_summary.get("worst_gate")
    endpoint_status = "block" if endpoint_gate == "block" else "review" if endpoint_gate == "review" else "pass"
    if endpoint_status == "review" and recovery.get("endpoint_current") == "pass":
        endpoint_status = "pass"
    add_check(
        checks,
        "endpoint_dependencies",
        endpoint_status,
        {
            "summary": endpoint_summary,
            "top": (((report.get("evidence") or {}).get("endpoints") or {}).get("top") or [])[:5],
            "recovery": {
                "status": recovery.get("status"),
                "endpoint_current": recovery.get("endpoint_current"),
                "post_fix_runs": recovery.get("post_fix_runs"),
                "post_fix_failures": recovery.get("post_fix_failures"),
            },
            "proof": {
                "proof_id": recovery_proof.get("proof_id"),
                "status": recovery_proof.get("status"),
                "validation_status": proof_validation.get("status"),
                "expires_at": (recovery_proof.get("validity") or {}).get("expires_at"),
            },
        },
    )

    recovery_status = recovery.get("status")
    add_check(
        checks,
        "post_fix_recovery",
        "block" if recovery_status == "still_failing" else "review" if recovery_status in ("needs_traffic", "needs_review", "no_remediation") else "pass",
        recovery,
    )
    proof_validation_status = proof_validation.get("status")
    add_check(
        checks,
        "recovery_proof_valid",
        "pass" if proof_validation_status == "valid" else "review" if proof_validation_status in ("review", "missing") else "block",
        {
            "proof_id": proof_validation.get("proof_id"),
            "status": proof_validation_status,
            "invalid_reasons": proof_validation.get("invalid_reasons"),
            "review_reasons": proof_validation.get("review_reasons"),
            "checks": proof_validation.get("checks"),
        },
    )

    retrieval_summary = (((report.get("evidence") or {}).get("retrieval") or {}).get("summary") or {})
    if not retrieval_summary:
        retrieval_fallback = timed("retrieval_map_fallback", lambda: retrieval_map_payload(app_id, "30d", False))
        retrieval_summary = retrieval_fallback.get("summary") or {}
        report.setdefault("evidence", {}).setdefault("retrieval", {
            "summary": retrieval_summary,
            "nodes": [
                {
                    "node_id": item.get("node_id"),
                    "title": item.get("title"),
                    "gate": item.get("gate"),
                    "dataset_health": item.get("dataset_health"),
                    "dataset_refs": item.get("dataset_refs"),
                    "runtime": {
                        "failure_rate": (item.get("runtime") or {}).get("failure_rate"),
                        "empty_result_rate": (item.get("runtime") or {}).get("empty_result_rate"),
                        "avg_result_count": (item.get("runtime") or {}).get("avg_result_count"),
                        "avg_score": (item.get("runtime") or {}).get("avg_score"),
                    },
                    "next_action": item.get("next_action"),
                }
                for item in (retrieval_fallback.get("nodes") or [])[:8]
            ],
        })
        evidence_source["retrieval"] = "fresh_fallback"
    else:
        evidence_source["retrieval"] = "report"
    retrieval_gate = retrieval_summary.get("worst_gate")
    add_check(
        checks,
        "retrieval_dependencies",
        "block" if retrieval_gate == "block" else "review" if retrieval_gate == "review" else "pass",
        {"summary": retrieval_summary, "nodes": (((report.get("evidence") or {}).get("retrieval") or {}).get("nodes") or [])[:5]},
    )

    replay_summary = (((report.get("evidence") or {}).get("replay_cases") or {}).get("summary") or {})
    if not replay_summary:
        replay_fallback = timed("replay_cases_fallback", lambda: replay_cases_payload(app_id, "30d", 20))
        replay_summary = replay_fallback.get("summary") or {}
        report.setdefault("evidence", {}).setdefault("replay_cases", {
            "summary": replay_summary,
            "cases": [
                {
                    "run_id": item.get("run_id"),
                    "status": item.get("status"),
                    "elapsed_time": item.get("elapsed_time"),
                    "total_tokens": item.get("total_tokens"),
                    "uses_endpoint": item.get("uses_endpoint"),
                    "uses_retrieval": item.get("uses_retrieval"),
                    "why_selected": item.get("why_selected"),
                }
                for item in (replay_fallback.get("cases") or [])[:10]
            ],
        })
        evidence_source["replay_cases"] = "fresh_fallback"
    else:
        evidence_source["replay_cases"] = "report"
    replay_selected = int(replay_summary.get("selected_count") or 0)
    replay_coverage = replay_summary.get("coverage") or {}
    replay_status = "pass" if replay_selected >= 5 and (replay_coverage.get("failed_cases", 0) or operation == "update_workflow") else "review"
    add_check(checks, "replay_case_set", replay_status, {"summary": replay_summary, "cases": (((report.get("evidence") or {}).get("replay_cases") or {}).get("cases") or [])[:10]})

    latest_replay = timed("latest_replay_report", lambda: latest_replay_report(app_id))
    replay_gate = replay_gate_from_report(latest_replay, app_id=app_id)
    evidence_source["replay_gate"] = "latest_replay_report"
    if operation == "publish_app":
        add_check(checks, "replay_gate", replay_gate.get("status"), replay_gate)

    diff_status = "pass"
    if diff_summary.get("risk") == "high":
        diff_status = "review"
    elif int(diff_summary.get("changes") or 0) > 0:
        diff_status = "warn"
    add_check(checks, "semantic_diff", diff_status, diff_summary)

    risk_status = report.get("state", {}).get("risk_status")
    check_status = "pass" if risk_status == "ok" else "warn" if risk_status == "warn" else "review" if risk_status == "review" else "block"
    add_check(checks, "risk_scan", check_status, {"risk_status": risk_status, "risks": ((report.get("evidence") or {}).get("risk_top") or [])[:5]})

    if operation == "publish_app":
        add_check(checks, "live_draft_same", "warn" if not report.get("state", {}).get("live_draft_same") else "pass", {"live_draft_same": report.get("state", {}).get("live_draft_same")})
        recent_failures = report.get("state", {}).get("recent_failures", 0)
        recovered_currently = recovery_status == "provisional_pass"
        proof_currently_valid = proof_validation_status == "valid"
        add_check(
            checks,
            "recent_failure_gate",
            "pass" if not recent_failures or (recovered_currently and proof_currently_valid) else "review",
            {
                "recent_failures": recent_failures,
                "top_failure_fingerprint": report.get("state", {}).get("top_failure_fingerprint"),
                "interpretation": "historical_debt" if recent_failures and recovered_currently and proof_currently_valid else "current_signal",
                "proof_id": recovery_proof.get("proof_id"),
                "proof_validation_status": proof_validation_status,
                "recovery": {
                    "status": recovery_status,
                    "endpoint_current": recovery.get("endpoint_current"),
                    "post_fix_runs": recovery.get("post_fix_runs"),
                    "post_fix_failures": recovery.get("post_fix_failures"),
                },
            },
        )
        add_check(checks, "rollback_class", "review" if contract.get("rollback") in ("B", "C") else "pass", {"rollback": contract.get("rollback")})
    elif operation == "update_workflow":
        add_check(checks, "draft_update_scope", "pass", {"write_scope": "workflow draft", "live_behavior_changes": False})
        add_check(checks, "rollback_class", "pass" if contract.get("rollback") == "A" else "review", {"rollback": contract.get("rollback")})

    decision = preflight_decision(operation, checks)
    timings_ms["total"] = int((time.time() - started) * 1000)
    return {
        "generated_at": now(),
        "kind": "dify-preflight",
        "operation": operation,
        "mode": mode,
        "target": app_obj,
        "decision": decision,
        "contract": contract,
        "read_set": contract.get("reads", []),
        "write_set": contract.get("writes", []),
        "impact": graph_summary,
        "checks": checks,
        "required_next_steps": required_next_steps_for_preflight(operation, decision, report, checks),
        "timings_ms": timings_ms,
        "evidence_source": evidence_source,
        "evidence": {
            "report_cache_path": (report.get("cache") or {}).get("path"),
            "risk_status": risk_status,
            "top_failure_fingerprint": report.get("state", {}).get("top_failure_fingerprint"),
            "endpoint_gate": endpoint_gate,
            "recovery_status": recovery_status,
            "retrieval_gate": retrieval_gate,
            "replay_case_count": replay_selected,
            "replay_gate": replay_gate if operation == "publish_app" else None,
            "latest_failed_run_id": report.get("state", {}).get("latest_failed_run_id"),
            "semantic_diff": diff_summary,
            "io_check": io_summary,
            "recovery": summarize_payload(recovery) if recovery.get("kind") else recovery,
            "recovery_proof": {
                "proof_id": recovery_proof.get("proof_id"),
                "status": recovery_proof.get("status"),
                "validation_status": proof_validation_status,
                "expires_at": (recovery_proof.get("validity") or {}).get("expires_at"),
                "verification": {
                    "workflow_run_id": ((recovery_proof.get("verification") or {}).get("workflow_run_id")),
                    "strength": ((recovery_proof.get("verification") or {}).get("strength")),
                },
                "invalid_reasons": proof_validation.get("invalid_reasons"),
            },
        },
    }


def preflight_lite_payload(operation, app=None, mode="cached"):
    operation = operation or ""
    supported = {"publish_app", "update_workflow"}
    if operation not in supported:
        return {
            "generated_at": now(),
            "kind": "dify-preflight-lite",
            "operation": operation,
            "error": "unsupported operation",
            "supported_operations": sorted(supported),
        }
    if not app:
        return {"generated_at": now(), "kind": "dify-preflight-lite", "operation": operation, "error": "app is required"}

    started = time.time()
    contract = contract_payload(operation).get("contract") or {}
    snapshot = fast_snapshot_payload(app, "cached" if mode != "fresh" else "fresh")
    if snapshot.get("error"):
        return {
            "generated_at": now(),
            "kind": "dify-preflight-lite",
            "operation": operation,
            "mode": mode,
            "error": snapshot.get("error"),
            "snapshot": snapshot,
            "elapsed_ms": int((time.time() - started) * 1000),
        }

    app_obj = snapshot.get("app") or {}
    replay_report = latest_replay_report(app_obj.get("id") or app)
    replay_gate = replay_gate_from_report(replay_report, app_id=app_obj.get("id") or app)
    checks = []
    snapshot_decision = snapshot.get("decision") or {}
    snapshot_status = snapshot_decision.get("status")
    add_check(checks, "target_resolved", "pass" if app_obj.get("id") else "review", {"app": app_obj})
    add_check(checks, "operation_contract", "pass" if contract else "block", {"rollback": contract.get("rollback"), "async": contract.get("async")})
    add_check(
        checks,
        "snapshot_gate",
        "block" if snapshot_status == "block" else "review" if snapshot_status == "review" else "warn" if snapshot_status == "warn" else "pass",
        {"status": snapshot_status, "reason": snapshot_decision.get("reason"), "confidence": snapshot.get("confidence")},
    )
    for check in snapshot.get("checks") or []:
        if check.get("name") in ("report_cache", "endpoint_current", "drift_source", "recovery_proof", "live_draft_same"):
            add_check(checks, check.get("name"), "pass" if check.get("status") == "pass" else check.get("status") or "review", check.get("evidence"))
    if operation == "publish_app":
        add_check(checks, "replay_gate", replay_gate.get("status"), replay_gate)
        add_check(checks, "rollback_class", "review" if contract.get("rollback") in ("B", "C") else "pass", {"rollback": contract.get("rollback")})
        add_check(checks, "publish_human_gate", "review", {"reason": "publish_app changes live behavior; lite preflight cannot authorize publish by itself"})
    elif operation == "update_workflow":
        add_check(checks, "draft_update_scope", "pass", {"write_scope": "workflow draft", "live_behavior_changes": False})
        add_check(checks, "rollback_class", "pass" if contract.get("rollback") == "A" else "review", {"rollback": contract.get("rollback")})

    decision = preflight_decision(operation, checks)
    payload = {
        "generated_at": now(),
        "kind": "dify-preflight-lite",
        "operation": operation,
        "mode": mode,
        "confidence": snapshot.get("confidence"),
        "target": app_obj,
        "decision": decision,
        "contract": {
            "target": contract.get("target"),
            "rollback": contract.get("rollback"),
            "async": contract.get("async"),
            "side_effects": contract.get("side_effects", []),
        },
        "read_set": ["cached observability report", "cached recovery proof", "local socket table", "operation contract"],
        "write_set": contract.get("writes", []),
        "checks": checks,
        "required_next_steps": required_next_steps_for_preflight(operation, decision, {"state": snapshot.get("state") or {}}, checks),
        "snapshot": {
            "decision": snapshot.get("decision"),
            "state": snapshot.get("state"),
            "evidence_refs": snapshot.get("evidence_refs"),
            "elapsed_ms": snapshot.get("elapsed_ms"),
        },
        "replay_gate": replay_gate,
        "full_preflight_required_for": [
            "publish_app execution",
            "any operation when lite decision is block or review for reasons other than rollback/publish human gate",
            "stale or missing report/proof cache",
        ],
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    write_operation_state(app_obj.get("id") or app, snapshot=snapshot, preflight_lite=payload, source="preflight_lite")
    return payload


def add_check(checks, name, status, evidence=None):
    checks.append({"name": name, "status": status, "evidence": evidence or {}})


def preflight_decision(operation, checks):
    statuses = [item["status"] for item in checks]
    if "block" in statuses:
        status = "block"
    elif "review" in statuses:
        status = "review"
    elif "warn" in statuses:
        status = "warn"
    else:
        status = "allow"
    can_auto = status in ("allow", "warn") and operation == "update_workflow"
    if operation == "publish_app" and status != "allow":
        can_auto = False
    reason = next((f"{item['name']}={item['status']}" for item in checks if item["status"] in ("block", "review", "warn")), "all checks passed")
    blocking_checks = [item["name"] for item in checks if item["status"] in ("block", "review")]
    return {"status": status, "reason": reason, "can_auto_execute": can_auto, "blocking_checks": blocking_checks}


def required_next_steps_for_preflight(operation, decision, report, checks):
    steps = []
    failed_run_id = report.get("state", {}).get("latest_failed_run_id")
    if any(item["name"] == "io_contract" and item["status"] == "block" for item in checks):
        steps.append("Fix IO contract issues before any write operation.")
    if any(item["name"] == "endpoint_dependencies" and item["status"] == "block" for item in checks):
        steps.append("Fix blocking HTTP endpoint dependencies before publish or live-impacting workflow changes.")
    if any(item["name"] == "retrieval_dependencies" and item["status"] == "block" for item in checks):
        steps.append("Fix blocking retrieval dependencies before publish or live-impacting workflow changes.")
    if any(item["name"] == "replay_case_set" and item["status"] == "review" for item in checks):
        steps.append("Mine a representative replay case set before relying on this preflight decision.")
    if any(item["name"] == "replay_gate" and item["status"] == "block" for item in checks):
        steps.append("Replay gate blocked this operation; inspect latest replay report before publishing.")
    if any(item["name"] == "replay_gate" and item["status"] == "review" for item in checks):
        steps.append("Run replay-run before publishing or review the latest replay report.")
    if any(item["name"] == "post_fix_recovery" and item["status"] == "review" for item in checks):
        steps.append("Run one post-fix smoke workflow request or wait for real traffic to prove recovery.")
    if any(item["name"] == "post_fix_recovery" and item["status"] == "block" for item in checks):
        steps.append("Post-fix failures are still present; inspect recovery-check before publishing.")
    if failed_run_id and any(item["name"] == "recent_failure_gate" and item["status"] == "review" for item in checks):
        steps.append(f"Inspect latest failed run: dify-brain trace-run {failed_run_id}")
        steps.append(f"Fingerprint latest failed run: dify-brain fingerprint-run {failed_run_id}")
    if operation == "publish_app" and decision["status"] in ("review", "block"):
        steps.append("Require human review before publish_app.")
    if decision["status"] in ("review", "block") and not steps:
        steps.append("Review top preflight risks before executing this operation.")
    if decision["status"] == "allow":
        steps.append("Proceed only through the explicit mutating command path; record ledger entry when available.")
    return steps


def policy_decision_from_rules(operation, rules):
    statuses = [rule.get("status") for rule in rules]
    if "block" in statuses:
        status = "block"
    elif "review" in statuses:
        status = "review"
    elif "warn" in statuses:
        status = "warn"
    else:
        status = "allow"
    can_auto = status in ("allow", "warn") and operation in ("update_workflow", "apply_candidate_to_draft", "rollback_draft", "rollback_publish")
    if operation in ("publish_app", "publish_app_controlled"):
        can_auto = status == "allow"
    reason = next((f"{item['name']}={item['status']}: {item['reason']}" for item in rules if item.get("status") in ("block", "review", "warn")), "all policy rules passed")
    required = []
    for rule in rules:
        if rule.get("status") == "block":
            required.append(f"Resolve blocking policy rule: {rule.get('name')}")
        elif rule.get("status") == "review":
            required.append(f"Review policy rule: {rule.get('name')}")
    if status == "allow":
        required.append("Proceed through the explicit controlled executor only.")
    return status, reason, can_auto, dedupe(required)


def draft_fast_policy_decision_payload(operation, app_id, candidate=None, mode="cached"):
    contract_name = operation_contract_name(operation)
    contract = contract_payload(contract_name).get("contract") or {}
    rules = []

    def add_rule(name, status, reason, evidence=None):
        rules.append({"name": name, "status": status, "reason": reason, "evidence": evidence or {}})

    if not contract:
        add_rule("operation_contract", "block", "operation contract is missing", {"operation": operation, "contract_name": contract_name})
    else:
        add_rule("operation_contract", "pass", "operation contract found", {"contract_name": contract_name, "rollback": contract.get("rollback"), "async": contract.get("async")})
    add_rule("executor", "pass", "executor available for workflow main chain", {"operation": operation})

    if operation in ("update_workflow", "apply_candidate_to_draft"):
        fast_path = {}
        fast_path_low_risk = False
        if not candidate:
            add_rule("candidate", "block", "candidate artifact is required for draft update")
        else:
            fast_path = candidate_fast_path(candidate)
            fast_path_low_risk = bool(
                fast_path.get("eligible")
                and ((candidate.get("gate") or {}).get("can_promote"))
                and ((candidate.get("io_contract") or {}).get("ok"))
            )
            add_rule("candidate_gate", "pass" if (candidate.get("gate") or {}).get("can_promote") else "block", "candidate promote gate", {"gate": candidate.get("gate")})
            add_rule("fast_path", "pass" if fast_path.get("eligible") else "review", fast_path.get("reason"), fast_path)
            add_rule("candidate_io", "pass" if ((candidate.get("io_contract") or {}).get("ok")) else "block", "candidate-time IO contract", candidate.get("io_contract"))
        lite = preflight_lite_payload("update_workflow", app_id, mode) if app_id else {"error": "app is required"}
        hard_blocks = hard_blocking_lite_checks(lite, allow_stale_for_fast_path=fast_path_low_risk)
        downgraded = downgraded_fast_path_lite_blocks(lite) if fast_path_low_risk else []
        add_rule(
            "preflight_lite",
            "block" if hard_blocks else "pass",
            "hard blocks in preflight-lite" if hard_blocks else "no hard blocks in preflight-lite",
            {"decision": lite.get("decision"), "hard_blocks": hard_blocks, "fast_path_downgraded_blocks": downgraded},
        )
    elif operation == "rollback_draft":
        lite = {
            "generated_at": now(),
            "kind": "dify-preflight",
            "operation": "rollback_draft",
            "decision": {"status": "allow", "reason": "rollback artifact validation is the preflight", "can_auto_execute": True},
            "checks": [{"name": "rollback_grade", "status": "pass", "evidence": {"rollback": "A"}}],
        }
        add_rule("rollback_grade", "pass", "draft rollback is grade A when artifact is valid", {"rollback": "A"})
    else:
        lite = None
        add_rule("executor", "block", "unsupported fast draft policy operation", {"operation": operation})

    status, reason, can_auto, required = policy_decision_from_rules(operation, rules)
    return {
        "generated_at": now(),
        "kind": "dify-policy-decision",
        "operation": operation,
        "target": {"id": app_id} if app_id else None,
        "contract": contract,
        "preflight": lite,
        "candidate": {
            "candidate_id": (candidate or {}).get("candidate_id"),
            "fast_path": candidate_fast_path(candidate) if candidate else None,
        } if candidate is not None else None,
        "status": status,
        "reason": reason,
        "rules": rules,
        "required_next_steps": required,
        "can_auto_execute": can_auto,
        "source": "draft_fast_policy",
    }




def hard_blocking_lite_checks(preflight_lite, allow_stale_for_fast_path=False):
    allowed_for_fast_path = {"snapshot_gate", "recovery_proof"}
    checks = []
    for check in preflight_lite.get("checks") or []:
        if check.get("status") == "block":
            if allow_stale_for_fast_path and check.get("name") in allowed_for_fast_path:
                continue
            checks.append(check.get("name"))
    return checks


def downgraded_fast_path_lite_blocks(preflight_lite):
    allowed = {"snapshot_gate", "recovery_proof"}
    return [
        {"name": check.get("name"), "reason": "stale cached evidence is tolerated for low-risk UI-only draft fast path"}
        for check in (preflight_lite.get("checks") or [])
        if check.get("status") == "block" and check.get("name") in allowed
    ]


def policy_cache_fingerprint(operation, app_id, candidate_file=None, mode="cached", proof_file=None):
    fingerprint = {
        "operation": operation_contract_name(operation),
        "app_id": app_id,
        "mode": mode,
        "db_container": DB_CONTAINER,
        "api_base": DIFY_API_BASE,
        "publication_gate_version": 3,
    }
    if operation in ("publish_app", "publish_app_controlled"):
        ctx = publish_context(app_id)
        app_obj = ctx.get("app") or {}
        draft = ctx.get("draft") or {}
        live = ctx.get("live") or {}
        replay = latest_replay_report(app_id) or {}
        replay_path = replay.get("path")
        fingerprint.update({
            "app_workflow_id": app_obj.get("workflow_id"),
            "draft_workflow_id": draft.get("id"),
            "draft_hash": workflow_hash_from_row(draft),
            "live_workflow_id": live.get("id"),
            "live_hash": workflow_hash_from_row(live),
            "replay_id": replay.get("replay_id"),
            "replay_generated_at": replay.get("generated_at"),
            "replay_path": replay_path,
            "replay_file_mtime": Path(replay_path).stat().st_mtime if replay_path and Path(replay_path).exists() else None,
            "candidate_file": file_fingerprint(candidate_file),
            "proof_file": file_fingerprint(proof_file),
        })
    elif candidate_file:
        candidate_path = Path(candidate_file).expanduser()
        candidate = read_json_file(candidate_path) or {}
        plan = candidate.get("promote_plan") or {}
        fingerprint.update({
            "candidate_file": str(candidate_path),
            "candidate_file_mtime": candidate_path.stat().st_mtime if candidate_path.exists() else None,
            "candidate_id": candidate.get("candidate_id"),
            "state_hashes": plan.get("state_hashes"),
        })
    return fingerprint


def read_cached_policy_decision(operation, app_id, fingerprint, ttl_seconds=POLICY_CACHE_TTL_SECONDS):
    path = policy_cache_path(operation, app_id, fingerprint)
    payload = read_json_file(path)
    if not payload:
        return None
    if payload.get("status") == "block":
        return None
    age = file_age_seconds(path)
    if age is None or age > ttl_seconds:
        return None
    payload["cache"] = {"hit": True, "path": str(path), "age_seconds": age, "ttl_seconds": ttl_seconds, "fingerprint": fingerprint}
    payload["generated_at"] = now()
    return payload


def write_cached_policy_decision(payload, operation, app_id, fingerprint):
    if not payload or payload.get("error"):
        return None
    if payload.get("status") == "block":
        return None
    path = policy_cache_path(operation, app_id, fingerprint)
    cached = json.loads(json.dumps(payload, ensure_ascii=False))
    cached["cache"] = {"hit": False, "path": str(path), "ttl_seconds": POLICY_CACHE_TTL_SECONDS, "fingerprint": fingerprint}
    write_json_file(path, cached)
    return str(path)


def policy_decision_payload(operation, app=None, candidate_file=None, mode="cached", proof_file=None):
    operation = operation or ""
    contract_name = operation_contract_name(operation)
    contract = contract_payload(contract_name).get("contract") or {}
    rules = []
    app_obj = None
    candidate = read_json_file(Path(candidate_file).expanduser()) if candidate_file else None
    target_app = app
    if candidate and not target_app:
        target_app = (((candidate.get("promote_plan") or {}).get("target") or {}).get("app_id"))
    if target_app:
        app_obj, _ = fetch_app(target_app)
    app_id = (app_obj or {}).get("id") or target_app
    cache_operation = "publish_app" if operation in ("publish_app", "publish_app_controlled") else operation
    cache_fingerprint = None
    if operation in ("publish_app", "publish_app_controlled") and app_id and mode != "fresh":
        cache_fingerprint = policy_cache_fingerprint(operation, app_id, candidate_file, mode, proof_file)
        cached = read_cached_policy_decision(cache_operation, app_id, cache_fingerprint)
        if cached:
            return cached

    def add_rule(name, status, reason, evidence=None):
        rules.append({"name": name, "status": status, "reason": reason, "evidence": evidence or {}})

    if not contract:
        add_rule("operation_contract", "block", "operation contract is missing", {"operation": operation, "contract_name": contract_name})
    else:
        add_rule("operation_contract", "pass", "operation contract found", {"contract_name": contract_name, "rollback": contract.get("rollback"), "async": contract.get("async")})

    if operation in ("install_plugin", "update_dataset", "update_credential"):
        add_rule("executor", "block", "executor not yet implemented for this operation", {"operation": operation})
    elif operation not in ("update_workflow", "apply_candidate_to_draft", "rollback_draft", "publish_app", "publish_app_controlled", "rollback_publish", "import_workflow"):
        add_rule("executor", "block", "unsupported operation for Phase 6 control plane", {"operation": operation})
    else:
        add_rule("executor", "pass", "executor available", {"operation": operation})

    if operation in ("update_workflow", "apply_candidate_to_draft"):
        fast_path_low_risk = False
        if candidate_file and not candidate:
            add_rule("candidate", "block", "candidate artifact is unreadable", {"candidate_file": candidate_file})
        elif candidate:
            fast_path = candidate_fast_path(candidate)
            fast_path_low_risk = bool(
                fast_path.get("eligible")
                and ((candidate.get("gate") or {}).get("can_promote"))
                and ((candidate.get("io_contract") or {}).get("ok"))
            )
            add_rule("candidate_gate", "pass" if (candidate.get("gate") or {}).get("can_promote") else "block", "candidate promote gate", {"gate": candidate.get("gate")})
            add_rule("fast_path", "pass" if fast_path.get("eligible") else "review", fast_path.get("reason"), fast_path)
            add_rule("candidate_io", "pass" if ((candidate.get("io_contract") or {}).get("ok")) else "block", "candidate-time IO contract", candidate.get("io_contract"))
        if app_id:
            lite = preflight_lite_payload("update_workflow", app_id, mode)
            hard_blocks = hard_blocking_lite_checks(lite, allow_stale_for_fast_path=fast_path_low_risk)
            downgraded = downgraded_fast_path_lite_blocks(lite) if fast_path_low_risk else []
            add_rule(
                "preflight_lite",
                "block" if hard_blocks else "pass",
                "hard blocks in preflight-lite" if hard_blocks else "no hard blocks in preflight-lite",
                {"decision": lite.get("decision"), "hard_blocks": hard_blocks, "fast_path_downgraded_blocks": downgraded},
            )
        else:
            lite = {"error": "app is required"}
            add_rule("target_resolved", "block", "app target is required")
    elif operation == "rollback_draft":
        lite = {
            "generated_at": now(),
            "kind": "dify-preflight",
            "operation": "rollback_draft",
            "decision": {"status": "allow", "reason": "rollback artifact validation is the preflight", "can_auto_execute": True},
            "checks": [{"name": "rollback_grade", "status": "pass", "evidence": {"rollback": "A"}}],
        }
        add_rule("rollback_grade", "pass", "draft rollback is grade A when artifact is valid", {"rollback": "A"})
    elif operation in ("publish_app", "publish_app_controlled"):
        if not app_id:
            lite = {"error": "app is required"}
            add_rule("target_resolved", "block", "app target is required")
        else:
            lite = preflight_payload("publish_app", app_id, mode)
            decision = lite.get("decision") or {}
            add_rule("preflight", "pass" if decision.get("status") == "allow" else "review" if decision.get("status") in ("review", "warn") else "block", "publish_app requires full preflight", {"decision": decision})
            replay_gate = (((lite.get("evidence") or {}).get("replay_gate")) or {})
            if replay_gate:
                add_rule("replay_gate", replay_gate.get("status") or "review", "publish requires replay gate", replay_gate)
            publication_gate = publication_gate_payload(app_id, candidate_file, proof_file)
            gate_status = ((publication_gate.get("decision") or {}).get("status")) or publication_gate.get("status") or "review"
            add_rule(
                "publication_gate",
                "pass" if gate_status == "allow" else gate_status,
                "publish requires proof-backed publication gate",
                publication_gate,
            )
            add_rule("publish_side_effect", "review", "publish changes live API behavior", {"side_effects": contract.get("side_effects", [])})
            add_rule("rollback_grade", "review", "publish rollback is grade B: switch live pointer back; new workflow row remains", {"rollback": "B"})
    elif operation == "rollback_publish":
        lite = {
            "generated_at": now(),
            "kind": "dify-preflight",
            "operation": "rollback_publish",
            "decision": {"status": "allow", "reason": "publish rollback checks current live pointer before mutation", "can_auto_execute": True},
            "checks": [{"name": "rollback_grade", "status": "pass", "evidence": {"rollback": "B"}}],
        }
        add_rule("rollback_grade", "pass", "publish rollback can switch app.workflow_id back when current live pointer matches", {"rollback": "B"})
    else:
        lite = None

    statuses = [rule.get("status") for rule in rules]
    if "block" in statuses:
        status = "block"
    elif "review" in statuses:
        status = "review"
    elif "warn" in statuses:
        status = "warn"
    else:
        status = "allow"

    can_auto = status in ("allow", "warn") and operation in ("update_workflow", "apply_candidate_to_draft", "rollback_draft", "rollback_publish")
    if operation in ("publish_app", "publish_app_controlled"):
        can_auto = status == "allow"
    reason = next((f"{item['name']}={item['status']}: {item['reason']}" for item in rules if item.get("status") in ("block", "review", "warn")), "all policy rules passed")
    required = []
    for rule in rules:
        if rule.get("status") == "block":
            required.append(f"Resolve blocking policy rule: {rule.get('name')}")
        elif rule.get("status") == "review":
            required.append(f"Review policy rule: {rule.get('name')}")
    if status == "allow":
        required.append("Proceed through the explicit controlled executor only.")
    payload = {
        "generated_at": now(),
        "kind": "dify-policy-decision",
        "operation": operation,
        "target": app_obj or {"id": app_id} if app_id else None,
        "contract": contract,
        "preflight": lite,
        "candidate": {
            "candidate_id": (candidate or {}).get("candidate_id"),
            "fast_path": candidate_fast_path(candidate) if candidate else None,
        } if candidate_file else None,
        "proof": file_fingerprint(proof_file) if proof_file else None,
        "status": status,
        "reason": reason,
        "rules": rules,
        "required_next_steps": dedupe(required),
        "can_auto_execute": can_auto,
    }
    if cache_fingerprint and app_id:
        cache_path = write_cached_policy_decision(payload, cache_operation, app_id, cache_fingerprint)
        payload["cache"] = {"hit": False, "path": cache_path, "ttl_seconds": POLICY_CACHE_TTL_SECONDS, "fingerprint": cache_fingerprint}
    return payload


def dry_run_operation_payload(operation, app=None, candidate_file=None):
    operation = operation or ""
    policy = policy_decision_payload(operation, app, candidate_file)
    contract = contract_payload(operation_contract_name(operation)).get("contract") or {}
    if operation in ("apply_candidate_to_draft", "update_workflow"):
        candidate = read_json_file(Path(candidate_file).expanduser()) if candidate_file else None
        if not candidate:
            return {"generated_at": now(), "kind": "dify-operation-dry-run", "operation": operation, "error": "candidate artifact is required", "policy_decision": policy}
        plan = candidate.get("promote_plan") or {}
        target = plan.get("target") or {}
        app_id = target.get("app_id")
        operation_id = new_operation_id("dry_run_apply_candidate_to_draft")
        rollback_preview = str(APPLY_ROLLBACK_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id or "unknown") / f"{operation_id}.json")
        return {
            "generated_at": now(),
            "kind": "dify-operation-dry-run",
            "operation": "apply_candidate_to_draft",
            "mutates": False,
            "target": target,
            "contract": contract,
            "policy_decision": policy,
            "planned_write": {"table": "workflows", "scope": "draft graph", "workflow_id": target.get("workflow_draft_id")},
            "expected_hashes": plan.get("state_hashes"),
            "rollback_artifact_preview": rollback_preview,
            "fast_path": candidate_fast_path(candidate),
        }
    if operation in ("publish_app", "publish_app_controlled"):
        ctx = publish_context(app)
        return {
            "generated_at": now(),
            "kind": "dify-operation-dry-run",
            "operation": "publish_app",
            "mutates": False,
            "target": ctx.get("app"),
            "contract": contract,
            "policy_decision": policy,
            "planned_write": {
                "insert": "new workflows published row copied from draft",
                "update": "apps.workflow_id -> new workflow id",
            },
            "draft": summarize_workflow_context(ctx.get("draft")),
            "current_live": summarize_workflow_context(ctx.get("live")),
            "rollback_target": {"previous_live_workflow_id": ((ctx.get("live") or {}).get("id"))},
            "error": ctx.get("error"),
        }
    return {
        "generated_at": now(),
        "kind": "dify-operation-dry-run",
        "operation": operation,
        "mutates": False,
        "contract": contract,
        "policy_decision": policy,
        "executor": "executor_not_implemented",
    }


def summarize_workflow_context(workflow):
    if not workflow:
        return None
    graph = parse_json_text(workflow.get("graph"), {"nodes": [], "edges": []})
    return {
        "id": workflow.get("id"),
        "version": workflow.get("version"),
        "type": workflow.get("type"),
        "graph_hash": stable_hash(normalize_workflow_graph(graph)),
        "node_count": len(graph.get("nodes") or []),
        "edge_count": len(graph.get("edges") or []),
    }



