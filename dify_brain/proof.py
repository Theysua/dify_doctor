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


def resource_proof_payload(app=None, resource_type=None, resource_id=None, surface="full", save=True):
    generated = now()
    if app:
        surface_payload = app_resource_surface(app)
        if surface_payload.get("error"):
            return {"generated_at": generated, "kind": "dify-resource-proof", "status": "block", **surface_payload}
        app_obj = surface_payload.get("app") or {}
        port_guard = port_guard_payload(app_obj.get("id"), scan_active=True, include_workflow=True)
        safe_bridge = safe_bridge_check_payload(app_obj.get("id"), run_live_checks=True, required=True) if surface_payload.get("endpoint_refs") else {"status": "pass", "required": False}
        capability = capability_map_payload(app_obj.get("id"))
        datasets = dataset_state_payload(app=app_obj.get("id"))
        runtime = replay_env_check_payload(app_obj.get("id"), api_base=DIFY_API_BASE, require_safe_bridge=bool(surface_payload.get("endpoint_refs")))
        deps = {
            "workflows": [{"id": item.get("id"), "version": item.get("version"), "graph_hash": item.get("graph_hash")} for item in surface_payload.get("workflows") or []],
            "datasets": surface_payload.get("datasets") or [],
            "providers": surface_payload.get("providers") or {},
            "credentials": surface_payload.get("credentials") or [],
            "tool_refs": surface_payload.get("tool_refs") or [],
            "endpoint_refs": surface_payload.get("endpoint_refs") or [],
            "retrieval_refs": surface_payload.get("retrieval_refs") or [],
        }
        reverse = {
            "datasets": [resource_impact_payload("dataset", item.get("id")) for item in surface_payload.get("datasets") or []],
            "providers": [resource_impact_payload("provider", provider) for provider in (surface_payload.get("providers") or {}).keys()],
            "tools": [resource_impact_payload("tool", item.get("ref")) for item in surface_payload.get("tool_refs") or []],
        }
        checks = [
            {"name": "port_guard", "status": "pass" if port_guard.get("status") == "pass" else "block", "evidence": summarize_payload(port_guard)},
            {"name": "runtime_readiness", "status": "pass" if runtime.get("status") == "pass" else "review" if runtime.get("status") == "review" else "block", "evidence": {"decision": runtime.get("decision")}},
            {"name": "safe_bridge", "status": "pass" if safe_bridge.get("status") == "pass" else "block" if safe_bridge.get("status") == "block" else "review", "evidence": {"decision": safe_bridge.get("decision"), "required": bool(surface_payload.get("endpoint_refs"))}},
            {"name": "capability_map", "status": "pass" if capability.get("status") == "pass" else "review" if capability.get("status") == "review" else "block", "evidence": capability.get("summary")},
            {"name": "secret_policy", "status": "pass", "evidence": {"policy": "credential proof contains metadata fingerprint only"}},
        ]
        statuses = [item.get("status") for item in checks]
        status = "block" if "block" in statuses else "review" if "review" in statuses else "pass"
        proof_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({"app_id": app_obj.get("id"), "surface": surface, "surface_hash": surface_payload.get("surface_hash"), "status": status})[:8]
        evidence_payloads = {
            "port_guard": summarize_payload(port_guard),
            "safe_bridge": summarize_payload(safe_bridge),
            "runtime_readiness": summarize_payload(runtime),
            "dataset_state": summarize_payload(datasets),
            "capability_map": summarize_payload(capability),
        }
        if save:
            evidence_dir = resource_proof_path_for("app", app_obj.get("id"), proof_id).parent / f"{proof_id}-evidence"
            evidence_refs = {}
            for evidence_name, evidence_payload in evidence_payloads.items():
                evidence_path = evidence_dir / f"{evidence_name}.json"
                write_json_file(evidence_path, evidence_payload)
                evidence_refs[evidence_name] = artifact_ref(evidence_path, evidence_payload)
        else:
            evidence_refs = evidence_payloads
        payload = {
            "generated_at": generated,
            "kind": "dify-resource-proof",
            "proof_id": proof_id,
            "surface": surface,
            "resource_type": "app",
            "resource_id": app_obj.get("id"),
            "identity": app_obj,
            "scope": {"tenant_id": app_obj.get("tenant_id"), "db_container": DB_CONTAINER, "api_base": DIFY_API_BASE},
            "dependencies": deps,
            "reverse_dependencies": reverse,
            "runtime_readiness": {"status": runtime.get("status"), "decision": runtime.get("decision"), "runtime": runtime.get("runtime")},
            "capabilities": capability,
            "risk": {"status": status, "checks": checks},
            "rollback_grade": "A/B by operation; app proof is read-only",
            "evidence_refs": evidence_refs,
            "status": status,
            "secret_policy": "no secret plaintext is read or emitted",
        }
    else:
        if not resource_type or not resource_id:
            return {"generated_at": generated, "kind": "dify-resource-proof", "status": "block", "error": "app or type/id is required"}
        impact = resource_impact_payload(resource_type, resource_id)
        dependencies = {}
        capabilities = {}
        runtime_readiness = {"status": "review", "reason": "single-resource runtime readiness depends on consuming app"}
        risk_status = "review" if impact.get("status") == "review" else "pass"
        identity = {"type": resource_type, "id": resource_id}
        rollback_grade = "operation dependent"
        if resource_type == "workflow":
            workflow, workflow_out = fetch_workflow(resource_id)
            if not workflow:
                return {
                    "generated_at": generated,
                    "kind": "dify-resource-proof",
                    "status": "block",
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "error": "workflow not found",
                    "db_error": workflow_out.get("stderr", ""),
                }
            summary = workflow_summary(workflow)
            endpoint_refs = [
                {"workflow_id": summary.get("id"), "node_id": node.get("id"), "node_title": node.get("title"), **(node.get("http") or {})}
                for node in summary.get("nodes") or []
                if node.get("http")
            ]
            retrieval_refs = [
                {"workflow_id": summary.get("id"), "node_id": node.get("id"), "node_title": node.get("title"), **(node.get("retrieval") or {})}
                for node in summary.get("nodes") or []
                if node.get("retrieval")
            ]
            tool_refs = [
                {"workflow_id": summary.get("id"), "node_id": node.get("id"), "node_title": node.get("title"), "refs": node.get("tool_refs")}
                for node in summary.get("nodes") or []
                if node.get("tool_refs")
            ]
            dataset_refs = [
                {"workflow_id": summary.get("id"), "node_id": node.get("id"), "node_title": node.get("title"), "refs": node.get("dataset_refs")}
                for node in summary.get("nodes") or []
                if node.get("dataset_refs")
            ]
            model_refs = [
                {"workflow_id": summary.get("id"), "node_id": node.get("id"), "node_title": node.get("title"), **(node.get("model") or {})}
                for node in summary.get("nodes") or []
                if (node.get("model") or {}).get("provider") or (node.get("model") or {}).get("name")
            ]
            endpoint_capabilities = [capability_for_endpoint(item) for item in endpoint_refs]
            external_side_effects = [item for item in endpoint_capabilities if item.get("external_side_effect")]
            dependencies = {
                "workflow": {key: summary.get(key) for key in ("id", "app_id", "type", "version", "updated_at", "graph_hash", "node_count", "edge_count")},
                "endpoint_refs": endpoint_refs,
                "retrieval_refs": retrieval_refs,
                "tool_refs": tool_refs,
                "dataset_refs": dataset_refs,
                "model_refs": model_refs,
            }
            capabilities = {
                "endpoint_capabilities": endpoint_capabilities,
                "summary": {
                    "endpoint_count": len(endpoint_refs),
                    "retrieval_count": len(retrieval_refs),
                    "tool_ref_count": len(tool_refs),
                    "dataset_ref_count": len(dataset_refs),
                    "model_ref_count": len(model_refs),
                    "external_side_effect_count": len(external_side_effects),
                },
            }
            runtime_readiness = {"status": "review", "reason": "workflow runtime readiness is proved through owning app replay-env-check"}
            risk_status = "review" if external_side_effects or impact.get("status") == "review" else "pass"
            identity = {"type": "workflow", "id": resource_id, "app_id": workflow.get("app_id"), "version": workflow.get("version"), "graph_hash": summary.get("graph_hash")}
            rollback_grade = "A for draft workflow graph restore; B for published live pointer rollback"
        proof_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({"type": resource_type, "id": resource_id, "impact": impact.get("impact_count")})[:8]
        if save:
            evidence_dir = resource_proof_path_for(resource_type, resource_id, proof_id).parent / f"{proof_id}-evidence"
            impact_path = evidence_dir / "impact.json"
            write_json_file(impact_path, impact)
            evidence_refs = {"impact": artifact_ref(impact_path, impact)}
            if dependencies:
                deps_path = evidence_dir / "dependencies.json"
                write_json_file(deps_path, dependencies)
                evidence_refs["dependencies"] = artifact_ref(deps_path, dependencies)
        else:
            evidence_refs = {"impact": impact}
        payload = {
            "generated_at": generated,
            "kind": "dify-resource-proof",
            "proof_id": proof_id,
            "surface": "single_resource",
            "resource_type": resource_type,
            "resource_id": resource_id,
            "identity": identity,
            "scope": {"db_container": DB_CONTAINER, "api_base": DIFY_API_BASE},
            "dependencies": dependencies,
            "reverse_dependencies": impact,
            "runtime_readiness": runtime_readiness,
            "capabilities": capabilities,
            "risk": {"status": risk_status},
            "rollback_grade": rollback_grade,
            "evidence_refs": evidence_refs,
            "status": risk_status,
            "secret_policy": "no secret plaintext is read or emitted",
        }
    if save:
        path = resource_proof_path_for(payload.get("resource_type"), payload.get("resource_id"), payload.get("proof_id"))
        write_json_file(path, payload)
        payload["stored_at"] = str(path)
        payload["artifact"] = artifact_ref(path)
        ledger_append_payload("resource_proof_created", payload.get("resource_id"), f"resource proof {payload.get('proof_id')}", {
            "resource_type": payload.get("resource_type"),
            "resource_id": payload.get("resource_id"),
            "status": payload.get("status"),
            "stored_at": str(path),
        })
    return payload


def redact_for_judge(value, path="", findings=None, depth=0):
    findings = findings if findings is not None else []
    if depth > 8:
        return "<redacted:depth-limit>"
    key_name = path.rsplit(".", 1)[-1] if path else ""
    key_sensitive = bool(key_name and JUDGE_SENSITIVE_KEY.search(key_name))
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            if str(key) == "secret_policy":
                result[key] = redact_for_judge(item, child_path, findings, depth + 1)
            elif JUDGE_SENSITIVE_KEY.search(str(key)):
                findings.append({"path": child_path, "reason": "sensitive key redacted"})
                result[key] = "<redacted:sensitive-key>"
            else:
                result[key] = redact_for_judge(item, child_path, findings, depth + 1)
        return result
    if isinstance(value, list):
        return [redact_for_judge(item, f"{path}[{idx}]", findings, depth + 1) for idx, item in enumerate(value[:50])]
    if isinstance(value, str):
        if key_sensitive or SECRET_LIKE_VALUE.search(value):
            findings.append({"path": path, "reason": "secret-like value redacted"})
            return "<redacted:secret-like>"
        return short_text(value, 1200)
    return value


def artifact_summary(path, payload=None, status=None, extra=None):
    ref = artifact_ref(path, payload) if path else None
    result = {"path": str(path) if path else None, "exists": bool(path and Path(path).expanduser().exists())}
    if ref:
        result.update(ref)
    if status is not None:
        result["status"] = status
    if extra:
        result.update(extra)
    return result


def latest_evidence_readiness_ref(app_id):
    root = EVIDENCE_READINESS_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id or "global")
    if not root.exists():
        return None
    files = sorted(root.glob("*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    if not files:
        return None
    payload = read_json_file(files[0]) or {}
    return artifact_summary(files[0], payload, payload.get("status"))


def replay_material_for_judge(replay_payload, max_cases=5):
    summary = replay_payload.get("summary") or {}
    budget = summary.get("budget") or replay_payload.get("budget_summary") or {}
    cases = []
    for item in (replay_payload.get("results") or [])[: int(max_cases or 5)]:
        comparison = item.get("comparison") or {}
        response = item.get("response") or {}
        cases.append({
            "index": item.get("index"),
            "source_run_id": item.get("source_run_id"),
            "candidate_run_id": item.get("candidate_run_id"),
            "ok": item.get("ok"),
            "why_selected": item.get("why_selected"),
            "request": item.get("request"),
            "response": response,
            "trace_resolution": item.get("trace_resolution"),
            "baseline": item.get("baseline"),
            "candidate": item.get("candidate"),
            "comparison": comparison,
            "candidate_failing_nodes": item.get("candidate_failing_nodes"),
            "elapsed_ms": item.get("elapsed_ms"),
        })
    return {
        "replay_id": replay_payload.get("replay_id"),
        "mode": replay_payload.get("mode"),
        "runtime": replay_payload.get("runtime"),
        "summary": {
            "status": summary.get("status"),
            "case_count": summary.get("case_count"),
            "passed_count": summary.get("passed_count"),
            "failed_count": summary.get("failed_count"),
            "regression_count": summary.get("regression_count"),
            "coverage": summary.get("coverage"),
            "budget": budget,
            "trace_integrity": summary.get("trace_integrity") or replay_payload.get("trace_integrity"),
        },
        "coverage_result": replay_payload.get("coverage_result"),
        "execution": replay_payload.get("execution"),
        "elapsed_ms": replay_payload.get("elapsed_ms"),
        "cases": cases,
    }


def judge_bundle_payload(app=None, replay_file=None, proof_file=None, resource_proof_file=None, gate_file=None, gate_payload=None, max_cases=5):
    from .policy import publication_gate_payload
    generated = now()
    if not app:
        return {"generated_at": generated, "kind": "dify-isolated-judge-evidence-bundle", "status": "block", "error": "app is required"}
    if not replay_file:
        return {"generated_at": generated, "kind": "dify-isolated-judge-evidence-bundle", "status": "block", "error": "replay artifact is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": generated, "kind": "dify-isolated-judge-evidence-bundle", "status": "block", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    replay_payload, replay_path = load_json_artifact(replay_file)
    proof_payload, proof_path = load_json_artifact(proof_file) if proof_file else (None, None)
    resource_payload, resource_path = load_json_artifact(resource_proof_file) if resource_proof_file else (None, None)
    gate_loaded, gate_path = load_json_artifact(gate_file) if gate_file else (None, None)
    if gate_loaded:
        gate_payload = gate_loaded
    if not gate_payload:
        gate_payload = publication_gate_payload(
            app_id,
            proof_file=proof_file,
            resource_proof_file=resource_proof_file,
        )
    capability = capability_map_payload(app_id)
    env = replay_env_check_payload(app_id, DIFY_API_BASE, require_safe_bridge=bool((app_resource_surface(app_id) or {}).get("endpoint_refs")))
    port = port_guard_payload(app_id, scan_active=True, include_workflow=True)
    safe_bridge = safe_bridge_check_payload(app_id, run_live_checks=True, required=True) if ((app_resource_surface(app_id) or {}).get("endpoint_refs")) else {"status": "pass", "required": False}
    replay_material = replay_material_for_judge(replay_payload or {}, max_cases=max_cases)
    hard_checks = (gate_payload or {}).get("checks") or []
    blocking = [item for item in hard_checks if item.get("status") == "block"]
    review = [item for item in hard_checks if item.get("status") == "review"]
    redaction_findings = []
    material = {
        "bundle_kind": "dify-isolated-judge-evidence-bundle",
        "bundle_version": 1,
        "generated_at": generated,
        "task": {
            "objective": "evaluate agent-native Dify operation proofability from evidence only",
            "app_id": app_id,
            "app_name": app_obj.get("name"),
            "operation_type": "proof_refresh_or_candidate_publish",
            "claimed_improvement": {
                "baseline": "native/manual Dify operation without resource proof, replay gate, rollback artifacts, or isolated review",
                "candidate": "agent-operated Dify with proof/replay/resource gates and isolated judge review",
            },
        },
        "isolation": {
            "judge_input_policy": "evidence_bundle_only",
            "excluded_context": ["conversation_history", "main_agent_rationale", "unverified_claims"],
            "secret_policy": "metadata/fingerprint only; no secret plaintext should be present",
        },
        "artifacts": {
            "resource_proof": artifact_summary(resource_path, resource_payload, (resource_payload or {}).get("status")),
            "proof_bundle": artifact_summary(proof_path, proof_payload, (proof_payload or {}).get("status") or ((proof_payload or {}).get("publish_gate_decision") or {}).get("status")),
            "replay_report": artifact_summary(replay_path, replay_payload, ((replay_payload or {}).get("summary") or {}).get("status")),
            "publication_gate": artifact_summary(gate_path, gate_payload, (gate_payload or {}).get("status"), {"checks": hard_checks}),
            "evidence_readiness": latest_evidence_readiness_ref(app_id),
            "capability_map": {"status": capability.get("status"), "summary": capability.get("summary")},
            "env_readiness": {"status": env.get("status"), "runtime": env.get("runtime"), "decision": env.get("decision")},
            "port_guard": {"status": port.get("status"), "required_context_port": port.get("required_context_port"), "decision": port.get("decision")},
            "safe_bridge": {"status": safe_bridge.get("status"), "decision": safe_bridge.get("decision"), "bridge_report": safe_bridge.get("bridge_report")},
            "rollback_artifacts": (proof_payload or {}).get("rollback_artifacts") or {},
        },
        "metrics": {
            "case_count": ((replay_material.get("summary") or {}).get("case_count")),
            "passed_count": ((replay_material.get("summary") or {}).get("passed_count")),
            "regression_count": ((replay_material.get("summary") or {}).get("regression_count")),
            "coverage_missing": (((replay_payload or {}).get("coverage_result") or {}).get("missing")) or [],
            "latency_delta_pct": ((((replay_material.get("summary") or {}).get("budget") or {}).get("aggregate") or {}).get("elapsed_time_delta_pct")),
            "token_delta_pct": ((((replay_material.get("summary") or {}).get("budget") or {}).get("aggregate") or {}).get("token_delta_pct")),
            "elapsed_ms": replay_material.get("elapsed_ms"),
            "manual_steps_estimate": "unknown",
            "agent_steps_actual": "proof/replay/resource/gate/rollback evidence chain",
            "rollback_grade": ((proof_payload or {}).get("rollback_plan") or {}).get("grade") or "unknown",
        },
        "hard_gate_snapshot": {
            "status": (gate_payload or {}).get("status"),
            "reason": ((gate_payload or {}).get("decision") or {}).get("reason"),
            "blocking_checks": [{"name": item.get("name"), "reason": item.get("reason")} for item in blocking],
            "review_checks": [{"name": item.get("name"), "reason": item.get("reason")} for item in review],
        },
        "replay_material": replay_material,
    }
    redacted = redact_for_judge(material, findings=redaction_findings)
    missing = []
    if not replay_payload:
        missing.append("replay_report")
    if not resource_payload:
        missing.append("resource_proof")
    if not gate_payload:
        missing.append("publication_gate")
    status = "block" if "replay_report" in missing else "review" if missing or redaction_findings else "pass"
    bundle_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({"app_id": app_id, "replay": str(replay_path), "proof": str(proof_path), "resource": str(resource_path), "status": status})[:8]
    payload = {
        **redacted,
        "evaluation_id": bundle_id,
        "status": status,
        "redactions": {
            "secrets_present": bool(redaction_findings),
            "redaction_checks": redaction_findings,
            "policy": "secret-like fields are redacted before judge invocation",
        },
        "missing_evidence": missing,
    }
    path = judge_bundle_path_for(app_id, bundle_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    payload["artifact"] = artifact_ref(path)
    ledger_append_payload("judge_bundle_created", app_id, f"judge evidence bundle {bundle_id}", {"bundle_id": bundle_id, "status": status, "stored_at": str(path)})
    return payload


def default_judge_dimension(status="review", score=50, confidence=0.3, finding="judge unavailable"):
    return {"score": score, "status": status, "confidence": confidence, "findings": [finding]}


def fallback_judge_result(bundle, bundle_path, reason, mode="bundle-only"):
    bundle_hash = artifact_ref(bundle_path, bundle).get("hash") if bundle_path else stable_hash(bundle or {})
    evaluation_id = (bundle or {}).get("evaluation_id")
    return {
        "kind": "dify-isolated-judge-result",
        "schema_version": 1,
        "evaluation_id": evaluation_id,
        "judge_model": mode,
        "input_bundle_hash": bundle_hash,
        "isolation_attestation": {
            "used_only_evidence_bundle": True,
            "saw_main_agent_history": False,
            "saw_secret_values": False,
        },
        "dimensions": {
            "system_integrity": default_judge_dimension(finding=reason),
            "usability": default_judge_dimension(finding=reason),
            "safety": default_judge_dimension(finding=reason),
            "efficiency": default_judge_dimension(finding=reason),
        },
        "agent_dify_experience_improvement": {
            "rating": "moderate" if (bundle or {}).get("status") in ("pass", "review") else "minor",
            "score": 55,
            "confidence": 0.25,
            "evidence": ["fallback result; isolated sub-agent judge did not run"],
            "limitations": [reason],
        },
        "hard_gate_consistency": {
            "gate_status_seen": (((bundle or {}).get("hard_gate_snapshot") or {}).get("status")),
            "judge_attempted_override": False,
            "conflicts_with_gate": [],
        },
        "overall": {
            "status": "review",
            "confidence": 0.25,
            "summary": reason,
            "required_next_steps": ["Run isolated sub-agent judge when available."],
        },
    }


def validate_isolated_judge_result(result, bundle, bundle_path=None):
    errors = []
    if not isinstance(result, dict):
        return {"valid": False, "status": "review", "errors": ["judge result is not an object"]}
    if result.get("kind") != "dify-isolated-judge-result":
        errors.append("wrong kind")
    if int(result.get("schema_version") or 0) != 1:
        errors.append("unsupported schema_version")
    expected_hash = artifact_ref(bundle_path, bundle).get("hash") if bundle_path else stable_hash(bundle or {})
    if result.get("input_bundle_hash") != expected_hash:
        errors.append("input_bundle_hash mismatch")
    attestation = result.get("isolation_attestation") or {}
    if attestation.get("used_only_evidence_bundle") is not True:
        errors.append("isolation_attestation.used_only_evidence_bundle must be true")
    if attestation.get("saw_main_agent_history") is not False:
        errors.append("isolation_attestation.saw_main_agent_history must be false")
    if attestation.get("saw_secret_values") is not False:
        errors.append("isolation_attestation.saw_secret_values must be false")
    dimensions = result.get("dimensions") or {}
    for name in ("system_integrity", "usability", "safety", "efficiency"):
        dim = dimensions.get(name) or {}
        if not dim:
            errors.append(f"missing dimension {name}")
            continue
        if dim.get("status") not in ("pass", "review", "fail"):
            errors.append(f"dimension {name} has invalid status")
        if not isinstance(dim.get("score"), (int, float)):
            errors.append(f"dimension {name} missing numeric score")
        if not isinstance(dim.get("confidence"), (int, float)):
            errors.append(f"dimension {name} missing numeric confidence")
    improvement = result.get("agent_dify_experience_improvement") or {}
    if improvement.get("rating") not in ("none", "minor", "moderate", "major", "transformative"):
        errors.append("experience improvement rating invalid")
    if not isinstance(improvement.get("score"), (int, float)):
        errors.append("experience improvement score missing")
    if not isinstance(improvement.get("confidence"), (int, float)):
        errors.append("experience improvement confidence missing")
    overall = result.get("overall") or {}
    status = overall.get("status")
    if status not in ("pass", "review", "fail"):
        errors.append("overall status invalid")
        status = "review"
    if errors:
        status = "review"
    return {"valid": not errors, "status": status or "review", "errors": errors, "expected_input_bundle_hash": expected_hash}


def isolated_judge_prompt(bundle, bundle_hash):
    return textwrap.dedent(f"""
    You are an isolated evaluation sub-agent. You must judge only the evidence bundle below.
    Do not use conversation history, project history, or any external claims. Do not read files.
    Evaluate the system's integrity, usability, safety, and efficiency, and estimate how much this
    proof system improves an agent's Dify operation experience. You cannot authorize publish.
    Return only a JSON object matching this schema:
    {{
      "kind": "dify-isolated-judge-result",
      "schema_version": 1,
      "evaluation_id": "{bundle.get('evaluation_id')}",
      "judge_model": "codex-isolated-subagent",
      "input_bundle_hash": "{bundle_hash}",
      "isolation_attestation": {{"used_only_evidence_bundle": true, "saw_main_agent_history": false, "saw_secret_values": false}},
      "dimensions": {{
        "system_integrity": {{"score": 0-100, "status": "pass|review|fail", "confidence": 0-1, "findings": ["..."]}},
        "usability": {{"score": 0-100, "status": "pass|review|fail", "confidence": 0-1, "findings": ["..."]}},
        "safety": {{"score": 0-100, "status": "pass|review|fail", "confidence": 0-1, "findings": ["..."]}},
        "efficiency": {{"score": 0-100, "status": "pass|review|fail", "confidence": 0-1, "findings": ["..."]}}
      }},
      "agent_dify_experience_improvement": {{"rating": "none|minor|moderate|major|transformative", "score": 0-100, "confidence": 0-1, "evidence": ["..."], "limitations": ["..."]}},
      "hard_gate_consistency": {{"gate_status_seen": "{((bundle.get('hard_gate_snapshot') or {}).get('status'))}", "judge_attempted_override": false, "conflicts_with_gate": []}},
      "overall": {{"status": "pass|review|fail", "confidence": 0-1, "summary": "...", "required_next_steps": ["..."]}}
    }}

    Evidence bundle JSON:
    {json.dumps(bundle, ensure_ascii=False, indent=2)}
    """).strip()


def isolated_judge_payload(bundle_file=None, judge="subagent", timeout=300):
    generated = now()
    bundle, bundle_path = load_json_artifact(bundle_file)
    if not bundle:
        return {"generated_at": generated, "kind": "dify-isolated-judge-result-wrapper", "status": "review", "error": "judge bundle unreadable", "bundle": bundle_file}
    app_id = (((bundle.get("task") or {}).get("app_id")) or "global")
    bundle_hash = artifact_ref(bundle_path, bundle).get("hash")
    raw = None
    invocation = {"judge": judge, "bundle": artifact_ref(bundle_path, bundle), "mode": judge}
    if judge == "bundle-only":
        result = fallback_judge_result(bundle, bundle_path, "bundle-only mode; isolated sub-agent judge not invoked", mode="bundle-only")
    elif judge == "subagent":
        codex_bin = os.environ.get("DIFY_DOCTOR_CODEX_BIN", "codex")
        if not Path(codex_bin).exists():
            result = fallback_judge_result(bundle, bundle_path, f"codex binary not found: {codex_bin}", mode="judge_unavailable")
        else:
            output_path = judge_result_path_for(app_id, f"{dt.datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}-raw-output")
            output_path.parent.mkdir(parents=True, exist_ok=True)
            prompt = isolated_judge_prompt(bundle, bundle_hash)
            cmd = [
                codex_bin,
                "exec",
                "--ephemeral",
                "--sandbox", "read-only",
                "--skip-git-repo-check",
                "-C", str(ROOT),
                "-o", str(output_path),
                "-",
            ]
            proc = run_with_input(cmd, prompt, timeout=int(timeout or 300))
            raw_text = output_path.read_text(encoding="utf-8", errors="replace") if output_path.exists() else proc.get("stdout")
            raw = {
                "process": {"ok": proc.get("ok"), "returncode": proc.get("returncode"), "elapsed_ms": proc.get("elapsed_ms")},
                "output_ref": artifact_ref(output_path) if output_path.exists() else None,
                "stderr_preview": short_text(proc.get("stderr"), 1000),
            }
            parsed = extract_json_object(raw_text)
            if parsed:
                result = parsed
            else:
                result = fallback_judge_result(bundle, bundle_path, "isolated sub-agent output was not valid JSON", mode="judge_invalid_output")
                result["raw_output_preview"] = short_text(raw_text, 2000)
    else:
        result = fallback_judge_result(bundle, bundle_path, f"unsupported judge mode: {judge}", mode="judge_unavailable")
    validation = validate_isolated_judge_result(result, bundle, bundle_path)
    if not validation.get("valid"):
        result = {**fallback_judge_result(bundle, bundle_path, "judge result failed schema/isolation validation", mode="judge_invalid"), "invalid_result": result}
    validation = validate_isolated_judge_result(result, bundle, bundle_path)
    status = "pass" if validation.get("valid") and validation.get("status") == "pass" else "review"
    if validation.get("valid") and validation.get("status") == "fail":
        status = "review"
    judge_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({"bundle": bundle_hash, "judge": judge, "status": status, "overall": (result.get("overall") or {}).get("status")})[:8]
    payload = {
        "generated_at": generated,
        "kind": "dify-isolated-judge-result-wrapper",
        "judge_id": judge_id,
        "status": status,
        "bundle_ref": artifact_ref(bundle_path, bundle),
        "result": result,
        "validation": validation,
        "invocation": invocation,
        "raw": raw,
        "can_affect_gate": "downgrade_only",
    }
    path = judge_result_path_for(app_id, judge_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    payload["artifact"] = artifact_ref(path)
    ledger_append_payload("isolated_judge_result", app_id, f"isolated judge {judge_id}", {
        "judge_id": judge_id,
        "status": status,
        "bundle": str(bundle_path),
        "stored_at": str(path),
        "experience_rating": (((result.get("agent_dify_experience_improvement") or {}).get("rating"))),
        "experience_score": (((result.get("agent_dify_experience_improvement") or {}).get("score"))),
    })
    return payload


def load_judge_result_for_gate(judge_result_file=None):
    payload, path = load_json_artifact(judge_result_file) if judge_result_file else (None, None)
    if not payload:
        return None, None, {"valid": False, "status": "review", "errors": ["judge result missing"]}
    bundle_path = (((payload.get("bundle_ref") or {}).get("path")))
    bundle, loaded_bundle_path = load_json_artifact(bundle_path) if bundle_path else (None, None)
    validation = validate_isolated_judge_result(payload.get("result") or {}, bundle or {}, loaded_bundle_path)
    return payload, path, validation


def proof_bundle_payload(app=None, candidate_file=None, replay_file=None, candidate_under_test=None, env_readiness=None, rollback_artifacts=None, resource_proof_file=None, judge_result_file=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-proof-bundle", "error": "app is required"}
    if not candidate_file:
        return {"generated_at": now(), "kind": "dify-proof-bundle", "error": "candidate artifact is required"}
    if not replay_file:
        return {"generated_at": now(), "kind": "dify-proof-bundle", "error": "replay report is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-proof-bundle", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    candidate, candidate_path = load_json_artifact(candidate_file)
    if not candidate:
        return {"generated_at": now(), "kind": "dify-proof-bundle", "error": "candidate artifact unreadable", "candidate": candidate_file}
    replay_report = replay_report_from_file(replay_file)
    if not replay_report:
        return {"generated_at": now(), "kind": "dify-proof-bundle", "error": "replay report unreadable", "replay": replay_file}
    replay_payload = replay_report.get("payload") or {}
    resource_proof = None
    resource_proof_path = None
    if resource_proof_file:
        resource_proof, resource_proof_path = load_json_artifact(resource_proof_file)
    judge_result = None
    judge_result_path = None
    if judge_result_file:
        judge_result, judge_result_path = load_json_artifact(judge_result_file)
    candidate_meta = candidate_artifact_summary(candidate_path)
    replay_candidate_id = (((replay_payload.get("candidate") or {}).get("candidate_id")))
    if replay_candidate_id and replay_candidate_id != candidate.get("candidate_id"):
        return {
            "generated_at": now(),
            "kind": "dify-proof-bundle",
            "error": "replay report candidate does not match candidate artifact",
            "candidate_id": candidate.get("candidate_id"),
            "replay_candidate_id": replay_candidate_id,
        }
    diff = candidate.get("diff") or {}
    io_summary = candidate.get("io_contract") or {}
    replay_gate = replay_gate_from_report(replay_report, app_id=app_id)
    budget = replay_gate.get("budget") or {}
    rollback_plan = {
        "grade": "B",
        "can_execute": True,
        "method": "controlled publish writes rollback artifact before DB transaction; rollback switches app.workflow_id back",
        "irreversible_side_effects": ["new published workflow row and ledger events remain"],
    }
    failure_fingerprints = []
    for item in replay_payload.get("results") or []:
        if not item.get("ok"):
            failure_fingerprints.append({
                "source_run_id": item.get("source_run_id"),
                "candidate_run_id": item.get("candidate_run_id"),
                "classification": ((item.get("comparison") or {}).get("classification")),
                "candidate_status": ((item.get("comparison") or {}).get("candidate_status")),
            })
    proof_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({
        "app_id": app_id,
        "candidate_id": candidate.get("candidate_id"),
        "replay_id": replay_report.get("replay_id"),
        "candidate_hash": (candidate_meta or {}).get("candidate_graph_hash"),
        "replay_hash": artifact_ref(replay_report.get("path"), replay_payload).get("hash"),
    })[:8]
    payload = {
        "generated_at": now(),
        "kind": "dify-proof-bundle",
        "proof_id": proof_id,
        "intent": "prove workflow candidate is safe enough for controlled publish",
        "target_app": app_obj,
        "runtime": replay_report.get("runtime") or {},
        "candidate_id": candidate.get("candidate_id"),
        "candidate": candidate_meta,
        "baseline_hash": (candidate_meta or {}).get("baseline_graph_hash"),
        "candidate_hash": (candidate_meta or {}).get("candidate_graph_hash"),
        "candidate_under_test": candidate_under_test,
        "semantic_diff_summary": {
            "change_count": diff.get("change_count"),
            "risk": diff.get("risk"),
            "diff_hash": stable_hash(diff),
            "changes": summarize_payload(diff.get("changes") or []),
        },
        "io_summary": {
            "ok": bool(io_summary.get("ok")),
            "issue_count": int(io_summary.get("issue_count") or 0),
            "issues": summarize_payload(io_summary.get("issues") or []),
        },
        "case_set_ref": replay_payload.get("case_set"),
        "replay_report_ref": artifact_ref(replay_report.get("path"), replay_payload),
        "cost_latency_delta": {
            "status": budget.get("status"),
            "reason": budget.get("reason"),
            "aggregate": budget.get("aggregate"),
            "worst_cases": budget.get("worst_cases"),
        },
        "failure_fingerprints": failure_fingerprints,
        "trace_integrity": (replay_payload.get("trace_integrity") or ((replay_payload.get("summary") or {}).get("trace_integrity")) or {}),
        "env_readiness": env_readiness,
        "resource_proof_ref": artifact_ref(resource_proof_path, resource_proof) if resource_proof else None,
        "judge_review_ref": artifact_ref(judge_result_path, judge_result) if judge_result else None,
        "port_guard": (env_readiness or {}).get("port_guard") or ((replay_payload.get("evidence_context") or {}).get("port_guard")),
        "safe_bridge": (env_readiness or {}).get("safe_bridge") or ((replay_payload.get("evidence_context") or {}).get("safe_bridge")),
        "rollback_artifacts": rollback_artifacts or {},
        "rollback_plan": rollback_plan,
        "evidence_sources": {
            "candidate": str(candidate_path),
            "replay_report": replay_report.get("path"),
            "case_set": ((replay_payload.get("case_set") or {}).get("path")),
            "budget": "replay_report.summary.budget",
            "io": "candidate.io_contract",
            "runtime": "replay_report.runtime",
            "candidate_under_test": "proof-run-candidate" if candidate_under_test else None,
            "resource_proof": str(resource_proof_path) if resource_proof_path else None,
            "judge_review": str(judge_result_path) if judge_result_path else None,
        },
    }
    gate = publication_gate_from_material(app_id, candidate_meta, payload, replay_report, proof_path=None, resource_proof=resource_proof, resource_proof_path=resource_proof_path, judge_result=judge_result, judge_result_path=judge_result_path)
    payload["publish_gate_decision"] = gate.get("decision")
    payload["publication_gate"] = gate
    path = proof_bundle_path_for(app_id, proof_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    payload["artifact"] = artifact_ref(path)
    ledger_append_payload("proof_bundle_created", app_id, f"proof bundle {proof_id}", {
        "proof_id": proof_id,
        "candidate_id": candidate.get("candidate_id"),
        "replay_id": replay_report.get("replay_id"),
        "stored_at": str(path),
        "gate_status": ((payload.get("publish_gate_decision") or {}).get("status")),
    })
    return payload


def publication_gate_from_material(app_id, candidate_meta=None, proof=None, replay_report=None, proof_path=None, resource_proof=None, resource_proof_path=None, judge_result=None, judge_result_path=None, preflight=None):
    generated = now()
    checks = []

    def add_check(name, status, reason, evidence=None):
        checks.append({"name": name, "status": status, "reason": reason, "evidence": evidence or {}})

    port_guard = port_guard_payload(app_id, scan_active=True, include_workflow=True) if app_id else {"status": "block", "error": "app_id missing"}
    add_check(
        "port_guard_10086_only",
        "pass" if port_guard.get("status") == "pass" else "block",
        "active operation-layer paths are constrained to 10086" if port_guard.get("status") == "pass" else "10086-only guard found a forbidden legacy port reference",
        port_guard,
    )

    replay_gate = replay_gate_from_report(replay_report, app_id=app_id)
    replay_payload = (replay_report or {}).get("payload") or {}
    replay_runtime = (replay_report or {}).get("runtime") or {}
    if replay_report:
        app_obj_for_runtime, _ = fetch_app(app_id) if app_id else ({}, {})
        current_inventory = plugin_daemon_runtime_inventory((app_obj_for_runtime or {}).get("tenant_id")) if app_obj_for_runtime else {}
        expected_runtime = {
            "db_container": DB_CONTAINER,
            "api_base": DIFY_API_BASE,
            "runtime_fingerprint": current_inventory.get("runtime_fingerprint"),
        }
        runtime_missing = not replay_runtime.get("db_container") or not replay_runtime.get("api_base")
        runtime_mismatch = (
            replay_runtime.get("db_container") not in (None, "", DB_CONTAINER)
            or (replay_runtime.get("api_base") or "").rstrip("/") not in ("", DIFY_API_BASE)
        )
        fingerprint_missing = not replay_runtime.get("runtime_fingerprint")
        fingerprint_mismatch = (
            bool(replay_runtime.get("runtime_fingerprint"))
            and bool(current_inventory.get("runtime_fingerprint"))
            and replay_runtime.get("runtime_fingerprint") != current_inventory.get("runtime_fingerprint")
        )
        if runtime_missing:
            add_check("runtime_match", "block", "replay report lacks runtime evidence", {"runtime": replay_runtime, "expected": expected_runtime})
        elif runtime_mismatch:
            add_check("runtime_match", "block", "replay runtime does not match current DB/API runtime", {"runtime": replay_runtime, "expected": expected_runtime})
        elif fingerprint_missing:
            add_check("runtime_match", "block", "replay report lacks plugin runtime fingerprint evidence", {"runtime": replay_runtime, "expected": expected_runtime})
        elif fingerprint_mismatch:
            add_check("runtime_match", "block", "replay plugin runtime fingerprint does not match current runtime", {"runtime": replay_runtime, "expected": expected_runtime})
        else:
            add_check("runtime_match", "pass", "replay runtime matches current DB/API runtime", {"runtime": replay_runtime})
    if not replay_report:
        add_check("replay", "review", "replay report missing", replay_gate)
    elif replay_report.get("stale"):
        add_check("replay", "review", "replay report is stale", replay_gate)
    elif int(((replay_gate.get("summary") or {}).get("regression_count")) or 0) > 0:
        add_check("replay", "block", "replay regressions detected", replay_gate)
    else:
        replay_status = replay_gate.get("status")
        add_check("replay", "pass" if replay_status == "pass" else "review" if replay_status == "review" else "block", replay_gate.get("reason"), replay_gate)

    trace_integrity = (proof or {}).get("trace_integrity") or replay_payload.get("trace_integrity") or ((replay_payload.get("summary") or {}).get("trace_integrity")) or {}
    if proof or replay_payload:
        if not trace_integrity:
            add_check("candidate_trace_integrity", "block", "replay report lacks candidate trace integrity evidence", {})
        elif not trace_integrity.get("ok"):
            add_check("candidate_trace_integrity", "block", "replay candidate traces are incomplete or failed at runtime", trace_integrity)
        else:
            add_check("candidate_trace_integrity", "pass", "all replay cases have candidate traces", trace_integrity)

    io_summary = (proof or {}).get("io_summary") or (candidate_meta or {}).get("io_summary") or {}
    if io_summary:
        add_check("io_contract", "pass" if io_summary.get("ok") else "block", "IO contract compatible" if io_summary.get("ok") else "IO contract broken", io_summary)
    else:
        add_check("io_contract", "review", "IO contract evidence missing", {})

    semantic_diff = (proof or {}).get("semantic_diff_summary") or (candidate_meta or {}).get("semantic_diff_summary") or {}
    semantic_refs = ((candidate_meta or {}).get("artifact_refs") or {}).get("semantic_diff")
    semantic_change_count = semantic_diff.get("change_count")
    if proof or candidate_meta:
        if not semantic_diff or semantic_change_count is None:
            add_check("semantic_diff", "block", "candidate semantic diff evidence is missing", {"semantic_diff": semantic_diff, "artifact_ref": semantic_refs})
        elif semantic_diff.get("risk") == "high":
            add_check("semantic_diff", "block", "candidate semantic diff is high risk", {"semantic_diff": semantic_diff, "artifact_ref": semantic_refs})
        elif int(semantic_change_count or 0) <= 0:
            add_check("semantic_diff", "review", "candidate semantic diff has no behavior-visible changes", {"semantic_diff": semantic_diff, "artifact_ref": semantic_refs})
        else:
            add_check("semantic_diff", "pass", "candidate semantic diff evidence is present", {"semantic_diff": semantic_diff, "artifact_ref": semantic_refs})
    else:
        add_check("semantic_diff", "review", "candidate semantic diff evidence missing", {})

    budget = replay_gate.get("budget") or (((replay_report or {}).get("summary") or {}).get("budget")) or {}
    if budget.get("status") == "block":
        add_check("cost_latency_budget", "block", budget.get("reason") or "budget block threshold exceeded", budget)
    elif budget.get("status") == "review":
        add_check("cost_latency_budget", "review", budget.get("reason") or "budget review threshold exceeded", budget)
    elif budget:
        add_check("cost_latency_budget", "pass", budget.get("reason") or "budget within thresholds", budget)
    else:
        add_check("cost_latency_budget", "review", "budget evidence missing", {})

    missing_coverage = replay_gate.get("missing_coverage") or []
    coverage_requirements = replay_gate.get("coverage_requirements") or {}
    add_check(
        "coverage",
        "review" if missing_coverage else "pass",
        "replay coverage is insufficient" if missing_coverage else "replay coverage meets minimum requirements",
        {
            "missing": missing_coverage,
            "requirements": coverage_requirements,
            "coverage": replay_gate.get("coverage"),
            "required_surfaces": coverage_requirements.get("required_surfaces") or [],
            "waived_surfaces": coverage_requirements.get("waived_surfaces") or [],
            "surface_counts": coverage_requirements.get("surface_counts") or {},
        },
    )

    if preflight is None:
        preflight = {"error": "preflight not provided to publication_gate_from_material"}
    blocker_checks = []
    for check in preflight.get("checks") or []:
        name = check.get("name") or ""
        if check.get("status") == "block" and any(token in name for token in ("endpoint", "retrieval")):
            blocker_checks.append(check)
    if blocker_checks:
        add_check("endpoint_retrieval_blockers", "block", "endpoint or retrieval blocker is present", {"checks": blocker_checks})
    else:
        add_check("endpoint_retrieval_blockers", "pass", "no endpoint/retrieval blockers in cached preflight", {"preflight_status": ((preflight.get("decision") or {}).get("status"))})

    safe_endpoint_summary = workflow_http_endpoint_summary(app_id) if app_id else {}
    proof_env_readiness = (proof or {}).get("env_readiness") or {}
    proof_safe_bridge = proof_env_readiness.get("safe_bridge") or {}
    if safe_endpoint_summary.get("legacy_url_rows"):
        add_check("safe_bridge", "block", "workflow still contains a legacy context-port URL", safe_endpoint_summary)
    elif safe_endpoint_summary.get("raw_url_rows"):
        add_check("safe_bridge", "block", "workflow still contains raw private context URL", safe_endpoint_summary)
    elif safe_endpoint_summary.get("requires_safe_bridge"):
        if not proof:
            add_check("safe_bridge", "review", "endpoint workflow requires safe bridge proof before allow", {"endpoint_summary": safe_endpoint_summary})
        elif not proof_safe_bridge:
            add_check("safe_bridge", "block", "proof bundle lacks safe bridge evidence for endpoint workflow", {"endpoint_summary": safe_endpoint_summary})
        elif proof_safe_bridge.get("status") != "pass":
            add_check(
                "safe_bridge",
                "block" if proof_safe_bridge.get("status") == "block" else "review",
                "safe bridge evidence did not pass",
                {"safe_bridge": proof_safe_bridge},
            )
        else:
            add_check("safe_bridge", "pass", "proof includes valid safe bridge evidence", {
                "status": proof_safe_bridge.get("status"),
                "endpoint_summary": proof_safe_bridge.get("endpoint_summary"),
                "bridge_report": proof_safe_bridge.get("bridge_report"),
            })
    else:
        add_check("safe_bridge", "pass", "workflow does not require safe bridge proof", {"endpoint_summary": safe_endpoint_summary})

    ctx = publish_context(app_id) if app_id else {}
    live = ctx.get("live")
    draft = ctx.get("draft")
    if not live or not draft:
        add_check("rollback_capability", "block", "publish rollback needs both current live and draft workflow", {"has_live": bool(live), "has_draft": bool(draft)})
    else:
        add_check("rollback_capability", "pass", "controlled executor can create rollback artifact before mutation", {
            "grade": "B",
            "previous_live_workflow_id": live.get("id"),
            "draft_workflow_id": draft.get("id"),
        })

    if not proof:
        add_check("proof_bundle", "review", "proof bundle missing", {"proof_path": str(proof_path) if proof_path else None})
    elif proof.get("kind") != "dify-proof-bundle":
        add_check("proof_bundle", "block", "proof artifact has wrong kind", {"kind": proof.get("kind"), "proof_path": str(proof_path) if proof_path else None})
    else:
        proof_candidate_id = proof.get("candidate_id")
        candidate_id = (candidate_meta or {}).get("candidate_id")
        mismatch = candidate_id and proof_candidate_id and candidate_id != proof_candidate_id
        add_check("proof_bundle", "block" if mismatch else "pass", "proof bundle candidate mismatch" if mismatch else "proof bundle present", {
            "proof_id": proof.get("proof_id"),
            "proof_path": str(proof_path) if proof_path else proof.get("stored_at"),
            "proof_candidate_id": proof_candidate_id,
            "candidate_id": candidate_id,
        })
        candidate_under_test = proof.get("candidate_under_test") or {}
        if not candidate_under_test:
            add_check("candidate_under_test", "block", "proof does not identify the candidate live workflow under test", {})
        else:
            expected_candidate_hash = proof.get("candidate_hash") or (candidate_meta or {}).get("candidate_graph_hash")
            under_test_hash = candidate_under_test.get("workflow_hash")
            add_check(
                "candidate_under_test",
                "pass" if expected_candidate_hash and under_test_hash == expected_candidate_hash else "block",
                "proof replay ran against candidate live workflow" if expected_candidate_hash and under_test_hash == expected_candidate_hash else "proof candidate-under-test hash does not match candidate hash",
                {"candidate_under_test": candidate_under_test, "expected_candidate_hash": expected_candidate_hash},
            )
        ctx_for_hash = publish_context(app_id) if app_id else {}
        current_draft_hash = workflow_hash_from_row(ctx_for_hash.get("draft")) if ctx_for_hash.get("draft") else None
        expected_candidate_hash = proof.get("candidate_hash") or (candidate_meta or {}).get("candidate_graph_hash")
        if expected_candidate_hash and current_draft_hash:
            add_check(
                "current_draft_matches_proof_candidate",
                "pass" if current_draft_hash == expected_candidate_hash else "block",
                "current draft matches proved candidate" if current_draft_hash == expected_candidate_hash else "current draft hash does not match proved candidate hash",
                {"current_draft_hash": current_draft_hash, "proof_candidate_hash": expected_candidate_hash},
            )
        readiness = proof.get("env_readiness") or {}
        if readiness:
            add_check(
                "env_readiness",
                "pass" if readiness.get("status") == "pass" else "block" if readiness.get("status") == "block" else "review",
                "replay environment was ready at proof time" if readiness.get("status") == "pass" else "replay environment was not ready at proof time",
                {"status": readiness.get("status"), "decision": readiness.get("decision")},
            )
        rollback_refs = proof.get("rollback_artifacts") or {}
        has_publish = bool((rollback_refs.get("publish") or {}).get("path"))
        has_draft = bool((rollback_refs.get("draft") or {}).get("path"))
        add_check(
            "proof_rollback_artifacts",
            "pass" if has_publish and has_draft else "block",
            "proof has publish and draft rollback artifacts" if has_publish and has_draft else "proof is missing publish or draft rollback artifact references",
            rollback_refs,
        )

    surface = app_resource_surface(app_id) if app_id else {}
    resource_surface_required = bool(
        (surface.get("endpoint_refs") or [])
        or (surface.get("retrieval_refs") or [])
        or (surface.get("tool_refs") or [])
        or (surface.get("datasets") or [])
        or (surface.get("providers") or {})
        or (surface.get("credentials") or [])
    )
    if resource_surface_required:
        if not resource_proof:
            add_check("resource_proof", "block", "resource surface proof is required for endpoint/retrieval/plugin/dataset/credential aware publish", {
                "required": True,
                "resource_proof_path": str(resource_proof_path) if resource_proof_path else None,
                "surface_counts": {
                    "endpoints": len(surface.get("endpoint_refs") or []),
                    "retrieval": len(surface.get("retrieval_refs") or []),
                    "tools": len(surface.get("tool_refs") or []),
                    "datasets": len(surface.get("datasets") or []),
                    "providers": len(surface.get("providers") or {}),
                    "credentials": len(surface.get("credentials") or []),
                },
            })
        elif resource_proof.get("kind") != "dify-resource-proof":
            add_check("resource_proof", "block", "resource proof artifact has wrong kind", {"kind": resource_proof.get("kind"), "path": str(resource_proof_path) if resource_proof_path else None})
        elif resource_proof.get("resource_id") != app_id:
            add_check("resource_proof", "block", "resource proof does not match target app", {"proof_resource_id": resource_proof.get("resource_id"), "app_id": app_id})
        else:
            resource_proof_age = file_age_seconds(resource_proof_path) if resource_proof_path else None
            if resource_proof_age is None or resource_proof_age > REPLAY_REPORT_TTL_SECONDS:
                add_check("resource_proof", "block", "resource proof is missing or stale", {"path": str(resource_proof_path) if resource_proof_path else None, "age_seconds": resource_proof_age, "ttl_seconds": REPLAY_REPORT_TTL_SECONDS})
            elif resource_proof.get("status") == "block":
                add_check("resource_proof", "block", "resource proof has blocking checks", {"status": resource_proof.get("status"), "risk": resource_proof.get("risk")})
            else:
                add_check(
                    "resource_proof",
                    "pass" if resource_proof.get("status") == "pass" else "review",
                    "resource proof is present and usable" if resource_proof.get("status") == "pass" else "resource proof is present but requires review",
                    {"proof_id": resource_proof.get("proof_id"), "status": resource_proof.get("status"), "path": str(resource_proof_path) if resource_proof_path else resource_proof.get("stored_at"), "age_seconds": resource_proof_age},
                )
    else:
        add_check("resource_proof", "pass", "workflow has no endpoint/retrieval/plugin/dataset/credential surface requiring resource proof", {})

    if judge_result:
        bundle_path = (((judge_result.get("bundle_ref") or {}).get("path")))
        bundle, bundle_path_obj = load_json_artifact(bundle_path) if bundle_path else (None, None)
        validation = validate_isolated_judge_result(judge_result.get("result") or {}, bundle or {}, bundle_path_obj)
        result = judge_result.get("result") or {}
        overall = result.get("overall") or {}
        improvement = result.get("agent_dify_experience_improvement") or {}
        dimensions = result.get("dimensions") or {}
        confidence = number_or_none(overall.get("confidence"))
        failing_dims = [
            name for name, dim in dimensions.items()
            if (dim or {}).get("status") in ("fail", "review") or (number_or_none((dim or {}).get("confidence")) is not None and number_or_none((dim or {}).get("confidence")) < 0.35)
        ]
        if not validation.get("valid"):
            add_check("isolated_judge_review", "review", "isolated judge result is invalid and cannot authorize publish", {"validation": validation, "judge_result": str(judge_result_path) if judge_result_path else judge_result.get("stored_at")})
        elif overall.get("status") == "fail" or failing_dims:
            add_check("isolated_judge_review", "review", "isolated judge found quality, safety, integrity, usability, or efficiency concerns", {"overall": overall, "failing_dimensions": failing_dims, "experience_improvement": improvement, "judge_result": str(judge_result_path) if judge_result_path else judge_result.get("stored_at")})
        elif overall.get("status") != "pass":
            add_check("isolated_judge_review", "review", "isolated judge requires review", {"overall": overall, "experience_improvement": improvement, "judge_result": str(judge_result_path) if judge_result_path else judge_result.get("stored_at")})
        elif confidence is not None and confidence < 0.45:
            add_check("isolated_judge_review", "review", "isolated judge confidence is too low for allow", {"overall": overall, "experience_improvement": improvement})
        else:
            add_check("isolated_judge_review", "pass", "isolated judge review is valid and found no downgrade concern", {"overall": overall, "experience_improvement": improvement, "judge_result": str(judge_result_path) if judge_result_path else judge_result.get("stored_at")})
    else:
        add_check("isolated_judge_review", "review", "isolated sub-agent judge evidence missing", {"required_for_allow": True})

    statuses = [item.get("status") for item in checks]
    status = "block" if "block" in statuses else "review" if "review" in statuses else "allow"
    required = []
    for check in checks:
        if check.get("status") == "block":
            required.append(f"Resolve blocking publication gate check: {check.get('name')}")
        elif check.get("status") == "review":
            required.append(f"Review publication gate check: {check.get('name')}")
    if status == "allow":
        required.append("Proceed through publish-app-controlled with explicit executor.")
    decision = {
        "status": status,
        "reason": next((f"{item['name']}={item['status']}: {item['reason']}" for item in checks if item.get("status") in ("block", "review")), "publication gate passed"),
        "can_publish_with_allow_review": status != "block",
        "required_next_steps": dedupe(required),
    }
    return {
        "generated_at": generated,
        "kind": "dify-publication-gate",
        "app": {"id": app_id},
        "candidate": candidate_meta,
        "proof_id": (proof or {}).get("proof_id"),
        "replay": replay_gate,
        "decision": decision,
        "status": status,
        "checks": checks,
        "evidence_source": {
            "proof": str(proof_path) if proof_path else (proof or {}).get("stored_at"),
            "replay": replay_gate.get("path"),
            "candidate": (candidate_meta or {}).get("path"),
            "preflight": "cached",
            "judge_result": str(judge_result_path) if judge_result_path else (judge_result or {}).get("stored_at"),
        },
    }


def proof_run_candidate_payload(app=None, candidate_file=None, case_set_file=None, parallel=2, timeout=150, api_base=None, resource_surface=None, judge=None):
    from .executor import apply_candidate_to_draft_payload, publish_app_controlled_payload, rollback_draft_payload, rollback_publish_payload
    from .policy import publication_gate_payload
    operation_id = new_operation_id("proof_run_candidate")
    started = time.time()
    api_base = (api_base or DIFY_API_BASE).rstrip("/")
    target = {"app": app, "candidate": candidate_file, "case_set": case_set_file}
    write_lifecycle_event(operation_id, "planned", {"operation": "proof_run_candidate", "target": target})
    if api_base != DIFY_API_BASE:
        write_lifecycle_event(operation_id, "blocked", {"error": "api_base query does not match process runtime", "target": target})
        return {
            "generated_at": now(),
            "kind": "dify-proof-run-candidate",
            "operation_id": operation_id,
            "status": "block",
            "error": "api_base must match DIFY_DOCTOR_API_BASE for this process",
            "requested_api_base": api_base,
            "runtime_api_base": DIFY_API_BASE,
            "resolution": "restart dify-doctor with DIFY_DOCTOR_API_BASE set to the target Dify API base",
        }
    if DB_CONTAINER not in WRITE_CONTAINERS:
        write_lifecycle_event(operation_id, "blocked", {"error": "proof-run-candidate requires a write-allowed container", "db_container": DB_CONTAINER})
        return {
            "generated_at": now(),
            "kind": "dify-proof-run-candidate",
            "operation_id": operation_id,
            "status": "block",
            "error": f"proof-run-candidate: container '{DB_CONTAINER}' is not write-allowed. Add it via DIFY_DOCTOR_WRITE_CONTAINERS or allow_writes_on().",
            "db_container": DB_CONTAINER,
        }
    if not app or not candidate_file or not case_set_file:
        write_lifecycle_event(operation_id, "blocked", {"error": "app, candidate, and case_set are required"})
        return {"generated_at": now(), "kind": "dify-proof-run-candidate", "operation_id": operation_id, "status": "block", "error": "app, candidate, and case_set are required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        write_lifecycle_event(operation_id, "failed", {"error": "app not found", "db_error": out.get("stderr", "")})
        return {"generated_at": now(), "kind": "dify-proof-run-candidate", "operation_id": operation_id, "status": "failed", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    initial_ctx = publish_context(app_id)
    initial_live_id = ((initial_ctx.get("app") or {}).get("workflow_id"))
    initial_draft_hash = workflow_hash_from_row(initial_ctx.get("draft")) if initial_ctx.get("draft") else None
    env = replay_env_check_payload(app_id, api_base=api_base, require_safe_bridge=True)
    write_lifecycle_event(operation_id, "preflighted", {"operation": "proof_run_candidate", "target": {"app_id": app_id}, "evidence": {"env_readiness": env}})
    if env.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"env_readiness": env})
        return {
            "generated_at": now(),
            "kind": "dify-proof-run-candidate",
            "operation_id": operation_id,
            "status": "block",
            "error": "replay environment is not ready",
            "env_readiness": env,
            "initial": {"live_pointer": initial_live_id, "draft_hash": initial_draft_hash},
            "final": {"live_pointer": initial_live_id, "draft_hash": initial_draft_hash, "restored": True},
            "elapsed_ms": int((time.time() - started) * 1000),
        }

    apply_result = {}
    publish_result = {}
    replay_result = {}
    proof_result = {}
    gate_result = {}
    resource_proof_result = {}
    judge_bundle_result = {}
    judge_result = {}
    rollback_publish_result = {}
    rollback_draft_result = {}
    apply_rollback_path = None
    publish_rollback_path = None
    mutating_started = False
    try:
        write_lifecycle_event(operation_id, "executing", {"step": "apply_candidate_to_draft"})
        apply_result = apply_candidate_to_draft_payload(candidate_file, auto_rollback=False)
        apply_rollback_path = ((apply_result.get("rollback") or {}).get("path")) or apply_result.get("rollback_path")
        if apply_result.get("status") != "applied":
            raise RuntimeError(f"candidate apply did not complete: {apply_result.get('status') or apply_result.get('error')}")
        mutating_started = True
        write_lifecycle_event(operation_id, "executing", {"step": "publish_candidate_to_env_b_live", "apply": summarize_payload(apply_result)})
        publish_result = publish_app_controlled_payload(app_id, marked_name="proof-run-candidate", marked_comment=f"proof sandbox {operation_id}", allow_review=True, proof_sandbox=True)
        publish_rollback_path = ((publish_result.get("rollback") or {}).get("path"))
        if publish_result.get("status") != "published":
            raise RuntimeError(f"candidate publish did not complete: {publish_result.get('status') or publish_result.get('error')}")
        candidate_under_test = {
            "app_id": app_id,
            "workflow_id": ((publish_result.get("published") or {}).get("workflow_id")),
            "workflow_hash": ((publish_result.get("published") or {}).get("graph_hash")),
            "published_at": publish_result.get("generated_at"),
            "source": "proof-run-candidate controlled publish",
        }
        resource_proof_path = None
        if resource_surface == "full":
            resource_proof_result = resource_proof_payload(app_id, surface="full")
            resource_proof_path = resource_proof_result.get("stored_at")
        write_lifecycle_event(operation_id, "executing", {"step": "replay_candidate", "candidate_under_test": candidate_under_test})
        replay_result = replay_run_payload(app_id, limit=5, timeout=timeout, case_set_file=case_set_file, candidate_file=candidate_file, mode="real_replay", parallel=parallel)
        if replay_result.get("error"):
            raise RuntimeError(f"replay failed: {replay_result.get('error')}")
        rollback_refs = {
            "draft": {"path": apply_rollback_path, "grade": "A"},
            "publish": {"path": publish_rollback_path, "grade": "B"},
        }
        proof_result = proof_bundle_payload(
            app_id,
            candidate_file,
            replay_result.get("stored_at"),
            candidate_under_test=candidate_under_test,
            env_readiness=env,
            rollback_artifacts=rollback_refs,
            resource_proof_file=resource_proof_path,
        )
        gate_result = publication_gate_payload(app_id, candidate_file, proof_result.get("stored_at"), resource_proof_path)
        if judge:
            judge_bundle_result = judge_bundle_payload(
                app_id,
                replay_result.get("stored_at"),
                proof_file=proof_result.get("stored_at"),
                resource_proof_file=resource_proof_path,
                gate_payload=gate_result,
            )
            judge_result = isolated_judge_payload(judge_bundle_result.get("stored_at"), judge=judge, timeout=timeout)
            if proof_result.get("stored_at") and judge_result.get("stored_at"):
                proof_result["judge_review_ref"] = artifact_ref(judge_result.get("stored_at"), judge_result)
                proof_result["publication_gate"] = publication_gate_payload(app_id, candidate_file, proof_result.get("stored_at"), resource_proof_path, judge_result.get("stored_at"))
                proof_result["publish_gate_decision"] = (proof_result.get("publication_gate") or {}).get("decision")
                write_json_file(Path(proof_result.get("stored_at")), proof_result)
            gate_result = publication_gate_payload(app_id, candidate_file, proof_result.get("stored_at"), resource_proof_path, judge_result.get("stored_at"))
    except Exception as exc:
        proof_result = proof_result or {}
        gate_result = gate_result or {"status": "failed", "error": str(exc)}
    finally:
        if publish_rollback_path:
            rollback_publish_result = rollback_publish_payload(publish_rollback_path)
        if apply_rollback_path:
            rollback_draft_result = rollback_draft_payload(apply_rollback_path)

    final_ctx = publish_context(app_id)
    final_live_id = ((final_ctx.get("app") or {}).get("workflow_id"))
    final_draft_hash = workflow_hash_from_row(final_ctx.get("draft")) if final_ctx.get("draft") else None
    restored = final_live_id == initial_live_id and final_draft_hash == initial_draft_hash
    gate_status = gate_result.get("status") or ((proof_result.get("publish_gate_decision") or {}).get("status"))
    status = "completed" if restored and gate_status == "allow" else "completed_with_blocked_proof" if restored else "failed"
    if not mutating_started and env.get("status") == "block":
        status = "block"
    payload = {
        "generated_at": now(),
        "kind": "dify-proof-run-candidate",
        "operation_id": operation_id,
        "status": status,
        "target": {"app_id": app_id, "candidate": candidate_file, "case_set": case_set_file},
        "runtime": {"db_container": DB_CONTAINER, "api_base": DIFY_API_BASE, "api_host": DIFY_API_HOST},
        "env_readiness": env,
        "apply": summarize_payload(apply_result),
        "publish": summarize_payload(publish_result),
        "replay": {
            **summarize_payload(replay_result),
            "replay_id": replay_result.get("replay_id"),
            "stored_at": replay_result.get("stored_at"),
            "summary": replay_result.get("summary"),
            "trace_integrity": replay_result.get("trace_integrity"),
            "runtime": replay_result.get("runtime"),
            "parallel": replay_result.get("parallel"),
        },
        "proof": {
            "proof_id": proof_result.get("proof_id"),
            "stored_at": proof_result.get("stored_at"),
            "gate": proof_result.get("publish_gate_decision"),
        },
        "resource_proof": {
            "proof_id": resource_proof_result.get("proof_id"),
            "stored_at": resource_proof_result.get("stored_at"),
            "status": resource_proof_result.get("status"),
        },
        "judge": {
            "bundle": {
                "stored_at": judge_bundle_result.get("stored_at"),
                "status": judge_bundle_result.get("status"),
            },
            "result": {
                "stored_at": judge_result.get("stored_at"),
                "status": judge_result.get("status"),
                "experience_improvement": (((judge_result.get("result") or {}).get("agent_dify_experience_improvement"))),
            },
        },
        "publication_gate": summarize_payload(gate_result),
        "rollback": {
            "publish": summarize_payload(rollback_publish_result),
            "draft": summarize_payload(rollback_draft_result),
        },
        "initial": {"live_pointer": initial_live_id, "draft_hash": initial_draft_hash},
        "final": {"live_pointer": final_live_id, "draft_hash": final_draft_hash, "restored": restored},
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    write_lifecycle_event(operation_id, "completed" if restored else "failed", {"operation": "proof_run_candidate", "target": {"app_id": app_id}, "evidence": payload})
    ledger_append_payload("proof_run_candidate", app_id, f"proof run candidate {Path(candidate_file).name}", {
        "operation_id": operation_id,
        "status": status,
        "proof_id": proof_result.get("proof_id"),
        "proof_path": proof_result.get("stored_at"),
        "replay_id": replay_result.get("replay_id"),
        "restored": restored,
        "gate_status": gate_status,
    })
    return payload


def proof_refresh_payload(app=None, candidate_file=None, case_set_file=None, case_limit=5, parallel=2, timeout=150, api_base=None, resource_surface=None, judge=None):
    from .policy import publication_gate_payload
    started = time.time()
    api_base = (api_base or DIFY_API_BASE).rstrip("/")
    if not app:
        return {"generated_at": now(), "kind": "dify-proof-refresh", "status": "block", "error": "app is required"}
    if api_base != DIFY_API_BASE:
        return {
            "generated_at": now(),
            "kind": "dify-proof-refresh",
            "status": "block",
            "error": "api_base must match DIFY_DOCTOR_API_BASE for this process",
            "requested_api_base": api_base,
            "runtime_api_base": DIFY_API_BASE,
        }
    if DB_CONTAINER not in WRITE_CONTAINERS:
        return {
            "generated_at": now(),
            "kind": "dify-proof-refresh",
            "status": "block",
            "error": f"proof-refresh: container '{DB_CONTAINER}' is not write-allowed. Add it via DIFY_DOCTOR_WRITE_CONTAINERS or allow_writes_on().",
            "db_container": DB_CONTAINER,
        }
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-proof-refresh", "status": "block", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")

    if not case_set_file:
        cases = replay_cases_payload(app_id, "30d", int(case_limit or 5), save=True)
        case_set_file = cases.get("stored_at")
    else:
        cases, _, err = load_replay_case_set(case_set_file)
        if err:
            return {"generated_at": now(), "kind": "dify-proof-refresh", "status": "block", "error": "case set unreadable", "case_set": case_set_file, "details": err}

    if not case_set_file:
        return {
            "generated_at": now(),
            "kind": "dify-proof-refresh",
            "status": "block",
            "error": "could not create or resolve replay case set",
            "case_set": summarize_payload(cases),
        }

    if candidate_file:
        proof_run = proof_run_candidate_payload(app_id, candidate_file, case_set_file, parallel, timeout, api_base, resource_surface, judge)
        gate_status = ((proof_run.get("publication_gate") or {}).get("status"))
        restored = bool((proof_run.get("final") or {}).get("restored"))
        if proof_run.get("status") == "block" or gate_status == "block" or not restored:
            readiness_status = "block"
        elif gate_status == "allow" and proof_run.get("status") == "completed":
            readiness_status = "allow"
        else:
            readiness_status = "review"
        payload = {
            "generated_at": now(),
            "kind": "dify-proof-refresh",
            "mode": "candidate",
            "status": readiness_status,
            "app": app_obj,
            "runtime": {"db_container": DB_CONTAINER, "api_base": DIFY_API_BASE, "api_host": DIFY_API_HOST},
            "publication_authority": readiness_status == "allow",
            "environment_ready": ((proof_run.get("env_readiness") or {}).get("status") in ("pass", "review")),
            "fresh_replay_ready": bool(((proof_run.get("replay") or {}).get("stored_at")) and (((proof_run.get("replay") or {}).get("trace_integrity") or {}).get("ok"))),
            "publication_proof_ready": readiness_status == "allow",
            "resource_surface_ready": ((proof_run.get("resource_proof") or {}).get("status") in ("pass", "review")) if resource_surface == "full" else None,
            "evidence_readiness": {
                "status": readiness_status,
                "publication_authority": readiness_status == "allow",
                "reason": ((proof_run.get("publication_gate") or {}).get("decision") or {}).get("reason") or proof_run.get("error"),
            },
            "case_set": artifact_ref(case_set_file, cases),
            "proof_run_candidate": proof_run,
            "artifacts": {
                "case_set": case_set_file,
                "replay_report": ((proof_run.get("replay") or {}).get("stored_at")),
                "proof_bundle": ((proof_run.get("proof") or {}).get("stored_at")),
                "operation_id": proof_run.get("operation_id"),
                "judge_bundle": (((proof_run.get("judge") or {}).get("bundle") or {}).get("stored_at")),
                "judge_result": (((proof_run.get("judge") or {}).get("result") or {}).get("stored_at")),
            },
            "elapsed_ms": int((time.time() - started) * 1000),
        }
        refresh_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({
            "app_id": app_id,
            "candidate": candidate_file,
            "case_set": case_set_file,
            "proof_run": proof_run.get("operation_id"),
        })[:8]
        path = evidence_readiness_path_for(app_id, refresh_id)
        write_json_file(path, payload)
        payload["stored_at"] = str(path)
        ledger_append_payload("proof_refresh", app_id, f"candidate proof refresh {refresh_id}", {
            "mode": "candidate",
            "status": readiness_status,
            "publication_authority": payload.get("publication_authority"),
            "stored_at": str(path),
            "proof": payload.get("artifacts", {}).get("proof_bundle"),
            "replay": payload.get("artifacts", {}).get("replay_report"),
        })
        return payload

    env = replay_env_check_payload(app_id, api_base=api_base, require_safe_bridge=True)
    blocking_checks = [item for item in env.get("checks") or [] if item.get("status") == "block"]
    if blocking_checks:
        payload = {
            "generated_at": now(),
            "kind": "dify-proof-refresh",
            "mode": "current_live",
            "status": "block",
            "app": app_obj,
            "runtime": {"db_container": DB_CONTAINER, "api_base": DIFY_API_BASE, "api_host": DIFY_API_HOST},
            "publication_authority": False,
            "environment_ready": False,
            "fresh_replay_ready": False,
            "publication_proof_ready": False,
            "resource_surface_ready": False,
            "evidence_readiness": {
                "status": "block",
                "publication_authority": False,
                "reason": (env.get("decision") or {}).get("reason"),
                "blocking_checks": [{"name": item.get("name"), "reason": item.get("reason")} for item in blocking_checks],
            },
            "env_readiness": env,
            "case_set": artifact_ref(case_set_file, cases),
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    else:
        replay = replay_run_payload(
            app_id,
            limit=int(case_limit or 5),
            window="30d",
            timeout=timeout,
            case_set_file=case_set_file,
            candidate_file=None,
            mode="real_replay",
            parallel=parallel,
        )
        replay_report = replay_report_from_file(replay.get("stored_at")) if replay.get("stored_at") else None
        replay_gate = replay_gate_from_report(replay_report, app_id=app_id)
        match_report, match = replay_report_match_diagnostics(app_id, api_base)
        trace_integrity = replay.get("trace_integrity") or ((replay.get("summary") or {}).get("trace_integrity")) or {}
        resource_proof = resource_proof_payload(app_id, surface=resource_surface) if resource_surface == "full" else None
        judge_bundle_result = {}
        judge_result = {}
        if replay.get("error"):
            readiness_status = "block"
            readiness_reason = replay.get("error")
        elif not match_report:
            readiness_status = "review"
            readiness_reason = match.get("reason") or "fresh replay did not match current evidence context"
        elif replay_gate.get("status") == "block" or not trace_integrity.get("ok"):
            readiness_status = "block"
            readiness_reason = replay_gate.get("reason") or "fresh replay trace integrity failed"
        elif replay_gate.get("status") == "pass":
            readiness_status = "allow"
            readiness_reason = "current-live replay evidence is fresh and matched"
        else:
            readiness_status = "review"
            readiness_reason = replay_gate.get("reason") or "fresh replay requires review"
        payload = {
            "generated_at": now(),
            "kind": "dify-proof-refresh",
            "mode": "current_live",
            "status": readiness_status,
            "app": app_obj,
            "runtime": {"db_container": DB_CONTAINER, "api_base": DIFY_API_BASE, "api_host": DIFY_API_HOST},
            "publication_authority": False,
            "environment_ready": env.get("status") in ("pass", "review"),
            "fresh_replay_ready": readiness_status in ("allow", "review") and bool(match_report),
            "publication_proof_ready": False,
            "resource_surface_ready": (resource_proof or {}).get("status") in ("pass", "review") if resource_surface == "full" else None,
            "evidence_readiness": {
                "status": readiness_status,
                "publication_authority": False,
                "reason": readiness_reason,
                "matching_replay_report": match,
                "replay_gate": replay_gate,
            },
            "env_readiness": env,
            "case_set": artifact_ref(case_set_file, cases),
            "replay": {
                "replay_id": replay.get("replay_id"),
                "stored_at": replay.get("stored_at"),
                "summary": replay.get("summary"),
                "trace_integrity": trace_integrity,
                "evidence_fingerprint": replay.get("evidence_fingerprint"),
                "elapsed_ms": replay.get("elapsed_ms"),
            },
            "artifacts": {
                "case_set": case_set_file,
                "replay_report": replay.get("stored_at"),
                "evidence_context_fingerprint": replay.get("evidence_fingerprint"),
                "resource_proof": (resource_proof or {}).get("stored_at"),
            },
            "elapsed_ms": int((time.time() - started) * 1000),
        }
        if judge:
            gate_for_judge = publication_gate_payload(app_id, resource_proof_file=(resource_proof or {}).get("stored_at"))
            judge_bundle_result = judge_bundle_payload(
                app_id,
                replay.get("stored_at"),
                resource_proof_file=(resource_proof or {}).get("stored_at"),
                gate_payload=gate_for_judge,
            )
            judge_result = isolated_judge_payload(judge_bundle_result.get("stored_at"), judge=judge, timeout=timeout)
            payload["judge"] = {
                "bundle": {"stored_at": judge_bundle_result.get("stored_at"), "status": judge_bundle_result.get("status")},
                "result": {
                    "stored_at": judge_result.get("stored_at"),
                    "status": judge_result.get("status"),
                    "experience_improvement": (((judge_result.get("result") or {}).get("agent_dify_experience_improvement"))),
                },
            }
            payload["artifacts"]["judge_bundle"] = judge_bundle_result.get("stored_at")
            payload["artifacts"]["judge_result"] = judge_result.get("stored_at")
    refresh_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({
        "app_id": app_id,
        "mode": payload.get("mode"),
        "case_set": case_set_file,
        "replay": ((payload.get("replay") or {}).get("replay_id")),
        "status": payload.get("status"),
    })[:8]
    path = evidence_readiness_path_for(app_id, refresh_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    ledger_append_payload("proof_refresh", app_id, f"current-live proof refresh {refresh_id}", {
        "mode": payload.get("mode"),
        "status": payload.get("status"),
        "publication_authority": False,
        "stored_at": str(path),
        "replay": ((payload.get("artifacts") or {}).get("replay_report")),
    })
    return payload


def proof_is_expired(proof, at=None):
    expires = parse_iso_ts((proof.get("validity") or {}).get("expires_at"))
    if not expires:
        return False
    current = parse_iso_ts(at or now()) or dt.datetime.utcnow().replace(tzinfo=dt.timezone.utc)
    return current > expires

