#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import os
import subprocess
import time
from pathlib import Path

import benchmark_efficiency as bench


ROOT = Path(__file__).resolve().parents[1]
DOCTOR = ROOT / "dify_doctor.py"
OUT_DIR = ROOT / "data" / "evaluations"


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def run(cmd, timeout=240, env=None):
    started = time.time()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, env=env)
    return {
        "cmd": " ".join(str(part) for part in cmd),
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def doctor_env(db_container, api_base=None):
    env = os.environ.copy()
    env["DIFY_DOCTOR_DB_CONTAINER"] = db_container
    if api_base:
        env["DIFY_DOCTOR_API_BASE"] = api_base
    return env


def doctor_json(args, db_container, timeout=240, api_base=None):
    out = run(["python3", str(DOCTOR), *args], timeout=timeout, env=doctor_env(db_container, api_base))
    payload = {}
    if out["stdout"]:
        try:
            payload = json.loads(out["stdout"])
        except json.JSONDecodeError:
            payload = {"parse_error": "stdout was not valid JSON", "stdout": out["stdout"][:2000]}
    return out, payload


def fetch_live_pointer(db_container, app_id):
    out = bench.psql(db_container, f"select workflow_id from apps where id={bench.sql_quote(app_id)};")
    return (out["stdout"].splitlines() or [None])[0], out


def fetch_draft_hash(db_container, app_id):
    _, graph = bench.fetch_draft(db_container, app_id)
    return bench.graph_hash(graph)


def summarize(out, payload, fields=None):
    result = {"ok": out["ok"], "returncode": out["returncode"], "elapsed_ms": out["elapsed_ms"]}
    if not out["ok"]:
        result["stderr"] = out["stderr"][-1200:]
    for field in fields or []:
        current = payload
        for part in field.split("."):
            current = current.get(part) if isinstance(current, dict) else None
        result[field] = current
    return result


def lifecycle_summary(operation_id, db_container):
    if not operation_id:
        return {"error": "missing operation_id"}
    out, payload = doctor_json(["lifecycle", operation_id], db_container)
    return {
        "ok": out["ok"],
        "operation_id": operation_id,
        "status": payload.get("status"),
        "event_count": len(payload.get("events") or []),
        "path": payload.get("path"),
    }


def run_phase3_evaluation(app_id, candidate, db_container, case_limit, timeout, parallel, api_base):
    started = time.time()
    initial_live, _ = fetch_live_pointer(db_container, app_id)
    initial_draft_hash = fetch_draft_hash(db_container, app_id)

    cases_out, cases = doctor_json([
        "replay-cases", app_id, "--window", "30d", "--limit", str(case_limit), "--save",
    ], db_container, timeout=240, api_base=api_base)
    case_set_path = cases.get("stored_at")

    replay_out, replay = doctor_json([
        "replay-run", app_id,
        "--case-set", case_set_path or "",
        "--candidate", candidate,
        "--mode", "real_replay",
        "--timeout", str(timeout),
        "--parallel", str(parallel),
    ], db_container, timeout=max(240, timeout * max(case_limit, 1) + 60), api_base=api_base) if case_set_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing case set"}, {})
    replay_path = replay.get("stored_at")

    proof_out, proof = doctor_json([
        "proof-bundle", "--app", app_id, "--candidate", candidate, "--replay", replay_path or "",
    ], db_container, timeout=240, api_base=api_base) if replay_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing replay report"}, {})
    proof_path = proof.get("stored_at")

    gate_out, gate = doctor_json([
        "publication-gate", "--app", app_id, "--candidate", candidate, "--proof", proof_path or "",
    ], db_container, timeout=240, api_base=api_base) if proof_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing proof bundle"}, {})

    policy_out, policy = doctor_json([
        "policy", "publish_app", "--app", app_id, "--candidate", candidate, "--proof", proof_path or "",
    ], db_container, timeout=240, api_base=api_base) if proof_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing proof bundle"}, {})

    no_proof_out, no_proof = doctor_json([
        "publish-app-controlled", "--app", app_id,
    ], db_container, timeout=240, api_base=api_base)
    live_after_no_proof, _ = fetch_live_pointer(db_container, app_id)

    publish = {}
    publish_out = {"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "gate blocked publish"}
    rollback_publish = {}
    rollback_publish_out = {"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "publish not attempted"}
    live_after_publish = live_after_no_proof
    if proof_path and gate.get("status") != "block":
        publish_out, publish = doctor_json([
            "publish-app-controlled", "--app", app_id, "--proof", proof_path, "--allow-review",
        ], db_container, timeout=240, api_base=api_base)
        live_after_publish, _ = fetch_live_pointer(db_container, app_id)
        rollback_path = ((publish.get("rollback") or {}).get("path"))
        if rollback_path:
            rollback_publish_out, rollback_publish = doctor_json([
                "rollback-publish", rollback_path,
            ], db_container, timeout=240, api_base=api_base)

    final_live, _ = fetch_live_pointer(db_container, app_id)
    final_draft_hash = fetch_draft_hash(db_container, app_id)

    policy_gate_rule = next((rule for rule in policy.get("rules", []) if rule.get("name") == "publication_gate"), {})
    acceptance = {
        "case_set_exists": bool(case_set_path and Path(case_set_path).exists()),
        "case_set_minimum_cases": int(((cases.get("summary") or {}).get("selected_count")) or 0) >= 5,
        "replay_report_exists": bool(replay_path and Path(replay_path).exists()),
        "replay_has_refs": bool(replay.get("baseline_workflow_hash") and replay.get("candidate_workflow_hash") and replay.get("case_set")),
        "proof_bundle_exists": bool(proof_path and Path(proof_path).exists()),
        "proof_refs_replay_and_case_set": bool((proof.get("replay_report_ref") or {}).get("path") and proof.get("case_set_ref")),
        "publication_gate_in_policy": bool(policy_gate_rule),
        "gate_not_block_for_current_candidate": gate.get("status") in ("allow", "review"),
        "blocked_gate_not_overridable": gate.get("status") != "block" or publish.get("status") in (None, "block"),
        "publish_without_proof_refused": no_proof.get("status") in ("review", "block") and live_after_no_proof == initial_live,
        "publish_with_proof_attempt_ok": gate.get("status") == "block" or publish.get("status") == "published",
        "publish_rollback_restored_live_pointer": gate.get("status") == "block" or (rollback_publish.get("status") == "rolled_back" and final_live == initial_live),
        "draft_hash_restored": final_draft_hash == initial_draft_hash,
        "live_pointer_restored": final_live == initial_live,
    }
    acceptance["overall"] = all(acceptance.values())

    report = {
        "generated_at": now(),
        "kind": "dify-phase3-evaluation",
        "app_id": app_id,
        "candidate": candidate,
        "db_container": db_container,
        "api_base": api_base,
        "replay_parallel": parallel,
        "initial": {"live_pointer": initial_live, "draft_hash": initial_draft_hash},
        "final": {"live_pointer": final_live, "draft_hash": final_draft_hash},
        "commands": {
            "replay_cases": summarize(cases_out, cases, ["case_set_id", "stored_at", "summary.selected_count"]),
            "replay_run": summarize(replay_out, replay, ["replay_id", "stored_at", "summary.status", "summary.regression_count", "budget_summary.status"]),
            "proof_bundle": summarize(proof_out, proof, ["proof_id", "stored_at", "publish_gate_decision.status"]),
            "publication_gate": summarize(gate_out, gate, ["status", "decision.reason"]),
            "policy_publish": summarize(policy_out, policy, ["status", "reason"]),
            "publish_without_proof": summarize(no_proof_out, no_proof, ["status", "operation_id"]),
            "publish_with_proof": summarize(publish_out, publish, ["status", "operation_id"]),
            "rollback_publish": summarize(rollback_publish_out, rollback_publish, ["status", "operation_id"]),
        },
        "artifacts": {
            "case_set": case_set_path,
            "replay_report": replay_path,
            "proof_bundle": proof_path,
        },
        "gate": {
            "status": gate.get("status"),
            "checks": [(item.get("name"), item.get("status")) for item in gate.get("checks", [])],
        },
        "policy_publication_gate_rule": policy_gate_rule,
        "lifecycle": {
            "publish_without_proof": lifecycle_summary(no_proof.get("operation_id"), db_container),
            "publish_with_proof": lifecycle_summary(publish.get("operation_id"), db_container),
            "rollback_publish": lifecycle_summary(rollback_publish.get("operation_id"), db_container),
        },
        "acceptance": acceptance,
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase3-proof-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-phase3-proof-evaluation.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def run_phase3_candidate_sandbox_evaluation(app_id, candidate, db_container, case_limit, timeout, parallel, api_base, speed_matrix=False, speed_parallel_values=None, speed_repeat=1):
    started = time.time()
    initial_live, _ = fetch_live_pointer(db_container, app_id)
    initial_draft_hash = fetch_draft_hash(db_container, app_id)

    env_out, env_check = doctor_json([
        "replay-env-check", "--app", app_id, "--api-base", api_base or "",
    ], db_container, timeout=60, api_base=api_base)

    cases_out, cases = doctor_json([
        "replay-cases", app_id, "--window", "30d", "--limit", str(case_limit), "--save",
    ], db_container, timeout=240, api_base=api_base)
    case_set_path = cases.get("stored_at")

    proof_run_timeout = max(240, int((timeout * max(case_limit, 1)) / max(parallel, 1)) + 420)
    proof_run_out, proof_run = doctor_json([
        "proof-run-candidate",
        "--app", app_id,
        "--candidate", candidate,
        "--case-set", case_set_path or "",
        "--parallel", str(parallel),
        "--timeout", str(timeout),
        "--api-base", api_base or "",
    ], db_container, timeout=proof_run_timeout, api_base=api_base) if case_set_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing case set"}, {})

    proof_path = ((proof_run.get("proof") or {}).get("stored_at"))
    gate_out, gate = doctor_json([
        "publication-gate", "--app", app_id, "--candidate", candidate, "--proof", proof_path or "",
    ], db_container, timeout=240, api_base=api_base) if proof_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing proof bundle"}, {})

    policy_out, policy = doctor_json([
        "policy", "publish_app", "--app", app_id, "--candidate", candidate, "--proof", proof_path or "",
    ], db_container, timeout=240, api_base=api_base) if proof_path else ({"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "missing proof bundle"}, {})

    final_live, _ = fetch_live_pointer(db_container, app_id)
    final_draft_hash = fetch_draft_hash(db_container, app_id)
    env_status = env_check.get("status")
    proof_status = proof_run.get("status")
    proof_gate_status = (proof_run.get("publication_gate") or {}).get("status") or gate.get("status")
    trace_integrity = (((proof_run.get("replay") or {}).get("trace_integrity")) or {})
    policy_gate_rule = next((rule for rule in policy.get("rules", []) if rule.get("name") == "publication_gate"), {})
    speed_results = []
    if speed_matrix and case_set_path and env_status != "block":
        for value in speed_parallel_values or [1, 2, 5]:
            for repeat_index in range(1, max(1, int(speed_repeat or 1)) + 1):
                out, payload = doctor_json([
                    "proof-run-candidate",
                    "--app", app_id,
                    "--candidate", candidate,
                    "--case-set", case_set_path,
                    "--parallel", str(value),
                    "--timeout", str(timeout),
                    "--api-base", api_base or "",
                ], db_container, timeout=max(240, int((timeout * max(case_limit, 1)) / max(value, 1)) + 420), api_base=api_base)
                trace = ((payload.get("replay") or {}).get("trace_integrity")) or {}
                speed_results.append({
                    "parallel": value,
                    "repeat": repeat_index,
                    "ok": out.get("ok"),
                    "elapsed_ms": out.get("elapsed_ms"),
                    "status": payload.get("status"),
                    "gate_status": ((payload.get("publication_gate") or {}).get("status")),
                    "trace_complete": bool(trace.get("ok")),
                    "provider_error_count": trace.get("provider_error_count"),
                    "http_error_count": trace.get("http_error_count"),
                    "final_restored": ((payload.get("final") or {}).get("restored")),
                    "operation_id": payload.get("operation_id"),
                    "proof": ((payload.get("proof") or {}).get("stored_at")),
                })
    p5_runs = [item for item in speed_results if item.get("parallel") == 5]
    parallel_5_recommendation = "experimental"
    if len(p5_runs) >= 2 and all(item.get("trace_complete") and item.get("provider_error_count") in (0, None) and item.get("http_error_count") in (0, None) and item.get("final_restored") for item in p5_runs[-2:]):
        parallel_5_recommendation = "eligible"

    acceptance = {
        "case_set_exists": bool(case_set_path and Path(case_set_path).exists()),
        "case_set_minimum_cases": int(((cases.get("summary") or {}).get("selected_count")) or 0) >= min(5, case_limit),
        "env_check_executed": env_status in ("pass", "review", "block"),
        "env_block_fails_closed": env_status != "block" or (proof_status == "block" and final_live == initial_live and final_draft_hash == initial_draft_hash),
        "proof_run_restored_live_pointer": final_live == initial_live,
        "proof_run_restored_draft_hash": final_draft_hash == initial_draft_hash,
        "proof_run_blocks_without_case_set": bool(case_set_path) or proof_status in (None, "block", "failed"),
        "proof_bundle_created_when_env_ready": env_status == "block" or bool(proof_path and Path(proof_path).exists()),
        "candidate_trace_complete_when_allow": proof_gate_status != "allow" or bool(trace_integrity.get("complete")),
        "policy_publication_gate_when_proof_exists": not proof_path or bool(policy_gate_rule),
        "block_not_overridable_by_candidate_flow": proof_gate_status != "block" or proof_status != "completed",
    }
    acceptance["valid_candidate_proof"] = bool(proof_path and proof_gate_status == "allow" and trace_integrity.get("complete"))
    acceptance["overall"] = all(value for key, value in acceptance.items() if key != "valid_candidate_proof")

    report = {
        "generated_at": now(),
        "kind": "dify-phase3.1-truthful-fast-replay-evaluation",
        "app_id": app_id,
        "candidate": candidate,
        "db_container": db_container,
        "api_base": api_base,
        "replay_parallel": parallel,
        "initial": {"live_pointer": initial_live, "draft_hash": initial_draft_hash},
        "final": {"live_pointer": final_live, "draft_hash": final_draft_hash},
        "commands": {
            "replay_env_check": summarize(env_out, env_check, ["status", "decision.reason"]),
            "replay_cases": summarize(cases_out, cases, ["case_set_id", "stored_at", "summary.selected_count"]),
            "proof_run_candidate": summarize(proof_run_out, proof_run, ["status", "operation_id", "proof.stored_at", "publication_gate.status"]),
            "publication_gate": summarize(gate_out, gate, ["status", "decision.reason"]),
            "policy_publish": summarize(policy_out, policy, ["status", "reason"]),
        },
        "artifacts": {
            "case_set": case_set_path,
            "proof_bundle": proof_path,
            "replay_report": ((proof_run.get("replay") or {}).get("stored_at")),
            "proof_run_operation": proof_run.get("operation_id"),
        },
        "env_readiness": {
            "status": env_status,
            "checks": [(item.get("name"), item.get("status")) for item in env_check.get("checks", [])],
            "reason": ((env_check.get("decision") or {}).get("reason")),
        },
        "proof_run": {
            "status": proof_status,
            "final": proof_run.get("final"),
            "publication_gate": proof_run.get("publication_gate"),
            "trace_integrity": trace_integrity,
            "elapsed_ms": proof_run.get("elapsed_ms"),
        },
        "speed_evaluation": {
            "enabled": bool(speed_matrix),
            "results": speed_results,
            "parallel_5_recommendation": parallel_5_recommendation,
        },
        "policy_publication_gate_rule": policy_gate_rule,
        "lifecycle": {
            "proof_run_candidate": lifecycle_summary(proof_run.get("operation_id"), db_container),
        },
        "acceptance": acceptance,
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase3.1-truthful-fast-replay-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-phase3.1-truthful-fast-replay-evaluation.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def run_phase3_fresh_evidence_evaluation(app_id, db_container, case_limit, timeout, parallel, api_base, candidate=None, case_set=None):
    started = time.time()
    initial_live, _ = fetch_live_pointer(db_container, app_id)
    initial_draft_hash = fetch_draft_hash(db_container, app_id)

    port_out, port_guard = doctor_json([
        "port-guard", "--app", app_id,
    ], db_container, timeout=120, api_base=api_base)

    safe_out, safe_bridge = doctor_json([
        "safe-bridge-check", "--app", app_id,
    ], db_container, timeout=180, api_base=api_base)

    refresh_args = [
        "proof-refresh",
        "--app", app_id,
        "--case-limit", str(case_limit),
        "--parallel", str(parallel),
        "--timeout", str(timeout),
    ]
    if api_base:
        refresh_args.extend(["--api-base", api_base])
    if candidate:
        refresh_args.extend(["--candidate", candidate])
    if case_set:
        refresh_args.extend(["--case-set", case_set])

    refresh_timeout = max(240, int((timeout * max(case_limit, 1)) / max(parallel, 1)) + 420)
    refresh_out, refresh = doctor_json(refresh_args, db_container, timeout=refresh_timeout, api_base=api_base)

    env_out, env_check = doctor_json([
        "replay-env-check", "--app", app_id, "--api-base", api_base or "", "--require-safe-bridge",
    ], db_container, timeout=180, api_base=api_base)

    proof_path = ((refresh.get("artifacts") or {}).get("proof_bundle"))
    gate_out = {"ok": False, "returncode": 1, "elapsed_ms": None, "stderr": "current-live refresh has no publication proof"}
    gate = {}
    if candidate and proof_path:
        gate_out, gate = doctor_json([
            "publication-gate", "--app", app_id, "--candidate", candidate, "--proof", proof_path,
        ], db_container, timeout=240, api_base=api_base)

    final_live, _ = fetch_live_pointer(db_container, app_id)
    final_draft_hash = fetch_draft_hash(db_container, app_id)
    evidence = refresh.get("evidence_readiness") or {}
    matching = env_check.get("matching_replay_report") or {}
    proof_ready = bool(candidate and refresh.get("publication_authority") and gate.get("status") == "allow")
    acceptance = {
        "port_guard_pass": port_guard.get("status") == "pass",
        "safe_bridge_pass": safe_bridge.get("status") == "pass",
        "environment_ready": env_check.get("status") in ("pass", "review"),
        "fresh_replay_ready": bool(refresh.get("fresh_replay_ready")) and bool(matching.get("matched")),
        "publication_authority_false_without_candidate": bool(candidate) or refresh.get("publication_authority") is False,
        "publication_proof_ready_matches_candidate": proof_ready if candidate else refresh.get("publication_proof_ready") is False,
        "live_pointer_restored": final_live == initial_live,
        "draft_hash_restored": final_draft_hash == initial_draft_hash,
    }
    acceptance["overall"] = all(acceptance.values())

    report = {
        "generated_at": now(),
        "kind": "dify-phase3.3-fresh-evidence-evaluation",
        "app_id": app_id,
        "candidate": candidate,
        "db_container": db_container,
        "api_base": api_base,
        "replay_parallel": parallel,
        "initial": {"live_pointer": initial_live, "draft_hash": initial_draft_hash},
        "final": {"live_pointer": final_live, "draft_hash": final_draft_hash},
        "readiness": {
            "environment_ready": env_check.get("status") in ("pass", "review"),
            "fresh_replay_ready": bool(refresh.get("fresh_replay_ready")),
            "publication_proof_ready": bool(refresh.get("publication_proof_ready")),
            "publication_authority": bool(refresh.get("publication_authority")),
            "evidence_status": evidence.get("status"),
            "reason": evidence.get("reason"),
        },
        "commands": {
            "port_guard": summarize(port_out, port_guard, ["status", "decision.reason"]),
            "safe_bridge_check": summarize(safe_out, safe_bridge, ["status", "decision.reason"]),
            "proof_refresh": summarize(refresh_out, refresh, ["status", "mode", "fresh_replay_ready", "publication_authority", "stored_at"]),
            "replay_env_check": summarize(env_out, env_check, ["status", "decision.reason"]),
            "publication_gate": summarize(gate_out, gate, ["status", "decision.reason"]),
        },
        "artifacts": {
            "case_set": ((refresh.get("artifacts") or {}).get("case_set")),
            "replay_report": ((refresh.get("artifacts") or {}).get("replay_report")),
            "proof_bundle": proof_path,
            "evidence_readiness": refresh.get("stored_at"),
            "matching_replay": ((matching.get("matched") or {}).get("path")),
        },
        "env_readiness": {
            "status": env_check.get("status"),
            "checks": [(item.get("name"), item.get("status")) for item in env_check.get("checks", [])],
            "matching_replay_report": matching,
        },
        "proof_refresh": {
            "status": refresh.get("status"),
            "mode": refresh.get("mode"),
            "publication_authority": refresh.get("publication_authority"),
            "fresh_replay_ready": refresh.get("fresh_replay_ready"),
            "evidence_readiness": evidence,
            "elapsed_ms": refresh.get("elapsed_ms"),
        },
        "gate": {
            "status": gate.get("status"),
            "checks": [(item.get("name"), item.get("status")) for item in gate.get("checks", [])],
        },
        "acceptance": acceptance,
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase3.3-fresh-evidence-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-phase3.3-fresh-evidence-evaluation.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def render_markdown(report):
    acceptance = report.get("acceptance") or {}
    lines = [
        "# Phase 3 Proof System Evaluation",
        "",
        f"- Generated: {report.get('generated_at')}",
        f"- App: `{report.get('app_id')}`",
        f"- DB container: `{report.get('db_container')}`",
        f"- Overall: `{acceptance.get('overall')}`",
        "",
        "## Artifacts",
    ]
    for key, value in (report.get("artifacts") or {}).items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Acceptance"])
    for key, value in acceptance.items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Command Timings"])
    for key, value in (report.get("commands") or {}).items():
        lines.append(f"- {key}: `{value.get('elapsed_ms')}ms`, ok=`{value.get('ok')}`, status=`{value.get('status') or value.get('summary.status') or value.get('publish_gate_decision.status')}`")
    speed = report.get("speed_evaluation") or {}
    if speed.get("enabled"):
        lines.extend(["", "## Speed Matrix"])
        lines.append(f"- parallel_5_recommendation: `{speed.get('parallel_5_recommendation')}`")
        for item in speed.get("results") or []:
            lines.append(f"- parallel={item.get('parallel')} repeat={item.get('repeat')}: `{item.get('elapsed_ms')}ms`, status=`{item.get('status')}`, trace_complete=`{item.get('trace_complete')}`")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--case-set")
    parser.add_argument("--db-container", default="docker-db_postgres-1")
    parser.add_argument("--case-limit", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=150)
    parser.add_argument("--parallel", type=int, default=1)
    parser.add_argument("--api-base")
    parser.add_argument("--legacy-flow", action="store_true", help="Run the pre-Phase 3.1 proof flow without candidate sandbox publishing.")
    parser.add_argument("--refresh-evidence", action="store_true", help="Run Phase 3.3 fresh evidence readiness; candidate is optional.")
    parser.add_argument("--speed-matrix", action="store_true", help="Run additional candidate sandbox proof timings for serial/parallel replay.")
    parser.add_argument("--speed-parallel", default="1,2,5")
    parser.add_argument("--speed-repeat", type=int, default=1)
    args = parser.parse_args()
    if args.refresh_evidence:
        report = run_phase3_fresh_evidence_evaluation(
            args.app,
            args.db_container,
            args.case_limit,
            args.timeout,
            args.parallel,
            args.api_base,
            args.candidate,
            args.case_set,
        )
    elif args.legacy_flow:
        if not args.candidate:
            parser.error("--candidate is required unless --refresh-evidence is used")
        report = run_phase3_evaluation(args.app, args.candidate, args.db_container, args.case_limit, args.timeout, args.parallel, args.api_base)
    else:
        if not args.candidate:
            parser.error("--candidate is required unless --refresh-evidence is used")
        speed_parallel_values = [int(item.strip()) for item in args.speed_parallel.split(",") if item.strip()]
        report = run_phase3_candidate_sandbox_evaluation(
            args.app,
            args.candidate,
            args.db_container,
            args.case_limit,
            args.timeout,
            args.parallel,
            args.api_base,
            args.speed_matrix,
            speed_parallel_values,
            args.speed_repeat,
        )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
