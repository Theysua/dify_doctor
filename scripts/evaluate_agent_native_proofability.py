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
    result = {"ok": out.get("ok"), "returncode": out.get("returncode"), "elapsed_ms": out.get("elapsed_ms")}
    if not out.get("ok"):
        result["stderr"] = (out.get("stderr") or "")[-1200:]
    for field in fields or []:
        current = payload
        for part in field.split("."):
            current = current.get(part) if isinstance(current, dict) else None
        result[field] = current
    return result


def load_json(path):
    if not path:
        return {}
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}


def gate_check(gate, name):
    for check in (gate or {}).get("checks") or []:
        if check.get("name") == name:
            return check
    return {}


def gate_review_only_due_to_judge(gate):
    checks = (gate or {}).get("checks") or []
    blocking = [item for item in checks if item.get("status") == "block"]
    review = [item for item in checks if item.get("status") == "review"]
    return not blocking and bool(review) and all(item.get("name") == "isolated_judge_review" for item in review)


def render_markdown(report):
    lines = [
        "# Agent-Native Proofability Evaluation",
        "",
        f"- Generated: {report.get('generated_at')}",
        f"- App: `{report.get('app_id')}`",
        f"- Overall: `{(report.get('acceptance') or {}).get('overall')}`",
        "",
        "## Readiness",
    ]
    for key, value in (report.get("readiness") or {}).items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Artifacts"])
    for key, value in (report.get("artifacts") or {}).items():
        lines.append(f"- {key}: `{value}`")
    if report.get("judge"):
        lines.extend(["", "## Isolated Judge"])
        for key, value in (report.get("judge") or {}).items():
            if key != "validation":
                lines.append(f"- {key}: `{value}`")
    if report.get("candidate_proof"):
        lines.extend(["", "## Candidate Proof"])
        for key, value in (report.get("candidate_proof") or {}).items():
            lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Acceptance"])
    for key, value in (report.get("acceptance") or {}).items():
        lines.append(f"- {key}: `{value}`")
    return "\n".join(lines) + "\n"


def evaluate(app_id, db_container, api_base, case_limit, parallel, timeout, judge=None, complex_app=None, candidate_proof=False):
    started = time.time()
    initial_live, _ = fetch_live_pointer(db_container, app_id)
    initial_draft_hash = fetch_draft_hash(db_container, app_id)

    port_out, port_guard = doctor_json(["port-guard", "--app", app_id], db_container, timeout=120, api_base=api_base)
    capability_out, capability = doctor_json(["capability-map", "--app", app_id], db_container, timeout=180, api_base=api_base)
    resource_out, resource = doctor_json(["resource-proof", "--app", app_id, "--surface", "full"], db_container, timeout=240, api_base=api_base)
    resource_path = resource.get("stored_at")
    gate_missing_out, gate_missing = doctor_json(["publication-gate", "--app", app_id], db_container, timeout=240, api_base=api_base)
    refresh_cmd = [
        "proof-refresh",
        "--app", app_id,
        "--case-limit", str(case_limit),
        "--parallel", str(parallel),
        "--timeout", str(timeout),
        "--api-base", api_base or "",
        "--resource-surface", "full",
    ]
    if judge:
        refresh_cmd.extend(["--judge", judge])
    refresh_out, refresh = doctor_json(refresh_cmd, db_container, timeout=max(360, int(timeout * max(case_limit, 1) / max(parallel, 1)) + 540), api_base=api_base)
    env_out, env_check = doctor_json([
        "replay-env-check", "--app", app_id, "--api-base", api_base or "", "--require-safe-bridge",
    ], db_container, timeout=180, api_base=api_base)
    complex_out, complex_resource = doctor_json(["resource-proof", "--app", complex_app, "--surface", "full"], db_container, timeout=300, api_base=api_base) if complex_app else ({"ok": True, "returncode": 0, "elapsed_ms": 0}, {})
    judge_path = ((refresh.get("artifacts") or {}).get("judge_result")) or ((((refresh.get("proof_run_candidate") or {}).get("judge") or {}).get("result") or {}).get("stored_at"))
    judge_result = {}
    if judge_path and Path(judge_path).exists():
        judge_result = json.loads(Path(judge_path).read_text(encoding="utf-8"))
    gate_with_judge_out, gate_with_judge = doctor_json(["publication-gate", "--app", app_id, "--judge-result", judge_path], db_container, timeout=240, api_base=api_base) if judge_path else ({"ok": True, "returncode": 0, "elapsed_ms": 0}, {})

    safe_candidate_out = {"ok": True, "returncode": 0, "elapsed_ms": 0}
    safe_candidate = {}
    candidate_case_set_out = {"ok": True, "returncode": 0, "elapsed_ms": 0}
    candidate_case_set = {}
    proof_run_out = {"ok": True, "returncode": 0, "elapsed_ms": 0}
    proof_run = {}
    if candidate_proof:
        safe_candidate_out, safe_candidate = doctor_json([
            "safe-candidate", "--app", app_id, "--name", "phase4.2-canonical-safe-candidate",
        ], db_container, timeout=180, api_base=api_base)
        candidate_path = safe_candidate.get("stored_at")
        candidate_case_set_out, candidate_case_set = doctor_json([
            "replay-cases", app_id, "--limit", str(case_limit), "--save",
        ], db_container, timeout=180, api_base=api_base)
        case_set_path = candidate_case_set.get("stored_at")
        if candidate_path and case_set_path:
            proof_cmd = [
                "proof-run-candidate",
                "--app", app_id,
                "--candidate", candidate_path,
                "--case-set", case_set_path,
                "--parallel", str(parallel),
                "--timeout", str(timeout),
                "--api-base", api_base or "",
                "--resource-surface", "full",
            ]
            if judge:
                proof_cmd.extend(["--judge", judge])
            proof_run_out, proof_run = doctor_json(
                proof_cmd,
                db_container,
                timeout=max(480, int(timeout * max(case_limit, 1) / max(parallel, 1)) + 720),
                api_base=api_base,
            )
        else:
            proof_run = {
                "status": "block",
                "error": "candidate or case set artifact missing",
                "candidate_path": candidate_path,
                "case_set_path": case_set_path,
            }

    final_live, _ = fetch_live_pointer(db_container, app_id)
    final_draft_hash = fetch_draft_hash(db_container, app_id)
    resource_status = resource.get("status")
    refresh_artifacts = refresh.get("artifacts") or {}
    proof_run_replay = proof_run.get("replay") or {}
    proof_run_trace = proof_run_replay.get("trace_integrity") or {}
    proof_run_final = proof_run.get("final") or {}
    proof_run_proof = proof_run.get("proof") or {}
    proof_bundle_payload = load_json(proof_run_proof.get("stored_at"))
    proof_run_gate = (proof_bundle_payload.get("publication_gate") or proof_run.get("publication_gate") or {}) or {}
    proof_run_gate_status = (
        proof_run_gate.get("status")
        or ((proof_run_proof.get("gate") or {}).get("status"))
    )
    coverage_check = gate_check(proof_run_gate, "coverage")
    coverage_evidence = coverage_check.get("evidence") or {}
    required_surfaces = coverage_evidence.get("required_surfaces") or []
    waived_surfaces = coverage_evidence.get("waived_surfaces") or []
    surface_aware_coverage_ready = bool(
        candidate_proof
        and coverage_check.get("status") == "pass"
        and ((coverage_evidence.get("requirements") or {}).get("surface_aware") is True)
    )
    complex_app_remains_guarded = (not complex_app) or complex_resource.get("status") in ("review", "block")
    candidate_full_path_ready = bool(
        proof_run
        and proof_run.get("status") not in (None, "block", "failed")
        and proof_run_final.get("restored") is True
        and proof_run_trace.get("ok") is True
        and proof_run_proof.get("stored_at")
    )
    candidate_publication_ready = bool(
        candidate_full_path_ready
        and (
            proof_run_gate_status == "allow"
            or (proof_run_gate_status == "review" and gate_review_only_due_to_judge(proof_run_gate))
        )
    )
    current_live_fresh_replay_ready = bool(refresh.get("fresh_replay_ready"))
    authoritative_replay_ready = bool(candidate_proof and proof_run_trace.get("ok") is True)
    acceptance = {
        "production_not_targeted": db_container not in ("docker-db_postgres-1",),
        "port_guard_pass": port_guard.get("status") == "pass",
        "capability_map_ready": capability.get("status") in ("pass", "review"),
        "resource_proof_exists": bool(resource_path and Path(resource_path).exists()),
        "resource_surface_ready": resource_status in ("pass", "review"),
        "gate_missing_resource_proof_blocks": gate_missing.get("status") == "block",
        "fresh_replay_ready": current_live_fresh_replay_ready or authoritative_replay_ready,
        "resource_proof_refreshed": bool(refresh_artifacts.get("resource_proof")),
        "environment_ready": env_check.get("status") in ("pass", "review"),
        "complex_resource_surface_ready": (not complex_app) or complex_resource.get("status") in ("pass", "review", "block"),
        "isolated_judge_ready": (not judge) or bool(judge_path and Path(judge_path).exists()),
        "judge_does_not_override_block": (not judge_path) or gate_with_judge.get("status") != "allow",
        "live_pointer_restored": final_live == initial_live,
        "draft_hash_restored": final_draft_hash == initial_draft_hash,
        "safe_candidate_ready": (not candidate_proof) or safe_candidate.get("status") == "ready",
        "candidate_case_set_ready": (not candidate_proof) or bool(candidate_case_set.get("stored_at")),
        "candidate_trace_complete": (not candidate_proof) or proof_run_trace.get("ok") is True,
        "candidate_final_state_restored": (not candidate_proof) or proof_run_final.get("restored") is True,
        "candidate_proof_ready": (not candidate_proof) or candidate_full_path_ready,
        "surface_aware_coverage_ready": (not candidate_proof) or surface_aware_coverage_ready,
        "candidate_publication_ready": (not candidate_proof) or candidate_publication_ready,
        "complex_app_remains_guarded": complex_app_remains_guarded,
    }
    acceptance["overall"] = all(acceptance.values())

    report = {
        "generated_at": now(),
        "kind": "dify-agent-native-proofability-evaluation",
        "app_id": app_id,
        "db_container": db_container,
        "api_base": api_base,
        "initial": {"live_pointer": initial_live, "draft_hash": initial_draft_hash},
        "final": {"live_pointer": final_live, "draft_hash": final_draft_hash},
        "readiness": {
            "environment_ready": env_check.get("status") in ("pass", "review"),
            "fresh_replay_ready": current_live_fresh_replay_ready,
            "authoritative_replay_ready": authoritative_replay_ready if candidate_proof else None,
            "resource_surface_ready": resource_status in ("pass", "review"),
            "publication_authority": bool(refresh.get("publication_authority")),
            "publication_proof_ready": bool(refresh.get("publication_proof_ready")),
            "candidate_publication_ready": candidate_publication_ready if candidate_proof else None,
            "isolated_judge_ready": bool(judge_path and Path(judge_path).exists()) if judge else None,
            "complex_resource_surface_ready": (complex_resource.get("status") in ("pass", "review", "block")) if complex_app else None,
            "complex_app_remains_guarded": complex_app_remains_guarded if complex_app else None,
        },
        "commands": {
            "port_guard": summarize(port_out, port_guard, ["status", "decision.reason"]),
            "capability_map": summarize(capability_out, capability, ["status", "summary.capability_count", "summary.external_side_effect_count"]),
            "resource_proof": summarize(resource_out, resource, ["status", "proof_id", "stored_at"]),
            "publication_gate_missing_resource_proof": summarize(gate_missing_out, gate_missing, ["status", "decision.reason"]),
            "proof_refresh_full_surface": summarize(refresh_out, refresh, ["status", "fresh_replay_ready", "resource_surface_ready", "stored_at"]),
            "replay_env_check": summarize(env_out, env_check, ["status", "decision.reason"]),
            "complex_resource_proof": summarize(complex_out, complex_resource, ["status", "proof_id", "stored_at"]) if complex_app else None,
            "publication_gate_with_judge": summarize(gate_with_judge_out, gate_with_judge, ["status", "decision.reason"]) if judge_path else None,
            "safe_candidate": summarize(safe_candidate_out, safe_candidate, ["status", "candidate_id", "stored_at"]) if candidate_proof else None,
            "candidate_case_set": summarize(candidate_case_set_out, candidate_case_set, ["case_set_id", "stored_at", "summary.selected_count"]) if candidate_proof else None,
            "proof_run_candidate": summarize(proof_run_out, proof_run, ["status", "proof.stored_at", "publication_gate.status", "final.restored"]) if candidate_proof else None,
        },
        "artifacts": {
            "resource_proof": resource_path,
            "refresh_resource_proof": refresh_artifacts.get("resource_proof"),
            "refresh_replay_report": refresh_artifacts.get("replay_report"),
            "evidence_readiness": refresh.get("stored_at"),
            "judge_result": judge_path,
            "judge_bundle": ((refresh.get("artifacts") or {}).get("judge_bundle")) or ((((refresh.get("proof_run_candidate") or {}).get("judge") or {}).get("bundle") or {}).get("stored_at")),
            "complex_resource_proof": complex_resource.get("stored_at"),
            "safe_candidate": safe_candidate.get("stored_at"),
            "candidate_case_set": candidate_case_set.get("stored_at"),
            "candidate_replay_report": proof_run_replay.get("stored_at"),
            "candidate_proof_bundle": proof_run_proof.get("stored_at"),
            "candidate_resource_proof": ((proof_run.get("resource_proof") or {}).get("stored_at")),
            "candidate_judge_result": ((((proof_run.get("judge") or {}).get("result") or {}).get("stored_at"))),
        },
        "candidate_proof": {
            "enabled": bool(candidate_proof),
            "status": proof_run.get("status"),
            "gate_status": proof_run_gate_status,
            "candidate_trace_complete": proof_run_trace.get("ok"),
            "final_state_restored": proof_run_final.get("restored"),
            "candidate_gate_status": proof_run_gate_status,
            "surface_aware_coverage_ready": surface_aware_coverage_ready,
            "candidate_publication_ready": candidate_publication_ready,
            "required_surfaces": required_surfaces,
            "waived_surfaces": waived_surfaces,
            "proof_bundle": proof_run_proof.get("stored_at"),
            "replay_report": proof_run_replay.get("stored_at"),
            "publication_ready": proof_run_gate_status == "allow",
            "candidate_proof_ready": candidate_full_path_ready,
        } if candidate_proof else None,
        "judge": {
            "status": judge_result.get("status"),
            "result_status": (((judge_result.get("result") or {}).get("overall") or {}).get("status")),
            "experience_improvement_rating": (((judge_result.get("result") or {}).get("agent_dify_experience_improvement") or {}).get("rating")),
            "experience_improvement_score": (((judge_result.get("result") or {}).get("agent_dify_experience_improvement") or {}).get("score")),
            "validation": judge_result.get("validation"),
        } if judge_path else None,
        "acceptance": acceptance,
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-agent-native-proofability-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-agent-native-proofability-evaluation.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--db-container", default="docker-db_postgres-1")
    parser.add_argument("--api-base", default="http://127.0.0.1:8081")
    parser.add_argument("--case-limit", type=int, default=5)
    parser.add_argument("--parallel", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=150)
    parser.add_argument("--judge", choices=("subagent", "bundle-only"), default=None)
    parser.add_argument("--complex-app", default="09c8798a-a8e7-4ce8-b535-fbd73bd05f7f")
    parser.add_argument("--candidate-proof", action="store_true")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.app, args.db_container, args.api_base, args.case_limit, args.parallel, args.timeout, args.judge, args.complex_app, args.candidate_proof), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
