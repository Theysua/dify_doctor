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


def run(cmd, timeout=180, env=None):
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


def doctor_env(db_container):
    env = os.environ.copy()
    env["DIFY_DOCTOR_DB_CONTAINER"] = db_container
    return env


def doctor_json(args, db_container, timeout=180):
    out = run(["python3", str(DOCTOR), *args], timeout=timeout, env=doctor_env(db_container))
    payload = None
    if out["stdout"]:
        try:
            payload = json.loads(out["stdout"])
        except json.JSONDecodeError:
            payload = {"parse_error": "stdout was not valid JSON", "stdout": out["stdout"][:2000]}
    return out, payload or {}


def fetch_live_pointer(db_container, app_id):
    out = bench.psql(db_container, f"select workflow_id from apps where id={bench.sql_quote(app_id)};")
    return (out["stdout"].splitlines() or [None])[0], out


def fetch_draft_hash(db_container, app_id):
    _, graph = bench.fetch_draft(db_container, app_id)
    return bench.graph_hash(graph)


def median(values):
    vals = sorted(value for value in values if value is not None)
    if not vals:
        return None
    middle = len(vals) // 2
    if len(vals) % 2:
        return vals[middle]
    return round((vals[middle - 1] + vals[middle]) / 2, 2)


def clear_publish_policy_cache(app_id):
    cache_dir = ROOT / "data" / "policy-cache" / "publish_app" / app_id
    removed = 0
    if cache_dir.exists():
        for path in cache_dir.glob("*.json"):
            path.unlink()
            removed += 1
    return {"path": str(cache_dir), "removed": removed}


def summarize_command(out, payload, fields=None):
    summary = {
        "ok": out["ok"],
        "elapsed_ms": out["elapsed_ms"],
        "returncode": out["returncode"],
    }
    if not out["ok"]:
        summary["stderr"] = out["stderr"][-1200:]
    fields = fields or []
    for field in fields:
        current = payload
        for part in field.split("."):
            if not isinstance(current, dict):
                current = None
                break
            current = current.get(part)
        summary[field] = current
    return summary


def lifecycle_summary(operation_id, db_container):
    if not operation_id:
        return {"error": "missing operation_id"}
    out, payload = doctor_json(["lifecycle", operation_id], db_container)
    return {
        "operation_id": operation_id,
        "ok": out["ok"],
        "status": payload.get("status"),
        "event_count": len(payload.get("events") or []),
        "events": [item.get("status") for item in payload.get("events") or []],
        "path": payload.get("path"),
        "elapsed_ms": out["elapsed_ms"],
    }


def run_phase2_evaluation(app_id, candidate, db_container, iterations):
    started = time.time()
    initial_live, live_out = fetch_live_pointer(db_container, app_id)
    initial_draft_hash = fetch_draft_hash(db_container, app_id)

    native_runs = []
    doctor_runs = []
    for index in range(iterations):
        native_runs.append(bench.native_iteration(db_container, app_id, f"phase2 eval native {index + 1}"))
        doctor_runs.append(bench.doctor_iteration(db_container, candidate))

    policy_update_out, policy_update = doctor_json(["policy", "update_workflow", "--app", app_id, "--candidate", candidate], db_container)
    dry_apply_out, dry_apply = doctor_json(["dry-run", "apply_candidate_to_draft", "--app", app_id, "--candidate", candidate], db_container)

    cleared_publish_cache = clear_publish_policy_cache(app_id)
    publish_policy_out, publish_policy = doctor_json(["policy", "publish_app", "--app", app_id], db_container, timeout=240)
    publish_policy_cached_out, publish_policy_cached = doctor_json(["policy", "publish_app", "--app", app_id], db_container, timeout=240)
    dry_publish_out, dry_publish = doctor_json(["dry-run", "publish_app", "--app", app_id], db_container, timeout=240)

    refusal_out, refusal = doctor_json(["publish-app-controlled", "--app", app_id], db_container, timeout=240)
    live_after_refusal, _ = fetch_live_pointer(db_container, app_id)

    publish_out, publish = doctor_json(["publish-app-controlled", "--app", app_id, "--allow-review"], db_container, timeout=240)
    live_after_publish, _ = fetch_live_pointer(db_container, app_id)
    rollback_path = ((publish.get("rollback") or {}).get("path"))
    rollback_plan_out, rollback_plan = doctor_json(["rollback-plan", rollback_path], db_container) if rollback_path else ({"ok": False, "elapsed_ms": None, "returncode": 1, "stderr": "missing rollback path"}, {})
    rollback_publish_out, rollback_publish = doctor_json(["rollback-publish", rollback_path], db_container, timeout=240) if rollback_path else ({"ok": False, "elapsed_ms": None, "returncode": 1, "stderr": "missing rollback path"}, {})

    final_live, _ = fetch_live_pointer(db_container, app_id)
    final_draft_hash = fetch_draft_hash(db_container, app_id)

    native_avg = round(sum(item["elapsed_ms"] for item in native_runs) / len(native_runs), 2)
    doctor_avg = round(sum(item["elapsed_ms"] for item in doctor_runs) / len(doctor_runs), 2)
    native_p50 = median([item.get("elapsed_ms") for item in native_runs])
    doctor_p50 = median([item.get("elapsed_ms") for item in doctor_runs])
    overhead = round(doctor_avg - native_avg, 2)
    ratio = round(doctor_avg / native_avg, 2) if native_avg else None
    rollback_artifacts = [((run.get("apply") or {}).get("rollback_artifact") or {}) for run in doctor_runs]
    rollback_artifact_bytes = [item.get("artifact_bytes") for item in rollback_artifacts if item.get("artifact_bytes") is not None]
    graph_blob_reuse = [
        bool(((item.get("graph_blob") or {}).get("reused")))
        for item in rollback_artifacts
        if item.get("graph_blob") is not None
    ]
    rollback_sources = sorted(set(((run.get("rollback") or {}).get("update_source")) for run in doctor_runs if ((run.get("rollback") or {}).get("update_source"))))
    policy_preflight = publish_policy.get("preflight") or {}
    policy_cached_preflight = publish_policy_cached.get("preflight") or {}

    lifecycle = {
        "doctor_apply": [lifecycle_summary(((run.get("apply") or {}).get("operation_id")), db_container) for run in doctor_runs],
        "doctor_rollback": [lifecycle_summary(((run.get("rollback") or {}).get("operation_id")), db_container) for run in doctor_runs],
        "publish": lifecycle_summary(publish.get("operation_id"), db_container),
        "rollback_publish": lifecycle_summary(rollback_publish.get("operation_id"), db_container),
        "refusal": lifecycle_summary(refusal.get("operation_id"), db_container),
    }

    guardrails = {
        "native_direct_db": [
            "before_hash",
            "candidate_hash",
            "verified_after_hash",
            "restored_hash",
        ],
        "phase2_update_workflow": [
            "operation_contract",
            "policy_decision",
            "preflight_lite",
            "candidate_gate",
            "fast_path_classification",
            "rollback_artifact_grade_A",
            "io_contract_check",
            "lifecycle_file",
            "ledger_event",
            "hash_verification",
        ],
        "phase2_publish_app": [
            "operation_contract",
            "policy_decision",
            "full_preflight",
            "replay_gate",
            "default_refusal_without_override",
            "rollback_artifact_grade_B",
            "transactional_workflow_insert_and_live_pointer_update",
            "publish_verification",
            "rollback_plan",
            "lifecycle_file",
            "ledger_event",
        ],
    }

    acceptance = {
        "db_container": db_container,
        "initial_live_pointer": initial_live,
        "live_pointer_after_refusal": live_after_refusal,
        "live_pointer_after_publish": live_after_publish,
        "final_live_pointer": final_live,
        "initial_draft_hash": initial_draft_hash,
        "final_draft_hash": final_draft_hash,
        "publish_refused_without_allow_review": refusal.get("status") in ("review", "block") and live_after_refusal == initial_live,
        "publish_override_created_new_live_pointer": publish.get("status") == "published" and live_after_publish not in (None, initial_live),
        "publish_rollback_restored_live_pointer": rollback_publish.get("status") == "rolled_back" and final_live == initial_live,
        "draft_hash_restored": final_draft_hash == initial_draft_hash,
        "policy_update_allows_candidate": policy_update.get("status") == "allow" and bool(policy_update.get("can_auto_execute")),
        "publish_policy_requires_review": publish_policy.get("status") == "review",
        "rollback_artifact_v2": all(item.get("schema_version") == 2 for item in rollback_artifacts),
        "rollback_artifact_compact": bool(rollback_artifact_bytes) and max(rollback_artifact_bytes) <= 20000,
        "draft_avg_below_previous_phase2": doctor_avg <= 1769,
        "cached_publish_refusal_under_2s": refusal_out["elapsed_ms"] <= 2000,
        "cached_publish_override_under_2s": publish_out["elapsed_ms"] <= 2000,
        "cold_policy_publish_under_5s": publish_policy_out["elapsed_ms"] <= 5000,
    }
    acceptance["overall"] = all(
        acceptance[key]
        for key in (
            "publish_refused_without_allow_review",
            "publish_override_created_new_live_pointer",
            "publish_rollback_restored_live_pointer",
            "draft_hash_restored",
            "policy_update_allows_candidate",
            "publish_policy_requires_review",
            "rollback_artifact_v2",
            "rollback_artifact_compact",
            "draft_avg_below_previous_phase2",
            "cached_publish_refusal_under_2s",
            "cached_publish_override_under_2s",
            "cold_policy_publish_under_5s",
        )
    )

    report = {
        "generated_at": now(),
        "kind": "dify-phase2-effect-evaluation",
        "app_id": app_id,
        "candidate": candidate,
        "db_container": db_container,
        "iterations": iterations,
        "elapsed_ms": int((time.time() - started) * 1000),
        "summary": {
            "native_draft_apply_rollback_avg_ms": native_avg,
            "native_draft_apply_rollback_p50_ms": native_p50,
            "phase2_draft_apply_rollback_avg_ms": doctor_avg,
            "phase2_draft_apply_rollback_p50_ms": doctor_p50,
            "phase2_draft_overhead_ms": overhead,
            "phase2_draft_speed_ratio": ratio,
            "rollback_artifact_avg_bytes": round(sum(rollback_artifact_bytes) / len(rollback_artifact_bytes), 2) if rollback_artifact_bytes else None,
            "rollback_artifact_max_bytes": max(rollback_artifact_bytes) if rollback_artifact_bytes else None,
            "graph_blob_reuse_count": sum(1 for item in graph_blob_reuse if item),
            "graph_blob_total_count": len(graph_blob_reuse),
            "rollback_update_sources": rollback_sources,
            "policy_update_workflow_ms": policy_update_out["elapsed_ms"],
            "dry_run_apply_candidate_ms": dry_apply_out["elapsed_ms"],
            "policy_publish_app_ms": publish_policy_out["elapsed_ms"],
            "policy_publish_app_cached_ms": publish_policy_cached_out["elapsed_ms"],
            "policy_publish_preflight_ms": ((policy_preflight.get("timings_ms") or {}).get("total")),
            "policy_publish_report_source": ((policy_preflight.get("evidence_source") or {}).get("report")),
            "policy_publish_cached_preflight_ms": ((policy_cached_preflight.get("timings_ms") or {}).get("total")),
            "dry_run_publish_app_ms": dry_publish_out["elapsed_ms"],
            "publish_refusal_ms": refusal_out["elapsed_ms"],
            "publish_with_review_override_ms": publish_out["elapsed_ms"],
            "rollback_plan_publish_ms": rollback_plan_out["elapsed_ms"],
            "rollback_publish_ms": rollback_publish_out["elapsed_ms"],
        },
        "acceptance": acceptance,
        "commands": {
            "policy_update_workflow": summarize_command(policy_update_out, policy_update, ["status", "reason", "can_auto_execute", "cache.hit", "cache.age_seconds"]),
            "dry_run_apply_candidate": summarize_command(dry_apply_out, dry_apply, ["operation", "mutates", "fast_path.eligible"]),
            "policy_publish_app": summarize_command(publish_policy_out, publish_policy, ["status", "reason", "can_auto_execute", "cache.hit", "cache.age_seconds", "preflight.timings_ms.total", "preflight.evidence_source.report", "preflight.evidence_source.resource_graph", "preflight.evidence_source.semantic_diff", "preflight.evidence_source.io_check"]),
            "policy_publish_app_cached": summarize_command(publish_policy_cached_out, publish_policy_cached, ["status", "reason", "can_auto_execute", "cache.hit", "cache.age_seconds", "preflight.timings_ms.total", "preflight.evidence_source.report"]),
            "dry_run_publish_app": summarize_command(dry_publish_out, dry_publish, ["operation", "mutates", "policy_decision.status", "policy_decision.cache.hit", "policy_decision.cache.age_seconds", "policy_decision.preflight.timings_ms.total", "policy_decision.preflight.evidence_source.report"]),
            "publish_refusal": summarize_command(refusal_out, refusal, ["status", "error", "policy_decision.status", "policy_decision.cache.hit", "policy_decision.cache.age_seconds", "policy_decision.preflight.timings_ms.total"]),
            "publish_with_review_override": summarize_command(publish_out, publish, ["status", "allow_review", "published.workflow_id", "published.app_points_to_new", "rollback.path", "policy_decision.cache.hit", "policy_decision.cache.age_seconds", "policy_decision.preflight.timings_ms.total"]),
            "rollback_plan_publish": summarize_command(rollback_plan_out, rollback_plan, ["grade", "can_execute", "method"]),
            "rollback_publish": summarize_command(rollback_publish_out, rollback_publish, ["status", "workflow_id"]),
        },
        "safe_fast_path": {
            "cleared_publish_policy_cache": cleared_publish_cache,
            "rollback_artifacts": rollback_artifacts,
            "rollback_artifact_bytes": rollback_artifact_bytes,
            "graph_blob_reuse": graph_blob_reuse,
            "rollback_update_sources": rollback_sources,
            "publish_policy_preflight": {
                "timings_ms": policy_preflight.get("timings_ms"),
                "evidence_source": policy_preflight.get("evidence_source"),
            },
            "publish_policy_cached": summarize_command(publish_policy_cached_out, publish_policy_cached, ["status", "cache.hit", "cache.age_seconds"]),
        },
        "draft_benchmark": {
            "native_direct_db": native_runs,
            "phase2_operation_layer": doctor_runs,
        },
        "lifecycle": lifecycle,
        "guardrails": guardrails,
        "interpretation": {
            "speed": "Phase 2 is slightly slower for draft-only mutation because it records policy/lifecycle/rollback evidence; publish checks are intentionally heavier because they guard live behavior.",
            "accuracy": "The agent gets explicit allow/review/block decisions, target identity, IO evidence, replay freshness, and hash verification instead of inferring state from successful SQL or HTTP calls.",
            "recoverability": "Draft changes are grade A reversible; publish is grade B reversible through live pointer rollback with the new workflow row retained as audit residue.",
            "traceability": "Every mutating Phase 2 path produces operation ids, lifecycle files, and ledger events.",
        },
    }
    return report


def markdown_report(report):
    summary = report["summary"]
    acceptance = report["acceptance"]
    lines = [
        "# Phase 2 Effect Evaluation",
        "",
        f"- Generated at: `{report['generated_at']}`",
        f"- App: `{report['app_id']}`",
        f"- DB container: `{report['db_container']}`",
        f"- Overall acceptance: `{'pass' if acceptance['overall'] else 'fail'}`",
        "",
        "## Result",
        "",
        "Phase 2 works as a usable control plane for the workflow main chain. It adds a small draft-operation latency cost, but it materially improves safety, precision, recoverability, and traceability.",
        "",
        "## Speed",
        "",
        "| Measurement | Value |",
        "| --- | ---: |",
        f"| Native direct DB draft apply+rollback avg | {summary['native_draft_apply_rollback_avg_ms']} ms |",
        f"| Native direct DB draft apply+rollback p50-ish | {summary['native_draft_apply_rollback_p50_ms']} ms |",
        f"| Phase 2 draft apply+rollback avg | {summary['phase2_draft_apply_rollback_avg_ms']} ms |",
        f"| Phase 2 draft apply+rollback p50-ish | {summary['phase2_draft_apply_rollback_p50_ms']} ms |",
        f"| Phase 2 draft overhead | {summary['phase2_draft_overhead_ms']} ms |",
        f"| Phase 2 draft speed ratio | {summary['phase2_draft_speed_ratio']}x |",
        f"| Rollback artifact avg size | {summary['rollback_artifact_avg_bytes']} bytes |",
        f"| Rollback artifact max size | {summary['rollback_artifact_max_bytes']} bytes |",
        f"| Graph blob reuse | {summary['graph_blob_reuse_count']} / {summary['graph_blob_total_count']} |",
        f"| policy update_workflow | {summary['policy_update_workflow_ms']} ms |",
        f"| dry-run apply_candidate_to_draft | {summary['dry_run_apply_candidate_ms']} ms |",
        f"| policy publish_app | {summary['policy_publish_app_ms']} ms |",
        f"| policy publish_app cached repeat | {summary['policy_publish_app_cached_ms']} ms |",
        f"| policy publish_app preflight core | {summary['policy_publish_preflight_ms']} ms |",
        f"| policy publish_app report source | {summary['policy_publish_report_source']} |",
        f"| dry-run publish_app | {summary['dry_run_publish_app_ms']} ms |",
        f"| publish refusal without override | {summary['publish_refusal_ms']} ms |",
        f"| publish with review override | {summary['publish_with_review_override_ms']} ms |",
        f"| rollback-plan publish | {summary['rollback_plan_publish_ms']} ms |",
        f"| rollback-publish | {summary['rollback_publish_ms']} ms |",
        "",
        "## Safety And Correctness",
        "",
        "| Check | Result |",
        "| --- | --- |",
    ]
    for key, value in acceptance.items():
        if key == "overall":
            continue
        lines.append(f"| `{key}` | `{'pass' if value is True else 'fail' if value is False else value}` |")
    lines.extend([
        "",
        "## Guardrail Delta",
        "",
        "Native direct DB mutation proves only hashes around the write. Phase 2 adds operation contract, policy decision, preflight, candidate gate, fast-path classification, rollback artifacts, IO contract checks, lifecycle files, and ledger events.",
        "",
        "For publish, Phase 2 now refuses live mutation by default when policy is `review`, allows explicit `--allow-review`, writes a grade B rollback artifact before mutation, verifies the new live pointer, and can restore the previous live pointer.",
        "",
        "## Interpretation",
        "",
        f"- Speed: {report['interpretation']['speed']}",
        f"- Accuracy: {report['interpretation']['accuracy']}",
        f"- Recoverability: {report['interpretation']['recoverability']}",
        f"- Traceability: {report['interpretation']['traceability']}",
        "",
        "## Remaining Limits",
        "",
        "- Plugin, dataset, and credential writes are still intentionally blocked as `executor_not_implemented`.",
        "- Publish policy is currently conservative: stale replay evidence keeps it at `review`, which is correct for live-impacting operations but adds seconds to publish-time checks.",
        "- Safe-Fast Path reduces repeated draft rollback artifact IO by storing content-addressed graph blobs and keeps publish policy fast by reusing compiled report evidence.",
        "- Publish policy uses a short state-fingerprint cache for repeated dry-run/refusal/override calls. The cache is invalidated by draft/live/replay fingerprint changes and does not reuse `block` decisions.",
    ])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--db-container", default="docker-db_postgres-1")
    parser.add_argument("--iterations", type=int, default=3)
    args = parser.parse_args()

    report = run_phase2_evaluation(args.app, args.candidate, args.db_container, args.iterations)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase2-effect-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-phase2-effect-evaluation.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(markdown_report(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
