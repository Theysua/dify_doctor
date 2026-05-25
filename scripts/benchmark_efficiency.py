#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import os
import shlex
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCTOR = ROOT / "dify_doctor.py"
OUT_DIR = ROOT / "data" / "benchmarks"
PSQL_SEP = "\x1f"


def run(cmd, timeout=120, env=None):
    started = time.time()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, env=env)
    return {
        "cmd": " ".join(shlex.quote(str(part)) for part in cmd),
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def psql(container, sql, timeout=60):
    return run([
        "sudo", "docker", "exec", container, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -At -F $'\\x1f' -c " + shlex.quote(sql),
    ], timeout=timeout)


def psql_exec(container, sql, timeout=60):
    return run([
        "sudo", "docker", "exec", container, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -v ON_ERROR_STOP=1 -At -c " + shlex.quote(sql),
    ], timeout=timeout)


def sql_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def stable_hash(value):
    import hashlib
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


UI_NOISE_KEYS = {
    "position", "positionAbsolute", "selected", "dragging", "width", "height",
    "sourcePosition", "targetPosition", "zIndex", "extent", "parentNode",
}


def strip_ui_noise(value):
    if isinstance(value, dict):
        return {key: strip_ui_noise(val) for key, val in sorted(value.items()) if key not in UI_NOISE_KEYS}
    if isinstance(value, list):
        return [strip_ui_noise(item) for item in value]
    return value


def normalize_workflow_graph(graph):
    clean = strip_ui_noise(graph or {})
    clean["nodes"] = sorted(clean.get("nodes") or [], key=lambda item: str(item.get("id", "")))
    clean["edges"] = sorted(clean.get("edges") or [], key=lambda item: (str(item.get("source", "")), str(item.get("target", "")), str(item.get("id", ""))))
    return clean


def graph_hash(graph):
    return stable_hash(normalize_workflow_graph(graph))


def fetch_draft(container, app_id):
    out = psql(container, f"""
        select id, graph
        from workflows
        where app_id={sql_quote(app_id)} and version='draft'
        order by updated_at desc nulls last, created_at desc
        limit 1;
    """)
    if not out["ok"] or not out["stdout"]:
        raise RuntimeError("draft fetch failed: " + out.get("stderr", ""))
    workflow_id, graph_text = out["stdout"].split(PSQL_SEP, 1)
    graph = json.loads(graph_text)
    return workflow_id, graph


def update_graph(container, app_id, workflow_id, graph):
    graph_text = json.dumps(graph, ensure_ascii=False, separators=(",", ":"))
    return psql_exec(container, f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)} and app_id={sql_quote(app_id)} and version='draft';
    """)


def patch_title(graph, title):
    patched = json.loads(json.dumps(graph, ensure_ascii=False))
    for node in patched.get("nodes", []):
        if node.get("id") == "problem_resource_http":
            node.setdefault("data", {})["title"] = title
            return patched
    raise RuntimeError("node problem_resource_http not found")


def native_iteration(db_container, app_id, label):
    steps = {}
    t0 = time.time()
    started = time.time()
    workflow_id, before_graph = fetch_draft(db_container, app_id)
    steps["resolve_and_fetch_draft_ms"] = int((time.time() - started) * 1000)
    before_hash = graph_hash(before_graph)
    candidate_graph = patch_title(before_graph, f"Problem Profile Adapter ({label})")
    candidate_hash = graph_hash(candidate_graph)
    started = time.time()
    update = update_graph(db_container, app_id, workflow_id, candidate_graph)
    steps["update_draft_ms"] = int((time.time() - started) * 1000)
    if not update["ok"]:
        raise RuntimeError("native update failed: " + update.get("stderr", ""))
    started = time.time()
    _, after_graph = fetch_draft(db_container, app_id)
    verified_after = graph_hash(after_graph)
    steps["verify_apply_ms"] = int((time.time() - started) * 1000)
    started = time.time()
    rollback = update_graph(db_container, app_id, workflow_id, before_graph)
    steps["rollback_update_ms"] = int((time.time() - started) * 1000)
    if not rollback["ok"]:
        raise RuntimeError("native rollback failed: " + rollback.get("stderr", ""))
    started = time.time()
    _, restored_graph = fetch_draft(db_container, app_id)
    restored_hash = graph_hash(restored_graph)
    steps["verify_rollback_ms"] = int((time.time() - started) * 1000)
    return {
        "workflow_id": workflow_id,
        "status": "ok" if verified_after == candidate_hash and restored_hash == before_hash else "bad_hash",
        "elapsed_ms": int((time.time() - t0) * 1000),
        "steps": steps,
        "hashes": {
            "before": before_hash,
            "candidate": candidate_hash,
            "verified_after": verified_after,
            "restored": restored_hash,
        },
        "evidence_generated": ["before_hash", "candidate_hash", "verified_after_hash", "restored_hash"],
        "missing_guardrails": ["operation-state", "semantic diff", "io contract check", "ledger", "rollback artifact", "preflight-lite decision"],
    }


def doctor_iteration(db_container, candidate_path):
    t0 = time.time()
    env = os.environ.copy()
    env["DIFY_DOCTOR_DB_CONTAINER"] = db_container
    apply = run(["python3", str(DOCTOR), "apply-candidate-to-draft", candidate_path], timeout=120, env=env)
    if not apply["ok"]:
        raise RuntimeError("doctor apply failed: " + apply.get("stderr", ""))
    apply_payload = json.loads(apply["stdout"])
    rollback_artifact = apply_payload.get("rollback") or {}
    rollback_path = rollback_artifact.get("path")
    rollback_artifact_bytes = rollback_artifact.get("artifact_bytes")
    if rollback_path and Path(rollback_path).exists():
        rollback_artifact_bytes = Path(rollback_path).stat().st_size
    rollback = run(["python3", str(DOCTOR), "rollback-draft", rollback_path], timeout=120, env=env)
    if not rollback["ok"]:
        raise RuntimeError("doctor rollback failed: " + rollback.get("stderr", ""))
    rollback_payload = json.loads(rollback["stdout"])
    return {
        "status": "ok" if apply_payload.get("status") == "applied" and rollback_payload.get("status") == "rolled_back" else "review",
        "elapsed_ms": int((time.time() - t0) * 1000),
        "steps": {
            "apply_candidate_to_draft_ms": apply["elapsed_ms"],
            "rollback_draft_ms": rollback["elapsed_ms"],
        },
        "apply": {
            "operation_id": apply_payload.get("operation_id"),
            "status": apply_payload.get("status"),
            "post_checks": apply_payload.get("post_checks"),
            "fast_path": apply_payload.get("fast_path"),
            "timings_ms": apply_payload.get("timings_ms"),
            "rollback_artifact": {
                "path": rollback_path,
                "schema_version": rollback_artifact.get("schema_version"),
                "artifact_bytes": rollback_artifact_bytes,
                "graph_blob": rollback_artifact.get("graph_blob"),
            },
        },
        "rollback": {
            "operation_id": rollback_payload.get("operation_id"),
            "status": rollback_payload.get("status"),
            "post_checks": rollback_payload.get("post_checks"),
            "fast_path": rollback_payload.get("fast_path"),
            "timings_ms": rollback_payload.get("timings_ms"),
            "update_source": (((rollback_payload.get("post_checks") or {}).get("verify") or {}).get("source")),
        },
        "evidence_generated": ["hash_drift_check", "rollback_artifact", "io_contract", "preflight_lite", "ledger", "operation_state"],
    }


def average(items, key):
    vals = [item[key] for item in items]
    return round(sum(vals) / len(vals), 2) if vals else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--formal-db-container", default="docker-db_postgres-1")
    parser.add_argument("--experimental-db-container", default="docker-db_postgres-1")
    args = parser.parse_args()

    native = []
    doctor = []
    for index in range(args.iterations):
        native.append(native_iteration(args.formal_db_container, args.app, f"native benchmark {index + 1}"))
        doctor.append(doctor_iteration(args.experimental_db_container, args.candidate))

    report = {
        "generated_at": now(),
        "kind": "dify-agent-op-layer-efficiency-benchmark",
        "task": "change one workflow draft node title, verify, then rollback",
        "app_id": args.app,
        "iterations": args.iterations,
        "methodology": {
            "formal_baseline": "direct native Dify draft workflow DB mutation path without Dify Doctor guardrails; no publish",
            "experimental": "Dify Doctor operation-layer path: apply candidate to draft plus rollback executor; no publish",
            "same_operation": "same app, same draft workflow, same target node title class, same rollback-to-original requirement",
            "formal_db_container": args.formal_db_container,
            "experimental_db_container": args.experimental_db_container,
        },
        "summary": {
            "formal_baseline_avg_ms": average(native, "elapsed_ms"),
            "experimental_avg_ms": average(doctor, "elapsed_ms"),
            "experimental_overhead_ms": round(average(doctor, "elapsed_ms") - average(native, "elapsed_ms"), 2),
            "speed_ratio_experimental_vs_native": round(average(doctor, "elapsed_ms") / average(native, "elapsed_ms"), 2),
            "guardrail_delta": {
                "formal_baseline": native[0]["evidence_generated"],
                "experimental": doctor[0]["evidence_generated"],
            },
        },
        "runs": {
            "formal_baseline": native,
            "experimental": doctor,
        },
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / (dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-native-vs-oplayer.json")
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    report["stored_at"] = str(path)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
