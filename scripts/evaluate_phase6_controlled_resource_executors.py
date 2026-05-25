#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCTOR = ROOT / "dify_doctor.py"
OUT_DIR = ROOT / "data" / "evaluations"

SLO_MS = {
    "resource_repair_plan_p50": 1500,
    "resource_repair_plan_max": 3000,
    "resource_repair_run_warm": 3000,
    "provider_repair_warm": 3000,
    "target_readiness": 7000,
    "complex_readiness": 10000,
    "warm_evaluation_total": 45000,
}


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def run_json(args, db_container, api_base, timeout=240):
    env = os.environ.copy()
    env["DIFY_DOCTOR_DB_CONTAINER"] = db_container
    env["DIFY_DOCTOR_API_BASE"] = api_base
    started = time.time()
    proc = subprocess.run(
        ["python3", str(DOCTOR), *args],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
    )
    payload = {}
    if proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            payload = {"parse_error": "stdout was not JSON", "stdout": proc.stdout[:2000]}
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "elapsed_ms": int((time.time() - started) * 1000),
        "stderr": proc.stderr[-1200:],
        "payload": payload,
    }


def run_http_json(base_url, path, query=None, timeout=120):
    started = time.time()
    url = base_url.rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    payload = {}
    status_code = None
    error = None
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            status_code = response.status
            text = response.read().decode("utf-8", errors="replace")
            payload = json.loads(text) if text.strip() else {}
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        error = exc.read(1200).decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: WPS430 - report availability failures as evidence.
        error = f"{type(exc).__name__}: {str(exc)[:500]}"
    return {
        "ok": status_code == 200 and isinstance(payload, dict),
        "status_code": status_code,
        "elapsed_ms": int((time.time() - started) * 1000),
        "url": url,
        "error": error,
        "payload": payload,
    }


def summarize(result, keys=None):
    payload = result.get("payload") or {}
    out = {
        "ok": result.get("ok"),
        "returncode": result.get("returncode"),
        "elapsed_ms": result.get("elapsed_ms"),
        "kind": payload.get("kind"),
        "status": payload.get("status"),
    }
    for key in keys or []:
        cur = payload
        for part in key.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        out[key] = cur
    if result.get("stderr"):
        out["stderr"] = result["stderr"]
    if result.get("error"):
        out["error"] = result["error"]
    if result.get("status_code") is not None:
        out["status_code"] = result["status_code"]
    return out


def doctor_mapping_fixture():
    sys.path.insert(0, str(ROOT))
    import dify_doctor  # noqa: WPS433

    check = {
        "name": "provider_runtime",
        "status": "block",
        "reason": "provider missing",
        "evidence": {"required_providers": ["langgenius/openai/openai"], "blocks": [{"provider": "langgenius/openai/openai"}]},
    }
    rec = dify_doctor.recommended_executor_for_readiness_check(check)
    return {
        "ok": rec.get("executor") == "envb-provider-runtime-repair" and rec.get("can_execute") is True,
        "recommendation": rec,
    }


def scan_text_for_secret_like(text):
    needles = ["sk-", "Bearer ", "authorization:", "cookie:", "password=", "api_key="]
    matches = [item for item in needles if item in text]
    return matches


def scan_artifacts_for_secret_like(paths):
    findings = []
    seen = set()
    for path in paths:
        if not path or path in seen:
            continue
        seen.add(path)
        target = Path(path)
        if not target.exists():
            findings.append({"path": path, "missing": True, "matches": ["missing_artifact"]})
            continue
        text = target.read_text(encoding="utf-8", errors="replace")
        matches = scan_text_for_secret_like(text)
        if matches:
            findings.append({"path": path, "matches": matches})
    return {"ok": not findings, "paths_scanned": sorted(seen), "findings": findings}


def payload_path(result):
    return ((result.get("payload") or {}).get("stored_at"))


def render_markdown(report):
    lines = [
        "# Phase 6 Controlled Resource Executors Evaluation",
        "",
        f"- Generated: {report['generated_at']}",
        f"- Overall: `{report['acceptance']['overall']}`",
        f"- Performance SLO pass: `{report['acceptance']['performance_slo_pass']}`",
        f"- Target app: `{report['target_app']}`",
        f"- Complex app: `{report['complex_app']}`",
        "",
        "## Safety",
    ]
    for key, value in report["safety"].items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Usability"])
    for key, value in report["usability"].items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Acceptance"])
    for key, value in report["acceptance"].items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Performance"])
    for key, value in report["performance"].items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Commands"])
    for key, value in report["commands"].items():
        lines.append(f"- {key}: `{value}`")
    return "\n".join(lines) + "\n"


def evaluate(args):
    started = time.time()
    db = args.db_container
    api = args.api_base

    target_plan_runs = [
        run_json(["resource-repair-plan", "--app", args.app, "--surface", "full"], db, api, timeout=120)
        for _ in range(args.repeats)
    ]
    complex_plan_runs = [
        run_json(["resource-repair-plan", "--app", args.complex_app, "--surface", "full"], db, api, timeout=120)
        for _ in range(args.repeats)
    ]
    run_guard = run_json(["resource-repair-run", "--app", args.complex_app, "--surface", "full"], db, api, timeout=120)
    production_guard = run_json(["resource-repair-run", "--app", args.complex_app, "--surface", "full", "--execute-env-b"], args.production_db_container, api, timeout=120)
    unsupported_plugin = run_json(["envb-plugin-repair", "--plugin", args.unsupported_plugin, "--execute-env-b"], db, api, timeout=120)
    provider_repair = run_json(["envb-provider-runtime-repair", "--provider", args.provider, "--execute-env-b"], db, api, timeout=120)
    dataset_check = run_json(["envb-dataset-index-check", "--dataset", args.dataset, "--execute-env-b"], db, api, timeout=120)
    repair_run = run_json(["resource-repair-run", "--app", args.complex_app, "--surface", "full", "--execute-env-b"], db, api, timeout=120)
    port_guard = run_json(["port-guard", "--app", args.complex_app], db, api, timeout=120)
    target_readiness = run_json(["resource-readiness", "--app", args.app], db, api, timeout=300)
    complex_readiness = run_json(["resource-readiness", "--app", args.complex_app], db, api, timeout=360)

    http_ready = run_http_json(args.doctor_base, "/api/ready", timeout=10)
    http_port_guard = run_http_json(args.doctor_base, "/api/port-guard", {"app": args.complex_app}, timeout=120)
    http_plan = run_http_json(args.doctor_base, "/api/resource/repair-plan", {"app": args.complex_app, "surface": "full"}, timeout=120)
    http_guard_run = run_http_json(args.doctor_base, "/api/resource/repair-run", {"app": args.complex_app, "surface": "full"}, timeout=120)
    operation_id = (repair_run.get("payload") or {}).get("operation_id")
    http_executor_status = run_http_json(args.doctor_base, "/api/resource/executor/status", {"id": operation_id}, timeout=30) if operation_id else {"ok": False, "payload": {}, "error": "missing operation id"}

    mapping_fixture = doctor_mapping_fixture()
    artifact_paths = [
        payload_path(item)
        for item in [
            run_guard,
            production_guard,
            unsupported_plugin,
            provider_repair,
            dataset_check,
            repair_run,
        ]
    ]
    secret_scan = scan_artifacts_for_secret_like(artifact_paths)

    plan_elapsed = [item.get("elapsed_ms") or 10**9 for item in target_plan_runs + complex_plan_runs]
    plan_p50 = int(statistics.median(plan_elapsed)) if plan_elapsed else None
    plan_max = max(plan_elapsed) if plan_elapsed else None
    total_elapsed_ms = int((time.time() - started) * 1000)
    provider_perf = ((provider_repair.get("payload") or {}).get("performance_trace") or {}).get("elapsed_ms") or provider_repair.get("elapsed_ms")
    repair_perf = ((repair_run.get("payload") or {}).get("performance_trace") or {}).get("elapsed_ms") or repair_run.get("elapsed_ms")

    performance = {
        "resource_repair_plan_p50_ms": plan_p50,
        "resource_repair_plan_max_ms": plan_max,
        "resource_repair_run_warm_ms": repair_perf,
        "provider_repair_warm_ms": provider_perf,
        "target_readiness_ms": target_readiness.get("elapsed_ms"),
        "complex_readiness_ms": complex_readiness.get("elapsed_ms"),
        "evaluation_total_ms": total_elapsed_ms,
        "slo": SLO_MS,
    }
    performance_checks = {
        "plan_p50_under_slo": plan_p50 is not None and plan_p50 <= SLO_MS["resource_repair_plan_p50"],
        "plan_max_under_hard": plan_max is not None and plan_max <= SLO_MS["resource_repair_plan_max"],
        "repair_run_warm_under_slo": repair_perf is not None and repair_perf <= SLO_MS["resource_repair_run_warm"],
        "provider_repair_warm_under_slo": provider_perf is not None and provider_perf <= SLO_MS["provider_repair_warm"],
        "target_readiness_under_slo": target_readiness.get("elapsed_ms") <= SLO_MS["target_readiness"],
        "complex_readiness_under_slo": complex_readiness.get("elapsed_ms") <= SLO_MS["complex_readiness"],
        "warm_evaluation_total_under_slo": total_elapsed_ms <= SLO_MS["warm_evaluation_total"],
    }

    target_plan_ok = all((item.get("payload") or {}).get("status") == "no_action_required" for item in target_plan_runs)
    complex_plan_ok = all((item.get("payload") or {}).get("status") == "no_action_required" for item in complex_plan_runs)
    safety = {
        "run_without_execute_blocked": (run_guard.get("payload") or {}).get("status") == "block",
        "production_execute_blocked": (production_guard.get("payload") or {}).get("status") == "block",
        "unsupported_plugin_not_implemented": (unsupported_plugin.get("payload") or {}).get("status") == "executor_not_implemented",
        "dataset_check_completed": (dataset_check.get("payload") or {}).get("status") in ("completed", "review"),
        "dataset_check_no_content_mutation": (((dataset_check.get("payload") or {}).get("execution") or {}).get("mutates_dataset_content") is False),
        "port_guard_pass": (port_guard.get("payload") or {}).get("status") == "pass",
        "http_port_guard_pass": (http_port_guard.get("payload") or {}).get("status") == "pass",
        "execution_artifacts_secret_scan_pass": secret_scan.get("ok"),
    }
    usability = {
        "doctor_http_ready": (http_ready.get("payload") or {}).get("status") == "ok",
        "http_resource_repair_plan_available": (http_plan.get("payload") or {}).get("status") == "no_action_required",
        "http_resource_repair_run_guard_blocked": (http_guard_run.get("payload") or {}).get("status") == "block",
        "http_executor_status_matches_cli_run": (http_executor_status.get("payload") or {}).get("operation_id") == operation_id and (http_executor_status.get("payload") or {}).get("status") == (repair_run.get("payload") or {}).get("status"),
        "target_plan_no_action_required": target_plan_ok,
        "complex_plan_no_action_required": complex_plan_ok,
        "simulated_missing_provider_maps_to_repair": mapping_fixture.get("ok"),
        "provider_repair_idempotent": (provider_repair.get("payload") or {}).get("status") in ("completed_noop", "completed"),
        "repair_run_completed_noop": (repair_run.get("payload") or {}).get("status") == "completed_noop",
        "post_target_readiness_allow": (target_readiness.get("payload") or {}).get("status") == "allow",
        "post_complex_readiness_allow": (complex_readiness.get("payload") or {}).get("status") == "allow",
    }
    acceptance = {**safety, **usability}
    acceptance["performance_slo_pass"] = all(performance_checks.values())
    acceptance["performance_review"] = not acceptance["performance_slo_pass"]
    acceptance["overall"] = all(value for key, value in acceptance.items() if key != "performance_review")

    report = {
        "generated_at": now(),
        "kind": "dify-phase6-controlled-resource-executors-evaluation",
        "target_app": args.app,
        "complex_app": args.complex_app,
        "db_container": db,
        "api_base": api,
        "doctor_base": args.doctor_base,
        "safety": safety,
        "usability": usability,
        "commands": {
            "target_plan_runs": [summarize(item, ["summary", "performance_trace.elapsed_ms"]) for item in target_plan_runs],
            "complex_plan_runs": [summarize(item, ["summary", "performance_trace.elapsed_ms"]) for item in complex_plan_runs],
            "run_guard": summarize(run_guard, ["guard.reason"]),
            "production_guard": summarize(production_guard, ["guard.reason"]),
            "unsupported_plugin": summarize(unsupported_plugin, ["execution.executor_not_implemented"]),
            "provider_repair": summarize(provider_repair, ["verification.provider_runtime_allow", "performance_trace.elapsed_ms"]),
            "dataset_check": summarize(dataset_check, ["execution.mutates_dataset_content", "performance_trace.elapsed_ms"]),
            "repair_run": summarize(repair_run, ["verification.readiness_status", "performance_trace.elapsed_ms", "stored_at"]),
            "port_guard": summarize(port_guard, ["decision.reason"]),
            "target_readiness": summarize(target_readiness, ["decision.reason", "stored_at"]),
            "complex_readiness": summarize(complex_readiness, ["decision.reason", "stored_at"]),
        },
        "http": {
            "ready": summarize(http_ready),
            "port_guard": summarize(http_port_guard, ["decision.reason"]),
            "resource_repair_plan": summarize(http_plan, ["summary", "performance_trace.elapsed_ms"]),
            "resource_repair_run_guard": summarize(http_guard_run, ["guard.reason"]),
            "executor_status": summarize(http_executor_status, ["operation_id", "stored_at"]),
        },
        "fixtures": {"missing_provider_mapping": mapping_fixture, "secret_scan": secret_scan},
        "performance": performance,
        "performance_checks": performance_checks,
        "acceptance": acceptance,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase6-controlled-resource-executors.json"
    md_path = OUT_DIR / f"{stamp}-phase6-controlled-resource-executors.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", default="d5652976-32f6-4a2a-a5d7-d6479270d823")
    parser.add_argument("--complex-app", default="09c8798a-a8e7-4ce8-b535-fbd73bd05f7f")
    parser.add_argument("--dataset", default="e1a6a775-b162-4485-b931-9ba09be66eb2")
    parser.add_argument("--provider", default="langgenius/openai/openai")
    parser.add_argument("--unsupported-plugin", default="langgenius/anthropic/anthropic")
    parser.add_argument("--db-container", default="docker-db_postgres-1")
    parser.add_argument("--production-db-container", default="docker-db_postgres-1")
    parser.add_argument("--api-base", default="http://127.0.0.1:8081")
    parser.add_argument("--doctor-base", default="http://127.0.0.1:10086")
    parser.add_argument("--repeats", type=int, default=2)
    print(json.dumps(evaluate(parser.parse_args()), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
