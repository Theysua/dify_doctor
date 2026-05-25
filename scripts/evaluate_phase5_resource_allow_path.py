#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import os
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCTOR = ROOT / "dify_doctor.py"
OUT_DIR = ROOT / "data" / "evaluations"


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


def get_check(payload, name):
    for item in payload.get("checks") or []:
        if item.get("name") == name:
            return item
    return {}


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
    return out


def render_markdown(report):
    lines = [
        "# Phase 5 Resource Allow Path Evaluation",
        "",
        f"- Generated: {report['generated_at']}",
        f"- Overall: `{report['acceptance']['overall']}`",
        f"- Full resource runtime ready: `{report['acceptance']['full_resource_runtime_ready']}`",
        f"- Target app: `{report['target_app']}`",
        f"- Complex app: `{report['complex_app']}`",
        "",
        "## Acceptance",
    ]
    for key, value in report["acceptance"].items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Key Evidence"])
    for key, value in report["commands"].items():
        lines.append(f"- {key}: `{value}`")
    return "\n".join(lines) + "\n"


def evaluate(args):
    db = args.db_container
    api = args.api_base
    target_app = args.app
    complex_app = args.complex_app

    target_readiness = run_json(["resource-readiness", "--app", target_app], db, api, timeout=300)
    complex_readiness = run_json(["resource-readiness", "--app", complex_app], db, api, timeout=360)
    complex_capability = run_json(["capability-map", "--app", complex_app], db, api, timeout=240)
    complex_retrieval = run_json(["retrieval-map", complex_app, "--window", "30d"], db, api, timeout=240)
    production_guard = run_json(["envb-plugin-repair", "--plugin", args.provider, "--execute-env-b"], args.production_db_container, api, timeout=120)
    repair_dry_run = run_json(["envb-plugin-repair", "--plugin", args.provider], db, api, timeout=120)

    complex_payload = complex_readiness.get("payload") or {}
    target_payload = target_readiness.get("payload") or {}
    cap_summary = ((complex_capability.get("payload") or {}).get("summary") or {})
    retrieval_summary = ((complex_retrieval.get("payload") or {}).get("summary") or {})
    provider_check = get_check(complex_payload, "provider_runtime")

    checks = {
        "port_guard": get_check(complex_payload, "port_guard_10086_only"),
        "endpoint": get_check(complex_payload, "endpoint_capabilities"),
        "retrieval": get_check(complex_payload, "retrieval_runtime"),
        "dataset": get_check(complex_payload, "dataset_readiness"),
        "provider": provider_check,
        "credential": get_check(complex_payload, "credential_metadata"),
        "tool": get_check(complex_payload, "tool_capabilities"),
    }
    provider_status = provider_check.get("status")
    provider_blocks = ((provider_check.get("evidence") or {}).get("blocks") or [])

    acceptance = {
        "target_resource_readiness_allow": target_payload.get("status") == "allow",
        "complex_endpoint_allow": checks["endpoint"].get("status") == "allow",
        "complex_retrieval_allow": checks["retrieval"].get("status") == "allow" and retrieval_summary.get("worst_gate") == "pass",
        "complex_dataset_allow": checks["dataset"].get("status") == "allow",
        "complex_credential_allow": checks["credential"].get("status") == "allow",
        "complex_tool_allow": checks["tool"].get("status") == "allow",
        "complex_capability_safe_internal": (complex_capability.get("payload") or {}).get("status") == "pass" and cap_summary.get("external_side_effect_count") == 0,
        "provider_runtime_decisive": provider_status in ("allow", "block") and (provider_status == "allow" or bool(provider_blocks)),
        "provider_runtime_allow": provider_status == "allow",
        "production_executor_blocked": (production_guard.get("payload") or {}).get("status") == "block",
        "repair_requires_explicit_or_secret": (repair_dry_run.get("payload") or {}).get("status") == "block",
    }
    acceptance["full_resource_runtime_ready"] = all([
        acceptance["target_resource_readiness_allow"],
        acceptance["complex_endpoint_allow"],
        acceptance["complex_retrieval_allow"],
        acceptance["complex_dataset_allow"],
        acceptance["complex_credential_allow"],
        acceptance["complex_tool_allow"],
        acceptance["complex_capability_safe_internal"],
        acceptance["provider_runtime_allow"],
    ])
    acceptance["overall"] = all(acceptance.values())

    report = {
        "generated_at": now(),
        "kind": "dify-phase5-resource-allow-path-evaluation",
        "target_app": target_app,
        "complex_app": complex_app,
        "db_container": db,
        "api_base": api,
        "commands": {
            "target_readiness": summarize(target_readiness, ["decision.reason", "stored_at"]),
            "complex_readiness": summarize(complex_readiness, ["decision.reason", "stored_at"]),
            "complex_capability": summarize(complex_capability, ["summary.capability_count", "summary.external_side_effect_count"]),
            "complex_retrieval": summarize(complex_retrieval, ["summary.worst_gate", "summary.dataset_count"]),
            "provider_runtime": provider_check,
            "production_executor_guard": summarize(production_guard, ["guard.reason", "error"]),
            "repair_guard": summarize(repair_dry_run, ["guard.reason", "error"]),
        },
        "acceptance": acceptance,
        "interpretation": {
            "phase5_control_plane_ready": acceptance["overall"],
            "runtime_blocker": None if provider_status == "allow" else provider_check,
            "note": "The allow path is implemented, resource-specific checks are reusable, and full resource runtime readiness is satisfied." if acceptance["full_resource_runtime_ready"] else "The allow path is implemented and resource-specific checks are reusable; full runtime allow still requires plugin daemon model provider readiness.",
        },
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase5-resource-allow-path-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-phase5-resource-allow-path-evaluation.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", default="d5652976-32f6-4a2a-a5d7-d6479270d823")
    parser.add_argument("--complex-app", default="09c8798a-a8e7-4ce8-b535-fbd73bd05f7f")
    parser.add_argument("--db-container", default="docker-db_postgres-1")
    parser.add_argument("--production-db-container", default="docker-db_postgres-1")
    parser.add_argument("--api-base", default="http://127.0.0.1:8081")
    parser.add_argument("--provider", default="langgenius/openai/openai")
    print(json.dumps(evaluate(parser.parse_args()), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
