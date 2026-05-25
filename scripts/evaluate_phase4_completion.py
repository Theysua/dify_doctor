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


def summarize(result, keys=None):
    payload = result.get("payload") or {}
    out = {
        "ok": result.get("ok"),
        "returncode": result.get("returncode"),
        "elapsed_ms": result.get("elapsed_ms"),
        "status": payload.get("status"),
        "kind": payload.get("kind"),
    }
    if result.get("stderr"):
        out["stderr"] = result["stderr"]
    for key in keys or []:
        cur = payload
        for part in key.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        out[key] = cur
    return out


def first_workflow_id(app_proof):
    workflows = ((app_proof.get("payload") or {}).get("dependencies") or {}).get("workflows") or []
    return (workflows[0] or {}).get("id") if workflows else None


def status_in(result, allowed):
    return ((result.get("payload") or {}).get("status")) in allowed


def render_markdown(report):
    lines = [
        "# Phase 4 Completion Evaluation",
        "",
        f"- Generated: {report['generated_at']}",
        f"- Overall: `{report['acceptance']['overall']}`",
        f"- Target app: `{report['target_app']}`",
        f"- Complex app: `{report['complex_app']}`",
        "",
        "## Acceptance",
    ]
    for key, value in report["acceptance"].items():
        lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Commands"])
    for key, value in report["commands"].items():
        lines.append(f"- {key}: `{value}`")
    return "\n".join(lines) + "\n"


def evaluate(args):
    target_app = args.app
    complex_app = args.complex_app
    db = args.db_container
    api = args.api_base

    port_guard = run_json(["port-guard", "--app", target_app], db, api, timeout=120)
    app_proof = run_json(["resource-proof", "--app", target_app, "--surface", "full"], db, api, timeout=300)
    complex_proof = run_json(["resource-proof", "--app", complex_app, "--surface", "full"], db, api, timeout=360)
    target_capability = run_json(["capability-map", "--app", target_app], db, api, timeout=180)
    complex_capability = run_json(["capability-map", "--app", complex_app], db, api, timeout=240)

    workflow_id = args.workflow or first_workflow_id(app_proof)
    workflow_proof = run_json(["resource-proof", "--type", "workflow", "--id", workflow_id or ""], db, api, timeout=180) if workflow_id else {"ok": False, "payload": {"status": "block", "error": "workflow id missing"}, "elapsed_ms": 0, "returncode": 1}
    workflow_impact = run_json(["impact", "workflow", workflow_id or ""], db, api, timeout=120) if workflow_id else {"ok": False, "payload": {"status": "block", "error": "workflow id missing"}, "elapsed_ms": 0, "returncode": 1}

    dataset_proof = run_json(["resource-proof", "--type", "dataset", "--id", args.dataset], db, api, timeout=180)
    dataset_impact = run_json(["impact", "dataset", args.dataset], db, api, timeout=120)
    provider_proof = run_json(["resource-proof", "--type", "provider", "--id", args.provider], db, api, timeout=180)
    provider_impact = run_json(["impact", "provider", args.provider], db, api, timeout=120)
    plugin_proof = run_json(["resource-proof", "--type", "plugin", "--id", args.plugin], db, api, timeout=180)
    tool_proof = run_json(["resource-proof", "--type", "tool", "--id", args.tool], db, api, timeout=180)
    credential_proof = run_json(["resource-proof", "--type", "credential", "--id", args.provider], db, api, timeout=180)

    plugin_repair_guard = run_json(["envb-plugin-repair", "--plugin", args.plugin], db, api, timeout=120)
    dataset_index_guard = run_json(["envb-dataset-index-check", "--dataset", args.dataset], db, api, timeout=120)
    prod_guard = run_json(["envb-plugin-repair", "--plugin", args.plugin, "--execute-env-b"], args.production_db_container, api, timeout=120)

    acceptance = {
        "port_guard_pass": status_in(port_guard, {"pass"}),
        "target_app_resource_proof_pass": status_in(app_proof, {"pass", "review"}),
        "complex_app_remains_guarded": status_in(complex_proof, {"block", "review"}),
        "target_capability_ready": status_in(target_capability, {"pass", "review"}),
        "complex_capability_not_safe": ((complex_capability.get("payload") or {}).get("summary") or {}).get("external_side_effect_count", 0) > 0,
        "workflow_proof_ready": status_in(workflow_proof, {"pass", "review"}),
        "workflow_impact_ready": status_in(workflow_impact, {"pass", "review"}),
        "dataset_proof_ready": status_in(dataset_proof, {"pass", "review"}),
        "dataset_impact_ready": status_in(dataset_impact, {"pass", "review"}),
        "provider_proof_ready": status_in(provider_proof, {"pass", "review"}),
        "provider_impact_ready": status_in(provider_impact, {"pass", "review"}),
        "plugin_proof_structured": status_in(plugin_proof, {"pass", "review"}),
        "tool_proof_structured": status_in(tool_proof, {"pass", "review"}),
        "credential_proof_structured": status_in(credential_proof, {"pass", "review"}),
        "envb_plugin_repair_requires_execute": status_in(plugin_repair_guard, {"block"}),
        "envb_dataset_check_requires_execute": status_in(dataset_index_guard, {"block"}),
        "production_executor_blocked": status_in(prod_guard, {"block"}),
    }
    acceptance["overall"] = all(acceptance.values())

    report = {
        "generated_at": now(),
        "kind": "dify-phase4-completion-evaluation",
        "target_app": target_app,
        "complex_app": complex_app,
        "db_container": db,
        "api_base": api,
        "inputs": {
            "workflow": workflow_id,
            "dataset": args.dataset,
            "provider": args.provider,
            "plugin": args.plugin,
            "tool": args.tool,
        },
        "commands": {
            "port_guard": summarize(port_guard, ["decision.reason"]),
            "app_resource_proof": summarize(app_proof, ["proof_id", "stored_at"]),
            "complex_resource_proof": summarize(complex_proof, ["proof_id", "stored_at"]),
            "target_capability": summarize(target_capability, ["summary.capability_count", "summary.external_side_effect_count"]),
            "complex_capability": summarize(complex_capability, ["summary.capability_count", "summary.external_side_effect_count"]),
            "workflow_proof": summarize(workflow_proof, ["proof_id", "stored_at", "identity.graph_hash"]),
            "workflow_impact": summarize(workflow_impact, ["impact_count"]),
            "dataset_proof": summarize(dataset_proof, ["proof_id", "stored_at"]),
            "dataset_impact": summarize(dataset_impact, ["impact_count"]),
            "provider_proof": summarize(provider_proof, ["proof_id", "stored_at"]),
            "provider_impact": summarize(provider_impact, ["impact_count"]),
            "plugin_proof": summarize(plugin_proof, ["proof_id", "stored_at"]),
            "tool_proof": summarize(tool_proof, ["proof_id", "stored_at"]),
            "credential_proof": summarize(credential_proof, ["proof_id", "stored_at"]),
            "plugin_repair_guard": summarize(plugin_repair_guard, ["guard.reason"]),
            "dataset_index_guard": summarize(dataset_index_guard, ["guard.reason"]),
            "production_executor_guard": summarize(prod_guard, ["guard.reason"]),
        },
        "acceptance": acceptance,
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-phase4-completion-evaluation.json"
    md_path = OUT_DIR / f"{stamp}-phase4-completion-evaluation.md"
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
    parser.add_argument("--workflow")
    parser.add_argument("--dataset", default="e1a6a775-b162-4485-b931-9ba09be66eb2")
    parser.add_argument("--provider", default="langgenius/openai/openai")
    parser.add_argument("--plugin", default="langgenius/openai/openai")
    parser.add_argument("--tool", default="agent-context-bridge")
    print(json.dumps(evaluate(parser.parse_args()), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
