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
from .policy import *


def envb_mutation_guard(operation, execute_env_b=False):
    if not execute_env_b:
        return {
            "status": "block",
            "reason": f"{operation} requires explicit --execute-env-b",
            "can_execute": False,
            "db_container": DB_CONTAINER,
        }
    if DB_CONTAINER not in WRITE_CONTAINERS:
        return {
            "status": "block",
            "reason": (
                f"{operation}: container '{DB_CONTAINER}' is not in the write-allowed list. "
                "Add it via DIFY_DOCTOR_WRITE_CONTAINERS env var or allow_writes_on()."
            ),
            "can_execute": False,
            "db_container": DB_CONTAINER,
            "write_containers": sorted(WRITE_CONTAINERS),
        }
    return {"status": "pass", "reason": "write boundary satisfied", "can_execute": True, "db_container": DB_CONTAINER}


def store_resource_execution(payload):
    operation_id = payload.get("operation_id")
    if not operation_id:
        return payload
    path = resource_execution_path_for(operation_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    payload["artifact"] = artifact_ref(path, payload)
    return payload


def provider_runtime_available(provider, runtime_inventory):
    providers = set(runtime_inventory.get("model_providers") or [])
    return provider in providers


def envb_plugin_repair_payload(plugin=None, execute_env_b=False):
    started = time.time()
    operation_id = new_operation_id("envb_plugin_repair")
    plugin = (plugin or "").strip()
    write_lifecycle_event(operation_id, "planned", {"operation": "envb_plugin_repair", "target": {"plugin": plugin}})
    guard = envb_mutation_guard("envb_plugin_repair", execute_env_b)
    if guard.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"operation": "envb_plugin_repair", "target": {"plugin": plugin}, "evidence": {"guard": guard}})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-plugin-repair", "operation_id": operation_id, "resource_type": "plugin", "target": {"plugin": plugin}, "status": "block", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    if not plugin:
        write_lifecycle_event(operation_id, "blocked", {"error": "plugin is required"})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-plugin-repair", "operation_id": operation_id, "resource_type": "plugin", "target": {"plugin": plugin}, "status": "block", "error": "plugin is required", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    tenant_id = default_tenant_id()
    runtime_before = plugin_daemon_runtime_inventory(tenant_id)
    write_lifecycle_event(operation_id, "executing", {"operation": "envb_plugin_repair", "target": {"plugin": plugin}, "evidence": {"runtime_before": runtime_before}})
    if "openai" in plugin.lower() and Path("scripts/repair_env_b_openai_provider.py").exists():
        was_ready = provider_runtime_available("langgenius/openai/openai", runtime_before)
        proc = run(["python3", "scripts/repair_env_b_openai_provider.py", "--execute"], timeout=300)
        runtime_after = plugin_daemon_runtime_inventory(tenant_id)
        is_ready = provider_runtime_available("langgenius/openai/openai", runtime_after)
        status = "completed" if is_ready and proc.get("ok") else "failed"
        if was_ready and is_ready:
            status = "completed_noop"
        command_summary = {"ok": proc.get("ok"), "returncode": proc.get("returncode"), "elapsed_ms": proc.get("elapsed_ms")}
        write_lifecycle_event(operation_id, status, {"operation": "envb_plugin_repair", "evidence": {"runtime_after": runtime_after, "command": command_summary}})
        ledger_append_payload("envb_plugin_repair", plugin, f"env-b plugin repair {plugin}", {"operation_id": operation_id, "status": status})
        return store_resource_execution({
            "generated_at": now(),
            "kind": "dify-envb-plugin-repair",
            "operation_id": operation_id,
            "resource_type": "plugin",
            "target": {"plugin": plugin, "provider": "langgenius/openai/openai"},
            "status": status,
            "guard": guard,
            "pre_state": {"runtime_inventory": runtime_before},
            "execution": {"command": command_summary, "cold_or_warm": "warm" if was_ready else "cold", "cache_hit": was_ready},
            "post_state": {"runtime_inventory": runtime_after},
            "verification": {"provider_runtime_allow": is_ready, "provider": "langgenius/openai/openai"},
            "rollback_or_compensation": {"grade": "C", "method": "plugin install remains in env-b; compensation is manual plugin removal or sandbox reset if needed"},
            "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "step_elapsed_ms": {"repair_script": proc.get("elapsed_ms")}, "cold_or_warm": "warm" if was_ready else "cold", "cache_hit": was_ready},
        })
    runtime_after = plugin_daemon_runtime_inventory(tenant_id)
    write_lifecycle_event(operation_id, "blocked", {"operation": "envb_plugin_repair", "evidence": {"runtime_after": runtime_after, "note": "executor not implemented for plugin"}})
    ledger_append_payload("envb_plugin_repair", plugin, f"env-b plugin repair {plugin}", {"operation_id": operation_id, "status": "executor_not_implemented"})
    return store_resource_execution({
        "generated_at": now(),
        "kind": "dify-envb-plugin-repair",
        "operation_id": operation_id,
        "resource_type": "plugin",
        "target": {"plugin": plugin},
        "status": "executor_not_implemented",
        "guard": guard,
        "pre_state": {"runtime_inventory": runtime_before},
        "execution": {"executor_not_implemented": True},
        "post_state": {"runtime_inventory": runtime_after},
        "verification": {"provider_runtime_allow": False},
        "rollback_or_compensation": {"grade": "not_applicable", "method": "no mutation executed"},
        "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "cold_or_warm": "warm", "cache_hit": False},
    })


def envb_dataset_index_check_payload(dataset=None, execute_env_b=False):
    started = time.time()
    operation_id = new_operation_id("envb_dataset_index_check")
    write_lifecycle_event(operation_id, "planned", {"operation": "envb_dataset_index_check", "target": {"dataset": dataset}})
    guard = envb_mutation_guard("envb_dataset_index_check", execute_env_b)
    if guard.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"operation": "envb_dataset_index_check", "target": {"dataset": dataset}, "evidence": {"guard": guard}})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-dataset-index-check", "operation_id": operation_id, "resource_type": "dataset", "target": {"dataset": dataset}, "status": "block", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    state_started = time.time()
    state = dataset_state_payload(dataset=dataset)
    state_elapsed = int((time.time() - state_started) * 1000)
    datasets = state.get("datasets") or []
    blocking = []
    for item in datasets:
        doc_statuses = {entry.get("value"): entry.get("count") for entry in item.get("documents_by_status") or []}
        seg_statuses = {entry.get("value"): entry.get("count") for entry in item.get("segments_by_status") or []}
        if any(key for key, value in doc_statuses.items() if key not in ("completed", "available", "indexed", None, "") and value):
            blocking.append({"dataset_id": item.get("id"), "documents_by_status": doc_statuses})
        if any(key for key, value in seg_statuses.items() if key not in ("completed", "available", "enabled", None, "") and value):
            blocking.append({"dataset_id": item.get("id"), "segments_by_status": seg_statuses})
    status = "review" if blocking else "completed"
    write_lifecycle_event(operation_id, "completed" if status == "completed" else "verifying", {"operation": "envb_dataset_index_check", "target": {"dataset": dataset}, "evidence": {"dataset_state": state, "blocking": blocking}})
    ledger_append_payload("envb_dataset_index_check", dataset, f"env-b dataset index check {dataset}", {"operation_id": operation_id, "status": status, "dataset_count": len(datasets)})
    return store_resource_execution({
        "generated_at": now(),
        "kind": "dify-envb-dataset-index-check",
        "operation_id": operation_id,
        "resource_type": "dataset",
        "status": status,
        "guard": guard,
        "target": {"dataset": dataset},
        "pre_state": {"dataset_state": state},
        "execution": {"mode": "readiness_index_smoke", "mutates_dataset_content": False},
        "post_state": {"dataset_state": state},
        "verification": {"dataset_count": len(datasets), "blocking": blocking},
        "blocking": blocking,
        "rollback_plan": {"grade": "not_applicable", "method": "readiness smoke does not mutate Dify dataset content"},
        "rollback_or_compensation": {"grade": "not_applicable", "method": "readiness smoke does not mutate Dify dataset content"},
        "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "step_elapsed_ms": {"dataset_state": state_elapsed}, "cold_or_warm": "warm", "cache_hit": False},
    })


def envb_provider_runtime_repair_payload(provider=None, execute_env_b=False):
    started = time.time()
    operation_id = new_operation_id("envb_provider_runtime_repair")
    provider = (provider or "").strip()
    write_lifecycle_event(operation_id, "planned", {"operation": "envb_provider_runtime_repair", "target": {"provider": provider}})
    guard = envb_mutation_guard("envb_provider_runtime_repair", execute_env_b)
    tenant_id = default_tenant_id()
    runtime_before = plugin_daemon_runtime_inventory(tenant_id) if tenant_id else {}
    if guard.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"operation": "envb_provider_runtime_repair", "target": {"provider": provider}, "evidence": {"guard": guard}})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-provider-runtime-repair", "operation_id": operation_id, "resource_type": "provider", "target": {"provider": provider}, "status": "block", "guard": guard, "pre_state": {"runtime_inventory": runtime_before}, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    if provider != "langgenius/openai/openai":
        write_lifecycle_event(operation_id, "blocked", {"operation": "envb_provider_runtime_repair", "target": {"provider": provider}, "evidence": {"reason": "executor_not_implemented"}})
        return store_resource_execution({
            "generated_at": now(),
            "kind": "dify-envb-provider-runtime-repair",
            "operation_id": operation_id,
            "resource_type": "provider",
            "target": {"provider": provider},
            "status": "executor_not_implemented",
            "guard": guard,
            "pre_state": {"runtime_inventory": runtime_before},
            "execution": {"executor_not_implemented": True},
            "post_state": {"runtime_inventory": runtime_before},
            "verification": {"provider_runtime_allow": False},
            "rollback_or_compensation": {"grade": "not_applicable", "method": "no mutation executed"},
            "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "cold_or_warm": "warm", "cache_hit": False},
        })
    was_ready = provider_runtime_available(provider, runtime_before)
    repair = None
    if was_ready:
        runtime_after = runtime_before
        status = "completed_noop"
    else:
        repair = envb_plugin_repair_payload(provider, execute_env_b=True)
        runtime_after = plugin_daemon_runtime_inventory(tenant_id)
        status = "completed" if provider_runtime_available(provider, runtime_after) else "failed"
    verification = {"provider_runtime_allow": provider_runtime_available(provider, runtime_after), "provider": provider}
    write_lifecycle_event(operation_id, status, {"operation": "envb_provider_runtime_repair", "target": {"provider": provider}, "evidence": {"verification": verification}})
    ledger_append_payload("envb_provider_runtime_repair", provider, f"env-b provider runtime repair {provider}", {"operation_id": operation_id, "status": status})
    return store_resource_execution({
        "generated_at": now(),
        "kind": "dify-envb-provider-runtime-repair",
        "operation_id": operation_id,
        "resource_type": "provider",
        "target": {"provider": provider},
        "status": status,
        "guard": guard,
        "pre_state": {"runtime_inventory": runtime_before},
        "execution": {"plugin_repair": summarize_payload(repair) if repair else None, "cold_or_warm": "warm" if was_ready else "cold", "cache_hit": was_ready},
        "post_state": {"runtime_inventory": runtime_after},
        "verification": verification,
        "rollback_or_compensation": {"grade": "C", "method": "plugin install remains in env-b; compensation is manual plugin removal or sandbox reset if needed"},
        "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "step_elapsed_ms": {"plugin_repair": ((repair or {}).get("performance_trace") or {}).get("elapsed_ms")}, "cold_or_warm": "warm" if was_ready else "cold", "cache_hit": was_ready},
    })


def envb_safe_bridge_repair_check_payload(app=None, execute_env_b=False):
    started = time.time()
    operation_id = new_operation_id("envb_safe_bridge_repair_check")
    write_lifecycle_event(operation_id, "planned", {"operation": "envb_safe_bridge_repair_check", "target": {"app": app}})
    guard = envb_mutation_guard("envb_safe_bridge_repair_check", execute_env_b)
    if guard.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"operation": "envb_safe_bridge_repair_check", "target": {"app": app}, "evidence": {"guard": guard}})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-safe-bridge-repair-check", "operation_id": operation_id, "resource_type": "endpoint", "target": {"app": app}, "status": "block", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    check_started = time.time()
    check = safe_bridge_check_payload(app, run_live_checks=False, required=True)
    check_elapsed = int((time.time() - check_started) * 1000)
    status = "completed" if check.get("status") == "pass" else "review" if check.get("status") == "review" else "failed"
    write_lifecycle_event(operation_id, "completed" if status == "completed" else "verifying", {"operation": "envb_safe_bridge_repair_check", "target": {"app": app}, "evidence": {"safe_bridge_check": summarize_payload(check)}})
    ledger_append_payload("envb_safe_bridge_repair_check", app, f"env-b safe bridge repair check {app}", {"operation_id": operation_id, "status": status})
    return store_resource_execution({
        "generated_at": now(),
        "kind": "dify-envb-safe-bridge-repair-check",
        "operation_id": operation_id,
        "resource_type": "endpoint",
        "target": {"app": app},
        "status": status,
        "guard": guard,
        "pre_state": {},
        "execution": {"mode": "safe_bridge_readiness_check", "mutates_network_config": False},
        "post_state": {"safe_bridge_check": summarize_payload(check)},
        "verification": {"safe_bridge_status": check.get("status")},
        "rollback_or_compensation": {"grade": "not_applicable", "method": "check-only executor; no mutation executed"},
        "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "step_elapsed_ms": {"safe_bridge_check": check_elapsed}, "cold_or_warm": "warm", "cache_hit": False},
    })


def resource_repair_actions(readiness):
    actions = []
    unsupported = []
    for check in readiness.get("checks") or []:
        if check.get("status") not in ("block", "review"):
            continue
        rec = check.get("recommended_executor") or recommended_executor_for_readiness_check(check)
        action = {
            "check": check.get("name"),
            "check_status": check.get("status"),
            "reason": check.get("reason"),
            "recommended_executor": rec,
        }
        if rec and rec.get("can_execute"):
            actions.append(action)
        else:
            unsupported.append(action)
    return actions, unsupported


def resource_repair_plan_payload(app=None, surface="full", window="30d"):
    started = time.time()
    if surface != "full":
        return {"generated_at": now(), "kind": "dify-resource-repair-plan", "status": "block", "error": "Phase 6 v1 only supports surface=full"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-resource-repair-plan", "status": "block", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    readiness, readiness_meta = readiness_cached_or_fresh(app_obj.get("id"), window=window)
    actions, unsupported = resource_repair_actions(readiness)
    plan_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({
        "app_id": app_obj.get("id"),
        "readiness": readiness.get("readiness_id"),
        "actions": actions,
        "unsupported": unsupported,
    })[:8]
    if readiness.get("status") == "allow":
        status = "no_action_required"
    elif actions and unsupported:
        status = "partial"       # supported actions exist but some checks lack executors
    elif actions:
        status = "actionable"
    elif unsupported:
        status = "blocked"       # nothing executable at all
    else:
        status = "no_action_required"
    payload = {
        "generated_at": now(),
        "kind": "dify-resource-repair-plan",
        "plan_id": plan_id,
        "status": status,
        "app": app_obj,
        "surface": surface,
        "readiness": summarize_payload(readiness),
        "readiness_ref": artifact_ref(readiness.get("stored_at"), readiness) if readiness.get("stored_at") else readiness_meta.get("artifact"),
        "readiness_source": readiness_meta,
        "actions": actions,
        "unsupported_actions": unsupported,
        "summary": {
            "readiness_status": readiness.get("status"),
            "executable_action_count": len(actions),
            "unsupported_action_count": len(unsupported),
            "blocking_executor_count": len([item for item in unsupported if item.get("check_status") == "block"]),
        },
        "performance_trace": {
            "elapsed_ms": int((time.time() - started) * 1000),
            "step_elapsed_ms": {"readiness": readiness_meta.get("elapsed_ms")},
            "cache_hit": readiness_meta.get("cache_hit"),
            "cold_or_warm": "warm" if readiness_meta.get("cache_hit") else "cold",
        },
    }
    path = resource_repair_plan_path_for(app_obj.get("id"), plan_id)
    write_json_file(path, payload)
    payload["stored_at"] = str(path)
    payload["artifact"] = artifact_ref(path, payload)
    return payload


def resource_repair_run_payload(app=None, surface="full", execute_env_b=False, window="30d"):
    started = time.time()
    operation_id = new_operation_id("resource_repair_run")
    write_lifecycle_event(operation_id, "planned", {"operation": "resource_repair_run", "target": {"app": app, "surface": surface}})
    guard = envb_mutation_guard("resource_repair_run", execute_env_b)
    if guard.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"operation": "resource_repair_run", "target": {"app": app}, "evidence": {"guard": guard}})
        return store_resource_execution({"generated_at": now(), "kind": "dify-resource-repair-run", "operation_id": operation_id, "resource_type": "app", "target": {"app": app, "surface": surface}, "status": "block", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    plan_started = time.time()
    plan = resource_repair_plan_payload(app, surface, window)
    plan_elapsed = int((time.time() - plan_started) * 1000)
    app_obj = plan.get("app") or {}
    actions = plan.get("actions") or []
    write_lifecycle_event(operation_id, "executing", {"operation": "resource_repair_run", "target": {"app": app_obj.get("id") or app}, "evidence": {"plan": summarize_payload(plan)}})
    executed = []
    plan_status = plan.get("status")
    if plan_status == "blocked":
        # nothing executable at all — skip to verification without force_fresh
        pass
    elif actions:
        for action in actions:
            rec = action.get("recommended_executor") or {}
            executor = rec.get("executor")
            if executor == "envb-safe-bridge-repair-check":
                result = envb_safe_bridge_repair_check_payload(app_obj.get("id") or app, execute_env_b=True)
            elif executor == "envb-provider-runtime-repair":
                result = envb_provider_runtime_repair_payload((rec.get("target") or {}).get("provider"), execute_env_b=True)
            elif executor == "envb-dataset-index-check":
                ids = ((rec.get("target") or {}).get("dataset_ids") or [None])
                result = envb_dataset_index_check_payload(ids[0], execute_env_b=True)
            else:
                result = {"kind": "dify-resource-executor", "status": "executor_not_implemented", "executor": executor}
            executed.append({"action": action, "result": summarize_payload(result), "status": result.get("status"), "operation_id": result.get("operation_id"), "performance_trace": result.get("performance_trace")})
    unsupported_actions = plan.get("unsupported_actions") or []
    verify_started = time.time()
    if executed:
        verification_readiness, verification_meta = readiness_cached_or_fresh(app_obj.get("id") or app, window=window, force_fresh=True)
    else:
        verification_readiness, verification_meta = readiness_cached_or_fresh(app_obj.get("id") or app, window=window, force_fresh=False)
    verification_elapsed = int((time.time() - verify_started) * 1000)
    if plan_status == "blocked":
        final_status = "blocked"
    elif verification_readiness.get("status") == "allow":
        final_status = "completed" if executed else "completed_noop"
    elif unsupported_actions and executed:
        final_status = "completed_partial"   # supported actions ran; unsupported remain manual
    else:
        final_status = "failed"
    payload = {
        "generated_at": now(),
        "kind": "dify-resource-repair-run",
        "operation_id": operation_id,
        "resource_type": "app",
        "target": {"app": app_obj.get("id") or app, "surface": surface},
        "status": final_status,
        "guard": guard,
        "pre_state": {"plan": summarize_payload(plan)},
        "execution": {
            "actions": executed,
            "action_count": len(executed),
            "skipped_manual": [
                {"check": a.get("check"), "reason": a.get("reason"),
                 "why_skipped": (a.get("recommended_executor") or {}).get("reason", "no executor")}
                for a in unsupported_actions
            ],
        },
        "post_state": {"readiness": summarize_payload(verification_readiness)},
        "verification": {"readiness_status": verification_readiness.get("status"), "readiness_ref": artifact_ref(verification_readiness.get("stored_at"), verification_readiness) if verification_readiness.get("stored_at") else verification_meta.get("artifact"), "verification_elapsed_ms": verification_elapsed},
        "rollback_or_compensation": {"grade": "mixed", "method": "executors are env-b-only; plugin install compensation is manual removal or sandbox reset; check-only executors need no rollback"},
        "performance_trace": {
            "elapsed_ms": int((time.time() - started) * 1000),
            "step_elapsed_ms": {"plan": plan_elapsed, "verification": verification_elapsed},
            "cold_or_warm": "warm" if (plan.get("performance_trace") or {}).get("cache_hit") and not actions else "cold",
            "cache_hit": (plan.get("performance_trace") or {}).get("cache_hit") and not actions,
        },
    }
    write_lifecycle_event(operation_id, "completed" if final_status in ("completed", "completed_noop") else final_status, {"operation": "resource_repair_run", "target": payload.get("target"), "evidence": {"verification": payload.get("verification")}})
    ledger_append_payload("resource_repair_run", payload["target"].get("app"), f"resource repair run {payload['target'].get('app')}", {"operation_id": operation_id, "status": final_status, "action_count": len(executed)})
    return store_resource_execution(payload)



def replay_case_set_path_for(app_key, case_set_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_case_set = re.sub(r"[^A-Za-z0-9_.-]+", "_", case_set_id or "latest")
    return REPLAY_CASE_SET_DIR / safe_app / f"{safe_case_set}.json"


def proof_bundle_path_for(app_key, proof_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_proof = re.sub(r"[^A-Za-z0-9_.-]+", "_", proof_id or "latest")
    return PROOF_BUNDLE_DIR / safe_app / f"{safe_proof}.json"


def evidence_readiness_path_for(app_key, refresh_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_refresh = re.sub(r"[^A-Za-z0-9_.-]+", "_", refresh_id or "latest")
    return EVIDENCE_READINESS_DIR / safe_app / f"{safe_refresh}.json"


def resource_proof_path_for(resource_type, resource_id, proof_id):
    safe_type = re.sub(r"[^A-Za-z0-9_.-]+", "_", resource_type or "resource")
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", resource_id or "unknown")
    safe_proof = re.sub(r"[^A-Za-z0-9_.-]+", "_", proof_id or "latest")
    return RESOURCE_PROOF_DIR / safe_type / safe_id / f"{safe_proof}.json"


def judge_bundle_path_for(app_key, bundle_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_bundle = re.sub(r"[^A-Za-z0-9_.-]+", "_", bundle_id or "latest")
    return JUDGE_BUNDLE_DIR / safe_app / f"{safe_bundle}.json"


def judge_result_path_for(app_key, judge_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_judge = re.sub(r"[^A-Za-z0-9_.-]+", "_", judge_id or "latest")
    return JUDGE_RESULT_DIR / safe_app / f"{safe_judge}.json"


def shadow_workspace_path_for(app_key, shadow_id=None):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    if not shadow_id:
        return SHADOW_WORKSPACE_DIR / safe_app
    safe_shadow = re.sub(r"[^A-Za-z0-9_.-]+", "_", shadow_id or "latest")
    return SHADOW_WORKSPACE_DIR / safe_app / safe_shadow


def candidate_base_graph(candidate):
    path = ((candidate.get("base_workflow") or {}).get("path"))
    if not path:
        return None, None
    payload = read_json_file(Path(path))
    if not payload:
        return None, path
    return payload.get("graph") or ((payload.get("workflow") or {}).get("graph")), path


def shadow_clone_payload(app=None, window="30d", replay_limit=5):
    if not app:
        return {"generated_at": now(), "kind": "dify-shadow-clone", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-shadow-clone", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    workflows = fetch_workflows(app_id)
    workflow_exports = []
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    shadow_id = stamp + "-" + stable_hash([app_id, [wf.get("id") for wf in workflows], time.time()])[:8]
    root = shadow_workspace_path_for(app_id, shadow_id)
    workflow_dir = root / "workflows"
    evidence_dir = root / "evidence"

    for wf in workflows:
        graph = parse_json_text(wf.get("graph"), {"nodes": [], "edges": []})
        graph_hash = stable_hash(normalize_workflow_graph(graph))
        version_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", wf.get("version") or "workflow")
        graph_path = workflow_dir / f"{wf.get('id')}-{version_label}.json"
        write_json_file(graph_path, {
            "workflow": {key: wf.get(key) for key in ("id", "app_id", "type", "version", "updated_at")},
            "graph_hash": graph_hash,
            "graph": graph,
        })
        workflow_exports.append({
            "id": wf.get("id"),
            "version": wf.get("version"),
            "type": wf.get("type"),
            "updated_at": wf.get("updated_at"),
            "graph_hash": graph_hash,
            "node_count": len(graph.get("nodes") or []),
            "edge_count": len(graph.get("edges") or []),
            "path": str(graph_path),
        })

    graph_payload = resource_graph_payload(app_id)
    diff_payload = semantic_diff_payload(app_id)
    io_payload = io_check_payload(app_id)
    endpoint_payload = endpoint_map_payload(app_id, window, False, 3, False)
    retrieval_payload = retrieval_map_payload(app_id, window, False)
    replay_cases = replay_cases_payload(app_id, window, int(replay_limit))
    replay_report = latest_replay_report(app_id)
    replay_gate = replay_gate_from_report(replay_report, app_id=app_id)
    operation_state = operation_state_payload(app_id, False)
    preflight_update = preflight_lite_payload("update_workflow", app_id, "cached")
    preflight_publish = preflight_lite_payload("publish_app", app_id, "cached")

    artifacts = {
        "resource_graph": graph_payload,
        "semantic_diff": diff_payload,
        "io_check": io_payload,
        "endpoint_map": endpoint_payload,
        "retrieval_map": retrieval_payload,
        "replay_cases": replay_cases,
        "latest_replay_gate": replay_gate,
        "operation_state": operation_state,
        "preflight_update_workflow": preflight_update,
        "preflight_publish_app": preflight_publish,
    }
    artifact_paths = {}
    for name, payload in artifacts.items():
        path = evidence_dir / f"{name}.json"
        write_json_file(path, payload)
        artifact_paths[name] = str(path)

    bundle_path = root.with_suffix(".tar.gz")
    manifest = {
        "generated_at": now(),
        "kind": "dify-shadow-workspace",
        "shadow_id": shadow_id,
        "mode": "artifact_clone",
        "safety": {
            "mutates_dify": False,
            "secret_policy": "does not copy provider secret plaintext; workflow graphs and evidence are local sidecar artifacts",
            "promotion": "not automatic; requires future candidate diff plus preflight/replay gates",
        },
        "app": app_obj,
        "source": {
            "workflow_id": app_obj.get("workflow_id"),
            "workflow_count": len(workflows),
            "dataset_count": len(graph_payload.get("datasets") or []),
            "recent_run_count": len(graph_payload.get("recent_runs") or []),
        },
        "workflows": workflow_exports,
        "evidence": {
            "paths": artifact_paths,
            "replay_gate": replay_gate,
            "update_workflow_decision": preflight_update.get("decision"),
            "publish_app_decision": preflight_publish.get("decision"),
        },
        "candidate_contract": {
            "editable_units": ["workflow draft graph", "prompt text", "model parameters", "tool parameters", "retrieval parameters"],
            "immutable_units": ["tenant id", "provider secret plaintext", "live workflow publish pointer"],
            "required_before_promote": ["semantic diff", "io contract check", "replay gate pass", "budget gate pass", "human publish gate"],
        },
        "paths": {
            "root": str(root),
            "bundle": str(bundle_path),
            "manifest": str(root / "manifest.json"),
        },
    }
    write_json_file(root / "manifest.json", manifest)
    with tarfile.open(bundle_path, "w:gz") as tar:
        tar.add(root, arcname=root.name)
    manifest["bundle"] = {
        "path": str(bundle_path),
        "sha256": file_sha256(bundle_path),
        "bytes": bundle_path.stat().st_size if bundle_path.exists() else None,
    }
    write_json_file(root / "manifest.json", manifest)
    ledger_append_payload("shadow_clone", app_id, f"create shadow workspace {shadow_id}", {
        "shadow_id": shadow_id,
        "root": str(root),
        "bundle": str(bundle_path),
        "workflow_count": len(workflows),
        "replay_gate_status": replay_gate.get("status"),
    })
    write_operation_state(app_id, source="shadow_clone")
    return manifest


def latest_shadow_workspace(app_id):
    root = shadow_workspace_path_for(app_id)
    if not root.exists():
        return None
    manifests = sorted(root.glob("*/manifest.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    if not manifests:
        return None
    payload = read_json_file(manifests[0]) or {}
    payload["age_seconds"] = int(time.time() - manifests[0].stat().st_mtime)
    return summarize_shadow_manifest(payload)


def summarize_shadow_manifest(payload):
    if not payload:
        return None
    candidates = shadow_candidate_summaries(payload)
    return {
        "shadow_id": payload.get("shadow_id"),
        "generated_at": payload.get("generated_at"),
        "mode": payload.get("mode"),
        "app": payload.get("app"),
        "source": payload.get("source"),
        "workflow_count": len(payload.get("workflows") or []),
        "replay_gate_status": (((payload.get("evidence") or {}).get("replay_gate") or {}).get("status")),
        "update_workflow_decision": ((payload.get("evidence") or {}).get("update_workflow_decision")),
        "publish_app_decision": ((payload.get("evidence") or {}).get("publish_app_decision")),
        "candidate_count": len(candidates),
        "latest_candidate": candidates[0] if candidates else None,
        "paths": payload.get("paths"),
        "bundle": payload.get("bundle"),
        "age_seconds": payload.get("age_seconds"),
    }


def shadow_candidate_summaries(shadow_manifest):
    root = ((shadow_manifest.get("paths") or {}).get("root"))
    if not root:
        return []
    candidate_root = Path(root) / "candidates"
    if not candidate_root.exists():
        return []
    paths = sorted(candidate_root.glob("*/candidate.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    items = []
    for path in paths[:20]:
        payload = read_json_file(path) or {}
        items.append({
            "candidate_id": payload.get("candidate_id"),
            "name": payload.get("name"),
            "generated_at": payload.get("generated_at"),
            "gate": payload.get("gate"),
            "diff": {
                "change_count": ((payload.get("diff") or {}).get("change_count")),
                "risk": ((payload.get("diff") or {}).get("risk")),
            },
            "io_contract": {
                "ok": ((payload.get("io_contract") or {}).get("ok")),
                "issue_count": ((payload.get("io_contract") or {}).get("issue_count")),
            },
            "paths": payload.get("paths"),
            "age_seconds": int(time.time() - path.stat().st_mtime),
        })
    return items


def shadow_inspect_payload(app=None, shadow_id=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-shadow-inspect", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-shadow-inspect", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    root = shadow_workspace_path_for(app_obj.get("id"))
    if shadow_id:
        manifest_path = root / re.sub(r"[^A-Za-z0-9_.-]+", "_", shadow_id) / "manifest.json"
        payload = read_json_file(manifest_path)
        if not payload:
            return {"generated_at": now(), "kind": "dify-shadow-inspect", "app": app_obj, "error": "shadow workspace not found", "shadow_id": shadow_id}
        payload["age_seconds"] = int(time.time() - manifest_path.stat().st_mtime)
        return {"generated_at": now(), "kind": "dify-shadow-inspect", "app": app_obj, "shadow": summarize_shadow_manifest(payload), "manifest": payload}
    manifests = sorted(root.glob("*/manifest.json"), key=lambda path: path.stat().st_mtime, reverse=True) if root.exists() else []
    items = []
    for path in manifests[:20]:
        payload = read_json_file(path) or {}
        payload["age_seconds"] = int(time.time() - path.stat().st_mtime)
        items.append(summarize_shadow_manifest(payload))
    return {
        "generated_at": now(),
        "kind": "dify-shadow-inspect",
        "app": app_obj,
        "count": len(manifests),
        "shadows": items,
        "latest": items[0] if items else None,
    }


def shadow_candidate_payload(app=None, shadow_id=None, patch_file=None, name=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-shadow-candidate", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-shadow-candidate", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    shadow = load_shadow_manifest(app_id, shadow_id)
    if shadow.get("error"):
        return {"generated_at": now(), "kind": "dify-shadow-candidate", "app": app_obj, **shadow}
    manifest = shadow.get("manifest") or {}
    patch = load_shadow_patch(patch_file)
    if patch.get("error"):
        return {"generated_at": now(), "kind": "dify-shadow-candidate", "app": app_obj, "shadow_id": manifest.get("shadow_id"), **patch}
    base_workflow = choose_shadow_base_workflow(manifest, patch.get("base_workflow_id"))
    if not base_workflow:
        return {"generated_at": now(), "kind": "dify-shadow-candidate", "app": app_obj, "shadow_id": manifest.get("shadow_id"), "error": "base workflow not found"}
    base_payload = read_json_file(Path(base_workflow.get("path"))) or {}
    base_graph = base_payload.get("graph") or {}
    candidate_graph = json.loads(json.dumps(base_graph, ensure_ascii=False))
    applied = []
    errors = []
    for op in patch.get("operations") or []:
        result = apply_shadow_graph_operation(candidate_graph, op)
        if result.get("ok"):
            applied.append(result)
        else:
            errors.append(result)
    candidate_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash([manifest.get("shadow_id"), patch, time.time()])[:8]
    candidate_root = Path((manifest.get("paths") or {}).get("root")) / "candidates" / candidate_id
    candidate_path = candidate_root / "candidate-workflow.json"
    diff = workflow_diff(base_graph, candidate_graph)
    io_issues = io_contract_check(candidate_graph)
    replay_gate = ((manifest.get("evidence") or {}).get("replay_gate") or {})
    gate = shadow_candidate_gate(diff, io_issues, errors, replay_gate)
    before_hash = stable_hash(normalize_workflow_graph(base_graph))
    after_hash = stable_hash(normalize_workflow_graph(candidate_graph))
    promote_plan = shadow_promote_plan(app_obj, manifest, base_workflow, candidate_id, before_hash, after_hash, gate)
    write_json_file(candidate_path, {
        "candidate_id": candidate_id,
        "base_workflow": base_workflow,
        "before_graph_hash": before_hash,
        "after_graph_hash": after_hash,
        "graph": candidate_graph,
    })
    payload = {
        "generated_at": now(),
        "kind": "dify-shadow-candidate",
        "candidate_id": candidate_id,
        "name": name or patch.get("name") or candidate_id,
        "mode": "artifact_candidate_patch",
        "safety": {
            "mutates_dify": False,
            "writes": ["shadow candidate artifact", "ledger entry"],
        },
        "app": app_obj,
        "shadow_id": manifest.get("shadow_id"),
        "base_workflow": base_workflow,
        "patch": {
            "name": patch.get("name"),
            "operation_count": len(patch.get("operations") or []),
            "source": patch.get("source"),
        },
        "applied": applied,
        "errors": errors,
        "diff": {
            "change_count": len(diff),
            "risk": diff_risk(diff),
            "changes": diff[:50],
        },
        "io_contract": {
            "ok": not io_issues,
            "issue_count": len(io_issues),
            "issues": io_issues[:50],
        },
        "replay_gate": replay_gate,
        "gate": gate,
        "promote_plan": promote_plan,
        "paths": {
            "root": str(candidate_root),
            "candidate_graph": str(candidate_path),
            "manifest": str(candidate_root / "candidate.json"),
        },
    }
    write_json_file(candidate_root / "candidate.json", payload)
    ledger_append_payload("shadow_candidate", app_id, f"create shadow candidate {candidate_id}", {
        "shadow_id": manifest.get("shadow_id"),
        "candidate_id": candidate_id,
        "gate_status": gate.get("status"),
        "change_count": len(diff),
        "io_issue_count": len(io_issues),
    })
    write_operation_state(app_id, source="shadow_candidate")
    return payload


def load_shadow_manifest(app_id, shadow_id=None):
    root = shadow_workspace_path_for(app_id)
    if shadow_id:
        manifest_path = root / re.sub(r"[^A-Za-z0-9_.-]+", "_", shadow_id) / "manifest.json"
    else:
        manifests = sorted(root.glob("*/manifest.json"), key=lambda path: path.stat().st_mtime, reverse=True) if root.exists() else []
        manifest_path = manifests[0] if manifests else None
    if not manifest_path or not manifest_path.exists():
        return {"error": "shadow workspace not found", "shadow_id": shadow_id}
    payload = read_json_file(manifest_path)
    if not payload:
        return {"error": "shadow manifest unreadable", "path": str(manifest_path)}
    return {"manifest": payload, "path": str(manifest_path)}


def load_shadow_patch(patch_file=None):
    if not patch_file:
        return {"name": "noop", "source": "empty", "operations": []}
    path = Path(patch_file).expanduser()
    payload = read_json_file(path)
    if not payload:
        return {"error": "patch file unreadable or invalid JSON", "path": str(path)}
    if isinstance(payload, list):
        payload = {"operations": payload}
    operations = payload.get("operations")
    if not isinstance(operations, list):
        return {"error": "patch file must contain an operations array", "path": str(path)}
    return {**payload, "source": str(path)}


def choose_shadow_base_workflow(manifest, requested_workflow_id=None):
    workflows = manifest.get("workflows") or []
    if requested_workflow_id:
        return next((wf for wf in workflows if wf.get("id") == requested_workflow_id), None)
    return next((wf for wf in workflows if wf.get("version") == "draft"), None) or (workflows[0] if workflows else None)


def apply_shadow_graph_operation(graph, op):
    op_name = op.get("op")
    path = op.get("path")
    if op_name not in ("replace", "add", "remove"):
        return {"ok": False, "op": op, "error": "unsupported op"}
    tokens = parse_shadow_path(path)
    if not tokens:
        return {"ok": False, "op": op, "error": "invalid path"}
    parent, key, resolved = resolve_shadow_parent(graph, tokens)
    if parent is None:
        return {"ok": False, "op": op, "error": "path not found", "resolved_path": resolved}
    before = None
    if isinstance(parent, dict):
        before = parent.get(key)
        if op_name == "remove":
            parent.pop(key, None)
        else:
            parent[key] = op.get("value")
    elif isinstance(parent, list):
        try:
            index = int(key)
        except Exception:
            return {"ok": False, "op": op, "error": "list index must be numeric", "resolved_path": resolved}
        if op_name == "add" and index == len(parent):
            parent.append(op.get("value"))
        elif 0 <= index < len(parent):
            before = parent[index]
            if op_name == "remove":
                parent.pop(index)
            else:
                parent[index] = op.get("value")
        else:
            return {"ok": False, "op": op, "error": "list index out of range", "resolved_path": resolved}
    else:
        return {"ok": False, "op": op, "error": "parent is not mutable", "resolved_path": resolved}
    return {
        "ok": True,
        "op": op_name,
        "path": path,
        "resolved_path": resolved,
        "before_hash": stable_hash(before) if before is not None else None,
        "after_hash": stable_hash(op.get("value")) if op_name != "remove" else None,
    }


def parse_shadow_path(path):
    if isinstance(path, list):
        return [str(item) for item in path]
    if not isinstance(path, str):
        return []
    if path.startswith("/"):
        return [part.replace("~1", "/").replace("~0", "~") for part in path.strip("/").split("/") if part != ""]
    return [part for part in path.split(".") if part]


def resolve_shadow_parent(root, tokens):
    current = root
    resolved = []
    for index, token in enumerate(tokens[:-1]):
        next_token = tokens[index + 1] if index + 1 < len(tokens) else None
        if token == "nodes" and isinstance(current, dict) and isinstance(current.get("nodes"), list) and next_token:
            current = current.get("nodes")
            resolved.append("nodes")
            continue
        if resolved and resolved[-1] == "nodes" and isinstance(current, list):
            node_index = next((i for i, node in enumerate(current) if str(node.get("id")) == token), None)
            if node_index is None:
                return None, None, resolved + [token]
            current = current[node_index]
            resolved.append(str(node_index))
            continue
        if isinstance(current, dict):
            if token not in current:
                return None, None, resolved + [token]
            current = current[token]
            resolved.append(token)
        elif isinstance(current, list):
            try:
                list_index = int(token)
            except Exception:
                return None, None, resolved + [token]
            if list_index < 0 or list_index >= len(current):
                return None, None, resolved + [token]
            current = current[list_index]
            resolved.append(str(list_index))
        else:
            return None, None, resolved + [token]
    return current, tokens[-1], resolved + [tokens[-1]]


def diff_risk(changes):
    risks = [item.get("risk", "low") for item in changes]
    return "high" if "high" in risks else "medium" if "medium" in risks else "low"




def reusable_candidate_io_contract(candidate, phase, fast_path):
    io_contract = candidate.get("io_contract") or {}
    if not fast_path.get("eligible") or not io_contract.get("ok"):
        return None
    return {
        "generated_at": now(),
        "kind": "dify-io-contract-check",
        "ok": True,
        "issue_count": 0,
        "issues": [],
        "mode": "reused_candidate_time" if phase == "apply" else "restored_pre_change_state",
        "source": "shadow_candidate.io_contract",
        "phase": phase,
        "candidate_id": candidate.get("candidate_id"),
        "fast_path": {
            "eligible": True,
            "class": fast_path.get("class"),
            "reason": fast_path.get("reason"),
        },
    }


def shadow_candidate_gate(diff, io_issues, errors, replay_gate):
    risk = diff_risk(diff)
    if errors:
        return {"status": "block", "reason": "candidate patch has apply errors", "can_promote": False}
    if io_issues:
        return {"status": "block", "reason": "candidate breaks IO contract", "can_promote": False}
    if not diff:
        return {"status": "review", "reason": "candidate has no semantic changes", "can_promote": False}
    if risk == "high":
        return {"status": "review", "reason": "candidate has high-risk semantic changes", "can_promote": False}
    if replay_gate.get("status") != "pass":
        return {"status": "review", "reason": "source shadow replay gate is not pass", "can_promote": False}
    return {"status": "allow", "reason": "candidate patch is internally consistent; live mutation still requires promote command and replay after apply", "can_promote": True}


def shadow_promote_plan(app_obj, shadow_manifest, base_workflow, candidate_id, before_hash, after_hash, gate):
    return {
        "status": "ready" if gate.get("can_promote") else "not_ready",
        "target": {
            "app_id": app_obj.get("id"),
            "workflow_draft_id": base_workflow.get("id"),
            "workflow_version": base_workflow.get("version"),
        },
        "state_hashes": {
            "before_graph_hash": before_hash,
            "candidate_graph_hash": after_hash,
        },
        "required_before_apply": [
            "confirm current draft graph hash still equals before_graph_hash",
            "record rollback artifact from source draft graph",
            "apply candidate graph through explicit mutating path only",
        ],
        "required_after_apply": [
            "run check-io",
            "run preflight-lite update_workflow",
            "run replay-run with representative cases",
            "require human review before publish_app",
        ],
        "rollback": {
            "grade": "A",
            "method": "restore source draft graph from shadow workflow artifact",
            "source_graph_path": base_workflow.get("path"),
        },
        "candidate_id": candidate_id,
        "shadow_id": shadow_manifest.get("shadow_id"),
    }


def candidate_artifact_path_for(app_key, candidate_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_candidate = re.sub(r"[^A-Za-z0-9_.-]+", "_", candidate_id or "latest")
    return CANDIDATE_DIR / safe_app / safe_candidate


def canonical_candidate_node(graph, requested_node_id=None):
    nodes = graph.get("nodes") or []
    if requested_node_id:
        for node in nodes:
            if str(node.get("id")) == str(requested_node_id):
                data = node.get("data") or {}
                if isinstance(data, dict) and data.get("title"):
                    return node
        return None
    ranked = []
    for node in nodes:
        data = node.get("data") or {}
        if not isinstance(data, dict) or not data.get("title"):
            continue
        node_type = data.get("type") or node.get("type") or ""
        score = 0
        if node_type == "http-request":
            score = 0
        elif node_type in ("llm", "agent", "knowledge-retrieval", "retrieval"):
            score = 1
        elif node_type in ("start", "end"):
            score = 3
        else:
            score = 2
        ranked.append((score, str(node.get("id")), node))
    ranked.sort(key=lambda item: (item[0], item[1]))
    return ranked[0][2] if ranked else None


def canonical_safe_candidate_payload(app=None, name=None, node_id=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-canonical-safe-candidate", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-canonical-safe-candidate", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    port_guard = port_guard_payload(app_id, scan_active=True, include_workflow=True)
    if port_guard.get("status") == "block":
        return {
            "generated_at": now(),
            "kind": "dify-canonical-safe-candidate",
            "status": "block",
            "error": "10086-only guard failed; refusing to create candidate artifact",
            "port_guard": port_guard,
        }
    workflows = fetch_workflows(app_id)
    draft = next((wf for wf in workflows if wf.get("version") == "draft"), None)
    if not draft:
        return {"generated_at": now(), "kind": "dify-canonical-safe-candidate", "status": "block", "error": "draft workflow not found", "app": app_obj}
    base_graph = parse_json_text(draft.get("graph"), {"nodes": [], "edges": []})
    target_node = canonical_candidate_node(base_graph, node_id)
    if not target_node:
        return {
            "generated_at": now(),
            "kind": "dify-canonical-safe-candidate",
            "status": "block",
            "error": "no node with data.title found for safe UI-only candidate",
            "app": app_obj,
            "requested_node_id": node_id,
        }

    candidate_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash([app_id, draft.get("id"), time.time()])[:8]
    candidate_root = candidate_artifact_path_for(app_id, candidate_id)
    candidate_graph = json.loads(json.dumps(base_graph, ensure_ascii=False))
    selected_node_id = str(target_node.get("id"))
    selected_before_title = ((target_node.get("data") or {}).get("title"))
    marker = candidate_id.split("-")[-1]
    candidate_title = f"{selected_before_title} (proof {marker})"
    op = {"op": "replace", "path": f"/nodes/{selected_node_id}/data/title", "value": candidate_title}
    applied_result = apply_shadow_graph_operation(candidate_graph, op)
    errors = [] if applied_result.get("ok") else [applied_result]
    applied = [applied_result] if applied_result.get("ok") else []
    before_hash = stable_hash(normalize_workflow_graph(base_graph))
    after_hash = stable_hash(normalize_workflow_graph(candidate_graph))
    diff_changes = workflow_diff(base_graph, candidate_graph)
    io_issues = io_contract_check(candidate_graph)
    diff_payload = {
        "generated_at": now(),
        "kind": "dify-candidate-semantic-diff",
        "candidate_id": candidate_id,
        "baseline_graph_hash": before_hash,
        "candidate_graph_hash": after_hash,
        "change_count": len(diff_changes),
        "risk": diff_risk(diff_changes),
        "changes": diff_changes,
    }
    io_payload = {
        "generated_at": now(),
        "kind": "dify-io-contract-check",
        "candidate_id": candidate_id,
        "workflow": {"id": draft.get("id"), "version": draft.get("version")},
        "ok": not io_issues,
        "issue_count": len(io_issues),
        "issues": io_issues,
    }
    gate_status = "allow" if applied and not errors and not io_issues and diff_risk(diff_changes) == "low" and before_hash != after_hash else "block"
    gate = {
        "status": gate_status,
        "reason": "canonical candidate is a low-risk UI-only title mutation" if gate_status == "allow" else "canonical candidate failed safety checks",
        "can_promote": gate_status == "allow",
    }
    base_workflow_path = candidate_root / "base-workflow.json"
    candidate_graph_path = candidate_root / "candidate-workflow.json"
    diff_path = candidate_root / "semantic-diff.json"
    io_path = candidate_root / "io-contract.json"
    manifest_path = candidate_root / "candidate.json"
    base_workflow = {
        "id": draft.get("id"),
        "version": draft.get("version"),
        "type": draft.get("type"),
        "updated_at": draft.get("updated_at"),
        "graph_hash": before_hash,
        "node_count": len(base_graph.get("nodes") or []),
        "edge_count": len(base_graph.get("edges") or []),
        "path": str(base_workflow_path),
    }
    promote_plan = {
        "status": "ready" if gate.get("can_promote") else "not_ready",
        "target": {
            "app_id": app_id,
            "workflow_draft_id": draft.get("id"),
            "workflow_version": draft.get("version"),
        },
        "state_hashes": {
            "before_graph_hash": before_hash,
            "candidate_graph_hash": after_hash,
        },
        "required_before_apply": [
            "confirm current draft graph hash still equals before_graph_hash",
            "record rollback artifact from source draft graph",
            "apply candidate graph through explicit mutating path only",
        ],
        "required_after_apply": [
            "run check-io",
            "run preflight-lite update_workflow",
            "run proof-run-candidate with representative cases before publish authority",
        ],
        "rollback": {
            "grade": "A",
            "method": "restore source draft graph from canonical candidate baseline artifact",
            "source_graph_path": str(base_workflow_path),
        },
        "candidate_id": candidate_id,
    }
    latest_replay = latest_replay_report(app_id)
    replay_gate = replay_gate_from_report(latest_replay, app_id=app_id)
    write_json_file(base_workflow_path, {
        "candidate_id": candidate_id,
        "workflow": {k: v for k, v in draft.items() if k != "graph"},
        "graph": base_graph,
        "graph_hash": before_hash,
    })
    write_json_file(candidate_graph_path, {
        "candidate_id": candidate_id,
        "base_workflow": base_workflow,
        "before_graph_hash": before_hash,
        "after_graph_hash": after_hash,
        "graph": candidate_graph,
    })
    write_json_file(diff_path, diff_payload)
    write_json_file(io_path, io_payload)
    payload = {
        "generated_at": now(),
        "kind": "dify-canonical-safe-candidate",
        "candidate_id": candidate_id,
        "name": name or f"canonical-safe-title-{marker}",
        "mode": "canonical_safe_ui_only",
        "status": "ready" if gate.get("can_promote") else "block",
        "safety": {
            "mutates_dify": False,
            "writes": ["candidate artifact files", "ledger entry"],
            "candidate_change_class": "ui_only_title",
            "new_dependencies": False,
            "external_side_effect": False,
            "rollback_grade": "A",
        },
        "app": app_obj,
        "base_workflow": base_workflow,
        "patch": {
            "name": "canonical-safe-title",
            "operation_count": 1,
            "source": "canonical_safe_candidate_payload",
        },
        "selected_node": {
            "id": selected_node_id,
            "before_title": selected_before_title,
            "candidate_title": candidate_title,
            "type": ((target_node.get("data") or {}).get("type") or target_node.get("type")),
        },
        "applied": applied,
        "errors": errors,
        "diff": {
            "change_count": len(diff_changes),
            "risk": diff_risk(diff_changes),
            "diff_hash": stable_hash(diff_payload),
            "changes": diff_changes[:50],
        },
        "io_contract": {
            "ok": not io_issues,
            "issue_count": len(io_issues),
            "issues": io_issues[:50],
            "artifact": artifact_ref(io_path, io_payload),
        },
        "semantic_diff_artifact": artifact_ref(diff_path, diff_payload),
        "replay_gate": replay_gate,
        "gate": gate,
        "promote_plan": promote_plan,
        "port_guard": {
            "status": port_guard.get("status"),
            "decision": port_guard.get("decision"),
            "workflow_summary": port_guard.get("workflow_summary"),
        },
        "paths": {
            "root": str(candidate_root),
            "base_graph": str(base_workflow_path),
            "candidate_graph": str(candidate_graph_path),
            "semantic_diff": str(diff_path),
            "io_contract": str(io_path),
            "manifest": str(manifest_path),
        },
    }
    write_json_file(manifest_path, payload)
    payload["stored_at"] = str(manifest_path)
    payload["artifact"] = artifact_ref(manifest_path, payload)
    ledger_append_payload("canonical_safe_candidate", app_id, f"create canonical safe candidate {candidate_id}", {
        "candidate_id": candidate_id,
        "status": payload.get("status"),
        "node_id": selected_node_id,
        "before_hash": before_hash,
        "candidate_hash": after_hash,
        "stored_at": str(manifest_path),
    })
    write_operation_state(app_id, source="canonical_safe_candidate")
    return payload


def apply_candidate_to_draft_payload(candidate_file=None, auto_rollback=True):
    timings = {}
    step_started = time.time()

    def mark_step(name):
        nonlocal step_started
        current = time.time()
        timings[name] = int((current - step_started) * 1000)
        step_started = current

    if not candidate_file:
        return {"generated_at": now(), "kind": "dify-apply-candidate-to-draft", "error": "candidate file is required"}
    candidate_path = Path(candidate_file).expanduser()
    candidate = read_json_file(candidate_path)
    mark_step("load_candidate")
    if not candidate:
        return {"generated_at": now(), "kind": "dify-apply-candidate-to-draft", "error": "candidate file unreadable", "candidate_file": str(candidate_path)}
    gate = candidate.get("gate") or {}
    if not gate.get("can_promote"):
        return {
            "generated_at": now(),
            "kind": "dify-apply-candidate-to-draft",
            "error": "candidate gate does not allow promote",
            "candidate_id": candidate.get("candidate_id"),
            "gate": gate,
        }
    plan = candidate.get("promote_plan") or {}
    target = plan.get("target") or {}
    hashes = plan.get("state_hashes") or {}
    app_id = target.get("app_id")
    workflow_id = target.get("workflow_draft_id")
    expected_before_hash = hashes.get("before_graph_hash")
    expected_after_hash = hashes.get("candidate_graph_hash")
    if not app_id or not workflow_id or not expected_before_hash or not expected_after_hash:
        return {"generated_at": now(), "kind": "dify-apply-candidate-to-draft", "error": "candidate promote plan is incomplete", "candidate_id": candidate.get("candidate_id")}
    fast_path = candidate_fast_path(candidate)
    candidate_graph_path = (((candidate.get("paths") or {}).get("candidate_graph")))
    candidate_graph_payload = read_json_file(Path(candidate_graph_path)) if candidate_graph_path else None
    candidate_graph = (candidate_graph_payload or {}).get("graph")
    if not candidate_graph:
        return {"generated_at": now(), "kind": "dify-apply-candidate-to-draft", "error": "candidate graph missing", "candidate_id": candidate.get("candidate_id"), "candidate_graph_path": candidate_graph_path}
    candidate_hash = stable_hash(normalize_workflow_graph(candidate_graph))
    mark_step("load_candidate_graph_and_hash")
    if candidate_hash != expected_after_hash:
        return {
            "generated_at": now(),
            "kind": "dify-apply-candidate-to-draft",
            "status": "block",
            "error": "candidate graph hash mismatch",
            "candidate_id": candidate.get("candidate_id"),
            "expected_after_hash": expected_after_hash,
            "candidate_graph_hash": candidate_hash,
        }
    base_graph, base_graph_path = candidate_base_graph(candidate)
    base_hash = stable_hash(normalize_workflow_graph(base_graph)) if base_graph else None
    base_graph_text_md5 = text_md5(graph_json_text(base_graph)) if base_graph and base_hash == expected_before_hash else None
    mark_step("load_base_graph_and_prepare_md5")
    current_graph_text_md5 = None
    if base_graph_text_md5:
        current_graph = base_graph
        current_hash = base_hash
        drift_source = "candidate_base_graph_md5"
    else:
        current = current_draft_graph(workflow_id, app_id)
        mark_step("fetch_current_draft_fallback")
        if current.get("error"):
            return {"generated_at": now(), "kind": "dify-apply-candidate-to-draft", "error": current.get("error"), "target": target, "db_error": current.get("db_error")}
        current_graph = current.get("graph")
        current_hash = current.get("graph_hash")
        drift_source = "db_graph_fallback"
    mark_step("hash_current_and_drift_check")
    if current_hash != expected_before_hash:
        return {
            "generated_at": now(),
            "kind": "dify-apply-candidate-to-draft",
            "status": "block",
            "error": "draft graph drift detected",
            "candidate_id": candidate.get("candidate_id"),
            "target": target,
            "expected_before_hash": expected_before_hash,
            "current_graph_hash": current_hash,
            "current_graph_text_md5": current_graph_text_md5,
            "base_graph_text_md5": base_graph_text_md5,
            "base_graph_path": base_graph_path,
            "drift_source": drift_source,
            "resolution": "create a fresh shadow clone or rebase candidate before applying",
        }
    operation_id = new_operation_id("apply_candidate_to_draft")
    policy = draft_fast_policy_decision_payload("apply_candidate_to_draft", app_id, candidate, "cached")
    if policy.get("status") == "block":
        write_lifecycle_events(operation_id, [
            ("planned", {"operation": "apply_candidate_to_draft", "target": target}),
            ("preflighted", {"operation": "apply_candidate_to_draft", "target": target, "policy_decision": policy}),
            ("blocked", {"policy_decision": policy}),
        ])
        return {
            "generated_at": now(),
            "kind": "dify-apply-candidate-to-draft",
            "operation_id": operation_id,
            "status": "block",
            "error": "policy blocked apply_candidate_to_draft",
            "candidate_id": candidate.get("candidate_id"),
            "target": target,
            "policy_decision": policy,
        }
    rollback_path = APPLY_ROLLBACK_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id) / f"{operation_id}.json"
    rollback_graph_ref = write_graph_blob(current_graph, current_hash)
    expected_current_graph_text_md5 = text_md5(graph_json_text(candidate_graph))
    rollback_payload = {
        "generated_at": now(),
        "kind": "dify-draft-rollback-artifact",
        "schema_version": 2,
        "operation_id": operation_id,
        "candidate_id": candidate.get("candidate_id"),
        "target": target,
        "before_graph_hash": current_hash,
        "graph_ref": rollback_graph_ref,
        "expected_current_graph_hash": expected_after_hash,
        "expected_current_graph_text_md5": expected_current_graph_text_md5,
        "fast_path": fast_path,
        "candidate_io_contract": candidate.get("io_contract"),
    }
    write_json_file(rollback_path, rollback_payload)
    rollback_payload["artifact_bytes"] = rollback_path.stat().st_size if rollback_path.exists() else None
    mark_step("write_rollback_artifact")
    write_lifecycle_events(operation_id, [
        ("planned", {"operation": "apply_candidate_to_draft", "target": target}),
        ("preflighted", {"operation": "apply_candidate_to_draft", "target": target, "policy_decision": policy}),
        ("executing", {"rollback_artifact": {"path": str(rollback_path), "grade": "A"}, "policy_decision": policy}),
    ])
    if base_graph_text_md5:
        verify = update_workflow_graph_if_current_hash_returning_known_hash(
            workflow_id,
            app_id,
            candidate_graph,
            expected_after_hash,
            base_graph_text_md5,
            expected_before_hash,
        )
    else:
        verify = update_workflow_graph_returning_known_hash(workflow_id, app_id, candidate_graph, expected_after_hash)
    mark_step("update_draft_and_verify")
    if verify.get("error") == "database update failed":
        write_lifecycle_event(operation_id, "failed", {"error": "database update failed", "db_error": verify.get("db_error"), "rollback_artifact": {"path": str(rollback_path), "grade": "A"}})
        return {
            "generated_at": now(),
            "kind": "dify-apply-candidate-to-draft",
            "status": "failed",
            "error": "database update failed",
            "candidate_id": candidate.get("candidate_id"),
            "operation_id": operation_id,
            "rollback_path": str(rollback_path),
            "db_error": verify.get("db_error") or verify.get("stderr"),
        }
    if verify.get("error") == "current draft graph did not match expected pre-update graph":
        current = current_draft_graph(workflow_id, app_id)
        write_lifecycle_event(operation_id, "blocked", {"error": verify.get("error"), "expected_current_hash": expected_before_hash})
        return {
            "generated_at": now(),
            "kind": "dify-apply-candidate-to-draft",
            "status": "block",
            "error": verify.get("error"),
            "candidate_id": candidate.get("candidate_id"),
            "operation_id": operation_id,
            "target": target,
            "rollback_path": str(rollback_path),
            "expected_current_hash": expected_before_hash,
            "current_graph_hash": current.get("graph_hash"),
            "resolution": "create a fresh shadow clone or rebase candidate before applying",
        }
    write_lifecycle_event(operation_id, "verifying", {"verify": verify})
    rollback_performed = False
    rollback_error = None
    if not verify.get("ok") and auto_rollback:
        restore_out = update_workflow_graph(workflow_id, app_id, current_graph)
        rollback_performed = bool(restore_out.get("ok"))
        rollback_error = restore_out.get("stderr") if not restore_out.get("ok") else None
    post_io = reusable_candidate_io_contract(candidate, "apply", fast_path) if verify.get("ok") else None
    if not post_io:
        post_io = io_check_payload(app_id)
    mark_step("io_check")
    if verify.get("ok") and post_io.get("issue_count") and auto_rollback:
        restore_out = update_workflow_graph(workflow_id, app_id, current_graph)
        rollback_performed = bool(restore_out.get("ok"))
        rollback_error = restore_out.get("stderr") if not restore_out.get("ok") else None
        verify = verify_workflow_graph_hash(workflow_id, app_id, expected_after_hash)
    post_preflight = preflight_lite_payload("update_workflow", app_id, "cached") if not rollback_performed else None
    mark_step("preflight_lite")
    status = "applied"
    if rollback_performed:
        status = "rolled_back"
    elif not verify.get("ok"):
        status = "failed"
    elif post_io.get("issue_count"):
        status = "applied_with_io_issues"
    payload = {
        "generated_at": now(),
        "kind": "dify-apply-candidate-to-draft",
        "status": status,
        "operation_id": operation_id,
        "candidate_id": candidate.get("candidate_id"),
        "target": target,
        "policy_decision": policy,
        "safety": {
            "mutated": "workflow draft graph only",
            "live_publish_pointer_changed": False,
            "auto_rollback": bool(auto_rollback),
        },
        "fast_path": fast_path,
        "hashes": {
            "before": current_hash,
            "expected_after": expected_after_hash,
            "verified_after": verify.get("current_hash"),
        },
        "rollback": {
            "path": str(rollback_path),
            "performed": rollback_performed,
            "error": rollback_error,
            "schema_version": 2,
            "artifact_bytes": rollback_payload.get("artifact_bytes"),
            "graph_blob": rollback_graph_ref,
        },
        "post_checks": {
            "verify": verify,
            "io_contract": {
                "ok": post_io.get("ok"),
                "issue_count": post_io.get("issue_count"),
                "issues": post_io.get("issues", [])[:10],
                "mode": post_io.get("mode", "full_check"),
                "source": post_io.get("source", "io_check_payload"),
            },
            "preflight_lite": {"decision": post_preflight.get("decision"), "elapsed_ms": post_preflight.get("elapsed_ms")} if post_preflight else None,
        },
        "next": apply_candidate_next_steps(status, app_id, operation_id),
    }
    write_lifecycle_event(
        operation_id,
        "rolled_back" if rollback_performed else "completed" if status == "applied" else "failed",
        {"operation": "apply_candidate_to_draft", "target": target, "rollback_artifact": {"path": str(rollback_path), "grade": "A"}, "evidence": payload},
    )
    payload.update(control_plane_fields(
        operation_id,
        "apply_candidate_to_draft",
        target=target,
        policy=policy,
        rollback_source=str(rollback_path),
        status=status,
        evidence={
            "hashes": payload.get("hashes"),
            "post_checks": payload.get("post_checks"),
            "fast_path": payload.get("fast_path"),
        },
    ))
    ledger_append_payload("apply_candidate_to_draft", app_id, f"apply candidate {candidate.get('candidate_id')} to draft", {
        "operation_id": operation_id,
        "candidate_id": candidate.get("candidate_id"),
        "workflow_id": workflow_id,
        "status": status,
        "before_hash": current_hash,
        "after_hash": expected_after_hash,
        "rollback_path": str(rollback_path),
        "fast_path": fast_path,
    })
    mark_step("ledger_append")
    write_operation_state(app_id, source="apply_candidate_to_draft")
    mark_step("operation_state_write")
    payload["timings_ms"] = timings
    return payload


def update_workflow_graph(workflow_id, app_id, graph):
    graph_text = json.dumps(graph, ensure_ascii=False, separators=(",", ":"))
    sql = f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)} and app_id={sql_quote(app_id)} and version='draft';
    """
    return psql_exec_stdin(sql, timeout=60)


def update_workflow_graph_returning_hash(workflow_id, app_id, graph, expected_hash):
    graph_text = json.dumps(graph, ensure_ascii=False, separators=(",", ":"))
    rows, out = psql_rows_stdin(f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)} and app_id={sql_quote(app_id)} and version='draft'
        returning graph;
    """, timeout=60)
    if not out.get("ok"):
        return {
            "ok": False,
            "error": "database update failed",
            "expected_hash": expected_hash,
            "current_hash": None,
            "db_error": out.get("stderr"),
        }
    if not rows:
        return {
            "ok": False,
            "error": "draft workflow not found or not updated",
            "expected_hash": expected_hash,
            "current_hash": None,
        }
    returned_graph = parse_json_text(rows[0][0], {"nodes": [], "edges": []})
    current_hash = stable_hash(normalize_workflow_graph(returned_graph))
    return {
        "ok": current_hash == expected_hash,
        "expected_hash": expected_hash,
        "current_hash": current_hash,
        "source": "update_returning",
    }


def update_workflow_graph_returning_known_hash(workflow_id, app_id, graph, expected_hash):
    graph_text = graph_json_text(graph)
    rows, out = psql_rows_stdin(f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)} and app_id={sql_quote(app_id)} and version='draft'
        returning id;
    """, timeout=60)
    if not out.get("ok"):
        return {
            "ok": False,
            "error": "database update failed",
            "expected_hash": expected_hash,
            "current_hash": None,
            "db_error": out.get("stderr"),
        }
    if not rows:
        return {
            "ok": False,
            "error": "draft workflow not found or not updated",
            "expected_hash": expected_hash,
            "current_hash": None,
            "source": "update_returning_id_known_hash",
        }
    return {
        "ok": True,
        "expected_hash": expected_hash,
        "current_hash": expected_hash,
        "source": "update_returning_id_known_hash",
        "proof": "precomputed graph hash; update returned workflow id",
    }


def update_workflow_graph_if_current_returning_hash(workflow_id, app_id, graph, expected_hash, expected_current_graph, expected_current_hash=None):
    graph_text = json.dumps(graph, ensure_ascii=False, separators=(",", ":"))
    expected_current_text = json.dumps(expected_current_graph, ensure_ascii=False, separators=(",", ":"))
    rows, out = psql_rows_stdin(f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)}
          and app_id={sql_quote(app_id)}
          and version='draft'
          and graph={sql_quote(expected_current_text)}
        returning graph;
    """, timeout=60)
    if not out.get("ok"):
        return {
            "ok": False,
            "error": "database update failed",
            "expected_hash": expected_hash,
            "current_hash": None,
            "expected_current_hash": expected_current_hash,
            "db_error": out.get("stderr"),
        }
    if not rows:
        return {
            "ok": False,
            "error": "current draft graph did not match expected pre-update graph",
            "expected_hash": expected_hash,
            "current_hash": None,
            "expected_current_hash": expected_current_hash,
            "source": "conditional_update_returning",
        }
    returned_graph = parse_json_text(rows[0][0], {"nodes": [], "edges": []})
    current_hash = stable_hash(normalize_workflow_graph(returned_graph))
    return {
        "ok": current_hash == expected_hash,
        "expected_hash": expected_hash,
        "current_hash": current_hash,
        "expected_current_hash": expected_current_hash,
        "source": "conditional_update_returning",
    }


def update_workflow_graph_if_current_hash_returning_hash(workflow_id, app_id, graph, expected_hash, expected_current_graph_text_md5, expected_current_hash=None):
    graph_text = graph_json_text(graph)
    rows, out = psql_rows_stdin(f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)}
          and app_id={sql_quote(app_id)}
          and version='draft'
          and md5(graph)={sql_quote(expected_current_graph_text_md5)}
        returning graph;
    """, timeout=60)
    if not out.get("ok"):
        return {
            "ok": False,
            "error": "database update failed",
            "expected_hash": expected_hash,
            "current_hash": None,
            "expected_current_hash": expected_current_hash,
            "expected_current_graph_text_md5": expected_current_graph_text_md5,
            "db_error": out.get("stderr"),
        }
    if not rows:
        return {
            "ok": False,
            "error": "current draft graph did not match expected pre-update graph",
            "expected_hash": expected_hash,
            "current_hash": None,
            "expected_current_hash": expected_current_hash,
            "expected_current_graph_text_md5": expected_current_graph_text_md5,
            "source": "conditional_md5_update_returning",
        }
    returned_graph = parse_json_text(rows[0][0], {"nodes": [], "edges": []})
    current_hash = stable_hash(normalize_workflow_graph(returned_graph))
    return {
        "ok": current_hash == expected_hash,
        "expected_hash": expected_hash,
        "current_hash": current_hash,
        "expected_current_hash": expected_current_hash,
        "expected_current_graph_text_md5": expected_current_graph_text_md5,
        "source": "conditional_md5_update_returning",
    }


def update_workflow_graph_if_current_hash_returning_known_hash(workflow_id, app_id, graph, expected_hash, expected_current_graph_text_md5, expected_current_hash=None):
    graph_text = graph_json_text(graph)
    rows, out = psql_rows_stdin(f"""
        update workflows
        set graph={sql_quote(graph_text)}, updated_at=now()
        where id={sql_quote(workflow_id)}
          and app_id={sql_quote(app_id)}
          and version='draft'
          and md5(graph)={sql_quote(expected_current_graph_text_md5)}
        returning id;
    """, timeout=60)
    if not out.get("ok"):
        return {
            "ok": False,
            "error": "database update failed",
            "expected_hash": expected_hash,
            "current_hash": None,
            "expected_current_hash": expected_current_hash,
            "expected_current_graph_text_md5": expected_current_graph_text_md5,
            "db_error": out.get("stderr"),
        }
    if not rows:
        return {
            "ok": False,
            "error": "current draft graph did not match expected pre-update graph",
            "expected_hash": expected_hash,
            "current_hash": None,
            "expected_current_hash": expected_current_hash,
            "expected_current_graph_text_md5": expected_current_graph_text_md5,
            "source": "conditional_md5_update_returning_id_known_hash",
        }
    return {
        "ok": True,
        "expected_hash": expected_hash,
        "current_hash": expected_hash,
        "expected_current_hash": expected_current_hash,
        "expected_current_graph_text_md5": expected_current_graph_text_md5,
        "source": "conditional_md5_update_returning_id_known_hash",
        "proof": "expected current md5 matched; precomputed rollback graph hash written",
    }


def verify_workflow_graph_hash(workflow_id, app_id, expected_hash):
    row, out = first_row(f"""
        select graph
        from workflows
        where id={sql_quote(workflow_id)} and app_id={sql_quote(app_id)} and version='draft'
        limit 1;
    """)
    if not row:
        return {"ok": False, "error": "draft workflow not found", "db_error": out.get("stderr", "")}
    graph = parse_json_text(row[0], {"nodes": [], "edges": []})
    current_hash = stable_hash(normalize_workflow_graph(graph))
    return {"ok": current_hash == expected_hash, "expected_hash": expected_hash, "current_hash": current_hash}


def apply_candidate_next_steps(status, app_id, operation_id):
    if status == "applied":
        return [
            f"dify-brain check-io {app_id}",
            f"dify-brain preflight-lite update_workflow --app {app_id}",
            f"dify-brain replay-run {app_id} --limit 5 --timeout 150",
            "Require human review before publish_app.",
        ]
    if status == "rolled_back":
        return [f"Inspect rollback artifact for operation {operation_id}", "Create a new shadow clone before retrying."]
    return [f"Inspect apply operation {operation_id} and rollback artifact before retrying."]


def rollback_draft_payload(rollback_file=None, force=False):
    timings = {}
    step_started = time.time()

    def mark_step(name):
        nonlocal step_started
        current = time.time()
        timings[name] = int((current - step_started) * 1000)
        step_started = current

    if not rollback_file:
        return {"generated_at": now(), "kind": "dify-rollback-draft", "error": "rollback artifact is required"}
    rollback_path = Path(rollback_file).expanduser()
    artifact = read_json_file(rollback_path)
    mark_step("load_rollback_artifact")
    if not artifact:
        return {"generated_at": now(), "kind": "dify-rollback-draft", "error": "rollback artifact unreadable", "rollback_file": str(rollback_path)}
    target = artifact.get("target") or {}
    app_id = target.get("app_id")
    workflow_id = target.get("workflow_draft_id")
    before_hash = artifact.get("before_graph_hash")
    rollback_graph = artifact.get("graph")
    graph_ref = artifact.get("graph_ref")
    if rollback_graph is None and graph_ref:
        rollback_graph = read_graph_blob(graph_ref)
    expected_current_graph = artifact.get("expected_current_graph")
    expected_current_hash = artifact.get("expected_current_graph_hash")
    expected_current_graph_text_md5 = artifact.get("expected_current_graph_text_md5")
    fast_path = artifact.get("fast_path") or {"eligible": False, "class": "deep_path", "reason": "rollback artifact has no fast path evidence"}
    candidate_for_io = {
        "candidate_id": artifact.get("candidate_id"),
        "io_contract": artifact.get("candidate_io_contract"),
    }
    if not app_id or not workflow_id or not before_hash or not rollback_graph:
        return {"generated_at": now(), "kind": "dify-rollback-draft", "error": "rollback artifact incomplete", "rollback_file": str(rollback_path)}
    if not expected_current_hash:
        apply_event = apply_event_for_rollback(str(rollback_path), artifact.get("operation_id"))
        expected_current_hash = (((apply_event or {}).get("details") or {}).get("after_hash"))
        mark_step("lookup_apply_event_in_ledger")
    else:
        mark_step("load_expected_current_from_artifact")
    conditional_current_graph_proof = bool(expected_current_graph and expected_current_hash and not force)
    conditional_current_hash_proof = bool(expected_current_graph_text_md5 and expected_current_hash and not force)
    conditional_current_proof = conditional_current_graph_proof or conditional_current_hash_proof
    if conditional_current_proof:
        current_hash = expected_current_hash
        mark_step("prepare_conditional_current_proof")
    else:
        current = current_draft_graph(workflow_id, app_id)
        mark_step("fetch_current_draft_and_hash")
        if current.get("error"):
            return {"generated_at": now(), "kind": "dify-rollback-draft", "error": current.get("error"), "target": target, "db_error": current.get("db_error")}
        current_hash = current.get("graph_hash")
        if expected_current_hash and current_hash != expected_current_hash and not force:
            return {
                "generated_at": now(),
                "kind": "dify-rollback-draft",
                "status": "block",
                "error": "current draft graph does not match the applied candidate hash",
                "target": target,
                "rollback_file": str(rollback_path),
                "expected_current_hash": expected_current_hash,
                "current_graph_hash": current_hash,
                "resolution": "rebase rollback or rerun with --force only if overwriting newer draft changes is intended",
            }
    if not expected_current_hash and not force:
        return {
            "generated_at": now(),
            "kind": "dify-rollback-draft",
            "status": "block",
            "error": "cannot prove expected current graph hash from ledger",
            "target": target,
            "rollback_file": str(rollback_path),
            "resolution": "rerun with --force only if this rollback artifact is trusted and current draft should be overwritten",
        }
    rollback_graph_hash = stable_hash(normalize_workflow_graph(rollback_graph))
    mark_step("hash_rollback_graph")
    if rollback_graph_hash != before_hash:
        return {
            "generated_at": now(),
            "kind": "dify-rollback-draft",
            "status": "block",
            "error": "rollback graph hash does not match artifact before_graph_hash",
            "target": target,
            "rollback_file": str(rollback_path),
            "before_graph_hash": before_hash,
            "rollback_graph_hash": rollback_graph_hash,
        }
    operation_id = new_operation_id("rollback_draft")
    policy = draft_fast_policy_decision_payload("rollback_draft", app_id, None, "cached")
    if policy.get("status") == "block":
        write_lifecycle_events(operation_id, [
            ("planned", {"operation": "rollback_draft", "target": target, "rollback_artifact": {"path": str(rollback_path), "grade": "A"}}),
            ("preflighted", {"operation": "rollback_draft", "target": target, "policy_decision": policy}),
            ("blocked", {"policy_decision": policy}),
        ])
        return {
            "generated_at": now(),
            "kind": "dify-rollback-draft",
            "operation_id": operation_id,
            "status": "block",
            "error": "policy blocked rollback_draft",
            "target": target,
            "rollback_file": str(rollback_path),
            "policy_decision": policy,
        }
    write_lifecycle_events(operation_id, [
        ("planned", {"operation": "rollback_draft", "target": target, "rollback_artifact": {"path": str(rollback_path), "grade": "A"}}),
        ("preflighted", {"operation": "rollback_draft", "target": target, "policy_decision": policy}),
        ("executing", {"rollback_artifact": {"path": str(rollback_path), "grade": "A"}, "policy_decision": policy}),
    ])
    if conditional_current_hash_proof:
        verify = update_workflow_graph_if_current_hash_returning_known_hash(
            workflow_id,
            app_id,
            rollback_graph,
            before_hash,
            expected_current_graph_text_md5,
            expected_current_hash,
        )
    elif conditional_current_graph_proof:
        verify = update_workflow_graph_if_current_returning_hash(
            workflow_id,
            app_id,
            rollback_graph,
            before_hash,
            expected_current_graph,
            expected_current_hash,
        )
    else:
        verify = update_workflow_graph_returning_hash(workflow_id, app_id, rollback_graph, before_hash)
    mark_step("update_draft_and_verify")
    if verify.get("error") == "database update failed":
        write_lifecycle_event(operation_id, "failed", {"error": "database update failed", "db_error": verify.get("db_error")})
        return {
            "generated_at": now(),
            "kind": "dify-rollback-draft",
            "status": "failed",
            "error": "database update failed",
            "operation_id": operation_id,
            "target": target,
            "db_error": verify.get("db_error"),
        }
    if verify.get("error") == "current draft graph did not match expected pre-update graph" and not force:
        write_lifecycle_event(operation_id, "blocked", {"error": verify.get("error"), "expected_current_hash": expected_current_hash})
        return {
            "generated_at": now(),
            "kind": "dify-rollback-draft",
            "status": "block",
            "error": verify.get("error"),
            "operation_id": operation_id,
            "target": target,
            "rollback_file": str(rollback_path),
            "expected_current_hash": expected_current_hash,
            "resolution": "rebase rollback or rerun with --force only if overwriting newer draft changes is intended",
        }
    write_lifecycle_event(operation_id, "verifying", {"verify": verify})
    post_io = reusable_candidate_io_contract(candidate_for_io, "rollback", fast_path) if verify.get("ok") else None
    if not post_io:
        post_io = io_check_payload(app_id)
    mark_step("io_check")
    post_preflight = preflight_lite_payload("update_workflow", app_id, "cached")
    mark_step("preflight_lite")
    if not verify.get("ok"):
        status = "failed"
    else:
        status = "rolled_back" if not post_io.get("issue_count") else "rolled_back_with_issues"
    payload = {
        "generated_at": now(),
        "kind": "dify-rollback-draft",
        "status": status,
        "operation_id": operation_id,
        "target": target,
        "policy_decision": policy,
        "candidate_id": artifact.get("candidate_id"),
        "apply_operation_id": artifact.get("operation_id"),
        "force": bool(force),
        "fast_path": fast_path,
        "hashes": {
            "expected_current_before_rollback": expected_current_hash,
            "current_before_rollback": current_hash,
            "restored": verify.get("current_hash"),
            "expected_restored": before_hash,
        },
        "rollback_file": str(rollback_path),
        "post_checks": {
            "verify": verify,
            "io_contract": {
                "ok": post_io.get("ok"),
                "issue_count": post_io.get("issue_count"),
                "issues": post_io.get("issues", [])[:10],
                "mode": post_io.get("mode", "full_check"),
                "source": post_io.get("source", "io_check_payload"),
            },
            "preflight_lite": {"decision": post_preflight.get("decision"), "elapsed_ms": post_preflight.get("elapsed_ms")} if post_preflight else None,
        },
        "next": rollback_draft_next_steps(status, app_id),
    }
    write_lifecycle_event(
        operation_id,
        "rolled_back" if status == "rolled_back" else "failed",
        {"operation": "rollback_draft", "target": target, "rollback_artifact": {"path": str(rollback_path), "grade": "A"}, "evidence": payload},
    )
    payload.update(control_plane_fields(
        operation_id,
        "rollback_draft",
        target=target,
        policy=policy,
        rollback_source=str(rollback_path),
        status=status,
        evidence={
            "hashes": payload.get("hashes"),
            "post_checks": payload.get("post_checks"),
            "force": payload.get("force"),
        },
    ))
    ledger_append_payload("rollback_draft", app_id, f"rollback draft from {rollback_path.name}", {
        "operation_id": operation_id,
        "apply_operation_id": artifact.get("operation_id"),
        "candidate_id": artifact.get("candidate_id"),
        "workflow_id": workflow_id,
        "status": status,
        "restored_hash": before_hash,
        "expected_current_hash": expected_current_hash,
        "current_before_rollback": current_hash,
        "rollback_path": str(rollback_path),
        "force": bool(force),
        "fast_path": fast_path,
    })
    mark_step("ledger_append")
    write_operation_state(app_id, source="rollback_draft")
    mark_step("operation_state_write")
    payload["timings_ms"] = timings
    return payload


def current_draft_graph(workflow_id, app_id):
    # Select both the graph JSON and its PostgreSQL-side MD5 in one query.
    # Using md5(graph) here gives the exact same checksum that the conditional
    # UPDATE uses, avoiding the Python-reserialization mismatch that caused
    # compare-and-swap to fail silently (discovered during real-workflow import drill).
    row, out = first_row(f"""
        select graph, md5(graph)
        from workflows
        where id={sql_quote(workflow_id)} and app_id={sql_quote(app_id)} and version='draft'
        limit 1;
    """)
    if not row:
        return {"error": "draft workflow not found", "db_error": out.get("stderr", "")}
    graph = parse_json_text(row[0], {"nodes": [], "edges": []})
    db_md5 = row[1] if len(row) > 1 else None
    return {"graph": graph, "graph_hash": stable_hash(normalize_workflow_graph(graph)), "db_md5": db_md5}


def apply_event_for_rollback(rollback_path, apply_operation_id=None):
    normalized_path = str(Path(rollback_path))
    candidates = []
    for event in ledger_events_all():
        if event.get("event_type") != "apply_candidate_to_draft":
            continue
        details = event.get("details") or {}
        if apply_operation_id and details.get("operation_id") == apply_operation_id:
            candidates.append(event)
        elif details.get("rollback_path") == normalized_path:
            candidates.append(event)
    if not candidates:
        return None
    return sorted(candidates, key=lambda item: item.get("generated_at") or "")[-1]


def rollback_draft_next_steps(status, app_id):
    if status == "rolled_back":
        return [
            f"dify-brain check-io {app_id}",
            f"dify-brain preflight-lite update_workflow --app {app_id}",
            "Create a fresh shadow clone before the next candidate patch.",
        ]
    return [
        f"Inspect IO/preflight state for {app_id}",
        "Do not publish until rollback issues are resolved.",
    ]


def operation_state_from_snapshot(app_id, snapshot=None, preflight_lite=None, proof=None, report=None, source="manual"):
    snapshot = snapshot or {}
    preflight_lite = preflight_lite or {}
    app_obj = snapshot.get("app") or preflight_lite.get("target") or (proof or {}).get("app") or (report or {}).get("app") or {}
    app_id = app_obj.get("id") or app_id
    state = snapshot.get("state") or {}
    refs = snapshot.get("evidence_refs") or {}
    report_path = refs.get("report_path") or str(report_path_for(app_id))
    proof_path = refs.get("proof_path") or str(proof_path_for(app_id))
    latest_remediation = latest_remediation_event(app_id)
    latest_smoke = latest_ledger_event("smoke_run", app_id)
    latest_apply = latest_ledger_event("apply_candidate_to_draft", app_id)
    latest_rollback = latest_ledger_event("rollback_draft", app_id)
    replay_report = latest_replay_report(app_id)
    replay_gate = replay_gate_from_report(replay_report, app_id=app_id)
    shadow_workspace = latest_shadow_workspace(app_id)
    proof_payload = proof or read_json_file(proof_path_for(app_id)) or {}
    report_payload = report or read_json_file(report_path_for(app_id)) or {}
    proof_validation_status = state.get("proof_validation_status")
    if not proof_validation_status and proof_payload:
        proof_validation_status = "valid" if proof_payload.get("status") == "valid" and not proof_is_expired(proof_payload) else "invalidated"
    report_meta = report_cache_meta(Path(report_path))
    proof_meta = report_cache_meta(Path(proof_path))
    if proof_payload:
        proof_meta["stale"] = proof_is_expired(proof_payload)
        proof_meta["stale_after_seconds"] = ((proof_payload.get("validity") or {}).get("ttl_seconds"))
        proof_meta["expires_at"] = ((proof_payload.get("validity") or {}).get("expires_at"))
    decision = (preflight_lite.get("decision") or snapshot.get("decision") or {})
    checks = preflight_lite.get("checks") or snapshot.get("checks") or []
    stale_facts = []
    if report_meta.get("stale"):
        stale_facts.append("report")
    if proof_meta.get("stale"):
        stale_facts.append("proof")
    if proof_validation_status != "valid":
        stale_facts.append("proof_validation")
    if state.get("drift_source_status") == "block":
        stale_facts.append("endpoint_socket")
    endpoint_urls = refs.get("endpoint_urls") or [
        item.get("url")
        for item in (((report_payload.get("evidence") or {}).get("endpoints") or {}).get("top") or [])
        if item.get("url")
    ]
    operation_decision = {
        "status": decision.get("status") or "unknown",
        "reason": decision.get("reason"),
        "can_use_for_fast_read": decision.get("can_use_for_fast_read", decision.get("status") in ("ok", "allow", "warn", "review")),
        "can_auto_update_workflow": bool(
            (preflight_lite.get("operation") == "update_workflow")
            and decision.get("status") in ("allow", "warn")
            and decision.get("can_auto_execute")
        ),
        "can_auto_publish": False,
        "preflight_required_for_writes": decision.get("preflight_required_for_writes", preflight_lite.get("kind") != "dify-preflight-lite"),
    }
    return {
        "generated_at": now(),
        "kind": "dify-operation-state",
        "source": source,
        "app": {
            "id": app_id,
            "name": app_obj.get("name"),
            "mode": app_obj.get("mode"),
            "workflow_id": app_obj.get("workflow_id"),
            "updated_at": app_obj.get("updated_at"),
        },
        "decision": operation_decision,
        "facts": {
            "risk_status": state.get("risk_status") or ((report_payload.get("state") or {}).get("risk_status")),
            "endpoint_gate": state.get("endpoint_gate") or ((report_payload.get("state") or {}).get("endpoint_gate")),
            "endpoint_urls": endpoint_urls,
            "socket_endpoints": refs.get("socket_endpoints") or [],
            "drift_source_status": state.get("drift_source_status"),
            "proof_validation_status": proof_validation_status,
            "proof_id": refs.get("proof_id") or proof_payload.get("proof_id"),
            "proof_expires_at": ((proof_payload.get("validity") or {}).get("expires_at")),
            "recovery_status": state.get("recovery_status") or ((report_payload.get("state") or {}).get("recovery_status")),
            "live_draft_same": state.get("live_draft_same") if state.get("live_draft_same") is not None else ((report_payload.get("state") or {}).get("live_draft_same")),
            "recent_failures": state.get("recent_failures") if state.get("recent_failures") is not None else ((report_payload.get("state") or {}).get("recent_failures")),
            "latest_failed_run_id": state.get("latest_failed_run_id") or ((report_payload.get("state") or {}).get("latest_failed_run_id")),
            "latest_smoke_run_id": (((latest_smoke or {}).get("details") or {}).get("new_run_id")),
            "latest_smoke_status": (((latest_smoke or {}).get("details") or {}).get("status")),
            "latest_apply_candidate": {
                "operation_id": (latest_apply or {}).get("operation_id"),
                "generated_at": (latest_apply or {}).get("generated_at"),
                "candidate_id": (((latest_apply or {}).get("details") or {}).get("candidate_id")),
                "status": (((latest_apply or {}).get("details") or {}).get("status")),
                "rollback_path": (((latest_apply or {}).get("details") or {}).get("rollback_path")),
            } if latest_apply else None,
            "latest_rollback_draft": {
                "operation_id": (latest_rollback or {}).get("operation_id"),
                "generated_at": (latest_rollback or {}).get("generated_at"),
                "candidate_id": (((latest_rollback or {}).get("details") or {}).get("candidate_id")),
                "apply_operation_id": (((latest_rollback or {}).get("details") or {}).get("apply_operation_id")),
                "status": (((latest_rollback or {}).get("details") or {}).get("status")),
                "rollback_path": (((latest_rollback or {}).get("details") or {}).get("rollback_path")),
            } if latest_rollback else None,
            "latest_replay_report": replay_report,
            "replay_gate": replay_gate,
            "latest_shadow_workspace": shadow_workspace,
            "latest_remediation_id": ((latest_remediation or {}).get("operation_id")),
            "latest_remediation_at": ((latest_remediation or {}).get("generated_at")),
        },
        "freshness": {
            "report": report_meta,
            "proof": proof_meta,
            "stale_facts": stale_facts,
        },
        "last_preflight_lite": {
            "operation": preflight_lite.get("operation"),
            "decision": preflight_lite.get("decision"),
            "elapsed_ms": preflight_lite.get("elapsed_ms"),
            "generated_at": preflight_lite.get("generated_at"),
        } if preflight_lite else None,
        "last_snapshot": {
            "decision": snapshot.get("decision"),
            "elapsed_ms": snapshot.get("elapsed_ms"),
            "confidence": snapshot.get("confidence"),
            "generated_at": snapshot.get("generated_at"),
        } if snapshot else None,
        "checks": [
            {"name": item.get("name"), "status": item.get("status")}
            for item in checks
        ],
        "next": operation_state_next_steps(app_id, operation_decision, stale_facts, preflight_lite, snapshot),
        "paths": {
            "state": str(operation_state_path_for(app_id)),
            "report": report_path,
            "proof": proof_path,
            "ledger": str(LEDGER_PATH),
        },
    }


def operation_state_next_steps(app_id, decision, stale_facts, preflight_lite, snapshot):
    if "report" in stale_facts:
        return [f"dify-brain report {app_id} --mode fresh"]
    if "proof_validation" in stale_facts or "proof" in stale_facts:
        return [f"dify-brain recovery-proof-validate {app_id}", f"dify-brain recovery-proof {app_id} --mode fresh"]
    if "endpoint_socket" in stale_facts:
        return [f"dify-brain endpoint-map {app_id}", f"dify-brain drift-source {app_id}"]
    if decision.get("status") in ("block", "review"):
        steps = preflight_lite.get("required_next_steps") if preflight_lite else None
        return steps or snapshot.get("recommended_next") or [f"dify-brain preflight publish_app --app {app_id} --mode cached"]
    return [f"dify-brain preflight-lite update_workflow --app {app_id} --mode cached"]


def write_operation_state(app_id, snapshot=None, preflight_lite=None, proof=None, report=None, source="manual"):
    if not app_id:
        return None
    payload = operation_state_from_snapshot(app_id, snapshot, preflight_lite, proof, report, source)
    write_json_file(operation_state_path_for(app_id), payload)
    return payload


def operation_state_payload(app=None, refresh=False):
    if not app:
        return {"generated_at": now(), "kind": "dify-operation-state", "error": "app is required"}
    app_id = app if UUID_RE.match(app or "") else None
    path = operation_state_path_for(app_id or app)
    if not refresh and path.exists():
        payload = read_json_file(path)
        if payload:
            payload["cache"] = report_cache_meta(path)
            return payload
    snapshot = fast_snapshot_payload(app, "cached", update_state=False)
    if snapshot.get("error"):
        return {"generated_at": now(), "kind": "dify-operation-state", "error": snapshot.get("error"), "snapshot": snapshot}
    app_id = ((snapshot.get("app") or {}).get("id")) or app_id or app
    payload = write_operation_state(app_id, snapshot=snapshot, source="operation_state_refresh")
    payload["cache"] = {**report_cache_meta(operation_state_path_for(app_id)), "hit": False, "written": True}
    return payload


def fast_snapshot_payload(app=None, mode="cached", update_state=True):
    if mode in ("cached", "cache"):
        return fast_snapshot_cached_payload(app, mode, update_state=update_state)
    return fast_snapshot_guarded_payload(app, mode, update_state=update_state)


def fast_snapshot_cached_payload(app=None, mode="cached", update_state=True):
    if not app:
        return {"generated_at": now(), "kind": "dify-fast-snapshot", "error": "app is required"}
    started = time.time()
    app_id = app if UUID_RE.match(app or "") else None
    report = None
    report_path = report_path_for(app_id or app)
    if report_path.exists():
        report = read_json_file(report_path)
    if not report and not app_id:
        app_obj, out = fetch_app(app)
        if not app_obj:
            return {"generated_at": now(), "kind": "dify-fast-snapshot", "mode": mode, "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
        app_id = app_obj.get("id")
        report_path = report_path_for(app_id)
        report = read_json_file(report_path) if report_path.exists() else None
    if not report:
        return {
            "generated_at": now(),
            "kind": "dify-fast-snapshot",
            "mode": mode,
            "confidence": "cache_miss",
            "error": "cached report not found",
            "query": app,
            "recommended_next": [f"dify-brain report {app} --mode fresh"],
            "elapsed_ms": int((time.time() - started) * 1000),
        }

    app_obj = report.get("app") or {}
    app_id = app_obj.get("id") or app_id or app
    report["cache"] = report_cache_meta(report_path)
    proof_path = proof_path_for(app_id)
    proof = read_json_file(proof_path) if proof_path.exists() else {}
    endpoint_urls = [
        item.get("url")
        for item in (((report.get("evidence") or {}).get("endpoints") or {}).get("top") or [])
        if item.get("url")
    ]
    listeners = listening_sockets()
    interfaces = local_ipv4_addresses()
    endpoint_checks = []
    for url in endpoint_urls:
        parsed = parse_endpoint_url(url)
        endpoint = endpoint_base(parsed, url) if parsed else {"url": url}
        listener = analyze_endpoint_listener(endpoint, listeners, interfaces) if parsed else {"status": "unknown", "reason": "url could not be parsed"}
        endpoint_checks.append({"url": url, "listener_status": listener.get("status"), "reason": listener.get("reason")})

    proof_status = proof.get("status") or "missing"
    proof_expired = proof_is_expired(proof) if proof else False
    latest_remediation = latest_remediation_event(app_id)
    proof_remediation_id = ((proof.get("remediation") or {}).get("operation_id")) if proof else None
    superseded = bool(proof_remediation_id and latest_remediation and latest_remediation.get("operation_id") != proof_remediation_id)
    proof_validation = {
        "proof_id": proof.get("proof_id"),
        "status": "valid" if proof_status == "valid" and not proof_expired and not superseded else "invalidated" if proof else "missing",
        "invalid_reasons": [
            reason for reason, active in (
                ("proof expired", proof_expired),
                ("newer remediation event supersedes this proof", superseded),
                ("proof status is not valid", bool(proof and proof_status != "valid")),
            )
            if active
        ],
    }
    endpoint_gate = ((report.get("state") or {}).get("endpoint_gate"))
    endpoint_runtime_ok = bool(endpoint_checks) and all(item.get("listener_status") in ("listening", "external_unverified") for item in endpoint_checks)
    drift_source = {
        "status": "ok" if endpoint_runtime_ok else "block",
        "summary": {"endpoint_count": len(endpoint_checks), "runtime_socket_only": True},
        "findings": [
            {
                "expected": item.get("url"),
                "attribution": {"source": "socket_cache_check" if item.get("listener_status") != "listening" else "none"},
                "proof_impact": {"should_invalidate_proof": item.get("listener_status") in ("down", "bind_mismatch"), "reason": item.get("reason")},
            }
            for item in endpoint_checks
        ],
    }
    endpoint = {
        "summary": {"worst_gate": "block" if not endpoint_runtime_ok else endpoint_gate, "socket_check": "pass" if endpoint_runtime_ok else "block"},
        "endpoints": [{"url": item.get("url"), "listener_analysis": {"status": item.get("listener_status"), "reason": item.get("reason")}} for item in endpoint_checks],
    }
    checks = fast_snapshot_checks(report, proof_validation, endpoint, drift_source)
    decision = fast_snapshot_decision(checks, report)
    payload = {
        "generated_at": now(),
        "kind": "dify-fast-snapshot",
        "mode": mode,
        "confidence": "cache_with_socket_check",
        "app": {
            "id": app_obj.get("id"),
            "name": app_obj.get("name"),
            "mode": app_obj.get("mode"),
            "workflow_id": app_obj.get("workflow_id"),
            "updated_at": app_obj.get("updated_at"),
        },
        "decision": decision,
        "checks": checks,
        "state": {
            "risk_status": ((report.get("state") or {}).get("risk_status")),
            "endpoint_gate": endpoint_gate,
            "drift_source_status": drift_source.get("status"),
            "proof_validation_status": proof_validation.get("status"),
            "recovery_status": ((report.get("state") or {}).get("recovery_status")),
            "live_draft_same": ((report.get("state") or {}).get("live_draft_same")),
            "recent_failures": ((report.get("state") or {}).get("recent_failures")),
            "latest_failed_run_id": ((report.get("state") or {}).get("latest_failed_run_id")),
        },
        "evidence_refs": {
            "report_path": str(report_path),
            "report_age_seconds": (report.get("cache") or {}).get("age_seconds"),
            "proof_path": str(proof_path),
            "proof_id": proof_validation.get("proof_id"),
            "proof_invalid_reasons": proof_validation.get("invalid_reasons"),
            "endpoint_urls": endpoint_urls,
            "socket_endpoints": endpoint_checks,
            "drift_sources": [
                {
                    "expected": item.get("expected"),
                    "source": ((item.get("attribution") or {}).get("source")),
                    "proof_impact": item.get("proof_impact"),
                }
                for item in drift_source.get("findings", [])[:5]
            ],
        },
        "recommended_next": fast_snapshot_next_steps(decision, checks, app_id),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    if update_state:
        write_operation_state(app_id, snapshot=payload, source="fast_snapshot")
    return payload


def fast_snapshot_guarded_payload(app=None, mode="fresh", update_state=True):
    if not app:
        return {"generated_at": now(), "kind": "dify-fast-snapshot", "error": "app is required"}
    started = time.time()
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-fast-snapshot", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    report = app_observability_report_payload(app_id, "cached")
    if report.get("error") and mode == "fresh":
        report = app_observability_report_payload(app_id, "fresh")
    proof_validation = recovery_proof_validation_payload(app_id, "cached")
    endpoint = endpoint_map_payload(app_id, "30d", False)
    drift_source = drift_source_payload(app_id, "30d")
    checks = fast_snapshot_checks(report, proof_validation, endpoint, drift_source)
    decision = fast_snapshot_decision(checks, report)
    payload = {
        "generated_at": now(),
        "kind": "dify-fast-snapshot",
        "mode": mode,
        "app": {
            "id": app_obj.get("id"),
            "name": app_obj.get("name"),
            "mode": app_obj.get("mode"),
            "workflow_id": app_obj.get("workflow_id"),
            "updated_at": app_obj.get("updated_at"),
        },
        "decision": decision,
        "checks": checks,
        "state": {
            "risk_status": ((report.get("state") or {}).get("risk_status")),
            "endpoint_gate": ((endpoint.get("summary") or {}).get("worst_gate")),
            "drift_source_status": drift_source.get("status"),
            "proof_validation_status": proof_validation.get("status"),
            "recovery_status": ((report.get("state") or {}).get("recovery_status")),
            "live_draft_same": ((report.get("state") or {}).get("live_draft_same")),
            "recent_failures": ((report.get("state") or {}).get("recent_failures")),
            "latest_failed_run_id": ((report.get("state") or {}).get("latest_failed_run_id")),
        },
        "evidence_refs": {
            "report_path": (report.get("cache") or {}).get("path"),
            "report_age_seconds": (report.get("cache") or {}).get("age_seconds"),
            "proof_id": proof_validation.get("proof_id"),
            "proof_invalid_reasons": proof_validation.get("invalid_reasons"),
            "endpoint_urls": [item.get("url") for item in endpoint.get("endpoints", [])],
            "drift_sources": [
                {
                    "expected": item.get("expected"),
                    "source": ((item.get("attribution") or {}).get("source")),
                    "proof_impact": item.get("proof_impact"),
                }
                for item in drift_source.get("findings", [])[:5]
            ],
        },
        "recommended_next": fast_snapshot_next_steps(decision, checks, app_id),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    if update_state:
        write_operation_state(app_id, snapshot=payload, source="fast_snapshot_guarded")
    return payload


def fast_snapshot_checks(report, proof_validation, endpoint, drift_source):
    report_cache = report.get("cache") or {}
    report_age = report_cache.get("age_seconds")
    endpoint_gate = (endpoint.get("summary") or {}).get("worst_gate")
    checks = []
    checks.append({
        "name": "report_cache",
        "status": "pass" if report and not report.get("error") and (report_age is None or report_age <= FAST_SNAPSHOT_STALE_SECONDS) else "review",
        "evidence": {"age_seconds": report_age, "stale_after_seconds": FAST_SNAPSHOT_STALE_SECONDS, "error": report.get("error")},
    })
    checks.append({
        "name": "risk_status",
        "status": "pass" if (report.get("state") or {}).get("risk_status") == "ok" else "review",
        "evidence": {"risk_status": (report.get("state") or {}).get("risk_status"), "risk_count": (report.get("state") or {}).get("risk_count")},
    })
    checks.append({
        "name": "endpoint_current",
        "status": "block" if endpoint_gate == "block" else "pass" if endpoint_gate in ("pass", "review") else "review",
        "evidence": {"endpoint_gate": endpoint_gate, "summary": endpoint.get("summary")},
    })
    drift_blocking = any((item.get("proof_impact") or {}).get("should_invalidate_proof") for item in drift_source.get("findings", []))
    checks.append({
        "name": "drift_source",
        "status": "block" if drift_blocking or drift_source.get("status") == "block" else "pass",
        "evidence": {"status": drift_source.get("status"), "summary": drift_source.get("summary")},
    })
    checks.append({
        "name": "recovery_proof",
        "status": "pass" if proof_validation.get("status") == "valid" else "block" if proof_validation.get("status") == "invalidated" else "review",
        "evidence": {"proof_id": proof_validation.get("proof_id"), "status": proof_validation.get("status"), "invalid_reasons": proof_validation.get("invalid_reasons")},
    })
    checks.append({
        "name": "live_draft_same",
        "status": "pass" if (report.get("state") or {}).get("live_draft_same") else "warn",
        "evidence": {"live_draft_same": (report.get("state") or {}).get("live_draft_same")},
    })
    return checks


def fast_snapshot_decision(checks, report):
    statuses = [item.get("status") for item in checks]
    if "block" in statuses:
        status = "block"
    elif "review" in statuses:
        status = "review"
    elif "warn" in statuses:
        status = "warn"
    else:
        status = "ok"
    reason = next((f"{item['name']}={item['status']}" for item in checks if item.get("status") in ("block", "review", "warn")), "current app operation state is clear")
    return {
        "status": status,
        "reason": reason,
        "can_use_for_fast_read": status in ("ok", "warn", "review"),
        "can_skip_full_preflight": False,
        "preflight_required_for_writes": True,
        "next_best_action": ((report.get("decision") or {}).get("next_best_action")) if report else None,
    }


def fast_snapshot_next_steps(decision, checks, app_id):
    if decision.get("status") == "block":
        names = [item.get("name") for item in checks if item.get("status") == "block"]
        if "drift_source" in names:
            return [f"dify-brain drift-source {app_id}", f"dify-brain endpoint-map {app_id}"]
        if "recovery_proof" in names:
            return [f"dify-brain recovery-proof-validate {app_id}", f"dify-brain smoke-run {app_id} --case auto"]
        if "endpoint_current" in names:
            return [f"dify-brain endpoint-map {app_id}", f"dify-brain drift-source {app_id}"]
    if decision.get("status") == "review":
        return [f"dify-brain preflight publish_app --app {app_id} --mode cached"]
    return [f"dify-brain preflight publish_app --app {app_id} --mode cached before writes"]




def rollback_plan_payload(operation_or_artifact):
    if not operation_or_artifact:
        return {"generated_at": now(), "kind": "dify-rollback-plan", "error": "operation id or artifact path is required"}
    path = Path(operation_or_artifact).expanduser()
    artifact = read_json_file(path) if path.exists() else None
    lifecycle = None
    if not artifact:
        lifecycle = lifecycle_payload(operation_or_artifact)
        rollback_path = ((lifecycle.get("rollback_artifact") or {}).get("path")) or ((lifecycle.get("evidence") or {}).get("rollback_path"))
        if rollback_path:
            path = Path(rollback_path)
            artifact = read_json_file(path)
    if artifact:
        kind = artifact.get("kind")
        if kind == "dify-draft-rollback-artifact":
            return {
                "generated_at": now(),
                "kind": "dify-rollback-plan",
                "source": str(path),
                "grade": "A",
                "can_execute": True,
                "method": "restore workflow draft graph from rollback artifact",
                "required_current_state": {"draft_graph_hash": artifact.get("expected_current_graph_hash") or "ledger after_hash"},
                "commands": [f"dify-brain rollback-draft {path}"],
                "irreversible_side_effects": [],
                "artifact": {"operation_id": artifact.get("operation_id"), "candidate_id": artifact.get("candidate_id"), "target": artifact.get("target")},
            }
        if kind == "dify-publish-rollback-artifact":
            return {
                "generated_at": now(),
                "kind": "dify-rollback-plan",
                "source": str(path),
                "grade": "B",
                "can_execute": True,
                "method": "switch app.workflow_id back to previous live workflow; new workflow row remains",
                "required_current_state": {"app.workflow_id": artifact.get("new_workflow_id")},
                "commands": [f"dify-brain rollback-publish {path}"],
                "irreversible_side_effects": ["published workflow row and audit trail remain"],
                "artifact": {"operation_id": artifact.get("operation_id"), "app_id": artifact.get("app_id"), "previous_live_workflow_id": artifact.get("previous_live_workflow_id")},
            }
    contract = contract_payload(operation_contract_name(operation_or_artifact)).get("contract") or {}
    if contract:
        grade = contract.get("rollback")
        return {
            "generated_at": now(),
            "kind": "dify-rollback-plan",
            "operation": operation_or_artifact,
            "grade": grade,
            "can_execute": False,
            "method": "generic contract rollback only; concrete artifact required",
            "required_current_state": {},
            "commands": [],
            "irreversible_side_effects": contract.get("side_effects", []) if grade in ("C", "D") else [],
            "contract": contract,
        }
    return {"generated_at": now(), "kind": "dify-rollback-plan", "error": "rollback source not found", "source": operation_or_artifact, "lifecycle": lifecycle}


def control_plane_fields(operation_id, operation, target=None, policy=None, rollback_source=None, status=None, evidence=None):
    contract = (policy or {}).get("contract") or (contract_payload(operation_contract_name(operation)).get("contract") or {})
    lifecycle = lifecycle_payload(operation_id) if operation_id else None
    rollback_plan = rollback_plan_payload(rollback_source) if rollback_source else rollback_plan_payload(operation_contract_name(operation))
    return {
        "operation": operation,
        "target": target,
        "contract": contract,
        "policy_decision": policy,
        "preflight": (policy or {}).get("preflight"),
        "rollback_plan": rollback_plan,
        "lifecycle": {
            "operation_id": operation_id,
            "status": (lifecycle or {}).get("status"),
            "path": (lifecycle or {}).get("path"),
            "event_count": len((lifecycle or {}).get("events") or []),
        },
        "evidence": evidence or {},
        "status": status,
    }


def publish_sandbox_policy_override_allowed(policy):
    if DB_CONTAINER not in WRITE_CONTAINERS:
        return False
    blocking = [rule for rule in (policy.get("rules") or []) if rule.get("status") == "block"]
    allowed_blocking_rules = {"preflight", "publication_gate"}
    if any(rule.get("name") not in allowed_blocking_rules for rule in blocking):
        return False
    if not blocking:
        return True
    return True


def publish_app_controlled_payload(app, marked_name="", marked_comment="", allow_review=False, proof_file=None, proof_sandbox=False):
    operation_id = new_operation_id("publish_app")
    proof_artifact, proof_path = load_json_artifact(proof_file) if proof_file else (None, None)
    write_lifecycle_event(operation_id, "planned", {"operation": "publish_app", "target": {"app": app}, "evidence": {"proof": artifact_ref(proof_path, proof_artifact) if proof_path else None}})
    ctx = publish_context(app)
    if ctx.get("error"):
        write_lifecycle_event(operation_id, "failed", {"error": ctx.get("error"), "details": ctx})
        return {"generated_at": now(), "kind": "dify-publish-app-controlled", "operation_id": operation_id, "status": "failed", **ctx}
    app_obj = ctx.get("app") or {}
    draft = ctx.get("draft")
    live = ctx.get("live")
    if not draft:
        write_lifecycle_event(operation_id, "blocked", {"error": "draft workflow not found", "target": app_obj})
        return {"generated_at": now(), "kind": "dify-publish-app-controlled", "operation_id": operation_id, "status": "block", "error": "draft workflow not found", "target": app_obj}
    policy = policy_decision_payload("publish_app", app_obj.get("id"), None, "cached", proof_file=proof_file)
    write_lifecycle_event(operation_id, "preflighted", {"operation": "publish_app", "target": app_obj, "policy_decision": policy})
    sandbox_override = bool(proof_sandbox and allow_review and publish_sandbox_policy_override_allowed(policy))
    if (policy.get("status") == "block" and not sandbox_override) or (policy.get("status") != "allow" and not allow_review):
        error = "policy blocked publish; block decisions cannot be overridden" if policy.get("status") == "block" else "policy does not allow publish without explicit review override"
        write_lifecycle_event(operation_id, "blocked", {"policy_decision": policy, "allow_review": bool(allow_review)})
        payload = {
            "generated_at": now(),
            "kind": "dify-publish-app-controlled",
            "operation_id": operation_id,
            "status": "block" if policy.get("status") == "block" else "review",
            "error": error,
            "policy_decision": policy,
            "allow_review": bool(allow_review),
            "proof_sandbox": bool(proof_sandbox),
        }
        payload.update(control_plane_fields(
            operation_id,
            "publish_app",
            target=app_obj,
            policy=policy,
            rollback_source="publish_app",
            status=payload.get("status"),
            evidence={"allow_review": bool(allow_review), "blocked_by_policy": True},
        ))
        return payload
    draft_graph = parse_json_text(draft.get("graph"), {"nodes": [], "edges": []})
    draft_hash = stable_hash(normalize_workflow_graph(draft_graph))
    live_hash = stable_hash(normalize_workflow_graph(parse_json_text((live or {}).get("graph"), {"nodes": [], "edges": []}))) if live else None
    new_workflow_id = str(uuid.uuid4())
    version = dt.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")
    rollback_path = PUBLISH_ROLLBACK_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_obj.get("id") or "unknown") / f"{operation_id}.json"
    rollback_artifact = {
        "generated_at": now(),
        "kind": "dify-publish-rollback-artifact",
        "operation_id": operation_id,
        "app_id": app_obj.get("id"),
        "previous_live_workflow_id": (live or {}).get("id"),
        "previous_live_graph_hash": live_hash,
        "new_workflow_id": new_workflow_id,
        "draft_workflow_id": draft.get("id"),
        "draft_graph_hash": draft_hash,
        "allow_review": bool(allow_review),
        "proof_sandbox": bool(proof_sandbox),
        "policy_status": policy.get("status"),
        "proof": artifact_ref(proof_path, proof_artifact) if proof_path else None,
        "proof_id": (proof_artifact or {}).get("proof_id"),
        "publication_gate_status": next((
            (((rule.get("evidence") or {}).get("decision") or {}).get("status") or (rule.get("evidence") or {}).get("status"))
            for rule in policy.get("rules", [])
            if rule.get("name") == "publication_gate"
        ), None),
    }
    write_json_file(rollback_path, rollback_artifact)
    write_lifecycle_event(operation_id, "executing", {"rollback_artifact": {"path": str(rollback_path), "grade": "B"}, "policy_decision": policy})
    rows, out = psql_rows_stdin(f"""
        with new_workflow as (
            insert into workflows (
                id, tenant_id, app_id, type, version, graph, features, created_by, created_at,
                updated_by, updated_at, environment_variables, conversation_variables,
                marked_name, marked_comment, rag_pipeline_variables
            )
            select
                {sql_quote(new_workflow_id)}::uuid, tenant_id, app_id, type, {sql_quote(version)}, graph, features,
                {sql_quote(app_obj.get("actor_id"))}::uuid, now(), {sql_quote(app_obj.get("actor_id"))}::uuid, now(),
                environment_variables, conversation_variables, {sql_quote(marked_name or "")}, {sql_quote(marked_comment or "")},
                rag_pipeline_variables
            from workflows
            where id={sql_quote(draft.get("id"))} and app_id={sql_quote(app_obj.get("id"))} and version='draft'
            returning id, graph
        ),
        updated_app as (
            update apps
            set workflow_id=(select id from new_workflow), updated_by={sql_quote(app_obj.get("actor_id"))}::uuid, updated_at=now()
            where id={sql_quote(app_obj.get("id"))}
            returning workflow_id
        )
        select new_workflow.id::text, new_workflow.graph, updated_app.workflow_id::text
        from new_workflow, updated_app;
    """, timeout=60)
    if not out.get("ok") or not rows:
        write_lifecycle_event(operation_id, "failed", {"db_error": out.get("stderr"), "rollback_artifact": {"path": str(rollback_path)}})
        return {"generated_at": now(), "kind": "dify-publish-app-controlled", "operation_id": operation_id, "status": "failed", "error": "database publish transaction failed", "db_error": out.get("stderr"), "rollback": {"path": str(rollback_path)}}
    write_lifecycle_event(operation_id, "verifying", {"new_workflow_id": new_workflow_id})
    published_hash = stable_hash(normalize_workflow_graph(parse_json_text(rows[0][1], {"nodes": [], "edges": []})))
    app_points_to_new = rows[0][2] == new_workflow_id
    status = "published" if app_points_to_new and published_hash == draft_hash else "failed"
    payload = {
        "generated_at": now(),
        "kind": "dify-publish-app-controlled",
        "operation_id": operation_id,
        "status": status,
        "target": app_obj,
        "policy_decision": policy,
        "allow_review": bool(allow_review),
        "proof_sandbox": bool(proof_sandbox),
        "sandbox_override": sandbox_override,
        "draft": summarize_workflow_context(draft),
        "previous_live": summarize_workflow_context(live),
        "published": {"workflow_id": new_workflow_id, "version": version, "graph_hash": published_hash, "app_points_to_new": app_points_to_new},
        "rollback": {"path": str(rollback_path), "grade": "B"},
        "proof": artifact_ref(proof_path, proof_artifact) if proof_path else None,
    }
    write_lifecycle_event(operation_id, "completed" if status == "published" else "failed", {"operation": "publish_app", "target": app_obj, "rollback_artifact": {"path": str(rollback_path), "grade": "B"}, "evidence": payload})
    payload.update(control_plane_fields(
        operation_id,
        "publish_app",
        target=app_obj,
        policy=policy,
        rollback_source=str(rollback_path),
        status=status,
        evidence={
            "draft": payload.get("draft"),
            "previous_live": payload.get("previous_live"),
            "published": payload.get("published"),
            "allow_review": bool(allow_review),
            "proof_sandbox": bool(proof_sandbox),
            "sandbox_override": sandbox_override,
            "proof": payload.get("proof"),
        },
    ))
    ledger_append_payload("publish_app_controlled", app_obj.get("id"), f"controlled publish app {app_obj.get('name')}", {
        "operation_id": operation_id,
        "status": status,
        "new_workflow_id": new_workflow_id,
        "previous_live_workflow_id": (live or {}).get("id"),
        "draft_hash": draft_hash,
        "published_hash": published_hash,
        "rollback_path": str(rollback_path),
        "allow_review": bool(allow_review),
        "proof_sandbox": bool(proof_sandbox),
        "sandbox_override": sandbox_override,
        "policy_status": policy.get("status"),
        "proof_id": (proof_artifact or {}).get("proof_id"),
        "proof_path": str(proof_path) if proof_path else None,
    })
    return payload


def rollback_publish_payload(rollback_file, force=False):
    artifact_path = Path(rollback_file).expanduser() if rollback_file else None
    artifact = read_json_file(artifact_path) if artifact_path else None
    if not artifact:
        return {"generated_at": now(), "kind": "dify-rollback-publish", "error": "publish rollback artifact unreadable", "rollback_file": str(artifact_path) if artifact_path else None}
    operation_id = new_operation_id("rollback_publish")
    app_id = artifact.get("app_id")
    previous_live_id = artifact.get("previous_live_workflow_id")
    new_workflow_id = artifact.get("new_workflow_id")
    previous_hash = artifact.get("previous_live_graph_hash")
    write_lifecycle_event(operation_id, "planned", {"operation": "rollback_publish", "target": {"app_id": app_id}, "rollback_artifact": {"path": str(artifact_path), "grade": "B"}})
    if not app_id or not previous_live_id or not new_workflow_id:
        write_lifecycle_event(operation_id, "failed", {"error": "rollback artifact incomplete"})
        return {"generated_at": now(), "kind": "dify-rollback-publish", "operation_id": operation_id, "status": "failed", "error": "rollback artifact incomplete"}
    policy = policy_decision_payload("rollback_publish", app_id, None, "cached")
    write_lifecycle_event(operation_id, "preflighted", {"operation": "rollback_publish", "target": {"app_id": app_id}, "policy_decision": policy})
    if policy.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"policy_decision": policy})
        return {
            "generated_at": now(),
            "kind": "dify-rollback-publish",
            "operation_id": operation_id,
            "status": "block",
            "error": "policy blocked rollback_publish",
            "policy_decision": policy,
        }
    where_current = "" if force else f"and workflow_id={sql_quote(new_workflow_id)}::uuid"
    write_lifecycle_event(operation_id, "executing", {"rollback_artifact": {"path": str(artifact_path), "grade": "B"}, "policy_decision": policy})
    rows, out = psql_rows_stdin(f"""
        with updated_app as (
            update apps
            set workflow_id={sql_quote(previous_live_id)}::uuid, updated_at=now()
            where id={sql_quote(app_id)} {where_current}
            returning workflow_id
        )
        select updated_app.workflow_id::text, workflows.graph
        from updated_app
        join workflows on workflows.id=updated_app.workflow_id;
    """, timeout=60)
    if not out.get("ok"):
        write_lifecycle_event(operation_id, "failed", {"db_error": out.get("stderr")})
        return {"generated_at": now(), "kind": "dify-rollback-publish", "operation_id": operation_id, "status": "failed", "error": "database rollback transaction failed", "db_error": out.get("stderr")}
    if not rows:
        write_lifecycle_event(operation_id, "blocked", {"error": "current app workflow_id does not match rollback artifact", "force": bool(force)})
        return {
            "generated_at": now(),
            "kind": "dify-rollback-publish",
            "operation_id": operation_id,
            "status": "block",
            "error": "current app workflow_id does not match rollback artifact",
            "expected_current_workflow_id": new_workflow_id,
            "previous_live_workflow_id": previous_live_id,
            "force": bool(force),
        }
    write_lifecycle_event(operation_id, "verifying", {"workflow_id": rows[0][0]})
    restored_hash = stable_hash(normalize_workflow_graph(parse_json_text(rows[0][1], {"nodes": [], "edges": []})))
    status = "rolled_back" if rows[0][0] == previous_live_id and (not previous_hash or restored_hash == previous_hash) else "rolled_back_with_issues"
    payload = {
        "generated_at": now(),
        "kind": "dify-rollback-publish",
        "operation_id": operation_id,
        "status": status,
        "policy_decision": policy,
        "app_id": app_id,
        "force": bool(force),
        "hashes": {"expected_previous_live": previous_hash, "restored": restored_hash},
        "workflow_id": rows[0][0],
        "rollback_file": str(artifact_path),
    }
    write_lifecycle_event(operation_id, "rolled_back" if status == "rolled_back" else "failed", {"operation": "rollback_publish", "target": {"app_id": app_id}, "evidence": payload})
    payload.update(control_plane_fields(
        operation_id,
        "rollback_publish",
        target={"app_id": app_id},
        policy=policy,
        rollback_source=str(artifact_path),
        status=status,
        evidence={
            "hashes": payload.get("hashes"),
            "workflow_id": payload.get("workflow_id"),
            "force": bool(force),
        },
    ))
    ledger_append_payload("rollback_publish", app_id, f"rollback publish from {artifact_path.name}", {
        "operation_id": operation_id,
        "status": status,
        "previous_live_workflow_id": previous_live_id,
        "new_workflow_id": new_workflow_id,
        "restored_hash": restored_hash,
        "rollback_path": str(artifact_path),
        "force": bool(force),
    })
    return payload




def envb_import_workflow_payload(app=None, workflow_file=None, execute_env_b=False):
    started = time.time()
    operation_id = new_operation_id("envb_import_workflow")
    write_lifecycle_event(operation_id, "planned", {"operation": "envb_import_workflow", "target": {"app": app}})
    guard = envb_mutation_guard("envb_import_workflow", execute_env_b)
    if guard.get("status") == "block":
        write_lifecycle_event(operation_id, "blocked", {"operation": "envb_import_workflow", "target": {"app": app}, "evidence": {"guard": guard}})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": {"app": app}, "status": "block", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    if not app or not workflow_file:
        write_lifecycle_event(operation_id, "blocked", {"error": "app and workflow_file are required"})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": {"app": app}, "status": "block", "error": "app and workflow_file are required", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    wf_path = Path(workflow_file).expanduser()
    wf_payload = read_json_file(wf_path)
    if not wf_payload:
        write_lifecycle_event(operation_id, "blocked", {"error": "workflow_file unreadable", "workflow_file": str(wf_path)})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": {"app": app}, "status": "block", "error": "workflow_file unreadable", "workflow_file": str(wf_path), "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    incoming_graph = wf_payload.get("graph") or wf_payload
    if not isinstance(incoming_graph, dict) or not incoming_graph.get("nodes"):
        write_lifecycle_event(operation_id, "blocked", {"error": "workflow_file has no valid graph"})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": {"app": app}, "status": "block", "error": "workflow_file has no valid graph", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    app_obj, out = fetch_app(app)
    if not app_obj:
        write_lifecycle_event(operation_id, "blocked", {"error": "app not found", "query": app})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": {"app": app}, "status": "block", "error": "app not found", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    app_id = app_obj.get("id")
    workflows = fetch_workflows(app_id)
    draft = next((wf for wf in workflows if wf.get("version") == "draft"), None)
    if not draft:
        write_lifecycle_event(operation_id, "blocked", {"error": "no draft workflow found", "app_id": app_id})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": {"app": app, "app_id": app_id}, "status": "block", "error": "no draft workflow found", "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    workflow_id = draft.get("id")
    target = {"app_id": app_id, "workflow_draft_id": workflow_id, "app_name": app_obj.get("name")}
    current = current_draft_graph(workflow_id, app_id)
    if current.get("error"):
        write_lifecycle_event(operation_id, "blocked", {"error": current.get("error"), "target": target})
        return store_resource_execution({"generated_at": now(), "kind": "dify-envb-import-workflow", "operation_id": operation_id, "resource_type": "workflow", "target": target, "status": "block", "error": current.get("error"), "guard": guard, "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)}})
    current_graph = current.get("graph")
    current_hash = current.get("graph_hash")
    # Use the PostgreSQL-native md5(graph) value so the conditional UPDATE's
    # md5(graph)=? check uses the exact same checksum PostgreSQL will compute.
    pre_graph_text_md5 = current.get("db_md5")
    after_hash = stable_hash(normalize_workflow_graph(incoming_graph))
    rollback_graph_ref = write_graph_blob(current_graph, current_hash) if current_graph else None
    rollback_path = APPLY_ROLLBACK_DIR / re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id) / f"{operation_id}.json"
    rollback_artifact = {
        "generated_at": now(),
        "kind": "dify-draft-rollback-artifact",
        "schema_version": 2,
        "operation_id": operation_id,
        "target": target,
        "before_graph_hash": current_hash,
        "graph_ref": rollback_graph_ref,
        "expected_current_graph_hash": after_hash,
        "expected_current_graph_text_md5": text_md5(graph_json_text(incoming_graph)),
    }
    write_json_file(rollback_path, rollback_artifact)
    write_lifecycle_event(operation_id, "executing", {"operation": "envb_import_workflow", "target": target, "rollback_artifact": {"path": str(rollback_path), "grade": "A"}})
    if pre_graph_text_md5:
        verify = update_workflow_graph_if_current_hash_returning_known_hash(workflow_id, app_id, incoming_graph, after_hash, pre_graph_text_md5, current_hash)
    else:
        verify = update_workflow_graph_returning_known_hash(workflow_id, app_id, incoming_graph, after_hash)
    if not verify.get("ok"):
        write_lifecycle_event(operation_id, "failed", {"error": verify.get("error"), "target": target})
        return store_resource_execution({
            "generated_at": now(),
            "kind": "dify-envb-import-workflow",
            "operation_id": operation_id,
            "resource_type": "workflow",
            "target": target,
            "status": "failed",
            "error": verify.get("error"),
            "rollback_path": str(rollback_path),
            "guard": guard,
            "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000)},
        })
    ledger_append_payload("envb_import_workflow", app_id, f"env-b import workflow into {app_obj.get('name')}", {"operation_id": operation_id, "workflow_file": str(wf_path), "before_hash": current_hash, "after_hash": after_hash})
    write_lifecycle_event(operation_id, "completed", {"operation": "envb_import_workflow", "target": target, "evidence": {"before_hash": current_hash, "after_hash": after_hash}})
    return assert_write_verified(store_resource_execution({
        "generated_at": now(),
        "kind": "dify-envb-import-workflow",
        "operation_id": operation_id,
        "resource_type": "workflow",
        "target": target,
        "status": "completed",
        "guard": guard,
        "pre_state": {"graph_hash": current_hash, "db_md5": pre_graph_text_md5},
        "execution": {"workflow_file": str(wf_path), "mode": "conditional_md5_update", "mutates_draft_graph": True},
        "post_state": {"verify": verify},
        "verification": {"before_hash": current_hash, "after_hash": after_hash, "verified": verify.get("ok")},
        "rollback_or_compensation": {"grade": "A", "method": "rollback_draft with artifact", "artifact_path": str(rollback_path)},
        "performance_trace": {"elapsed_ms": int((time.time() - started) * 1000), "cold_or_warm": "warm", "cache_hit": False},
    }), context="envb_import_workflow")


def verify_publish_payload(app=None, expected_workflow_id=None, expected_hash=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-verify-publish", "error": "app is required"}
    ctx = publish_context(app)
    if ctx.get("error"):
        return {"generated_at": now(), "kind": "dify-verify-publish", "error": ctx.get("error"), "query": app}
    live = ctx.get("live")
    app_obj = ctx.get("app") or {}
    if not live:
        return {
            "generated_at": now(),
            "kind": "dify-verify-publish",
            "status": "block",
            "app_id": app_obj.get("id"),
            "app_name": app_obj.get("name"),
            "error": "app has no live published workflow",
        }
    live_graph = live.get("graph") or {}
    if isinstance(live_graph, str):
        live_graph = parse_json_text(live_graph, {})
    live_hash = stable_hash(normalize_workflow_graph(live_graph)) if live_graph else None
    workflow_id_ok = True if not expected_workflow_id else live.get("id") == expected_workflow_id
    hash_ok = True if not expected_hash else live_hash == expected_hash
    status = "pass" if workflow_id_ok and hash_ok else "block"
    return {
        "generated_at": now(),
        "kind": "dify-verify-publish",
        "status": status,
        "app_id": app_obj.get("id"),
        "app_name": app_obj.get("name"),
        "live": {
            "workflow_id": live.get("id"),
            "graph_hash": live_hash,
            "created_at": live.get("created_at"),
        },
        "checks": {
            "workflow_id_match": {"ok": workflow_id_ok, "expected": expected_workflow_id, "actual": live.get("id")} if expected_workflow_id else {"ok": True, "note": "not checked"},
            "hash_match": {"ok": hash_ok, "expected": expected_hash, "actual": live_hash} if expected_hash else {"ok": True, "note": "not checked"},
        },
    }


def verify_plugin_ready_payload(plugin=None, tenant_id=None):
    if not plugin:
        return {"generated_at": now(), "kind": "dify-verify-plugin-ready", "error": "plugin is required"}
    resolved_tenant_id = tenant_id or default_tenant_id()
    inventory = plugin_daemon_runtime_inventory(resolved_tenant_id)
    installed = inventory.get("installed_plugins") or []
    plugin_lower = (plugin or "").lower()
    matched = [
        p for p in installed
        if plugin_lower in (p.get("plugin_id") or "").lower()
        or plugin_lower in (p.get("plugin_unique_identifier") or "").lower()
        or plugin_lower in (p.get("name") or "").lower()
    ]
    providers = inventory.get("model_providers") or []
    provider_matched = [p for p in providers if plugin_lower in p.lower()]
    installed_ok = bool(matched)
    status = "pass" if installed_ok else "block"
    return {
        "generated_at": now(),
        "kind": "dify-verify-plugin-ready",
        "status": status,
        "plugin": plugin,
        "tenant_id": resolved_tenant_id,
        "checks": {
            "installed": {"ok": installed_ok, "matched": matched},
            "runtime_provider": {"ok": bool(provider_matched), "matched": provider_matched},
        },
        "inventory_summary": {
            "installed_count": len(installed),
            "provider_count": len(providers),
        },
    }


def ledger_inspect_payload(operation_id=None):
    if not operation_id:
        return {"generated_at": now(), "kind": "dify-ledger-inspect", "error": "operation_id is required"}
    lifecycle = lifecycle_payload(operation_id)
    all_events = ledger_events_all()
    events = [
        e for e in all_events
        if e.get("operation_id") == operation_id
        or (e.get("details") or {}).get("operation_id") == operation_id
    ]
    exec_path = resource_execution_path_for(operation_id)
    execution = read_json_file(exec_path) if exec_path.exists() else None
    return {
        "generated_at": now(),
        "kind": "dify-ledger-inspect",
        "operation_id": operation_id,
        "lifecycle": lifecycle,
        "ledger_events": events,
        "resource_execution": execution,
        "paths": {
            "lifecycle": lifecycle.get("path"),
            "execution": str(exec_path),
        },
    }


# ── situational awareness ─────────────────────────────────────────────────────

def _serve_port_live(port=10086):
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except Exception:
        return False


def _dag_violation_count():
    check_script = ROOT / "scripts" / "check_dag.py"
    if not check_script.exists():
        return None
    r = subprocess.run(["python3", str(check_script)], capture_output=True, text=True, timeout=10)
    if r.returncode == 0:
        return 0
    for line in r.stdout.splitlines():
        import re as _re
        m = _re.search(r"(\d+) DAG boundary violation", line)
        if m:
            return int(m.group(1))
    return None


def status_payload(window=10, max_apps=5):
    """Compact situational awareness: where am I, what happened, what's next.

    Reads ledger + cached snapshots only — no policy/preflight calls.
    Target latency: <300ms.
    """
    started = time.time()

    # ── recent operations from ledger ─────────────────────────────────────────
    ledger = ledger_tail_payload(limit=window)
    events = ledger.get("events", [])
    recent_ops = []
    app_ids_seen = []
    for ev in events:
        tgt = str(ev.get("target", ""))
        ts = ev.get("generated_at", "")[:19]
        op = ev.get("event_type", "?")
        details = ev.get("details", {}) if isinstance(ev.get("details"), dict) else {}
        # ledger details vary by event type; prefer explicit status, fall back to intent
        ev_status = details.get("status") or ("ok" if details else "—")
        recent_ops.append({"ts": ts, "op": op, "target": tgt[:20], "result": ev_status})
        if UUID_RE.match(tgt) and tgt not in app_ids_seen:
            app_ids_seen.append(tgt)

    # ── per-app state (cached snapshot, no writes, no policy calls) ───────────
    # Always show top max_apps from DB (most recently updated), not just ledger-active ones.
    # Ledger-only approach silently drops apps that haven't had recent activity.
    from .observe import apps_list_payload as _apps_list
    all_apps = _apps_list(limit=max_apps)
    db_app_ids = [a["id"] for a in all_apps.get("apps", [])]
    # Merge: ledger-active first (preserves recency ordering), then fill from DB
    merged_ids = list(dict.fromkeys(app_ids_seen + db_app_ids))[:max_apps]

    app_summaries = []
    for app_id in merged_ids:
        snap = fast_snapshot_payload(app=app_id, mode="cached", update_state=False)
        app_obj = snap.get("app") or {}
        if not app_obj.get("name"):
            continue  # skip non-app UUIDs (datasets, providers, etc.)
        state = snap.get("state") or {}
        checks = {c["name"]: c["status"] for c in snap.get("checks", [])}

        blocking = [k for k, v in checks.items() if v == "block"]
        reviewing = [k for k, v in checks.items() if v == "review"]
        snap_decision = (snap.get("decision") or {}).get("status", "?")

        # Infer update_workflow permission from snapshot without calling policy:
        # Hard blockers for update: envb_mutation_guard or critical container_health
        update_ok = "block" not in [checks.get("container_health")]
        # Infer publish readiness from hard blocking checks
        publish_ok = not any(c in blocking for c in (
            "recovery_proof_valid", "recovery_proof", "retrieval_dependencies",
            "risk_scan", "endpoint_current",
        ))

        app_summaries.append({
            "id": app_id,
            "name": app_obj.get("name", "?"),
            "snapshot": snap_decision,
            "update_workflow": "allow" if update_ok else "block",
            "publish_app": "allow" if publish_ok else "block",
            "live_draft_same": state.get("live_draft_same"),
            "blocking": blocking,
            "reviewing": reviewing,
        })

    # ── system layer (DAG scan is fast AST-only, ~750ms) ─────────────────────
    dag_violations = _dag_violation_count()
    serve_live = _serve_port_live()

    # ── suggested next actions ────────────────────────────────────────────────
    suggested = []
    for a in app_summaries:
        if a["publish_app"] == "block":
            if "recovery_proof_valid" in a["blocking"] or "recovery_proof" in a["blocking"]:
                suggested.append(f"proof_run_candidate for {a['name']}")
            if "risk_scan" in a["blocking"]:
                suggested.append(f"resource_repair_run for {a['name']}")
        if a.get("live_draft_same") is False:
            suggested.append(f"draft ≠ live for {a['name']} — review semantic_diff before publish")
    if dag_violations:
        suggested.append(f"{dag_violations} DAG violation(s) in proof.py — see scripts/check_dag.py")
    if not serve_live:
        suggested.append("serve not running at :10086 — sidecar mode unavailable")
    if not suggested:
        suggested.append("no outstanding blockers")

    return {
        "generated_at": now(),
        "kind": "dify-status",
        "elapsed_ms": int((time.time() - started) * 1000),
        "recent_ops": recent_ops,
        "apps": app_summaries,
        "system": {
            "db_container": DB_CONTAINER,
            "serve_live": serve_live,
            "dag_violations": dag_violations,
        },
        "suggested_next": suggested,
    }


# ── task layer ────────────────────────────────────────────────────────────────

# blocker → {human-readable fix, callable string, estimated time}
_BLOCKER_FIX = {
    "recovery_proof_valid": {
        "fix": "Run proof_run_candidate_payload(app) to generate a new recovery proof with replay validation.",
        "call": "proof_run_candidate_payload(app=APP)",
        "time": "2-5 min (requires live Dify API at :80)",
    },
    "recovery_proof": {
        "fix": "Run proof_run_candidate_payload(app) — recovery proof missing or invalidated.",
        "call": "proof_run_candidate_payload(app=APP)",
        "time": "2-5 min",
    },
    "retrieval_dependencies": {
        "fix": "Run envb_dataset_index_check_payload for each dataset referenced by the workflow.",
        "call": "envb_dataset_index_check_payload(dataset=DATASET_ID, execute_env_b=True)",
        "time": "seconds",
    },
    "risk_scan": {
        "fix": "Run resource_repair_run_payload to address critical resource risks.",
        "call": "resource_repair_run_payload(app=APP, execute_env_b=True)",
        "time": "10-30 sec",
    },
    "replay_gate": {
        "fix": "Accumulate replay cases then re-run proof. No live replay data exists yet.",
        "call": "replay_cases_payload(app=APP, save=True)",
        "time": "depends on workflow run history",
    },
    "replay_case_set": {
        "fix": "Run replay_cases_payload to select regression test cases from run history.",
        "call": "replay_cases_payload(app=APP, save=True)",
        "time": "seconds",
    },
    "endpoint_current": {
        "fix": "Check endpoint availability; drift source block usually means no registered endpoints.",
        "call": "safe_bridge_check_payload(app=APP)",
        "time": "seconds",
    },
    "endpoint_dependencies": {
        "fix": "Check API endpoint health for this app.",
        "call": "safe_bridge_check_payload(app=APP)",
        "time": "seconds",
    },
    "io_contract": {
        "fix": "Workflow I/O contract violation — review input/output node structure before importing.",
        "call": None,
        "time": "manual review",
    },
    "drift_source": {
        "fix": "No drift source (API endpoint) registered — normal for env-b sandbox.",
        "call": None,
        "time": "n/a",
    },
    "post_fix_recovery": {
        "fix": "Re-run resource_repair_run after fixing the blocking items above.",
        "call": "resource_repair_run_payload(app=APP, execute_env_b=True)",
        "time": "10-30 sec",
    },
    "rollback_class": {
        "fix": "Rollback class B/C requires manual review approval before proceeding.",
        "call": None,
        "time": "manual",
    },
    "tool_capabilities": {
        "fix": "Tool capability restriction — generic tool mutation is not auto-fixable. Review blocked tools manually.",
        "call": None,
        "time": "manual review",
    },
}

# canonical step order per goal
_PLAN_ORDER = {
    "publish_app": [
        "risk_scan", "retrieval_dependencies", "endpoint_current",
        "recovery_proof_valid", "recovery_proof",
        "replay_case_set", "replay_gate",
        "post_fix_recovery", "rollback_class",
    ],
    "update_workflow": [
        "risk_scan", "retrieval_dependencies", "io_contract", "rollback_class",
    ],
    "refresh_proof": [
        "risk_scan", "retrieval_dependencies", "post_fix_recovery",
    ],
    "repair_resources": [
        "risk_scan", "retrieval_dependencies", "endpoint_dependencies", "post_fix_recovery",
    ],
}

# preflight operation to use per goal (refresh_proof/repair_resources reuse publish_app checks)
_GOAL_PREFLIGHT_OP = {
    "publish_app":      "publish_app",
    "update_workflow":  "update_workflow",
    "refresh_proof":    "publish_app",
    "repair_resources": "publish_app",
}

# checks to exclude from gap for goals that reuse publish_app preflight
_GOAL_EXCLUDE_CHECKS = {
    "refresh_proof":    {"recovery_proof_valid", "recovery_proof", "replay_case_set",
                         "replay_gate", "rollback_class", "live_draft_same",
                         "recent_failure_gate", "semantic_diff"},
    "repair_resources": {"recovery_proof_valid", "recovery_proof", "replay_case_set",
                         "replay_gate", "rollback_class", "live_draft_same",
                         "recent_failure_gate", "semantic_diff"},
    "update_workflow":  {"recovery_proof_valid", "replay_gate", "live_draft_same",
                         "recent_failure_gate"},
}

# terminal action emitted when goal can proceed
_GOAL_TERMINAL_CALL = {
    "publish_app":      "publish_app_controlled_payload(app=APP)",
    "update_workflow":  "envb_import_workflow_payload(app=APP, json_path=<workflow.json>)",
    "refresh_proof":    "proof_run_candidate_payload(app=APP)",
    "repair_resources": "resource_repair_run_payload(app=APP, execute_env_b=True)",
}

# terminal action is unconditional for these goals (it IS the goal, not a reward)
_GOAL_TERMINAL_UNCONDITIONAL = {"update_workflow", "refresh_proof", "repair_resources"}

_GOAL_RELEVANT_OPS = {
    "publish_app":     {"envb_import_workflow", "proof_run_candidate", "resource_proof_created",
                        "resource_repair_run", "publish_app", "replay_run", "replay_case_set_created"},
    "update_workflow": {"envb_import_workflow", "rollback_draft"},
    "refresh_proof":   {"proof_run_candidate", "resource_proof_created", "replay_run"},
    "repair_resources":{"resource_repair_run", "envb_dataset_index_check",
                        "envb_plugin_repair", "envb_provider_runtime_repair"},
}


def _check_evidence_summary(evidence):
    if not isinstance(evidence, dict):
        return str(evidence)[:80]
    for key in ("reason", "status", "summary", "error"):
        if evidence.get(key):
            v = evidence[key]
            return str(v)[:80] if not isinstance(v, dict) else str(list(v.items())[:2])[:80]
    return str(list(evidence.items())[:2])[:80]


def _expand_calls(check_name, evidence, app_id):
    """Return concrete callable strings for a check, substituting real IDs from evidence."""
    if check_name == "retrieval_dependencies":
        nodes = (evidence or {}).get("nodes", [])
        calls = []
        seen_ds = set()
        for node in nodes:
            if node.get("gate") in ("block", "review"):
                for ds_id in node.get("dataset_refs", []):
                    if ds_id not in seen_ds:
                        calls.append(
                            f"envb_dataset_index_check_payload("
                            f"dataset={repr(ds_id)}, execute_env_b=True)"
                            f"  # {node.get('title','')}"
                        )
                        seen_ds.add(ds_id)
        return calls or [_BLOCKER_FIX[check_name]["call"].replace("APP", repr(app_id))]
    fix = _BLOCKER_FIX.get(check_name, {})
    raw = fix.get("call")
    if raw:
        return [raw.replace("APP", repr(app_id))]
    return []


def _ledger_op_result(ev):
    """Best-effort result from a ledger event."""
    details = ev.get("details") or {}
    if not isinstance(details, dict):
        return "—"
    st = details.get("status")
    if st:
        return st
    # import events: if before_hash != after_hash, the write happened
    if ev.get("event_type") == "envb_import_workflow":
        if details.get("before_hash") and details.get("after_hash"):
            return "written" if details["before_hash"] != details["after_hash"] else "no-op"
    return "—"


def _last_repair_run_for(app_id):
    """Return the execution dict from the most recent repair run for this app, or {}."""
    try:
        exec_dir = RESOURCE_EXECUTION_DIR
        candidates = sorted(exec_dir.glob("*.json"), reverse=True)
        for path in candidates[:30]:
            try:
                data = json.loads(path.read_text())
            except Exception:
                continue
            if data.get("kind") != "dify-resource-repair-run":
                continue
            tgt = (data.get("target") or {}).get("app", "")
            if app_id in tgt or app_id[:8] in tgt:
                return data.get("execution") or {}
    except Exception:
        pass
    return {}


def task_payload(goal, app=None):
    """Intent-aware task view: given a goal, return current state, gap, plan, and history.

    goal: "publish_app" | "update_workflow" | "refresh_proof" | "repair_resources"
    """
    started = time.time()
    if not app:
        return {"kind": "dify-task", "error": "app is required"}

    # ── resolve app ───────────────────────────────────────────────────────────
    app_obj, _ = fetch_app(app)
    if not app_obj:
        return {"kind": "dify-task", "error": f"app not found: {app}"}
    app_id = app_obj["id"]

    # ── current state (cached) ────────────────────────────────────────────────
    snap = fast_snapshot_payload(app=app_id, mode="cached", update_state=False)
    state = snap.get("state") or {}

    # preflight: refresh_proof/repair_resources reuse publish_app checks
    pf_op = _GOAL_PREFLIGHT_OP.get(goal, goal)
    pf = preflight_payload(pf_op, app_id, mode="cached")
    pf_decision = pf.get("decision") or {}
    pf_checks   = pf.get("checks", [])

    policy_status    = pf_decision.get("status", "?")
    can_auto_execute = pf_decision.get("can_auto_execute", False)

    # ── gap: blockers, filtered to checks relevant for this goal ─────────────
    exclude = _GOAL_EXCLUDE_CHECKS.get(goal, set())
    gap = []
    for chk in pf_checks:
        if chk["status"] not in ("block", "review"):
            continue
        if chk["name"] in exclude:
            continue
        name  = chk["name"]
        fix   = _BLOCKER_FIX.get(name, {})
        calls = _expand_calls(name, chk.get("evidence"), app_id)
        gap.append({
            "check":  name,
            "status": chk["status"],
            "detail": _check_evidence_summary(chk.get("evidence")),
            "fix":    fix.get("fix", "Investigate manually."),
            "calls":  calls,
            "time":   fix.get("time", "unknown"),
        })

    # ── plan: ordered, deduplicated executable steps ──────────────────────────
    ordered_names = _PLAN_ORDER.get(goal, [g["check"] for g in gap])

    plan       = []
    seen_calls = set()
    step       = 1

    def _add_calls(calls, status, reason):
        nonlocal step
        for call in calls:
            sig = call.split("(")[0]           # deduplicate by function name
            if sig not in seen_calls:
                plan.append({"step": step, "action": call,
                              "status": status, "reason": reason})
                seen_calls.add(sig)
                step += 1

    check_map = {g["check"]: g for g in gap}
    for name in ordered_names:
        if name in check_map:
            g = check_map[name]
            _add_calls(g["calls"], g["status"], g["fix"])
    for g in gap:                              # catch any not in canonical order
        if g["check"] not in set(ordered_names):
            _add_calls(g["calls"], g["status"], g["fix"])

    # surface manual-only items from the most recent repair run
    if goal in ("repair_resources", "publish_app", "refresh_proof"):
        last_repair = _last_repair_run_for(app_id)
        for item in (last_repair.get("skipped_manual") or []):
            fix = _BLOCKER_FIX.get(item.get("check"), {})
            label = f"# manual: {item.get('check')} — {item.get('why_skipped','no executor')}"
            if label not in seen_calls:
                plan.append({"step": step, "action": label,
                             "status": "manual", "reason": fix.get("fix", item.get("reason", ""))})
                seen_calls.add(label)
                step += 1

    raw_terminal = _GOAL_TERMINAL_CALL.get(goal)
    if raw_terminal:
        terminal = raw_terminal.replace("APP", repr(app_id))
        terminal_sig = terminal.split("(")[0]
        if goal in _GOAL_TERMINAL_UNCONDITIONAL:
            # refresh_proof / repair_resources: always emit the goal action
            if terminal_sig not in seen_calls:
                plan.append({"step": step, "action": terminal,
                             "status": "ready" if not gap else "pending",
                             "reason": f"Execute {goal} — resolve blockers above first."
                                       if gap else f"Execute {goal}."})
        elif policy_status == "allow":
            plan.append({"step": step, "action": terminal,
                         "status": "ready", "reason": "All checks pass — ready to execute."})

    # ── history: relevant ops for this goal, with accurate result ────────────
    relevant_ops = _GOAL_RELEVANT_OPS.get(goal, set())
    ledger       = ledger_tail_payload(limit=100)
    history      = []
    for ev in ledger.get("events", []):
        tgt = str(ev.get("target", ""))
        if app_id not in tgt and app_id[:8] not in tgt:
            continue
        op = ev.get("event_type", "")
        if op not in relevant_ops:
            continue
        history.append({
            "ts":     ev.get("generated_at", "")[:19],
            "op":     op,
            "result": _ledger_op_result(ev),
        })

    # ── last meaningful progress ───────────────────────────────────────────────
    done_ops    = [h for h in history if h["result"] in ("completed", "pass", "valid", "rolled_back")]
    last_progress = done_ops[-1]["ts"] if done_ops else None

    return {
        "generated_at":   now(),
        "kind":           "dify-task",
        "elapsed_ms":     int((time.time() - started) * 1000),
        "goal":           goal,
        "app":            {"id": app_id, "name": app_obj.get("name")},
        "current": {
            "policy":          policy_status,
            "can_auto_execute": can_auto_execute,
            "live_draft_same": state.get("live_draft_same"),
            "risk_status":     state.get("risk_status"),
            "proof_status":    state.get("proof_validation_status"),
        },
        "gap":            gap,
        "plan":           plan,
        "history":        history[-8:],
        "progress": {
            "gap_items":       len(gap),
            "plan_steps":      len(plan),
            "ops_with_evidence": len(done_ops),
            "last_progress":   last_progress,
        },
        "data_freshness": {
            "preflight_mode":   pf.get("mode", "?"),
            "preflight_cached_at": (pf.get("cache") or {}).get("cached_at", pf.get("generated_at", ""))[:19],
            "note": "call task_payload again after running plan steps — plan reflects cached preflight state",
        },
    }
