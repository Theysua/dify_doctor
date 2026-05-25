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


def active_port_guard_files():
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(ROOT)
        except ValueError:
            continue
        if any(part in ACTIVE_PORT_GUARD_EXCLUDE_DIRS for part in rel.parts):
            continue
        if path.suffix.lower() in ACTIVE_PORT_GUARD_EXTENSIONS or path.name in ACTIVE_PORT_GUARD_NAMES:
            files.append(path)
    return sorted(files)


def legacy_port_findings_in_text(text, source, limit=20):
    findings = []
    patterns = [LEGACY_CONTEXT_HOST, f":{LEGACY_CONTEXT_PORT}"]
    for lineno, line in enumerate(str(text or "").splitlines(), start=1):
        matched = next((pattern for pattern in patterns if pattern in line), None)
        if not matched:
            continue
        findings.append({
            "source": source,
            "line": lineno,
            "matched": matched,
            "snippet": line.strip()[:240],
        })
        if len(findings) >= limit:
            break
    return findings


def active_port_guard_scan(limit=50):
    findings = []
    scanned = 0
    unreadable = []
    for path in active_port_guard_files():
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            unreadable.append({"path": str(path), "error": str(exc)[:200]})
            continue
        findings.extend(legacy_port_findings_in_text(text, str(path.relative_to(ROOT)), max(1, limit - len(findings))))
        if len(findings) >= limit:
            break
    return {
        "scanned_files": scanned,
        "findings": findings,
        "unreadable": unreadable[:10],
        "excluded_dirs": sorted(ACTIVE_PORT_GUARD_EXCLUDE_DIRS),
    }


def status_payload():
    containers, ps_cmd = docker_ps()
    dify = [c for c in containers if c.get("Names", "").startswith("docker-") or c.get("Names") == "gtm_rag_kb"]
    env = read_env()
    named = []
    for item in sorted(dify, key=lambda c: c.get("Names", "")):
        name = item.get("Names", "")
        named.append({
            "name": name,
            "image": item.get("Image"),
            "ports": item.get("Ports"),
            "state": item.get("State"),
            "status_text": item.get("Status"),
            **container_health(name),
        })

    probes = [
        *(
            [curl_probe("nginx host route", ["curl", "-sS", "-I", "--max-time", "8", "-H", f"Host: {DIFY_API_HOST}", "http://127.0.0.1/"]),
             curl_probe("console api health-ish", ["curl", "-sS", "-I", "--max-time", "8", "-H", f"Host: {DIFY_API_HOST}", "http://127.0.0.1/console/api/version"])]
            if DIFY_API_HOST else []
        ),
        curl_probe("plugin daemon from api container", [
            "sudo", "docker", "exec", LOG_SERVICES["api"], "sh", "-lc",
            "curl -sS --max-time 8 http://plugin_daemon:5002/ || true",
        ]),
        curl_probe("postgres version", [
            "sudo", "docker", "exec", DB_CONTAINER, "sh", "-lc",
            "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -Atc 'select version();'",
        ]),
    ]

    score = "ok"
    one_shot = {"docker-init_permissions-1"}
    if not ps_cmd["ok"] or any(c["status"] != "running" for c in named if c["name"] not in one_shot and c["name"] != "gtm_rag_kb"):
        score = "attention"
    return {
        "generated_at": now(),
        "kind": "dify-status",
        "score": score,
        "compose": {
            "env_path": str(DEFAULT_ENV),
            "compose_path": str(DEFAULT_COMPOSE),
            "server_name": env.get("NGINX_SERVER_NAME") or env.get("CONSOLE_WEB_URL") or DIFY_API_HOST or "",
            "app_web_url": env.get("APP_WEB_URL"),
            "plugin_daemon_url": env.get("PLUGIN_DAEMON_URL"),
        },
        "containers": named,
        "probes": probes,
    }


def snapshot_payload():
    env = read_env()
    selected_prefixes = (
        "APP_", "CONSOLE_", "SERVICE_", "PLUGIN_", "DB_", "POSTGRES_",
        "REDIS_", "CELERY_", "STORAGE_", "VECTOR_", "WEAVIATE_", "NGINX_",
    )
    selected_env = {
        key: redact_key_value(key, value)
        for key, value in sorted(env.items())
        if key.startswith(selected_prefixes)
    }
    container_envs = {}
    for name in (LOG_SERVICES["api"], LOG_SERVICES["worker"], LOG_SERVICES["plugin"], LOG_SERVICES["web"]):
        env_map, out = container_env(name)
        container_envs[name] = {
            "available": out["ok"],
            "env": {
                key: redact_key_value(key, value)
                for key, value in sorted(env_map.items())
                if key.startswith(selected_prefixes) or key in ("DEPLOY_ENV", "MIGRATION_ENABLED", "LOG_LEVEL")
            },
        }
    compose_head = ""
    if DEFAULT_COMPOSE.exists():
        compose_head = "\n".join(DEFAULT_COMPOSE.read_text(errors="replace").splitlines()[:80])
    return {
        "generated_at": now(),
        "kind": "dify-config-snapshot",
        "redaction": "keys matching SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL|PRIVATE|ACCESS are redacted",
        "files": {
            "env_path": str(DEFAULT_ENV),
            "compose_path": str(DEFAULT_COMPOSE),
            "compose_head": compose_head,
        },
        "env": selected_env,
        "container_env": container_envs,
    }


def schema_payload():
    like = " OR ".join([f"table_name ILIKE '%{x}%'" for x in INTERESTING_TABLES])
    sql = textwrap.dedent(f"""
        SELECT table_name, column_name, data_type, is_nullable
        FROM information_schema.columns
        WHERE table_schema='public' AND ({like})
        ORDER BY table_name, ordinal_position;
    """).strip()
    out = run([
        "sudo", "docker", "exec", DB_CONTAINER, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -At -F $'\\t' -c " + shlex.quote(sql),
    ], timeout=30)
    tables = {}
    for line in out["stdout"].splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        table, column, dtype, nullable = parts
        tables.setdefault(table, []).append({
            "column": column,
            "type": dtype,
            "nullable": nullable == "YES",
        })
    count_sql = "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';"
    count = run([
        "sudo", "docker", "exec", DB_CONTAINER, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -Atc " + shlex.quote(count_sql),
    ])
    return {
        "generated_at": now(),
        "kind": "dify-schema-map",
        "ok": out["ok"],
        "total_public_tables": int(count["stdout"]) if count["stdout"].isdigit() else None,
        "focus": list(INTERESTING_TABLES),
        "tables": tables,
        "error": out["stderr"] if not out["ok"] else "",
    }


def package_summary(path):
    p = Path(path).expanduser().resolve()
    if not p.exists():
        return {"path": str(p), "exists": False}
    data = p.read_bytes()
    summary = {
        "path": str(p),
        "exists": True,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "zip_like": zipfile.is_zipfile(p),
    }
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
            summary["entries_count"] = len(names)
            summary["entries_sample"] = names[:30]
            manifests = [n for n in names if Path(n).name.lower() in ("manifest.yaml", "manifest.yml", "manifest.json", "plugin.yaml", "plugin.yml")]
            summary["manifest_candidates"] = manifests
            if manifests:
                with zf.open(manifests[0]) as fh:
                    summary["manifest_preview"] = fh.read(4096).decode("utf-8", "replace")
    return summary


def plugin_diagnose_payload(path=None, install=False, tenant_id=None):
    daemon_env, daemon_env_cmd = container_env(LOG_SERVICES["plugin"])
    api_health = curl_probe("api container can reach plugin daemon", [
        "sudo", "docker", "exec", LOG_SERVICES["api"], "sh", "-lc",
        "curl -sS --max-time 8 http://plugin_daemon:5002/ || true",
    ])
    payload = {
        "generated_at": now(),
        "kind": "dify-plugin-diagnose",
        "daemon": {
            "container": LOG_SERVICES["plugin"],
            "env_readable": daemon_env_cmd["ok"],
            "has_plugin_daemon_key": bool(daemon_env.get("PLUGIN_DAEMON_KEY")),
            "published_debug_port": "5003",
        },
        "probes": [api_health],
        "package": package_summary(path) if path else None,
        "install_attempted": False,
    }
    if install:
        if not path:
            payload["install_error"] = "--install requires a package path"
        elif not INSTALL_SCRIPT.exists():
            payload["install_error"] = f"installer script missing: {INSTALL_SCRIPT}"
        else:
            cmd = ["sudo", "bash", str(INSTALL_SCRIPT), str(Path(path).expanduser().resolve())]
            if tenant_id:
                cmd.append(tenant_id)
            out = run(cmd, timeout=180)
            payload["install_attempted"] = True
            payload["install"] = out
    return payload


def resolve_resource_payload(target):
    target = (target or "").strip()
    if not target:
        return {"generated_at": now(), "kind": "dify-resource-resolve", "error": "target is required", "matches": []}
    matches = []
    if UUID_RE.match(target):
        queries = [
            ("app", "apps", "id", "name"),
            ("workflow", "workflows", "id", "version"),
            ("dataset", "datasets", "id", "name"),
            ("provider_credential", "provider_credentials", "id", "credential_name"),
            ("workflow_run", "workflow_runs", "id", "status"),
        ]
        for rtype, table, id_col, label_col in queries:
            rows, _ = psql_rows(f"select {id_col}, {label_col} from {table} where {id_col}={sql_quote(target)} limit 5;")
            for row in rows:
                matches.append({"type": rtype, "id": row[0], "label": row[1] if len(row) > 1 else ""})
    else:
        like = sql_quote("%" + target + "%")
        query_specs = [
            ("app", "select id, name from apps where name ilike {like} order by updated_at desc nulls last limit 10"),
            ("dataset", "select id, name from datasets where name ilike {like} order by updated_at desc nulls last limit 10"),
            ("provider_credential", "select id, credential_name from provider_credentials where credential_name ilike {like} or provider_name ilike {like} limit 10"),
            ("tool_builtin_provider", "select id, coalesce(name, provider) from tool_builtin_providers where name ilike {like} or provider ilike {like} limit 10"),
            ("tool_api_provider", "select id, name from tool_api_providers where name ilike {like} limit 10"),
        ]
        for rtype, tmpl in query_specs:
            rows, _ = psql_rows(tmpl.format(like=like))
            for row in rows:
                matches.append({"type": rtype, "id": row[0], "label": row[1] if len(row) > 1 else ""})
    return {
        "generated_at": now(),
        "kind": "dify-resource-resolve",
        "target": target,
        "unique": len(matches) == 1,
        "matches": matches,
    }


def fetch_app(app_id_or_name):
    if UUID_RE.match(app_id_or_name or ""):
        where = f"id={sql_quote(app_id_or_name)}"
    else:
        where = f"name ilike {sql_quote(app_id_or_name or '')}"
    row, out = first_row(f"""
        select id, tenant_id, name, mode, status, workflow_id, updated_at
        from apps
        where {where}
        order by updated_at desc nulls last
        limit 1;
    """)
    if not row:
        return None, out
    return {
        "id": row[0], "tenant_id": row[1], "name": row[2], "mode": row[3],
        "status": row[4], "workflow_id": row[5], "updated_at": row[6],
    }, out


def apps_list_payload(limit=50):
    """List all apps from the DB with their current draft/live state."""
    rows, out = psql_rows(f"""
        select a.id, a.name, a.mode, a.status, a.workflow_id,
               coalesce(a.updated_at::text, '') as updated_at,
               (select count(*) from workflows w where w.app_id=a.id and w.version='draft') as has_draft
        from apps a
        order by a.updated_at desc nulls last
        limit {int(limit)};
    """, timeout=30)
    if not rows and out.get("stderr"):
        return {"generated_at": now(), "kind": "dify-apps-list", "error": out.get("stderr"), "apps": []}
    apps = []
    for row in rows:
        apps.append({
            "id": row[0], "name": row[1], "mode": row[2],
            "status": row[3], "workflow_id": row[4],
            "updated_at": row[5], "has_draft": row[6] != "0",
        })
    return {"generated_at": now(), "kind": "dify-apps-list", "count": len(apps), "apps": apps}


def fetch_workflows(app_id):
    rows, _ = psql_rows(f"""
        select id, app_id, type, version, coalesce(updated_at::text, created_at::text), graph
        from workflows
        where app_id={sql_quote(app_id)}
        order by case when version='draft' then 0 else 1 end, updated_at desc nulls last, created_at desc;
    """, timeout=60)
    workflows = []
    for row in rows:
        workflows.append({
            "id": row[0], "app_id": row[1], "type": row[2], "version": row[3],
            "updated_at": row[4], "graph": row[5] if len(row) > 5 else "",
        })
    return workflows


def fetch_workflow(workflow_id):
    row, out = first_row(f"""
        select id, app_id, type, version, coalesce(updated_at::text, created_at::text), graph
        from workflows
        where id={sql_quote(workflow_id)}
        limit 1;
    """)
    if not row:
        return None, out
    return {
        "id": row[0],
        "app_id": row[1],
        "type": row[2],
        "version": row[3],
        "updated_at": row[4],
        "graph": row[5] if len(row) > 5 else "",
    }, out


def app_datasets(app_id):
    rows, _ = psql_rows(f"""
        select d.id, d.name, d.indexing_technique, d.updated_at::text
        from app_dataset_joins j
        join datasets d on d.id = j.dataset_id
        where j.app_id={sql_quote(app_id)}
        order by d.name;
    """)
    return [{"id": row[0], "name": row[1], "indexing_technique": row[2], "updated_at": row[3]} for row in rows]


def recent_runs(app_id, limit=10):
    rows, _ = psql_rows(f"""
        select id, workflow_id, status, error, elapsed_time::text, total_tokens::text, created_at::text, finished_at::text
        from workflow_runs
        where app_id={sql_quote(app_id)}
        order by created_at desc
        limit {int(limit)};
    """)
    return [
        {
            "id": row[0], "workflow_id": row[1], "status": row[2], "error": row[3],
            "elapsed_time": row[4], "total_tokens": row[5], "created_at": row[6], "finished_at": row[7],
        }
        for row in rows
    ]


def resource_graph_payload(app=None):
    if not app:
        rows, _ = psql_rows("""
            select id, name, mode, workflow_id, updated_at::text
            from apps
            order by updated_at desc nulls last
            limit 50;
        """)
        return {
            "generated_at": now(),
            "kind": "dify-resource-graph",
            "scope": "app-list",
            "apps": [{"id": row[0], "name": row[1], "mode": row[2], "workflow_id": row[3], "updated_at": row[4]} for row in rows],
        }
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-resource-graph", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    workflows = [workflow_summary(item) for item in fetch_workflows(app_obj["id"])]
    graph_nodes = [{"id": f"app:{app_obj['id']}", "type": "app", "label": app_obj["name"]}]
    graph_edges = []
    datasets = app_datasets(app_obj["id"])
    for ds in datasets:
        graph_nodes.append({"id": f"dataset:{ds['id']}", "type": "dataset", "label": ds["name"]})
        graph_edges.append({"source": f"app:{app_obj['id']}", "target": f"dataset:{ds['id']}", "type": "uses_dataset"})
    for wf in workflows:
        wf_node_id = f"workflow:{wf['id']}"
        graph_nodes.append({"id": wf_node_id, "type": "workflow", "label": wf["version"], "workflow_type": wf["type"], "node_count": wf["node_count"]})
        graph_edges.append({"source": f"app:{app_obj['id']}", "target": wf_node_id, "type": "has_workflow"})
        for node in wf["nodes"]:
            node_id = f"workflow_node:{wf['id']}:{node['id']}"
            graph_nodes.append({"id": node_id, "type": "workflow_node", "label": node["title"], "node_type": node["type"]})
            graph_edges.append({"source": wf_node_id, "target": node_id, "type": "contains_node"})
            if node["model"]["provider"] or node["model"]["name"]:
                model_id = f"model:{node['model']['provider']}:{node['model']['name']}"
                graph_nodes.append({"id": model_id, "type": "model", "label": node["model"]["name"], "provider": node["model"]["provider"]})
                graph_edges.append({"source": node_id, "target": model_id, "type": "uses_model"})
            for ref in node["tool_refs"]:
                tool_id = f"tool_ref:{ref}"
                graph_nodes.append({"id": tool_id, "type": "tool_ref", "label": ref})
                graph_edges.append({"source": node_id, "target": tool_id, "type": "uses_tool_ref"})
            for ref in node["dataset_refs"]:
                ds_id = f"dataset_ref:{ref}"
                graph_nodes.append({"id": ds_id, "type": "dataset_ref", "label": ref})
                graph_edges.append({"source": node_id, "target": ds_id, "type": "uses_dataset_ref"})
    dedup_nodes = {item["id"]: item for item in graph_nodes}
    return {
        "generated_at": now(),
        "kind": "dify-resource-graph",
        "scope": "app",
        "app": app_obj,
        "datasets": datasets,
        "workflows": workflows,
        "recent_runs": recent_runs(app_obj["id"]),
        "graph": {
            "nodes": list(dedup_nodes.values()),
            "edges": graph_edges,
        },
    }


def app_resource_surface(app_id):
    app_obj, out = fetch_app(app_id)
    if not app_obj:
        return {"error": "app not found", "query": app_id, "db_error": out.get("stderr", "")}
    workflows = [workflow_summary(item) for item in fetch_workflows(app_obj["id"])]
    datasets = app_datasets(app_obj["id"])
    model_refs = []
    tool_refs = []
    dataset_refs = []
    endpoint_refs = []
    retrieval_refs = []
    for wf in workflows:
        for node in wf.get("nodes") or []:
            ref_base = {"workflow_id": wf.get("id"), "workflow_version": wf.get("version"), "node_id": node.get("id"), "node_title": node.get("title"), "node_type": node.get("type")}
            model = node.get("model") or {}
            if model.get("provider") or model.get("name"):
                model_refs.append({**ref_base, "provider": model.get("provider"), "model": model.get("name"), "mode": model.get("mode")})
            for ref in node.get("tool_refs") or []:
                tool_refs.append({**ref_base, "ref": ref})
            for ref in node.get("dataset_refs") or []:
                dataset_refs.append({**ref_base, "ref": ref})
            if node.get("http"):
                endpoint_refs.append({**ref_base, **(node.get("http") or {})})
            if node.get("retrieval"):
                retrieval_refs.append({**ref_base, **(node.get("retrieval") or {})})
    provider_names = sorted({item.get("provider") for item in model_refs if item.get("provider")})
    provider_rows = provider_rows_for_requirements(
        [{"provider": item, "model": None, "model_type": None, "node_id": None} for item in provider_names],
        app_obj.get("tenant_id"),
    )
    credential_rows, _ = psql_rows(f"""
        select id, tenant_id, provider_name, credential_name, coalesce(model_type, ''), coalesce(is_valid::text, ''), updated_at::text
        from provider_credentials
        where tenant_id={sql_quote(app_obj.get("tenant_id"))}
          and ({'true' if not provider_names else 'provider_name in (' + ','.join(sql_quote(item) for item in provider_names) + ')'})
        order by updated_at desc nulls last
        limit 100;
    """)
    credentials = [
        {
            "id": row[0],
            "tenant_id": row[1],
            "provider_name": row[2],
            "credential_name": row[3],
            "model_type": row[4],
            "is_valid": row[5],
            "updated_at": row[6],
            "fingerprint": stable_hash({"id": row[0], "tenant_id": row[1], "provider_name": row[2], "credential_name": row[3], "model_type": row[4], "is_valid": row[5]}),
        }
        for row in credential_rows
    ]
    runtime_inventory = plugin_daemon_runtime_inventory(app_obj.get("tenant_id"))
    return {
        "app": app_obj,
        "workflows": workflows,
        "datasets": datasets,
        "model_refs": model_refs,
        "tool_refs": tool_refs,
        "dataset_refs": dataset_refs,
        "endpoint_refs": endpoint_refs,
        "retrieval_refs": retrieval_refs,
        "providers": provider_rows,
        "credentials": credentials,
        "runtime_inventory": runtime_inventory,
        "surface_hash": stable_hash({
            "app": app_obj,
            "workflows": [{"id": item.get("id"), "version": item.get("version"), "graph_hash": item.get("graph_hash")} for item in workflows],
            "datasets": datasets,
            "models": model_refs,
            "tools": tool_refs,
            "dataset_refs": dataset_refs,
            "endpoints": endpoint_refs,
            "retrieval": retrieval_refs,
            "providers": provider_rows,
            "runtime": runtime_inventory.get("runtime_fingerprint"),
        }),
    }


def capability_for_endpoint(item):
    url = item.get("url") or ""
    method = (item.get("method") or "GET").upper()
    adapter = classify_agent_operation_adapter(url)
    is_safe_adapter = adapter.get("safe")
    writes = method not in ("GET", "HEAD", "OPTIONS")
    return {
        "resource_type": "endpoint",
        "resource_id": item.get("node_id"),
        "name": item.get("node_title"),
        "capability": "http_endpoint",
        "read": True,
        "write": writes and not is_safe_adapter,
        "external_side_effect": bool(writes and not is_safe_adapter),
        "credential_required": bool(item.get("authorization_configured")),
        "cost": "network_latency",
        "rollback_strategy": "not_required" if (is_safe_adapter or not writes) else "none",
        "risk": "low" if is_safe_adapter else "review" if not writes else "high",
        "evidence": {
            "method": method,
            "http_method_has_body": writes,
            "url_class": adapter.get("class"),
            "adapter_reason": adapter.get("reason"),
            "workflow_id": item.get("workflow_id"),
        },
    }


def classify_agent_operation_adapter(url):
    parsed = parse_endpoint_url(url)
    host = parsed.get("host")
    port = parsed.get("port")
    path = parsed.get("path")
    if "agent-context-bridge" in (url or ""):
        return {"safe": True, "class": "safe_bridge", "reason": "workflow uses the env-b agent-context bridge alias"}
    local_hosts = {"127.0.0.1", "localhost", "172.17.0.1", "host.docker.internal"}
    allowed_paths = {"/api/agent/context", "/api/agent/resource"}
    if host in local_hosts and str(port) == REQUIRED_CONTEXT_PORT and path in allowed_paths:
        return {
            "safe": True,
            "class": "safe_internal_agent_adapter",
            "reason": "known local agent-operation adapter on the required 10086 port",
        }
    return {"safe": False, "class": "external_or_private", "reason": "not a known safe agent-operation adapter"}


def capability_map_payload(app=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-capability-map", "status": "block", "error": "app is required"}
    surface = app_resource_surface(app)
    if surface.get("error"):
        return {"generated_at": now(), "kind": "dify-capability-map", "status": "block", **surface}
    capabilities = []
    for item in surface.get("endpoint_refs") or []:
        capabilities.append(capability_for_endpoint(item))
    for item in surface.get("retrieval_refs") or []:
        capabilities.append({
            "resource_type": "retrieval",
            "resource_id": item.get("node_id"),
            "name": item.get("node_title"),
            "capability": "dataset_retrieve",
            "read": True,
            "write": False,
            "external_side_effect": False,
            "credential_required": False,
            "cost": "vector_search",
            "rollback_strategy": "not_required",
            "risk": "low",
            "evidence": {"dataset_refs": item.get("dataset_refs"), "top_k": item.get("top_k"), "workflow_id": item.get("workflow_id")},
        })
    for item in surface.get("tool_refs") or []:
        ref = item.get("ref") or ""
        lower = ref.lower()
        external_write = any(token in lower for token in ("send", "create", "update", "delete", "post", "write", "webhook"))
        capabilities.append({
            "resource_type": "tool",
            "resource_id": ref,
            "name": ref,
            "capability": "plugin_or_tool_ref",
            "read": True,
            "write": external_write,
            "external_side_effect": external_write,
            "credential_required": "unknown",
            "cost": "unknown",
            "rollback_strategy": "unknown" if external_write else "not_required",
            "risk": "block" if external_write else "review",
            "evidence": {"workflow_id": item.get("workflow_id"), "node_id": item.get("node_id"), "node_type": item.get("node_type")},
        })
    for provider, state in (surface.get("providers") or {}).items():
        capabilities.append({
            "resource_type": "provider",
            "resource_id": provider,
            "name": provider,
            "capability": "model_provider",
            "read": True,
            "write": False,
            "external_side_effect": False,
            "credential_required": True,
            "cost": "model_tokens",
            "rollback_strategy": "credential_restore_or_provider_disable",
            "risk": "low" if state.get("credential_count") else "block",
            "evidence": state,
        })
    statuses = []
    for item in capabilities:
        if item.get("risk") == "block":
            statuses.append("block")
        elif item.get("risk") in ("review", "high"):
            statuses.append("review")
    status = "block" if "block" in statuses else "review" if "review" in statuses else "pass"
    return {
        "generated_at": now(),
        "kind": "dify-capability-map",
        "status": status,
        "app": surface.get("app"),
        "summary": {
            "capability_count": len(capabilities),
            "external_side_effect_count": sum(1 for item in capabilities if item.get("external_side_effect")),
            "unknown_tool_count": len(surface.get("tool_refs") or []),
        },
        "capabilities": capabilities,
        "secret_policy": "no secret plaintext is read or emitted; credential entries contain only metadata fingerprints",
    }


def status_from_checks(checks):
    statuses = [item.get("status") for item in checks]
    if "block" in statuses:
        return "block"
    if "review" in statuses:
        return "review"
    return "allow"


def resource_readiness_path_for(app_id, readiness_id):
    return RESOURCE_READINESS_DIR / str(app_id) / f"{readiness_id}.json"


def resource_repair_plan_path_for(app_id, plan_id):
    return RESOURCE_REPAIR_PLAN_DIR / str(app_id) / f"{plan_id}.json"


def resource_execution_path_for(operation_id):
    return RESOURCE_EXECUTION_DIR / f"{operation_id}.json"


def latest_json_artifact(directory):
    directory = Path(directory)
    if not directory.exists():
        return None, None
    paths = sorted(directory.glob("*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    for path in paths:
        payload = read_json_file(path)
        if payload:
            return path, payload
    return None, None


def latest_resource_readiness(app_id, max_age_seconds=RESOURCE_READINESS_CACHE_TTL_SECONDS):
    path, payload = latest_json_artifact(RESOURCE_READINESS_DIR / str(app_id))
    if not path or not payload:
        return None, {"cache_hit": False, "reason": "missing"}
    age_seconds = int(time.time() - path.stat().st_mtime)
    scope = payload.get("scope") or {}
    mismatch = []
    if scope.get("db_container") != DB_CONTAINER:
        mismatch.append("db_container")
    if (scope.get("api_base") or "").rstrip("/") != DIFY_API_BASE:
        mismatch.append("api_base")
    if age_seconds > max_age_seconds:
        mismatch.append("stale")
    if mismatch:
        return None, {"cache_hit": False, "reason": ",".join(mismatch), "age_seconds": age_seconds, "path": str(path)}
    return payload, {"cache_hit": True, "path": str(path), "age_seconds": age_seconds, "artifact": artifact_ref(path, payload)}


def readiness_cached_or_fresh(app, window="30d", force_fresh=False):
    started = time.time()
    app_obj, _ = fetch_app(app)
    if not app_obj:
        payload = resource_readiness_payload(app, window=window)
        return payload, {"source": "fresh", "cache_hit": False, "elapsed_ms": int((time.time() - started) * 1000)}
    if not force_fresh:
        cached, meta = latest_resource_readiness(app_obj.get("id"))
        if cached:
            return cached, {"source": "cache", **meta, "elapsed_ms": int((time.time() - started) * 1000)}
    payload = resource_readiness_payload(app_obj.get("id"), window=window)
    return payload, {"source": "fresh", "cache_hit": False, "elapsed_ms": int((time.time() - started) * 1000), "stored_at": payload.get("stored_at")}


def recommended_executor_for_readiness_check(check):
    if check.get("status") not in ("block", "review"):
        return None
    name = check.get("name")
    evidence = check.get("evidence") or {}
    if name == "provider_runtime":
        providers = evidence.get("required_providers") or []
        if any("langgenius/openai/openai" == provider or "openai" in str(provider).lower() for provider in providers):
            return {
                "executor": "envb-provider-runtime-repair",
                "resource_type": "provider",
                "target": {"provider": "langgenius/openai/openai"},
                "can_execute": True,
                "reason": "OpenAI provider runtime can be repaired in env-b",
            }
        return {"executor": "executor_not_implemented", "resource_type": "provider", "target": {"providers": providers}, "can_execute": False, "reason": "only OpenAI provider repair is implemented in Phase 6 v1"}
    if name in ("retrieval_runtime", "dataset_readiness"):
        dataset_ids = sorted({
            item.get("id") or item.get("dataset_id")
            for item in (evidence.get("blocks") or []) + (evidence.get("reviews") or [])
            if isinstance(item, dict) and (item.get("id") or item.get("dataset_id"))
        })
        return {
            "executor": "envb-dataset-index-check",
            "resource_type": "dataset",
            "target": {"dataset_ids": dataset_ids},
            "can_execute": True,
            "reason": "dataset executor is a readiness/index smoke checker in Phase 6 v1",
        }
    if name in ("port_guard_10086_only", "endpoint_capabilities"):
        return {
            "executor": "envb-safe-bridge-repair-check",
            "resource_type": "endpoint",
            "target": {},
            "can_execute": True,
            "reason": "safe bridge executor verifies the configured safe path and does not perform generic network mutation",
        }
    if name == "credential_metadata":
        return {"executor": "executor_not_implemented", "resource_type": "credential", "target": {}, "can_execute": False, "reason": "credential writes remain blocked; no secret is inferred or copied"}
    if name == "tool_capabilities":
        return {"executor": "executor_not_implemented", "resource_type": "tool", "target": {}, "can_execute": False, "reason": "generic tool mutation is not implemented in Phase 6 v1"}
    return {"executor": "executor_not_implemented", "resource_type": "unknown", "target": {}, "can_execute": False, "reason": "no executor mapped for readiness check"}


def attach_recommended_executors(checks):
    for check in checks:
        recommendation = recommended_executor_for_readiness_check(check)
        if recommendation:
            check["recommended_executor"] = recommendation
    return checks


def resource_readiness_payload(app=None, window="30d", save=True):
    generated = now()
    if not app:
        return {"generated_at": generated, "kind": "dify-resource-readiness", "status": "block", "error": "app is required"}
    surface = app_resource_surface(app)
    if surface.get("error"):
        return {"generated_at": generated, "kind": "dify-resource-readiness", "status": "block", **surface}
    app_obj = surface.get("app") or {}
    app_id = app_obj.get("id")
    port_guard = port_guard_payload(app_id, scan_active=True, include_workflow=True)
    capability = capability_map_payload(app_id)
    retrieval = retrieval_map_payload(app_id, window=window)
    dataset_state = dataset_state_payload(app=app_id)
    runtime = surface.get("runtime_inventory") or {}
    providers = surface.get("providers") or {}
    capabilities = capability.get("capabilities") or []
    checks = []

    checks.append({
        "name": "port_guard_10086_only",
        "status": "allow" if port_guard.get("status") == "pass" else "block",
        "reason": "active operation-layer paths stay on 10086" if port_guard.get("status") == "pass" else "forbidden operation-layer port reference detected",
        "evidence": summarize_payload(port_guard),
    })

    endpoint_caps = [item for item in capabilities if item.get("resource_type") == "endpoint"]
    unsafe_endpoints = [item for item in endpoint_caps if item.get("external_side_effect") or item.get("risk") in ("high", "block")]
    endpoint_status = "allow"
    endpoint_reason = "no endpoint surface"
    if endpoint_caps:
        endpoint_status = "block" if unsafe_endpoints else "allow"
        endpoint_reason = "all endpoint refs are known safe read adapters" if not unsafe_endpoints else "endpoint refs include unknown external side effects"
    checks.append({
        "name": "endpoint_capabilities",
        "status": endpoint_status,
        "reason": endpoint_reason,
        "evidence": {
            "endpoint_count": len(endpoint_caps),
            "unsafe_endpoint_count": len(unsafe_endpoints),
            "safe_internal_adapter_count": sum(1 for item in endpoint_caps if (item.get("evidence") or {}).get("url_class") in ("safe_bridge", "safe_internal_agent_adapter")),
        },
    })

    retrieval_summary = retrieval.get("summary") or {}
    retrieval_refs = surface.get("retrieval_refs") or []
    retrieval_worst = retrieval_summary.get("worst_gate")
    retrieval_status = "allow"
    retrieval_reason = "no retrieval surface"
    if retrieval_refs:
        retrieval_status = "block" if retrieval_worst == "block" else "review" if retrieval_worst == "review" else "allow"
        retrieval_reason = f"retrieval worst gate is {retrieval_worst or 'unknown'}"
    retrieval_nodes = retrieval.get("nodes") or []
    checks.append({
        "name": "retrieval_runtime",
        "status": retrieval_status,
        "reason": retrieval_reason,
        "evidence": {
            **retrieval_summary,
            "blocks": [
                {"id": ds_id, "node_id": n.get("node_id"), "title": n.get("title")}
                for n in retrieval_nodes if n.get("gate") == "block"
                for ds_id in (n.get("dataset_refs") or [])
            ],
            "reviews": [
                {"id": ds_id, "node_id": n.get("node_id"), "title": n.get("title")}
                for n in retrieval_nodes if n.get("gate") == "review"
                for ds_id in (n.get("dataset_refs") or [])
            ],
        },
    })

    datasets = dataset_state.get("datasets") or []
    retrieval_datasets = retrieval.get("datasets") or []
    dataset_gate_by_id = {
        item.get("id"): {
            "health": item.get("health"),
            "nodes": item.get("nodes") or [],
            "has_runtime_samples": any((node.get("gate") == "pass") for node in (item.get("nodes") or [])),
        }
        for item in retrieval_datasets
    }
    dataset_blocks = []
    dataset_reviews = []
    for ds in datasets:
        dsid = ds.get("id")
        retrieval_gate = dataset_gate_by_id.get(dsid, {})
        health = retrieval_gate.get("health") or classify_retrieval_dataset_health([ds])
        if health == "missing":
            dataset_blocks.append({"id": dsid, "reason": "missing dataset reference"})
        elif health == "partial":
            dataset_reviews.append({"id": dsid, "reason": "indexing status is partial"})
        elif health == "external_or_empty" and not retrieval_gate.get("has_runtime_samples"):
            dataset_reviews.append({"id": dsid, "reason": "external/empty dataset lacks runtime retrieval proof"})
    dataset_status = "block" if dataset_blocks else "review" if dataset_reviews else "allow"
    checks.append({
        "name": "dataset_readiness",
        "status": dataset_status,
        "reason": "datasets have runtime-backed retrieval evidence" if dataset_status == "allow" else "dataset readiness has blockers or review items",
        "evidence": {
            "dataset_count": len(datasets),
            "blocks": dataset_blocks,
            "reviews": dataset_reviews,
            "external_or_empty_with_runtime_samples": [
                dsid for dsid, item in dataset_gate_by_id.items()
                if item.get("health") == "external_or_empty" and item.get("has_runtime_samples")
            ],
        },
    })

    required_providers = sorted(providers.keys())
    runtime_providers = set(runtime.get("model_providers") or [])
    provider_blocks = []
    provider_reviews = []
    for provider in required_providers:
        state = providers.get(provider) or {}
        if state.get("missing") or not state.get("credential_count") or not state.get("is_valid"):
            provider_blocks.append({"provider": provider, "reason": "provider DB row or valid credential is missing"})
        if provider not in runtime_providers:
            provider_blocks.append({"provider": provider, "reason": "provider missing from plugin daemon runtime"})
    if required_providers and not runtime.get("ok"):
        provider_reviews.append({"reason": "plugin daemon inventory call was not fully healthy"})
    provider_status = "block" if provider_blocks else "review" if provider_reviews else "allow"
    checks.append({
        "name": "provider_runtime",
        "status": provider_status,
        "reason": "required model providers are configured and present in runtime" if provider_status == "allow" else "provider runtime has blockers or review items",
        "evidence": {
            "required_providers": required_providers,
            "runtime_providers": sorted(runtime_providers),
            "runtime_fingerprint": runtime.get("runtime_fingerprint"),
            "blocks": provider_blocks,
            "reviews": provider_reviews,
        },
    })

    credential_blocks = []
    for provider, state in providers.items():
        if not state.get("credential_count") or not state.get("is_valid"):
            credential_blocks.append({"provider": provider, "reason": "no valid provider credential metadata"})
    checks.append({
        "name": "credential_metadata",
        "status": "block" if credential_blocks else "allow",
        "reason": "provider credentials have valid metadata fingerprints" if not credential_blocks else "credential metadata is missing or invalid",
        "evidence": {
            "provider_count": len(providers),
            "credential_metadata_rows": len(surface.get("credentials") or []),
            "provider_credential_count": sum(int((state or {}).get("credential_count") or 0) for state in providers.values()),
            "blocks": credential_blocks,
            "secret_policy": "secret plaintext is never read or emitted",
        },
    })

    tool_caps = [item for item in capabilities if item.get("resource_type") == "tool"]
    tool_blocks = [item for item in tool_caps if item.get("risk") == "block"]
    tool_reviews = [item for item in tool_caps if item.get("risk") == "review"]
    tool_status = "block" if tool_blocks else "review" if tool_reviews else "allow"
    checks.append({
        "name": "tool_capabilities",
        "status": tool_status,
        "reason": "no unsafe tool capability detected" if tool_status == "allow" else "tool capability needs review or is blocked",
        "evidence": {
            "tool_count": len(tool_caps),
            "block_count": len(tool_blocks),
            "review_count": len(tool_reviews),
        },
    })

    attach_recommended_executors(checks)
    status = status_from_checks(checks)
    readiness_id = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash({
        "app_id": app_id,
        "surface_hash": surface.get("surface_hash"),
        "window": window,
        "status": status,
    })[:8]
    payload = {
        "generated_at": generated,
        "kind": "dify-resource-readiness",
        "readiness_id": readiness_id,
        "status": status,
        "decision": {
            "status": status,
            "reason": next((f"{item['name']}={item['status']}: {item['reason']}" for item in checks if item.get("status") in ("block", "review")), "all resource surfaces are allow-ready"),
            "can_use_for_agent_operation": status == "allow",
        },
        "app": app_obj,
        "scope": {"tenant_id": app_obj.get("tenant_id"), "db_container": DB_CONTAINER, "api_base": DIFY_API_BASE},
        "surface": {
            "workflow_count": len(surface.get("workflows") or []),
            "endpoint_ref_count": len(surface.get("endpoint_refs") or []),
            "retrieval_ref_count": len(surface.get("retrieval_refs") or []),
            "dataset_count": len(datasets),
            "tool_ref_count": len(surface.get("tool_refs") or []),
            "provider_count": len(providers),
        },
        "checks": checks,
        "evidence": {
            "capability_map": summarize_payload(capability),
            "retrieval_map": summarize_payload(retrieval),
            "dataset_state": summarize_payload(dataset_state),
            "runtime_inventory": {
                "ok": runtime.get("ok"),
                "model_provider_count": runtime.get("model_provider_count"),
                "installed_plugin_count": runtime.get("installed_plugin_count"),
                "runtime_fingerprint": runtime.get("runtime_fingerprint"),
            },
        },
        "secret_policy": "no secret plaintext is read or emitted; credential evidence is metadata-only",
    }
    if save:
        path = resource_readiness_path_for(app_id, readiness_id)
        write_json_file(path, payload)
        payload["stored_at"] = str(path)
        payload["artifact"] = artifact_ref(path, payload)
    return payload


def resource_impact_payload(resource_type=None, resource_id=None):
    resource_type = (resource_type or "").strip().lower()
    resource_id = (resource_id or "").strip()
    if not resource_type or not resource_id:
        return {"generated_at": now(), "kind": "dify-resource-impact", "status": "block", "error": "resource type and id are required"}
    impacts = []
    malformed_rows = []
    if resource_type == "workflow":
        rows, _ = psql_rows(f"""
            select w.id, w.app_id, w.version, a.name, a.workflow_id
            from workflows w
            join apps a on a.id=w.app_id
            where w.id={sql_quote(resource_id)}
            limit 1;
        """, timeout=60)
        for row in rows:
            padded = list(row) + [""] * (5 - len(row))
            if len(row) < 5:
                malformed_rows.append({"resource_type": "workflow", "row": row, "expected_columns": 5})
            impacts.append({
                "type": "owning_app",
                "workflow_id": padded[0],
                "app_id": padded[1],
                "workflow_version": padded[2],
                "app_name": padded[3],
                "is_live_workflow": padded[4] == padded[0],
            })
    if resource_type == "dataset":
        rows, _ = psql_rows(f"""
            select a.id, a.name, a.workflow_id
            from app_dataset_joins j join apps a on a.id=j.app_id
            where j.dataset_id={sql_quote(resource_id)}
            order by a.updated_at desc nulls last
            limit 100;
        """)
        for row in rows:
            padded = list(row) + [""] * (3 - len(row))
            if len(row) < 3:
                malformed_rows.append({"resource_type": "dataset", "row": row, "expected_columns": 3})
            impacts.append({"type": "app_dataset_join", "app_id": padded[0], "app_name": padded[1], "workflow_id": padded[2]})
    if resource_type in ("provider", "credential"):
        provider_filter = resource_id
        if resource_type == "credential" and UUID_RE.match(resource_id):
            row, _ = first_row(f"select provider_name from provider_credentials where id={sql_quote(resource_id)} limit 1;")
            provider_filter = row[0] if row else resource_id
        rows, _ = psql_rows(f"""
            select distinct a.id, a.name, w.id, w.version
            from workflows w join apps a on a.id=w.app_id
            where w.graph ilike {sql_quote('%' + provider_filter + '%')}
            order by a.name, w.version
            limit 100;
        """, timeout=60)
        for row in rows:
            padded = list(row) + [""] * (4 - len(row))
            if len(row) < 4:
                malformed_rows.append({"resource_type": resource_type, "row": row, "expected_columns": 4})
            impacts.append({"type": "workflow_graph_reference", "app_id": padded[0], "app_name": padded[1], "workflow_id": padded[2], "workflow_version": padded[3], "matched": provider_filter})
    if resource_type in ("plugin", "tool"):
        rows, _ = psql_rows(f"""
            select distinct a.id, a.name, w.id, w.version
            from workflows w join apps a on a.id=w.app_id
            where w.graph ilike {sql_quote('%' + resource_id + '%')}
            order by a.name, w.version
            limit 100;
        """, timeout=60)
        for row in rows:
            padded = list(row) + [""] * (4 - len(row))
            if len(row) < 4:
                malformed_rows.append({"resource_type": resource_type, "row": row, "expected_columns": 4})
            impacts.append({"type": "workflow_graph_reference", "app_id": padded[0], "app_name": padded[1], "workflow_id": padded[2], "workflow_version": padded[3], "matched": resource_id})
    status = "pass" if impacts else "review"
    if malformed_rows and status == "pass":
        status = "review"
    return {
        "generated_at": now(),
        "kind": "dify-resource-impact",
        "status": status,
        "resource": {"type": resource_type, "id": resource_id},
        "impact_count": len(impacts),
        "impacts": impacts,
        "malformed_rows": malformed_rows,
    }


def diff_scalar(changes, path, before, after, risk="medium"):
    if before != after:
        changes.append({"type": "changed", "path": path, "before": before, "after": after, "risk": risk})


def workflow_diff(before_graph, after_graph):
    before_nodes = {str(node.get("id")): node_summary(node) for node in (before_graph.get("nodes") or [])}
    after_nodes = {str(node.get("id")): node_summary(node) for node in (after_graph.get("nodes") or [])}
    changes = []
    for node_id in sorted(set(after_nodes) - set(before_nodes)):
        changes.append({"type": "node_added", "node_id": node_id, "node": after_nodes[node_id], "risk": "medium"})
    for node_id in sorted(set(before_nodes) - set(after_nodes)):
        changes.append({"type": "node_removed", "node_id": node_id, "node": before_nodes[node_id], "risk": "high"})
    for node_id in sorted(set(before_nodes) & set(after_nodes)):
        b = before_nodes[node_id]
        a = after_nodes[node_id]
        diff_scalar(changes, f"nodes.{node_id}.type", b["type"], a["type"], "high")
        diff_scalar(changes, f"nodes.{node_id}.title", b["title"], a["title"], "low")
        diff_scalar(changes, f"nodes.{node_id}.model.provider", b["model"].get("provider"), a["model"].get("provider"), "high")
        diff_scalar(changes, f"nodes.{node_id}.model.name", b["model"].get("name"), a["model"].get("name"), "high")
        diff_scalar(changes, f"nodes.{node_id}.model.completion_params", b["model"].get("completion_params"), a["model"].get("completion_params"), "medium")
        diff_scalar(changes, f"nodes.{node_id}.prompt_hash", b["prompt_hash"], a["prompt_hash"], "medium")
        diff_scalar(changes, f"nodes.{node_id}.tool_refs", sorted(b["tool_refs"]), sorted(a["tool_refs"]), "high")
        diff_scalar(changes, f"nodes.{node_id}.dataset_refs", sorted(b["dataset_refs"]), sorted(a["dataset_refs"]), "high")
        if b["raw_hash"] != a["raw_hash"] and not any(item.get("path", "").startswith(f"nodes.{node_id}.") for item in changes):
            changes.append({"type": "node_data_changed", "node_id": node_id, "risk": "medium"})
    before_edges = {(e.get("source"), e.get("target")) for e in before_graph.get("edges", [])}
    after_edges = {(e.get("source"), e.get("target")) for e in after_graph.get("edges", [])}
    for edge in sorted(after_edges - before_edges):
        changes.append({"type": "edge_added", "edge": {"source": edge[0], "target": edge[1]}, "risk": "medium"})
    for edge in sorted(before_edges - after_edges):
        changes.append({"type": "edge_removed", "edge": {"source": edge[0], "target": edge[1]}, "risk": "high"})
    return changes


def io_contract_check(graph):
    node_ids = {str(node.get("id")) for node in graph.get("nodes", [])}
    issues = []
    for node in graph.get("nodes", []):
        data = node.get("data") or {}
        node_id = str(node.get("id"))
        for variable in data.get("variables") or []:
            if not isinstance(variable, dict):
                continue
            selector = variable.get("value_selector")
            if isinstance(selector, list) and selector:
                source = str(selector[0])
                if source not in node_ids and source not in ("sys", "env"):
                    issues.append({
                        "type": "missing_input_source",
                        "node_id": node_id,
                        "variable": variable.get("variable"),
                        "source": source,
                        "risk": "high",
                    })
        for text in flatten_strings(data):
            for ref in re.findall(r"\{\{#([^.#}]+)\.([^#}]+)#\}\}", text):
                source = ref[0]
                if source not in node_ids and source not in ("sys", "env"):
                    issues.append({"type": "missing_template_source", "node_id": node_id, "source": source, "reference": ".".join(ref), "risk": "high"})
    return issues


def workflow_pair_for_app(app):
    app_obj, out = fetch_app(app)
    if not app_obj:
        return None, None, {"error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    workflows = fetch_workflows(app_obj["id"])
    draft = next((wf for wf in workflows if wf["version"] == "draft"), None)
    live = next((wf for wf in workflows if wf["id"] == app_obj.get("workflow_id")), None)
    if not live:
        live = next((wf for wf in workflows if wf["version"] != "draft"), None)
    return draft, live, {"app": app_obj}


def semantic_diff_payload(app=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-semantic-diff", "error": "app is required"}
    draft, live, meta = workflow_pair_for_app(app)
    if meta.get("error"):
        return {"generated_at": now(), "kind": "dify-semantic-diff", **meta}
    if not draft or not live:
        return {"generated_at": now(), "kind": "dify-semantic-diff", **meta, "error": "draft/live workflow pair not found"}
    before_graph = parse_json_text(live.get("graph"), {"nodes": [], "edges": []})
    after_graph = parse_json_text(draft.get("graph"), {"nodes": [], "edges": []})
    changes = workflow_diff(before_graph, after_graph)
    risks = [item.get("risk", "low") for item in changes]
    risk = "high" if "high" in risks else "medium" if "medium" in risks else "low"
    return {
        "generated_at": now(),
        "kind": "dify-semantic-diff",
        **meta,
        "before": {"workflow_id": live["id"], "version": live["version"], "graph_hash": stable_hash(normalize_workflow_graph(before_graph))},
        "after": {"workflow_id": draft["id"], "version": draft["version"], "graph_hash": stable_hash(normalize_workflow_graph(after_graph))},
        "risk": risk,
        "change_count": len(changes),
        "changes": changes,
        "io_contract": io_contract_check(after_graph),
    }


def io_check_payload(app=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-io-contract-check", "error": "app is required"}
    draft, live, meta = workflow_pair_for_app(app)
    if meta.get("error"):
        return {"generated_at": now(), "kind": "dify-io-contract-check", **meta}
    workflow = draft or live
    graph = parse_json_text(workflow.get("graph"), {"nodes": [], "edges": []})
    issues = io_contract_check(graph)
    return {
        "generated_at": now(),
        "kind": "dify-io-contract-check",
        **meta,
        "workflow": {"id": workflow["id"], "version": workflow["version"]},
        "ok": not issues,
        "issue_count": len(issues),
        "issues": issues,
    }


def operation_contracts():
    base = {
        "install_plugin": {
            "target": "tenant/plugin package",
            "reads": ["tenant", "plugin package manifest", "plugin daemon status"],
            "writes": ["plugin package cache", "installed plugin state", "plugin runtime state"],
            "async": True,
            "idempotency": "package identifier may already be installed",
            "rollback": "B",
            "side_effects": ["local plugin runtime change"],
            "completion": ["upload complete", "decode available", "install task success", "plugin tools visible"],
        },
        "import_workflow": {
            "target": "app workflow draft",
            "reads": ["app", "workflow DSL", "referenced tools", "referenced datasets"],
            "writes": ["workflow draft"],
            "async": False,
            "idempotency": "depends on overwrite mode",
            "rollback": "A",
            "side_effects": [],
            "completion": ["draft graph saved", "semantic diff available", "IO contract check passes"],
        },
        "update_workflow": {
            "target": "workflow draft",
            "reads": ["current draft", "published workflow", "resource graph"],
            "writes": ["workflow draft"],
            "async": False,
            "idempotency": "content hash based",
            "rollback": "A",
            "side_effects": [],
            "completion": ["draft hash changed as planned", "IO contract check passes"],
        },
        "publish_app": {
            "target": "app live workflow",
            "reads": ["draft workflow", "published workflow", "impact graph", "replay report"],
            "writes": ["published workflow version", "app.workflow_id"],
            "async": False,
            "idempotency": "publishing identical draft should be no-op",
            "rollback": "B",
            "side_effects": ["live API behavior changes"],
            "completion": ["app.workflow_id points to new version", "live graph hash verified"],
        },
        "update_dataset": {
            "target": "dataset/document/index",
            "reads": ["dataset", "documents", "process rule", "embedding provider"],
            "writes": ["documents", "segments", "vector index", "indexing status"],
            "async": True,
            "idempotency": "document hash dependent",
            "rollback": "B",
            "side_effects": ["retrieval behavior changes"],
            "completion": ["indexing status completed", "dataset retrievable"],
        },
        "update_credential": {
            "target": "provider credential",
            "reads": ["provider", "credential owner", "usage graph"],
            "writes": ["encrypted credential config"],
            "async": False,
            "idempotency": "credential value dependent",
            "rollback": "C",
            "side_effects": ["model/tool calls may start or stop working"],
            "completion": ["credential saved", "provider validation succeeds", "dependent nodes can run"],
        },
    }
    return base


def contract_payload(name=None):
    contracts = operation_contracts()
    if name:
        contract = contracts.get(name)
        return {
            "generated_at": now(),
            "kind": "dify-operation-contract",
            "name": name,
            "found": bool(contract),
            "contract": contract,
        }
    return {
        "generated_at": now(),
        "kind": "dify-operation-contract-registry",
        "contracts": contracts,
    }


def profile_payload(app=None):
    steps = []
    outputs = {}
    profile_steps = [
        ("status", status_payload),
        ("snapshot", snapshot_payload),
        ("schema", schema_payload),
        ("contracts", contract_payload),
    ]
    if app:
        profile_steps.extend([
            ("resolve", lambda: resolve_resource_payload(app)),
            ("graph", lambda: resource_graph_payload(app)),
            ("semantic_diff", lambda: semantic_diff_payload(app)),
            ("io_check", lambda: io_check_payload(app)),
        ])
    for name, func in profile_steps:
        step, payload = timed_step(name, func)
        steps.append(step)
        outputs[name] = {
            "kind": payload.get("kind") if isinstance(payload, dict) else None,
            "summary": summarize_payload(payload),
        }
    return {
        "generated_at": now(),
        "kind": "dify-observability-profile",
        "app": app,
        "total_elapsed_ms": sum(step["elapsed_ms"] for step in steps),
        "steps": steps,
        "outputs": outputs,
    }


def summarize_payload(payload):
    if not isinstance(payload, dict):
        return {}
    kind = payload.get("kind")
    if kind == "dify-status":
        return {"score": payload.get("score"), "containers": len(payload.get("containers", [])), "probes": len(payload.get("probes", []))}
    if kind == "dify-resource-graph":
        graph = payload.get("graph") or {}
        return {
            "scope": payload.get("scope"),
            "app": (payload.get("app") or {}).get("name"),
            "nodes": len(graph.get("nodes", [])),
            "edges": len(graph.get("edges", [])),
            "workflows": len(payload.get("workflows", [])),
            "recent_runs": len(payload.get("recent_runs", [])),
        }
    if kind == "dify-semantic-diff":
        return {"risk": payload.get("risk"), "changes": payload.get("change_count"), "io_issues": len(payload.get("io_contract", []))}
    if kind == "dify-io-contract-check":
        return {"ok": payload.get("ok"), "issues": payload.get("issue_count")}
    if kind == "dify-recovery-check":
        return {
            "status": payload.get("status"),
            "endpoint_current": payload.get("endpoint_current"),
            "post_fix_runs": payload.get("post_fix_runs"),
            "post_fix_failures": payload.get("post_fix_failures"),
            "post_fix_http_failures": payload.get("post_fix_http_failures"),
            "historical_failure_debt": payload.get("historical_failure_debt"),
        }
    if kind == "dify-port-guard-10086-only":
        return {
            "status": payload.get("status"),
            "reason": (payload.get("decision") or {}).get("reason"),
            "required_context_port": payload.get("required_context_port"),
            "workflow_summary": payload.get("workflow_summary"),
            "checks": len(payload.get("checks") or []),
        }
    if kind == "dify-safe-bridge-check":
        return {
            "status": payload.get("status"),
            "reason": (payload.get("decision") or {}).get("reason"),
            "endpoint_summary": payload.get("endpoint_summary"),
            "bridge_report": payload.get("bridge_report"),
            "checks": len(payload.get("checks") or []),
        }
    if kind == "dify-replay-env-check":
        runtime = payload.get("runtime") or {}
        return {
            "status": payload.get("status"),
            "reason": (payload.get("decision") or {}).get("reason"),
            "db_container": runtime.get("db_container"),
            "api_base": runtime.get("api_base"),
            "runtime_fingerprint": runtime.get("runtime_fingerprint"),
            "matching_replay_report": (payload.get("matching_replay_report") or {}).get("path"),
            "checks": len(payload.get("checks") or []),
        }
    if kind == "dify-dataset-state":
        datasets = payload.get("datasets") or []
        return {
            "datasets": len(datasets),
            "documents": sum(int(item.get("documents") or 0) for item in datasets),
            "segments": sum(int(item.get("segments") or 0) for item in datasets),
        }
    if kind == "dify-capability-map":
        return {
            "status": payload.get("status"),
            "summary": payload.get("summary"),
            "secret_policy": payload.get("secret_policy"),
        }
    if kind == "dify-retrieval-map":
        return {
            "app": (payload.get("app") or {}).get("name"),
            "window": payload.get("window"),
            "summary": payload.get("summary"),
        }
    if kind == "dify-resource-readiness":
        return {
            "status": payload.get("status"),
            "reason": ((payload.get("decision") or {}).get("reason")),
            "surface": payload.get("surface"),
            "stored_at": payload.get("stored_at"),
        }
    if kind == "dify-resource-repair-plan":
        return {
            "status": payload.get("status"),
            "plan_id": payload.get("plan_id"),
            "summary": payload.get("summary"),
            "stored_at": payload.get("stored_at"),
            "elapsed_ms": ((payload.get("performance_trace") or {}).get("elapsed_ms")),
        }
    if kind in ("dify-resource-repair-run", "dify-envb-provider-runtime-repair", "dify-envb-plugin-repair", "dify-envb-dataset-index-check", "dify-envb-safe-bridge-repair-check"):
        return {
            "status": payload.get("status"),
            "operation_id": payload.get("operation_id"),
            "resource_type": payload.get("resource_type"),
            "target": payload.get("target"),
            "elapsed_ms": ((payload.get("performance_trace") or {}).get("elapsed_ms")),
            "stored_at": payload.get("stored_at"),
        }
    if kind == "dify-isolated-judge-evidence-bundle":
        return {
            "status": payload.get("status"),
            "evaluation_id": payload.get("evaluation_id"),
            "hard_gate_status": ((payload.get("hard_gate_snapshot") or {}).get("status")),
            "missing_evidence": payload.get("missing_evidence"),
            "stored_at": payload.get("stored_at"),
        }
    if kind == "dify-isolated-judge-result-wrapper":
        result = payload.get("result") or {}
        return {
            "status": payload.get("status"),
            "judge_id": payload.get("judge_id"),
            "overall": ((result.get("overall") or {}).get("status")),
            "experience_rating": ((result.get("agent_dify_experience_improvement") or {}).get("rating")),
            "experience_score": ((result.get("agent_dify_experience_improvement") or {}).get("score")),
            "stored_at": payload.get("stored_at"),
        }
    if kind == "dify-publication-gate":
        coverage = next((item for item in payload.get("checks") or [] if item.get("name") == "coverage"), {})
        return {
            "status": payload.get("status"),
            "reason": ((payload.get("decision") or {}).get("reason")),
            "coverage_status": coverage.get("status"),
            "required_surfaces": ((coverage.get("evidence") or {}).get("required_surfaces")),
            "waived_surfaces": ((coverage.get("evidence") or {}).get("waived_surfaces")),
        }
    if kind == "dify-schema-map":
        return {"ok": payload.get("ok"), "tables": len(payload.get("tables", {}))}
    if kind == "dify-operation-contract-registry":
        return {"contracts": sorted(payload.get("contracts", {}).keys())}
    if kind == "dify-operation-contract":
        return {"name": payload.get("name"), "found": payload.get("found")}
    return {"error": payload.get("error")} if payload.get("error") else {}


def observe_sample_payload(app=None):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    status = status_payload()
    graph_summary = None
    diff_summary = None
    io_summary = None
    if app:
        graph_summary = summarize_payload(resource_graph_payload(app))
        diff_summary = summarize_payload(semantic_diff_payload(app))
        io_summary = summarize_payload(io_check_payload(app))
    sample = {
        "generated_at": now(),
        "kind": "dify-observability-sample",
        "app": app,
        "status": summarize_payload(status),
        "containers": [
            {
                "name": item.get("name"),
                "status": item.get("status"),
                "health": item.get("health"),
                "restart_count": item.get("restart_count"),
            }
            for item in status.get("containers", [])
        ],
        "probes": [
            {"label": item.get("label"), "ok": item.get("ok"), "elapsed_ms": item.get("elapsed_ms")}
            for item in status.get("probes", [])
        ],
        "graph": graph_summary,
        "diff": diff_summary,
        "io": io_summary,
    }
    path = DATA_DIR / "health.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(sample, ensure_ascii=False, sort_keys=True) + "\n")
    sample["stored_at"] = str(path)
    return sample


def observe_tail_payload(limit=50):
    path = DATA_DIR / "health.jsonl"
    if not path.exists():
        return {"generated_at": now(), "kind": "dify-observability-timeline", "path": str(path), "samples": []}
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    selected = lines[-int(limit):]
    samples = []
    for line in selected:
        try:
            samples.append(json.loads(line))
        except json.JSONDecodeError:
            samples.append({"parse_error": True, "raw": line[:500]})
    return {
        "generated_at": now(),
        "kind": "dify-observability-timeline",
        "path": str(path),
        "count": len(samples),
        "samples": samples,
    }


def logs_payload(service="api", since="10m", grep=None, tail=200):
    services = [item.strip() for item in (service or "api").split(",") if item.strip()]
    results = []
    for svc in services:
        container = LOG_SERVICES.get(svc, svc)
        cmd = ["sudo", "docker", "logs", "--since", since, "--tail", str(int(tail)), container]
        out = run(cmd, timeout=30)
        lines = (out["stdout"] + ("\n" + out["stderr"] if out["stderr"] else "")).splitlines()
        if grep:
            needle = grep.lower()
            lines = [line for line in lines if needle in line.lower()]
        errorish = [line for line in lines if re.search(r"error|exception|traceback|failed|fatal", line, re.I)]
        results.append({
            "service": svc,
            "container": container,
            "ok": out["ok"],
            "line_count": len(lines),
            "errorish_count": len(errorish),
            "errorish_sample": errorish[-20:],
            "lines": lines[-int(tail):],
        })
    return {
        "generated_at": now(),
        "kind": "dify-log-summary",
        "since": since,
        "grep": grep,
        "tail": int(tail),
        "results": results,
    }


def bundle_payload(app=None):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    BUNDLE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    bundle_root = DATA_DIR / f"bundle-{stamp}"
    bundle_root.mkdir(parents=True, exist_ok=True)
    artifacts = {
        "status.json": status_payload(),
        "snapshot.json": snapshot_payload(),
        "schema.json": schema_payload(),
        "contracts.json": contract_payload(),
        "profile.json": profile_payload(app),
        "logs.json": logs_payload(service="api,worker,plugin,nginx", since="15m", tail=120),
        "state-inventory.json": state_inventory_payload(app),
        "dataset-state.json": dataset_state_payload(app=app) if app else dataset_state_payload(),
        "plugin-state.json": plugin_state_payload(),
        "risk-scan.json": risk_scan_payload(app),
        "drift-detect.json": drift_detect_payload(app),
        "hotspots.json": hotspots_payload(app) if app else {"error": "app not provided"},
        "http-node-report.json": http_node_report_payload(app) if app else {"error": "app not provided"},
        "endpoint-map.json": endpoint_map_payload(app) if app else {"error": "app not provided"},
        "retrieval-map.json": retrieval_map_payload(app) if app else {"error": "app not provided"},
        "replay-cases.json": replay_cases_payload(app) if app else {"error": "app not provided"},
        "recovery-check.json": recovery_check_payload(app) if app else {"error": "app not provided"},
        "ledger.json": ledger_tail_payload(50),
        "app-report.json": app_observability_report_payload(app, "fresh") if app else {"error": "app not provided"},
        "preflight-publish-app.json": preflight_payload("publish_app", app, "cached") if app else {"error": "app not provided"},
        "preflight-update-workflow.json": preflight_payload("update_workflow", app, "cached") if app else {"error": "app not provided"},
    }
    if app:
        artifacts.update({
            "graph.json": resource_graph_payload(app),
            "semantic-diff.json": semantic_diff_payload(app),
            "io-check.json": io_check_payload(app),
        })
    for name, payload in artifacts.items():
        (bundle_root / name).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    archive = BUNDLE_DIR / f"dify-observability-{stamp}.tgz"
    with tarfile.open(archive, "w:gz") as tar:
        for file_path in sorted(bundle_root.iterdir()):
            tar.add(file_path, arcname=f"bundle-{stamp}/{file_path.name}")
    return {
        "generated_at": now(),
        "kind": "dify-observability-bundle",
        "app": app,
        "archive": str(archive),
        "artifact_dir": str(bundle_root),
        "files": sorted(artifacts.keys()),
        "size_bytes": archive.stat().st_size,
    }


def count_by(table, column, where="true"):
    rows, _ = psql_rows(f"select coalesce({column}, '<null>'), count(*)::text from {table} where {where} group by {column} order by count(*) desc;")
    return [{"value": row[0], "count": int(row[1])} for row in rows if len(row) >= 2 and row[1].isdigit()]


def scalar_count(table, where="true"):
    row, _ = first_row(f"select count(*)::text from {table} where {where};")
    return int(row[0]) if row and row[0].isdigit() else None


def state_inventory_payload(app=None):
    app_obj = None
    app_where = "true"
    if app:
        app_obj, out = fetch_app(app)
        if not app_obj:
            return {"generated_at": now(), "kind": "dify-state-inventory", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
        app_where = f"app_id={sql_quote(app_obj['id'])}"
    status = status_payload()
    redis = run(["sudo", "docker", "exec", LOG_SERVICES["redis"], "sh", "-lc", "redis-cli INFO keyspace 2>/dev/null; redis-cli DBSIZE 2>/dev/null"], timeout=10)
    celery_rows, _ = psql_rows("select status, count(*)::text from celery_taskmeta group by status order by count(*) desc;")
    workflow_where = app_where
    dataset_ids = []
    if app_obj:
        dataset_ids = [item["id"] for item in app_datasets(app_obj["id"])]
    dataset_where = "true"
    if dataset_ids:
        dataset_where = "dataset_id in (" + ",".join(sql_quote(item) for item in dataset_ids) + ")"
    doc_recent, _ = psql_rows(f"""
        select id, dataset_id, name, indexing_status, enabled::text, archived::text, error, updated_at::text
        from documents
        where {dataset_where}
        order by updated_at desc nulls last
        limit 20;
    """)
    slow_runs, _ = psql_rows(f"""
        select id, status, elapsed_time::text, total_tokens::text, error, created_at::text
        from workflow_runs
        where {workflow_where}
        order by created_at desc
        limit 20;
    """)
    return {
        "generated_at": now(),
        "kind": "dify-state-inventory",
        "app": app_obj,
        "containers": summarize_payload(status),
        "container_states": [
            {"name": c.get("name"), "status": c.get("status"), "health": c.get("health"), "restart_count": c.get("restart_count")}
            for c in status.get("containers", [])
        ],
        "redis": {
            "ok": redis["ok"],
            "summary": redis["stdout"].splitlines()[:20],
        },
        "celery": {
            "taskmeta_by_status": [{"status": row[0], "count": int(row[1])} for row in celery_rows if len(row) >= 2 and row[1].isdigit()],
        },
        "workflows": {
            "runs_by_status": count_by("workflow_runs", "status", workflow_where),
            "node_executions_by_status": count_by("workflow_node_executions", "status", workflow_where),
            "recent_runs": [
                {"id": row[0], "status": row[1], "elapsed_time": row[2], "total_tokens": row[3], "error": row[4], "created_at": row[5]}
                for row in slow_runs
            ],
        },
        "datasets": {
            "scope_dataset_ids": dataset_ids,
            "documents_total": scalar_count("documents", dataset_where),
            "documents_by_indexing_status": count_by("documents", "indexing_status", dataset_where),
            "segments_total": scalar_count("document_segments", dataset_where),
            "segments_by_status": count_by("document_segments", "status", dataset_where),
            "recent_documents": [
                {"id": row[0], "dataset_id": row[1], "name": row[2], "indexing_status": row[3], "enabled": row[4], "archived": row[5], "error": row[6], "updated_at": row[7]}
                for row in doc_recent
            ],
        },
    }


def workflow_run_trace_payload(run_id):
    if not run_id:
        return {"generated_at": now(), "kind": "dify-run-trace", "error": "run_id is required"}
    row, out = first_row(f"""
        select id, tenant_id, app_id, workflow_id, type, triggered_from, version, inputs, status, outputs, error,
               elapsed_time::text, total_tokens::text, total_steps::text, created_at::text, finished_at::text
        from workflow_runs
        where id={sql_quote(run_id)}
        limit 1;
    """)
    if not row:
        return {"generated_at": now(), "kind": "dify-run-trace", "error": "workflow run not found", "run_id": run_id, "db_error": out.get("stderr", "")}
    row = row + [""] * (16 - len(row))
    nodes, _ = psql_rows(f"""
        select id, index::text, predecessor_node_id, node_id, node_type, title, status, error,
               elapsed_time::text, created_at::text, finished_at::text, inputs, process_data, outputs, execution_metadata
        from workflow_node_executions
        where workflow_run_id={sql_quote(run_id)}
        order by index asc, created_at asc;
    """, timeout=60)
    parsed_nodes = []
    for item in nodes:
        item = item + [""] * (15 - len(item))
        parsed_nodes.append({
            "id": item[0],
            "index": int(item[1]) if item[1].isdigit() else None,
            "predecessor_node_id": item[2],
            "node_id": item[3],
            "node_type": item[4],
            "title": item[5],
            "status": item[6],
            "error": item[7],
            "elapsed_time": item[8],
            "created_at": item[9],
            "finished_at": item[10],
            "inputs_summary": summarize_json_text(item[11]),
            "process_summary": summarize_json_text(item[12]),
            "outputs_summary": summarize_json_text(item[13]),
            "metadata_summary": summarize_json_text(item[14]),
        })
    ok_statuses = {"succeeded", "success", "completed"}
    failing = [item for item in parsed_nodes if (item.get("status") and item.get("status") not in ok_statuses) or item.get("error")]
    return {
        "generated_at": now(),
        "kind": "dify-run-trace",
        "run": {
            "id": row[0],
            "tenant_id": row[1],
            "app_id": row[2],
            "workflow_id": row[3],
            "type": row[4],
            "triggered_from": row[5],
            "version": row[6],
            "inputs_summary": summarize_json_text(row[7]),
            "status": row[8],
            "outputs_summary": summarize_json_text(row[9]),
            "error": row[10],
            "elapsed_time": row[11],
            "total_tokens": row[12],
            "total_steps": row[13],
            "created_at": row[14],
            "finished_at": row[15],
        },
        "node_count": len(parsed_nodes),
        "failing_nodes": failing,
        "nodes": parsed_nodes,
    }


def dataset_state_payload(dataset=None, app=None):
    where = "true"
    dataset_obj = None
    if dataset:
        if UUID_RE.match(dataset):
            where = f"d.id={sql_quote(dataset)}"
        else:
            where = f"d.name ilike {sql_quote(dataset)}"
    elif app:
        app_obj, out = fetch_app(app)
        if not app_obj:
            return {"generated_at": now(), "kind": "dify-dataset-state", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
        ids = [item["id"] for item in app_datasets(app_obj["id"])]
        where = "d.id in (" + ",".join(sql_quote(item) for item in ids) + ")" if ids else "false"
    rows, _ = psql_rows(f"""
        select d.id, d.name, d.indexing_technique, d.embedding_model_provider, d.embedding_model,
               count(distinct doc.id)::text,
               count(distinct seg.id)::text,
               coalesce(sum(seg.tokens), 0)::text,
               max(doc.updated_at)::text
        from datasets d
        left join documents doc on doc.dataset_id=d.id
        left join document_segments seg on seg.dataset_id=d.id
        where {where}
        group by d.id, d.name, d.indexing_technique, d.embedding_model_provider, d.embedding_model
        order by d.name
        limit 50;
    """, timeout=60)
    datasets = []
    for row in rows:
        row = row + [""] * (9 - len(row))
        dsid = row[0]
        datasets.append({
            "id": dsid,
            "name": row[1],
            "indexing_technique": row[2],
            "embedding_model_provider": row[3],
            "embedding_model": row[4],
            "documents": int(row[5]),
            "segments": int(row[6]),
            "segment_tokens": int(row[7]),
            "last_document_update": row[8],
            "documents_by_status": count_by("documents", "indexing_status", f"dataset_id={sql_quote(dsid)}"),
            "segments_by_status": count_by("document_segments", "status", f"dataset_id={sql_quote(dsid)}"),
        })
    return {"generated_at": now(), "kind": "dify-dataset-state", "datasets": datasets}


def plugin_state_payload():
    perms, _ = psql_rows("select tenant_id, install_permission, debug_permission from account_plugin_permissions order by tenant_id;")
    strategies, _ = psql_rows("select tenant_id, strategy_setting, upgrade_mode, updated_at::text from tenant_plugin_auto_upgrade_strategies order by updated_at desc nulls last;")
    tools = {}
    for key, table, col in [
        ("builtin", "tool_builtin_providers", "provider"),
        ("api", "tool_api_providers", "name"),
        ("workflow", "tool_workflow_providers", "name"),
    ]:
        rows, _ = psql_rows(f"select {col}, count(*)::text from {table} group by {col} order by count(*) desc limit 50;")
        tools[key] = [{"name": row[0], "count": int(row[1])} for row in rows if len(row) >= 2 and row[1].isdigit()]
    daemon = plugin_diagnose_payload()
    return {
        "generated_at": now(),
        "kind": "dify-plugin-state",
        "daemon": daemon.get("daemon"),
        "probes": daemon.get("probes"),
        "permissions": [{"tenant_id": row[0], "install_permission": row[1], "debug_permission": row[2]} for row in perms],
        "auto_upgrade_strategies": [{"tenant_id": row[0], "strategy_setting": row[1], "upgrade_mode": row[2], "updated_at": row[3]} for row in strategies],
        "tool_provider_counts": tools,
    }


def add_risk(risks, level, category, message, evidence=None, action=None):
    weights = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    risks.append({
        "level": level,
        "weight": weights.get(level, 0),
        "category": category,
        "message": message,
        "evidence": evidence or {},
        "suggested_action": action or "",
    })


def risk_scan_payload(app=None, endpoints=None, retrieval=None, recovery=None):
    risks = []
    state = state_inventory_payload(app)
    if state.get("error"):
        add_risk(risks, "high", "identity", "Target app could not be resolved.", {"error": state.get("error"), "query": app}, "Resolve the target before any operation.")
        return risk_result(app, risks, {"state": state})

    for container in state.get("container_states", []):
        name = container.get("name")
        if name == "docker-init_permissions-1":
            continue
        if container.get("status") != "running":
            add_risk(risks, "critical", "runtime", f"{name} is not running.", container, "Do not mutate Dify until core containers are healthy.")
        elif container.get("health") not in ("healthy", "none"):
            add_risk(risks, "high", "runtime", f"{name} health is {container.get('health')}.", container, "Inspect container logs and healthcheck.")
        if (container.get("restart_count") or 0) > 0:
            add_risk(risks, "medium", "runtime", f"{name} has restarted {container.get('restart_count')} times.", container, "Check recent logs before publishing changes.")

    recovery = recovery if recovery is not None else recovery_check_payload(app) if app else None
    recovery_status = (recovery or {}).get("status")
    current_recovered = recovery_status == "provisional_pass"

    run_counts = {item["value"]: item["count"] for item in state.get("workflows", {}).get("runs_by_status", [])}
    failed = run_counts.get("failed", 0)
    succeeded = run_counts.get("succeeded", 0) + run_counts.get("success", 0)
    total = failed + succeeded
    if current_recovered and failed:
        add_risk(
            risks,
            "medium",
            "historical_workflow_runs",
            "Historical workflow failure share is high, but post-fix recovery currently passes.",
            {"failed": failed, "succeeded": succeeded, "recovery": summarize_recovery_for_risk(recovery)},
            "Keep historical debt visible; rely on post-fix gates for current recovery.",
        )
    elif total and failed / total >= 0.2:
        add_risk(risks, "high", "workflow_runs", "Recent/history workflow failure share is high.", {"failed": failed, "succeeded": succeeded}, "Trace representative failed runs before changing workflow.")
    elif failed:
        add_risk(risks, "medium", "workflow_runs", "Workflow has failed runs.", {"failed": failed, "succeeded": succeeded}, "Run fingerprint on recent failures.")

    node_counts = {item["value"]: item["count"] for item in state.get("workflows", {}).get("node_executions_by_status", [])}
    if node_counts.get("failed", 0) and current_recovered:
        add_risk(
            risks,
            "medium",
            "historical_node_executions",
            "Historical node failures exist, but post-fix node executions currently pass.",
            {"node_counts": node_counts, "recovery": summarize_recovery_for_risk(recovery)},
            "Keep historical node debt visible; inspect only if post-fix failures recur.",
        )
    elif node_counts.get("failed", 0):
        add_risk(risks, "medium", "node_executions", "Workflow node executions include failures.", node_counts, "Use trace-run to identify failing node types.")

    doc_counts = {item["value"]: item["count"] for item in state.get("datasets", {}).get("documents_by_indexing_status", [])}
    incomplete = sum(count for key, count in doc_counts.items() if key not in ("completed", "complete", "indexed"))
    if incomplete:
        add_risk(risks, "high", "dataset_indexing", "Dataset has documents that are not fully indexed.", doc_counts, "Wait for indexing or inspect document errors before publishing.")

    diff = semantic_diff_payload(app) if app else None
    if diff and not diff.get("error"):
        if diff.get("risk") == "high":
            add_risk(risks, "high", "change", "Draft/live semantic diff contains high-risk changes.", summarize_payload(diff), "Require IO check, replay, and human review before publish.")
        elif diff.get("change_count", 0) > 0:
            add_risk(risks, "medium", "change", "Draft differs from live workflow.", summarize_payload(diff), "Review semantic diff before publish.")
        if diff.get("io_contract"):
            add_risk(risks, "high", "io_contract", "IO contract issues detected.", {"issues": diff.get("io_contract")[:10]}, "Fix broken references before running or publishing.")

    plugin = plugin_state_payload()
    daemon = plugin.get("daemon") or {}
    if not daemon.get("has_plugin_daemon_key"):
        add_risk(risks, "high", "plugin", "Plugin daemon key is not readable.", daemon, "Fix plugin daemon environment before plugin operations.")
    for probe in plugin.get("probes") or []:
        if not probe.get("ok"):
            add_risk(risks, "high", "plugin", "Plugin daemon probe failed.", probe, "Inspect plugin daemon and api container networking.")

    endpoints = endpoints if endpoints is not None else endpoint_map_payload(app) if app else None
    if endpoints and not endpoints.get("error"):
        blocking = [item for item in endpoints.get("endpoints", []) if item.get("operation_gate_hint") == "block"]
        review = [item for item in endpoints.get("endpoints", []) if item.get("operation_gate_hint") == "review"]
        if current_recovered and (blocking or review):
            add_risk(
                risks,
                "medium",
                "historical_endpoint_dependency",
                "Endpoint history has failures, but current endpoint and post-fix run proof pass.",
                {"summary": endpoints.get("summary"), "recovery": summarize_recovery_for_risk(recovery)},
                "Treat as historical debt unless recovery-check regresses.",
            )
        elif blocking:
            add_risk(
                risks,
                "critical",
                "endpoint_dependency",
                "HTTP workflow endpoints have fatal failing nodes and missing or mismatched local listeners.",
                {"summary": endpoints.get("summary"), "endpoints": summarize_endpoint_risks(blocking)},
                "Fix endpoint binding/reachability before publishing or changing live behavior.",
            )
        elif review:
            add_risk(
                risks,
                "medium",
                "endpoint_dependency",
                "HTTP workflow endpoints need reachability review.",
                {"summary": endpoints.get("summary"), "endpoints": summarize_endpoint_risks(review)},
                "Inspect endpoint map before mutating dependent workflows.",
            )

    retrieval = retrieval if retrieval is not None else retrieval_map_payload(app) if app else None
    if retrieval and not retrieval.get("error"):
        summary = retrieval.get("summary") or {}
        if summary.get("worst_gate") == "block":
            add_risk(
                risks,
                "critical",
                "retrieval_dependency",
                "Retrieval dependencies have blocking dataset or runtime failures.",
                {"summary": summary, "nodes": summarize_retrieval_risks(retrieval.get("nodes", []))},
                "Fix retrieval dependencies before publishing or changing live behavior.",
            )
        elif summary.get("worst_gate") == "review":
            add_risk(
                risks,
                "medium",
                "retrieval_dependency",
                "Retrieval dependencies need quality or indexing review.",
                {"summary": summary, "nodes": summarize_retrieval_risks(retrieval.get("nodes", []))},
                "Inspect retrieval map before mutating dependent workflows.",
            )

    layered = layered_risk_summary(risks, recovery)
    return risk_result(app, risks, {"state": state, "diff": diff, "plugin": summarize_payload(plugin), "endpoints": summarize_payload(endpoints) if endpoints else None, "retrieval": summarize_payload(retrieval) if retrieval else None, "recovery": summarize_payload(recovery) if recovery else None, "layered": layered}, layered=layered)


def summarize_recovery_for_risk(recovery):
    return {
        "status": (recovery or {}).get("status"),
        "endpoint_current": (recovery or {}).get("endpoint_current"),
        "post_fix_runs": (recovery or {}).get("post_fix_runs"),
        "post_fix_failures": (recovery or {}).get("post_fix_failures"),
        "post_fix_http_failures": (recovery or {}).get("post_fix_http_failures"),
        "since": (recovery or {}).get("since"),
    }


def layered_risk_summary(risks, recovery):
    historical_categories = {"historical_workflow_runs", "historical_node_executions", "historical_endpoint_dependency"}
    historical = [risk for risk in risks if risk.get("category") in historical_categories]
    current = [risk for risk in risks if risk.get("category") not in historical_categories]
    current_max = max((risk.get("weight", 0) for risk in current), default=0)
    historical_max = max((risk.get("weight", 0) for risk in historical), default=0)
    return {
        "current_status": risk_status_from_weight(current_max),
        "historical_status": risk_status_from_weight(historical_max),
        "post_fix_status": (recovery or {}).get("status"),
        "current_risk_count": len(current),
        "historical_risk_count": len(historical),
    }


def risk_status_from_weight(weight):
    return "block" if weight >= 4 else "review" if weight >= 3 else "warn" if weight >= 2 else "ok"


def summarize_endpoint_risks(endpoints):
    return [
        {
            "url": item.get("url"),
            "listener_status": (item.get("listener_analysis") or {}).get("status"),
            "reason": (item.get("listener_analysis") or {}).get("reason"),
            "gate": item.get("operation_gate_hint"),
            "nodes": [{"node_id": node.get("node_id"), "title": node.get("title")} for node in item.get("nodes", [])[:5]],
            "same_port_listeners": (item.get("listener_analysis") or {}).get("same_port_listeners", [])[:5],
        }
        for item in endpoints[:5]
    ]


def summarize_retrieval_risks(nodes):
    return [
        {
            "node_id": item.get("node_id"),
            "title": item.get("title"),
            "gate": item.get("gate"),
            "dataset_health": item.get("dataset_health"),
            "runtime": {
                "failure_rate": (item.get("runtime") or {}).get("failure_rate"),
                "empty_result_rate": (item.get("runtime") or {}).get("empty_result_rate"),
                "avg_result_count": (item.get("runtime") or {}).get("avg_result_count"),
                "avg_score": (item.get("runtime") or {}).get("avg_score"),
            },
            "dataset_refs": item.get("dataset_refs"),
            "next_action": item.get("next_action"),
        }
        for item in nodes
        if item.get("gate") in ("block", "review")
    ][:5]


def risk_result(app, risks, evidence, layered=None):
    ordered = sorted(risks, key=lambda item: item["weight"], reverse=True)
    max_weight = ordered[0]["weight"] if ordered else 0
    status = "block" if max_weight >= 4 else "review" if max_weight >= 3 else "warn" if max_weight >= 2 else "ok"
    if layered and layered.get("post_fix_status") == "provisional_pass" and layered.get("current_status") in ("ok", "warn"):
        status = layered.get("current_status")
    return {
        "generated_at": now(),
        "kind": "dify-risk-scan",
        "app": app,
        "status": status,
        "layered_status": layered or {},
        "risk_count": len(ordered),
        "risks": ordered,
        "evidence_summary": evidence,
    }


def drift_fingerprint_payload(app=None):
    status = status_payload()
    payload = {
        "app": app,
        "status_score": status.get("score"),
        "containers": [
            {"name": c.get("name"), "status": c.get("status"), "health": c.get("health"), "restart_count": c.get("restart_count")}
            for c in status.get("containers", [])
        ],
        "contracts_hash": stable_hash(contract_payload().get("contracts", {})),
    }
    if app:
        graph = resource_graph_payload(app)
        diff = semantic_diff_payload(app)
        io = io_check_payload(app)
        datasets = dataset_state_payload(app=app)
        payload.update({
            "app_id": (graph.get("app") or {}).get("id"),
            "app_name": (graph.get("app") or {}).get("name"),
            "graph_summary": summarize_payload(graph),
            "workflow_hashes": [
                {"id": wf.get("id"), "version": wf.get("version"), "graph_hash": wf.get("graph_hash"), "node_count": wf.get("node_count"), "edge_count": wf.get("edge_count")}
                for wf in graph.get("workflows", [])
            ],
            "diff_summary": summarize_payload(diff),
            "io_summary": summarize_payload(io),
            "dataset_summary": [
                {"id": ds.get("id"), "documents": ds.get("documents"), "segments": ds.get("segments"), "documents_by_status": ds.get("documents_by_status"), "segments_by_status": ds.get("segments_by_status")}
                for ds in datasets.get("datasets", [])
            ],
        })
    payload["fingerprint"] = stable_hash(payload)
    return payload


def drift_sample_payload(app=None):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    sample = {
        "generated_at": now(),
        "kind": "dify-drift-sample",
        **drift_fingerprint_payload(app),
    }
    path = DATA_DIR / "drift.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(sample, ensure_ascii=False, sort_keys=True) + "\n")
    sample["stored_at"] = str(path)
    return sample


def drift_detect_payload(app=None, limit=20):
    path = DATA_DIR / "drift.jsonl"
    if not path.exists():
        return {"generated_at": now(), "kind": "dify-drift-detect", "app": app, "samples": [], "changes": [], "message": "no drift samples yet"}
    samples = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if app is None or item.get("app") == app or item.get("app_id") == app or item.get("app_name") == app:
            samples.append(item)
    samples = samples[-int(limit):]
    changes = []
    if len(samples) >= 2:
        before, after = samples[-2], samples[-1]
        if before.get("fingerprint") != after.get("fingerprint"):
            changes.extend(compare_drift_samples(before, after))
    return {
        "generated_at": now(),
        "kind": "dify-drift-detect",
        "app": app,
        "sample_count": len(samples),
        "latest_fingerprint": samples[-1].get("fingerprint") if samples else None,
        "changed": bool(changes),
        "changes": changes,
        "samples": [{"generated_at": item.get("generated_at"), "fingerprint": item.get("fingerprint"), "app": item.get("app"), "app_name": item.get("app_name")} for item in samples],
    }


def compare_drift_samples(before, after):
    changes = []
    for key in ("status_score", "containers", "workflow_hashes", "diff_summary", "io_summary", "dataset_summary"):
        if before.get(key) != after.get(key):
            changes.append({"field": key, "before": before.get(key), "after": after.get(key)})
    return changes


def failure_fingerprint_payload(run_id):
    trace = workflow_run_trace_payload(run_id)
    if trace.get("error"):
        return {"generated_at": now(), "kind": "dify-failure-fingerprint", "run_id": run_id, "error": trace.get("error"), "trace": trace}
    fingerprints = []
    evidence = []
    for node in trace.get("failing_nodes", []):
        text = " ".join(str(node.get(key) or "") for key in ("node_type", "title", "error"))
        lower = text.lower()
        if "401" in lower or "unauthorized" in lower or "auth" in lower:
            label = "credential_or_auth_failure"
        elif "timeout" in lower or "timed out" in lower:
            label = "external_timeout"
        elif node.get("node_type") == "http-request":
            label = "http_request_node_failure"
        elif "plugin" in lower:
            label = "plugin_runtime_failure"
        elif "schema" in lower or "variable" in lower or "required" in lower:
            label = "io_contract_or_schema_failure"
        elif node.get("node_type") in ("knowledge-retrieval", "retrieval"):
            label = "dataset_retrieval_failure"
        else:
            label = "workflow_node_failure"
        fingerprints.append(label)
        evidence.append({
            "node_id": node.get("node_id"),
            "node_type": node.get("node_type"),
            "title": node.get("title"),
            "status": node.get("status"),
            "error": node.get("error"),
            "elapsed_time": node.get("elapsed_time"),
        })
    counts = {label: fingerprints.count(label) for label in sorted(set(fingerprints))}
    primary = max(counts, key=counts.get) if counts else ("run_succeeded" if trace.get("run", {}).get("status") in ("succeeded", "success") else "unknown")
    return {
        "generated_at": now(),
        "kind": "dify-failure-fingerprint",
        "run_id": run_id,
        "primary": primary,
        "fingerprints": counts,
        "run": trace.get("run"),
        "evidence": evidence,
        "suggested_next_checks": suggested_checks(primary),
    }


def suggested_checks(primary):
    checks = {
        "http_request_node_failure": ["inspect node error text", "check external endpoint reachability", "check node input variables", "correlate api/worker logs around run time"],
        "credential_or_auth_failure": ["validate provider/tool credential", "check tenant credential owner", "look for 401/403 in node logs"],
        "external_timeout": ["check external API latency", "review timeout settings", "retry with reduced payload"],
        "plugin_runtime_failure": ["check plugin daemon logs", "verify plugin runtime status", "check tool schema compatibility"],
        "io_contract_or_schema_failure": ["run check-io", "inspect upstream output keys", "compare semantic diff"],
        "dataset_retrieval_failure": ["check dataset indexing state", "inspect document/segment status", "verify dataset binding"],
    }
    return checks.get(primary, ["inspect run trace", "correlate worker/api/plugin logs", "compare recent successful runs"])


def latest_failed_run_id(app_id):
    row, _ = first_row(f"""
        select id
        from workflow_runs
        where app_id={sql_quote(app_id)} and status='failed'
        order by created_at desc
        limit 1;
    """)
    return row[0] if row else None


def latest_successful_run_id(app_id):
    row, _ = first_row(f"""
        select id
        from workflow_runs
        where app_id={sql_quote(app_id)} and status in ('succeeded', 'success')
        order by created_at desc
        limit 1;
    """)
    return row[0] if row else None


def write_operation_state(app_id, snapshot=None, preflight_lite=None, proof=None, report=None, source="manual"):
    if not app_id:
        return None
    path = operation_state_path_for(app_id)
    payload = read_json_file(path) if path.exists() else {}
    if not payload:
        payload = {"kind": "dify-operation-state", "app_id": app_id}
    payload["generated_at"] = now()
    payload["source"] = source
    if report is not None:
        payload["report_meta"] = {
            "generated_at": (report or {}).get("generated_at"),
            "path": str(report_path_for(app_id)),
        }
    if proof is not None:
        payload["proof_meta"] = {
            "generated_at": (proof or {}).get("generated_at"),
            "status": (proof or {}).get("status"),
        }
    if snapshot is not None:
        payload["snapshot_state"] = (snapshot or {}).get("state") or {}
        payload["operation_decision"] = (snapshot or {}).get("decision")
    if preflight_lite is not None:
        payload["preflight_lite_decision"] = (preflight_lite or {}).get("decision")
    write_json_file(path, payload)
    return payload


# --- functions used in observe.py but defined in higher-layer modules ---
# Real implementations shadow these stubs once executor/replay/policy/proof are imported.

def proof_is_expired(proof, at=None):
    expires = parse_iso_ts((proof.get("validity") or {}).get("expires_at"))
    if not expires:
        return False
    current = parse_iso_ts(at or now()) or dt.datetime.utcnow().replace(tzinfo=dt.timezone.utc)
    return current > expires


def classify_dataset_health(datasets):
    if datasets.get("error"):
        return "warn"
    for ds in datasets.get("datasets", []):
        bad_docs = [item for item in ds.get("documents_by_status", []) if item.get("value") not in ("completed", "complete", "indexed")]
        bad_segments = [item for item in ds.get("segments_by_status", []) if item.get("value") not in ("completed", "complete", "indexed", "")]
        if bad_docs or bad_segments:
            return "warn"
    return "ok"


def classify_plugin_health(plugins):
    daemon = plugins.get("daemon") or {}
    if not daemon.get("has_plugin_daemon_key"):
        return "warn"
    if any(not probe.get("ok") for probe in plugins.get("probes") or []):
        return "warn"
    return "ok"


def classify_queue_health(state):
    celery = state.get("celery", {}).get("taskmeta_by_status", [])
    failed = sum(item.get("count", 0) for item in celery if item.get("status") in ("FAILURE", "failed"))
    return "warn" if failed else "ok"


def choose_next_best_action(risk, fingerprint, diff, io, failed_run_id):
    if io.get("issue_count", 0):
        return f"Run check-io and fix {io.get('issue_count')} IO issue(s)."
    if fingerprint and fingerprint.get("primary") and fingerprint.get("primary") != "run_succeeded":
        return f"Run trace-run {failed_run_id} and inspect {fingerprint.get('primary')} evidence."
    if diff.get("change_count", 0):
        return "Review semantic diff before any publish."
    if risk.get("status") in ("review", "block"):
        return "Review top risks before mutating this app."
    return "No immediate blocker detected; use preflight before writes."


def decision_reason(readiness, risk):
    top = (risk.get("risks") or [{}])[0]
    if readiness == "ok":
        return "No blocking risk detected by current observability checks."
    if top:
        return f"{top.get('level', 'risk')} {top.get('category', 'risk')}: {top.get('message', '')}"
    return "Risk scan requested review."


def summarize_datasets_for_report(datasets):
    return [
        {
            "id": ds.get("id"),
            "name": ds.get("name"),
            "documents": ds.get("documents"),
            "segments": ds.get("segments"),
            "documents_by_status": ds.get("documents_by_status"),
            "segments_by_status": ds.get("segments_by_status"),
        }
        for ds in datasets.get("datasets", [])
    ]


def recommended_probes_for_report(app_id, failed_run_id, readiness):
    probes = [f"dify-brain risk {app_id}", f"dify-brain diff-workflow {app_id}", f"dify-brain check-io {app_id}"]
    if failed_run_id:
        probes.append(f"dify-brain trace-run {failed_run_id}")
        probes.append(f"dify-brain fingerprint-run {failed_run_id}")
    if readiness in ("review", "block"):
        probes.append(f"dify-brain logs --service api,worker,plugin --since 15m --tail 200")
        probes.append(f"dify-brain endpoint-map {app_id}")
        probes.append(f"dify-brain retrieval-map {app_id}")
        probes.append(f"dify-brain replay-cases {app_id} --window 30d --limit 20")
    probes.append(f"dify-brain bundle {app_id}")
    return probes


def candidate_fast_path(candidate):
    gate = candidate.get("gate") or {}
    plan = candidate.get("promote_plan") or {}
    target = plan.get("target") or {}
    rollback = plan.get("rollback") or {}
    diff = candidate.get("diff") or {}
    io_contract = candidate.get("io_contract") or {}
    changes = diff.get("changes") or []
    applied = candidate.get("applied") or []
    reasons = []
    ui_diff_pattern = re.compile(r"^nodes\.[^.]+\.(title|description|desc|metadata(?:\..+)?)$")
    ui_patch_pattern = re.compile(r"^/nodes/[^/]+/data/(title|description|desc|metadata)(?:/.*)?$")
    if not gate.get("can_promote"):
        reasons.append("candidate gate does not allow promote")
    if target.get("workflow_version") != "draft":
        reasons.append("target is not draft workflow")
    if rollback.get("grade") != "A":
        reasons.append("rollback grade is not A")
    if diff.get("risk") != "low":
        reasons.append("diff risk is not low")
    if not io_contract.get("ok"):
        reasons.append("candidate-time IO contract is not ok")
    if not changes:
        reasons.append("candidate has no diff changes")
    if not applied:
        reasons.append("candidate has no applied patch evidence")
    for change in changes:
        if change.get("type") != "changed" or not ui_diff_pattern.match(str(change.get("path") or "")):
            reasons.append(f"non-ui diff change: {change.get('path') or change.get('type')}")
            break
    for item in applied:
        if item.get("op") not in ("replace", "add"):
            reasons.append(f"non-fast patch op: {item.get('op')}")
            break
        if not ui_patch_pattern.match(str(item.get("path") or "")):
            reasons.append(f"non-ui patch path: {item.get('path')}")
            break
    return {
        "eligible": not reasons,
        "class": "ui_only" if not reasons else "deep_path",
        "reason": "low-risk draft UI-only mutation" if not reasons else "; ".join(reasons),
        "io_check": "reuse_candidate_time" if not reasons else "full_check",
        "preflight": "cached_lite",
        "rollback": rollback.get("grade"),
        "evidence": {
            "change_count": len(changes),
            "applied_count": len(applied),
            "io_source": "shadow_candidate.io_contract",
            "diff_risk": diff.get("risk"),
        },
    }


def fast_snapshot_payload(app=None, mode="cached", update_state=True):
    if not app:
        listing = apps_list_payload()
        return {"generated_at": now(), "kind": "dify-fast-snapshot", "mode": "listing",
                "apps": listing.get("apps", []), "count": listing.get("count", 0)}
    app_id = app if UUID_RE.match(app or "") else None
    if not app_id:
        app_obj, _ = fetch_app(app)
        app_id = (app_obj or {}).get("id")
    rp = report_path_for(app_id or app)
    report = read_json_file(rp) if rp.exists() else None
    if not report:
        return {"generated_at": now(), "kind": "dify-fast-snapshot", "confidence": "cache_miss",
                "error": "cached report not found", "query": app, "state": {}}
    return {
        "generated_at": now(),
        "kind": "dify-fast-snapshot",
        "app": report.get("app"),
        "state": report.get("state") or {},
        "confidence": "report_cache",
        "mode": mode,
        "cache": report_cache_meta(rp),
    }


def replay_cases_payload(app=None, window="30d", limit=20, save=False):
    return {"generated_at": now(), "kind": "dify-replay-cases", "error": "replay module not loaded"}


def port_guard_payload(app=None, text=None, scan_active=True, include_workflow=True):
    return {"generated_at": now(), "kind": "dify-port-guard", "error": "replay module not loaded"}


def provider_rows_for_requirements(requirements, tenant_id):
    return []


def plugin_daemon_runtime_inventory(tenant_id):
    return {"installed_plugins": [], "model_providers": [], "ok": False, "error": "replay module not loaded"}


def preflight_payload(operation, app=None, mode="cached"):
    return {"generated_at": now(), "kind": "dify-preflight", "error": "policy module not loaded"}


def report_cache_meta(path):
    if not path.exists():
        return {"hit": False, "path": str(path), "age_seconds": None, "stale": True}
    age = int(time.time() - path.stat().st_mtime)
    return {"hit": True, "path": str(path), "age_seconds": age, "stale": age > REPORT_STALE_AFTER_SECONDS, "stale_after_seconds": REPORT_STALE_AFTER_SECONDS}


def app_observability_report_payload(app=None, mode="fresh"):
    mode = mode or "fresh"
    cache_path = report_path_for(app)
    if mode == "cached":
        if cache_path.exists():
            payload = json.loads(cache_path.read_text(encoding="utf-8"))
            payload["cache"] = report_cache_meta(cache_path)
            app_id = ((payload.get("app") or {}).get("id")) or app
            write_operation_state(app_id, report=payload, source="report_cached")
            return payload
        return {
            "generated_at": now(),
            "kind": "dify-app-observability-report",
            "mode": "cached",
            "cache": report_cache_meta(cache_path),
            "error": "cached report not found",
        }
    if not app:
        return {"generated_at": now(), "kind": "dify-app-observability-report", "mode": mode, "error": "app is required"}

    started = time.time()
    graph = resource_graph_payload(app)
    if graph.get("error"):
        return {"generated_at": now(), "kind": "dify-app-observability-report", "mode": mode, "error": graph.get("error"), "query": app}
    app_obj = graph.get("app") or {}
    app_id = app_obj.get("id")
    state = state_inventory_payload(app_id)
    diff = semantic_diff_payload(app_id)
    io = io_check_payload(app_id)
    drift = drift_detect_payload(app_id)
    datasets = dataset_state_payload(app=app_id)
    plugins = plugin_state_payload()
    trend = app_trend_payload(app_id, "30d")
    hotspots = hotspots_payload(app_id, "30d", 5)
    endpoints = endpoint_map_payload(app_id, "30d", False)
    retrieval = retrieval_map_payload(app_id, "30d", False)
    replay_cases = replay_cases_payload(app_id, "30d", 20)
    recovery = recovery_check_payload(app_id)
    recovery_proof = recovery_proof_payload(app_id, "cached")
    risk = risk_scan_payload(app_id, endpoints, retrieval, recovery)
    failed_run_id = latest_failed_run_id(app_id)
    fingerprint = failure_fingerprint_payload(failed_run_id) if failed_run_id else None

    live_draft_same = False
    if not diff.get("error"):
        live_draft_same = diff.get("before", {}).get("graph_hash") == diff.get("after", {}).get("graph_hash")
    run_counts = {item["value"]: item["count"] for item in state.get("workflows", {}).get("runs_by_status", [])}
    recent_failures = run_counts.get("failed", 0)
    dataset_health = classify_dataset_health(datasets)
    plugin_health = classify_plugin_health(plugins)
    queue_health = classify_queue_health(state)
    container_health = "ok" if not any(c.get("status") != "running" and c.get("name") != "docker-init_permissions-1" for c in state.get("container_states", [])) else "warn"
    next_best_action = choose_next_best_action(risk, fingerprint, diff, io, failed_run_id)
    readiness = risk.get("status", "review")
    report = {
        "generated_at": now(),
        "kind": "dify-app-observability-report",
        "mode": "fresh",
        "app": {
            "id": app_obj.get("id"),
            "name": app_obj.get("name"),
            "mode": app_obj.get("mode"),
            "tenant_id": app_obj.get("tenant_id"),
            "workflow_id": app_obj.get("workflow_id"),
            "updated_at": app_obj.get("updated_at"),
        },
        "decision": {
            "operation_readiness": readiness,
            "reason": decision_reason(readiness, risk),
            "next_best_action": next_best_action,
        },
        "state": {
            "live_draft_same": live_draft_same,
            "risk_status": risk.get("status"),
            "risk_count": risk.get("risk_count"),
            "drift_status": "changed" if drift.get("changed") else "stable" if drift.get("sample_count", 0) else "unknown",
            "recent_failures": recent_failures,
            "top_failure_fingerprint": fingerprint.get("primary") if fingerprint else None,
            "latest_failed_run_id": failed_run_id,
            "trend_window": trend.get("window"),
            "failure_rate": (trend.get("runs") or {}).get("failure_rate"),
            "p95_elapsed_time": (trend.get("runs") or {}).get("p95_elapsed_time"),
            "endpoint_gate": (endpoints.get("summary") or {}).get("worst_gate"),
            "retrieval_gate": (retrieval.get("summary") or {}).get("worst_gate"),
            "replay_case_count": (replay_cases.get("summary") or {}).get("selected_count"),
            "recovery_status": recovery.get("status"),
        },
        "health": {
            "containers": container_health,
            "datasets": dataset_health,
            "plugins": plugin_health,
            "queue": queue_health,
        },
        "evidence": {
            "graph_nodes": len((graph.get("graph") or {}).get("nodes", [])),
            "graph_edges": len((graph.get("graph") or {}).get("edges", [])),
            "workflow_versions": len(graph.get("workflows", [])),
            "datasets": summarize_datasets_for_report(datasets),
            "risk_top": risk.get("risks", [])[:5],
            "risk_top_layered": risk.get("layered_status"),
            "semantic_diff": summarize_payload(diff),
            "io_check": summarize_payload(io),
            "drift": {"sample_count": drift.get("sample_count"), "changed": drift.get("changed"), "latest_fingerprint": drift.get("latest_fingerprint")},
            "fingerprint": {"primary": fingerprint.get("primary"), "fingerprints": fingerprint.get("fingerprints")} if fingerprint else None,
            "trend": {
                "runs": trend.get("runs"),
                "top_node_statuses": (trend.get("top_node_statuses") or [])[:8],
                "slow_nodes": (trend.get("slow_nodes") or [])[:8],
            },
            "hotspots": hotspots.get("hotspots", [])[:5],
            "endpoints": {
                "summary": endpoints.get("summary"),
                "top": [
                    {
                        "url": item.get("url"),
                        "listener_status": (item.get("listener_analysis") or {}).get("status"),
                        "gate": item.get("operation_gate_hint"),
                        "node_count": len(item.get("nodes", [])),
                        "nodes": [{"node_id": node.get("node_id"), "title": node.get("title")} for node in item.get("nodes", [])[:5]],
                        "reason": (item.get("listener_analysis") or {}).get("reason"),
                    }
                    for item in (endpoints.get("endpoints") or [])[:8]
                ],
            },
            "retrieval": {
                "summary": retrieval.get("summary"),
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
                            "p95_elapsed_time": (item.get("runtime") or {}).get("p95_elapsed_time"),
                        },
                        "next_action": item.get("next_action"),
                    }
                    for item in (retrieval.get("nodes") or [])[:8]
                ],
            },
            "replay_cases": {
                "summary": replay_cases.get("summary"),
                "cases": [
                    {
                        "run_id": item.get("run_id"),
                        "status": item.get("status"),
                        "elapsed_time": item.get("elapsed_time"),
                        "total_tokens": item.get("total_tokens"),
                        "failed_node_count": item.get("failed_node_count"),
                        "uses_endpoint": item.get("uses_endpoint"),
                        "uses_retrieval": item.get("uses_retrieval"),
                        "node_path_hash": item.get("node_path_hash"),
                        "why_selected": item.get("why_selected"),
                    }
                    for item in (replay_cases.get("cases") or [])[:10]
                ],
            },
            "recovery": summarize_payload(recovery),
            "recovery_proof": {
                "proof_id": recovery_proof.get("proof_id"),
                "status": recovery_proof.get("status"),
                "expires_at": (recovery_proof.get("validity") or {}).get("expires_at"),
                "verification": {
                    "workflow_run_id": ((recovery_proof.get("verification") or {}).get("workflow_run_id")),
                    "strength": ((recovery_proof.get("verification") or {}).get("strength")),
                },
            },
        },
        "recommended_probes": recommended_probes_for_report(app_id, failed_run_id, readiness),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    report["cache"] = {**report_cache_meta(cache_path), "hit": False, "written": True}
    write_operation_state(app_id, report=report, source="report_fresh")
    return report


def sidecar_health_payload():
    return {
        "generated_at": now(),
        "kind": "dify-sidecar-health",
        "status": "ok",
        "started_at": STARTED_AT,
        "ready": True,
        "data_dir": str(DATA_DIR),
        "report_dir": str(REPORT_DIR),
        "db_container": DB_CONTAINER,
        "api_base": DIFY_API_BASE,
    }


def sidecar_metrics_payload():
    return {
        "generated_at": now(),
        "kind": "dify-sidecar-metrics",
        "started_at": STARTED_AT,
        "request_count": SELF_METRICS["request_count"],
        "error_count": SELF_METRICS["error_count"],
        "last_request_at": SELF_METRICS["last_request_at"],
        "last_error": SELF_METRICS["last_error"],
        "endpoint_counts": SELF_METRICS["endpoint_counts"],
        "endpoint_errors": SELF_METRICS["endpoint_errors"],
        "endpoint_latency_ms": {
            key: {
                "count": len(values),
                "last": values[-1] if values else None,
                "avg": int(sum(values) / len(values)) if values else None,
                "max": max(values) if values else None,
            }
            for key, values in SELF_METRICS["endpoint_latency_ms"].items()
        },
    }


def app_trend_payload(app=None, window="24h"):
    if not app:
        return {"generated_at": now(), "kind": "dify-app-trend", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-app-trend", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    interval = normalize_window(window)
    app_id = app_obj["id"]
    run_rows, _ = psql_rows(f"""
        select status,
               count(*)::text,
               coalesce(avg(elapsed_time), 0)::text,
               coalesce(percentile_cont(0.5) within group (order by elapsed_time), 0)::text,
               coalesce(percentile_cont(0.95) within group (order by elapsed_time), 0)::text,
               coalesce(sum(total_tokens), 0)::text
        from workflow_runs
        where app_id={sql_quote(app_id)} and created_at >= now() - interval {sql_quote(interval)}
        group by status
        order by count(*) desc;
    """)
    node_fail_rows, _ = psql_rows(f"""
        select node_id, node_type, title, status, count(*)::text, coalesce(avg(elapsed_time), 0)::text
        from workflow_node_executions
        where app_id={sql_quote(app_id)} and created_at >= now() - interval {sql_quote(interval)}
        group by node_id, node_type, title, status
        order by count(*) desc
        limit 20;
    """)
    slow_node_rows, _ = psql_rows(f"""
        select node_id, node_type, title, count(*)::text, coalesce(avg(elapsed_time), 0)::text, coalesce(max(elapsed_time), 0)::text
        from workflow_node_executions
        where app_id={sql_quote(app_id)} and created_at >= now() - interval {sql_quote(interval)}
        group by node_id, node_type, title
        order by coalesce(avg(elapsed_time), 0) desc
        limit 20;
    """)
    status_counts = {}
    total_runs = 0
    failed_runs = 0
    token_sum = 0
    weighted_elapsed = 0.0
    p95_values = []
    for row in run_rows:
        row = row + ["0"] * (6 - len(row))
        count = int(row[1])
        status_counts[row[0]] = count
        total_runs += count
        if row[0] == "failed":
            failed_runs += count
        token_sum += int(float(row[5] or 0))
        weighted_elapsed += float(row[2] or 0) * count
        p95_values.append(float(row[4] or 0))
    return {
        "generated_at": now(),
        "kind": "dify-app-trend",
        "window": window,
        "app": app_obj,
        "runs": {
            "total": total_runs,
            "failed": failed_runs,
            "failure_rate": round(failed_runs / total_runs, 4) if total_runs else 0,
            "by_status": status_counts,
            "avg_elapsed_time": round(weighted_elapsed / total_runs, 4) if total_runs else 0,
            "p95_elapsed_time": max(p95_values) if p95_values else 0,
            "total_tokens": token_sum,
        },
        "top_node_statuses": [
            {"node_id": row[0], "node_type": row[1], "title": row[2], "status": row[3], "count": int(row[4]), "avg_elapsed_time": float(row[5] or 0)}
            for row in node_fail_rows
        ],
        "slow_nodes": [
            {"node_id": row[0], "node_type": row[1], "title": row[2], "count": int(row[3]), "avg_elapsed_time": float(row[4] or 0), "max_elapsed_time": float(row[5] or 0)}
            for row in slow_node_rows
        ],
    }


def node_diagnostic_payload(app=None, node_id=None, window="30d"):
    if not app or not node_id:
        return {"generated_at": now(), "kind": "dify-node-diagnostic", "error": "app and node_id are required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-node-diagnostic", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj["id"]
    graph = resource_graph_payload(app_id)
    node_info = find_node_in_workflows(graph.get("workflows", []), node_id)
    if not node_info:
        return {"generated_at": now(), "kind": "dify-node-diagnostic", "error": "node not found in workflow graph", "app": app_obj, "node_id": node_id}
    interval = normalize_window(window)
    stats_rows, _ = psql_rows(f"""
        select coalesce(n.status, '<null>'), count(*)::text, coalesce(avg(n.elapsed_time), 0)::text,
               coalesce(percentile_cont(0.95) within group (order by n.elapsed_time), 0)::text
        from workflow_node_executions n
        where n.app_id={sql_quote(app_id)} and n.node_id={sql_quote(node_id)} and n.created_at >= now() - interval {sql_quote(interval)}
        group by n.status
        order by count(*) desc;
    """)
    sample_rows, _ = psql_rows(f"""
        select n.workflow_run_id, r.status, n.status, n.error, n.elapsed_time::text, n.created_at::text,
               n.inputs, n.process_data, n.outputs, n.execution_metadata
        from workflow_node_executions n
        join workflow_runs r on r.id=n.workflow_run_id
        where n.app_id={sql_quote(app_id)} and n.node_id={sql_quote(node_id)} and n.created_at >= now() - interval {sql_quote(interval)}
        order by n.created_at desc
        limit 80;
    """, timeout=60)
    status_counts = {}
    total = 0
    failed = 0
    avg_elapsed = 0.0
    p95_elapsed = 0.0
    for row in stats_rows:
        row = row + ["0"] * (4 - len(row))
        count = int(row[1])
        status_counts[row[0]] = count
        total += count
        if row[0] == "failed":
            failed += count
        avg_elapsed = max(avg_elapsed, float(row[2] or 0))
        p95_elapsed = max(p95_elapsed, float(row[3] or 0))
    samples = parse_node_samples(sample_rows)
    common_errors = common_error_patterns(samples)
    impact = classify_node_impact(samples, node_info)
    failure = {
        "fingerprint": classify_node_failure(node_info["summary"].get("type"), common_errors),
        "failure_rate": round(failed / total, 4) if total else 0,
        "total_executions": total,
        "failed_executions": failed,
        "status_counts": status_counts,
        "avg_elapsed_time": avg_elapsed,
        "p95_elapsed_time": p95_elapsed,
        "common_errors": common_errors,
    }
    diagnostic = {
        "generated_at": now(),
        "kind": "dify-node-diagnostic",
        "subject": {
            "type": "workflow_node",
            "app_id": app_id,
            "app_name": app_obj.get("name"),
            "workflow_id": node_info.get("workflow_id"),
            "workflow_version": node_info.get("workflow_version"),
            "node_id": node_id,
            "node_type": node_info["summary"].get("type"),
            "title": node_info["summary"].get("title"),
        },
        "role": {
            "kind": infer_node_role(node_info["summary"]),
            "criticality": impact.get("classification"),
            "upstream": node_info.get("upstream", []),
            "downstream": node_info.get("downstream", []),
            "config": node_config_summary(node_info.get("raw") or {}),
        },
        "failure": failure,
        "impact": impact,
        "action": node_next_action(node_id, node_info["summary"], failure, impact),
        "evidence": {
            "sample_failed_runs": [item for item in samples if item["node_status"] == "failed"][:10],
            "sample_successful_runs": [item for item in samples if item["node_status"] in ("succeeded", "success")][:10],
            "graph_edges": {"upstream": node_info.get("upstream", []), "downstream": node_info.get("downstream", [])},
            "source_tables": ["workflows.graph", "workflow_node_executions", "workflow_runs"],
        },
    }
    return diagnostic


def find_node_in_workflows(workflows, node_id):
    for wf in workflows:
        by_id = {node["id"]: node for node in wf.get("nodes", [])}
        if node_id not in by_id:
            continue
        upstream = sorted({edge.get("source") for edge in wf.get("edges", []) if edge.get("target") == node_id and edge.get("source")})
        downstream = sorted({edge.get("target") for edge in wf.get("edges", []) if edge.get("source") == node_id and edge.get("target")})
        raw = None
        rows = fetch_workflows(wf.get("app_id"))
        raw_wf = next((row for row in rows if row.get("id") == wf.get("id")), None)
        if raw_wf:
            raw_graph = parse_json_text(raw_wf.get("graph"), {"nodes": []})
            raw = next((node for node in raw_graph.get("nodes", []) if str(node.get("id")) == node_id), None)
        return {
            "workflow_id": wf.get("id"),
            "workflow_version": wf.get("version"),
            "summary": by_id[node_id],
            "upstream": upstream,
            "downstream": downstream,
            "raw": raw,
        }
    return None


def parse_node_samples(rows):
    samples = []
    for row in rows:
        row = row + [""] * (10 - len(row))
        samples.append({
            "workflow_run_id": row[0],
            "run_status": row[1],
            "node_status": row[2],
            "error": row[3],
            "elapsed_time": row[4],
            "created_at": row[5],
            "inputs_summary": summarize_json_text(row[6]),
            "process_summary": summarize_json_text(row[7]),
            "outputs_summary": summarize_json_text(row[8]),
            "metadata_summary": summarize_json_text(row[9]),
        })
    return samples


def common_error_patterns(samples):
    buckets = {}
    for sample in samples:
        error = (sample.get("error") or "").strip()
        if not error:
            continue
        normalized = re.sub(r"[0-9a-fA-F-]{12,}", "<id>", error)
        normalized = re.sub(r"\d+", "<n>", normalized)
        normalized = normalized[:240]
        buckets[normalized] = buckets.get(normalized, 0) + 1
    return [{"pattern": key, "count": value} for key, value in sorted(buckets.items(), key=lambda item: item[1], reverse=True)[:10]]


def classify_node_impact(samples, node_info):
    failed_samples = [item for item in samples if item.get("node_status") == "failed"]
    if not failed_samples:
        return {"classification": "none", "confidence": 0.9, "evidence": ["No failed node executions in window."]}
    failed_run_failed = sum(1 for item in failed_samples if item.get("run_status") == "failed")
    failed_run_succeeded = sum(1 for item in failed_samples if item.get("run_status") in ("succeeded", "success"))
    evidence = [
        f"failed_node_executions={len(failed_samples)}",
        f"failed_node_and_failed_run={failed_run_failed}",
        f"failed_node_but_successful_run={failed_run_succeeded}",
        f"downstream_count={len(node_info.get('downstream', []))}",
    ]
    if failed_run_failed and failed_run_failed >= failed_run_succeeded:
        return {"classification": "fatal", "confidence": round(failed_run_failed / len(failed_samples), 2), "evidence": evidence}
    if failed_run_succeeded:
        return {"classification": "tolerated", "confidence": round(failed_run_succeeded / len(failed_samples), 2), "evidence": evidence}
    return {"classification": "unknown", "confidence": 0.4, "evidence": evidence}


def classify_node_failure(node_type, common_errors):
    text = " ".join(item["pattern"] for item in common_errors).lower()
    if "401" in text or "403" in text or "unauthorized" in text:
        return "credential_or_auth_failure"
    if "timeout" in text or "timed out" in text:
        return "external_timeout"
    if "schema" in text or "required" in text or "variable" in text:
        return "io_contract_or_schema_failure"
    if node_type == "http-request":
        return "http_request_node_failure"
    if node_type in ("knowledge-retrieval", "retrieval"):
        return "dataset_retrieval_failure"
    if node_type == "llm":
        return "model_provider_failure"
    if node_type == "code":
        return "code_execution_failure"
    return "workflow_node_failure"


def infer_node_role(summary):
    node_type = summary.get("type")
    if node_type == "http-request":
        return "external_adapter"
    if node_type == "llm":
        return "model_reasoning"
    if node_type in ("knowledge-retrieval", "retrieval"):
        return "knowledge_retrieval"
    if node_type == "code":
        return "data_transform"
    if node_type == "answer":
        return "final_response"
    if node_type == "start":
        return "entrypoint"
    return node_type or "unknown"


def node_config_summary(raw_node):
    data = (raw_node or {}).get("data") or {}
    node_type = data.get("type")
    result = {"type": node_type, "title": data.get("title")}
    if node_type == "http-request":
        result.update({
            "method": data.get("method"),
            "url": data.get("url") or data.get("url_template"),
            "timeout": data.get("timeout") or data.get("read_timeout") or data.get("connect_timeout"),
            "authorization_configured": bool(data.get("authorization") or data.get("headers")),
            "variables": data.get("variables") or [],
        })
    elif node_type == "llm":
        model = data.get("model") or {}
        result.update({"model": model.get("name"), "provider": model.get("provider"), "completion_params": model.get("completion_params")})
    elif node_type in ("knowledge-retrieval", "retrieval"):
        result.update({"dataset_refs": node_summary(raw_node).get("dataset_refs") if raw_node else []})
    return result


def node_next_action(node_id, summary, failure, impact):
    fingerprint = failure.get("fingerprint")
    if fingerprint == "http_request_node_failure":
        next_probe = f"dify-brain node-report <app_id> {summary.get('id') or node_id}"
        why = "HTTP request nodes bridge to external services and dominate this node's failure pattern."
    elif fingerprint == "io_contract_or_schema_failure":
        next_probe = f"dify-brain check-io {summary.get('app_id', '<app_id>')}"
        why = "Error pattern suggests missing variables or schema mismatch."
    elif fingerprint == "dataset_retrieval_failure":
        next_probe = "dify-brain datasets --app <app_id>"
        why = "Retrieval failure usually depends on dataset indexing and segment state."
    else:
        next_probe = f"dify-brain trace-run {first_failed_run_hint(failure)}"
        why = "Inspect representative failed execution and correlate logs."
    return {
        "next_probe": next_probe,
        "why": why,
        "expected_decision_after_probe": "external service issue vs workflow input/schema issue",
        "operation_gate_hint": "block" if impact.get("classification") == "fatal" and failure.get("failure_rate", 0) > 0.2 else "review",
    }


def first_failed_run_hint(failure):
    return "<failed_run_id>"


def hotspots_payload(app=None, window="30d", limit=10):
    trend = app_trend_payload(app, window)
    if trend.get("error"):
        return {"generated_at": now(), "kind": "dify-hotspots", "error": trend.get("error"), "query": app}
    hot = [
        item for item in trend.get("top_node_statuses", [])
        if item.get("status") == "failed"
    ][:int(limit)]
    diagnostics = [
        summarize_node_diagnostic(node_diagnostic_payload(app, item["node_id"], window))
        for item in hot
    ]
    return {
        "generated_at": now(),
        "kind": "dify-hotspots",
        "app": trend.get("app"),
        "window": window,
        "hotspots": diagnostics,
    }


def summarize_node_diagnostic(diag):
    if diag.get("error"):
        return diag
    return {
        "node_id": diag.get("subject", {}).get("node_id"),
        "title": diag.get("subject", {}).get("title"),
        "node_type": diag.get("subject", {}).get("node_type"),
        "role": diag.get("role", {}).get("kind"),
        "failure": diag.get("failure"),
        "impact": diag.get("impact"),
        "action": diag.get("action"),
    }


def http_node_report_payload(app=None, window="30d"):
    graph = resource_graph_payload(app)
    if graph.get("error"):
        return {"generated_at": now(), "kind": "dify-http-node-report", "error": graph.get("error"), "query": app}
    http_nodes = []
    seen = set()
    for wf in graph.get("workflows", []):
        for node in wf.get("nodes", []):
            if node.get("type") == "http-request" and node.get("id") not in seen:
                seen.add(node.get("id"))
                http_nodes.append(summarize_node_diagnostic(node_diagnostic_payload((graph.get("app") or {}).get("id"), node.get("id"), window)))
    return {
        "generated_at": now(),
        "kind": "dify-http-node-report",
        "app": graph.get("app"),
        "window": window,
        "nodes": http_nodes,
    }


def retrieval_map_payload(app=None, window="30d", deep=False):
    graph = resource_graph_payload(app)
    if graph.get("error"):
        return {"generated_at": now(), "kind": "dify-retrieval-map", "error": graph.get("error"), "query": app}
    app_id = (graph.get("app") or {}).get("id")
    dataset_state = dataset_state_payload(app=app_id)
    dataset_by_id = {item.get("id"): item for item in dataset_state.get("datasets", [])}
    retrieval_nodes = {}
    for wf in graph.get("workflows", []):
        for node in wf.get("nodes", []):
            if node.get("type") not in ("knowledge-retrieval", "retrieval"):
                continue
            node_id = node.get("id")
            item = retrieval_nodes.setdefault(node_id, {
                "node_id": node_id,
                "title": node.get("title"),
                "node_type": node.get("type"),
                "dataset_refs": node.get("dataset_refs", []),
                "config": node.get("retrieval") or {},
                "workflow_refs": [],
            })
            item["workflow_refs"].append({"workflow_id": wf.get("id"), "workflow_version": wf.get("version")})
    stats = retrieval_node_stats(app_id, list(retrieval_nodes), window, deep)
    for node_id, item in retrieval_nodes.items():
        item["runtime"] = stats.get(node_id, {})
        item["datasets"] = [dataset_by_id.get(ref, {"id": ref, "missing": True}) for ref in item.get("dataset_refs", [])]
        item["dataset_health"] = classify_retrieval_dataset_health(item["datasets"])
        item["gate"] = retrieval_node_gate(item)
        item["next_action"] = retrieval_node_next_action(item)
    datasets = []
    for dsid, ds in dataset_by_id.items():
        users = [node for node in retrieval_nodes.values() if dsid in node.get("dataset_refs", [])]
        datasets.append({
            "id": dsid,
            "name": ds.get("name"),
            "documents": ds.get("documents"),
            "segments": ds.get("segments"),
            "documents_by_status": ds.get("documents_by_status"),
            "segments_by_status": ds.get("segments_by_status"),
            "retrieval_node_count": len(users),
            "nodes": [{"node_id": node.get("node_id"), "title": node.get("title"), "gate": node.get("gate")} for node in users],
            "health": classify_retrieval_dataset_health([ds]),
        })
    nodes = sorted(retrieval_nodes.values(), key=lambda item: retrieval_gate_weight(item.get("gate")), reverse=True)
    summary = summarize_retrieval_map(nodes, datasets)
    return {
        "generated_at": now(),
        "kind": "dify-retrieval-map",
        "mode": "deep" if deep else "fast",
        "app": graph.get("app"),
        "window": window,
        "summary": summary,
        "nodes": nodes,
        "datasets": datasets,
        "source": ["workflows.graph", "workflow_node_executions.outputs", "documents", "document_segments"],
    }


def retrieval_node_stats(app_id, node_ids, window, deep):
    if not app_id or not node_ids:
        return {}
    interval = normalize_window(window)
    values = ", ".join(sql_quote(item) for item in node_ids)
    rows, _ = psql_rows(f"""
        select n.node_id,
               count(*)::text,
               count(*) filter (where n.status='failed')::text,
               count(*) filter (where n.status='failed' and r.status='failed')::text,
               coalesce(avg(n.elapsed_time), 0)::text,
               coalesce(percentile_cont(0.95) within group (order by n.elapsed_time), 0)::text
        from workflow_node_executions n
        join workflow_runs r on r.id=n.workflow_run_id
        where n.app_id={sql_quote(app_id)}
          and n.node_id in ({values})
          and n.created_at >= now() - interval {sql_quote(interval)}
        group by n.node_id;
    """, timeout=30)
    stats = {}
    for row in rows:
        row = row + ["0"] * (6 - len(row))
        total = int(row[1] or 0)
        failed = int(row[2] or 0)
        fatal = int(row[3] or 0)
        stats[row[0]] = {
            "total_executions": total,
            "failed_executions": failed,
            "failure_rate": round(failed / total, 4) if total else 0,
            "failed_node_and_failed_run": fatal,
            "avg_elapsed_time": float(row[4] or 0),
            "p95_elapsed_time": float(row[5] or 0),
        }
    sample_rows, _ = psql_rows(f"""
        select n.node_id, n.status, r.status, n.error, n.elapsed_time::text, n.outputs, n.created_at::text
        from workflow_node_executions n
        join workflow_runs r on r.id=n.workflow_run_id
        where n.app_id={sql_quote(app_id)}
          and n.node_id in ({values})
          and n.created_at >= now() - interval {sql_quote(interval)}
        order by n.created_at desc
        limit 200;
    """, timeout=60)
    samples_by_node = {}
    for row in sample_rows:
        row = row + [""] * (7 - len(row))
        samples_by_node.setdefault(row[0], []).append(retrieval_sample_summary(row, include_preview=deep))
    for node_id in node_ids:
        samples = samples_by_node.get(node_id, [])
        result_counts = [item.get("result_count", 0) for item in samples if item.get("node_status") in ("succeeded", "success", "completed")]
        scores = [score for item in samples for score in item.get("scores", [])]
        empty = sum(1 for count in result_counts if count == 0)
        stats.setdefault(node_id, {"total_executions": 0, "failed_executions": 0, "failure_rate": 0})
        stats[node_id].update({
            "sample_count": len(samples),
            "empty_result_count": empty,
            "empty_result_rate": round(empty / len(result_counts), 4) if result_counts else 0,
            "avg_result_count": round(sum(result_counts) / len(result_counts), 2) if result_counts else 0,
            "min_score": min(scores) if scores else None,
            "avg_score": round(sum(scores) / len(scores), 4) if scores else None,
            "low_score_rate": round(sum(1 for score in scores if score < 0.2) / len(scores), 4) if scores else 0,
            "sample_documents": retrieval_sample_documents(samples),
            "sample_outputs": samples[:10] if deep else [],
        })
    return stats


def retrieval_sample_documents(samples):
    seen = set()
    docs = []
    for sample in samples:
        for doc in sample.get("documents", []):
            key = (doc.get("dataset_id"), doc.get("document_id"), doc.get("document_name"))
            if key in seen:
                continue
            seen.add(key)
            docs.append(doc)
            if len(docs) >= 5:
                return docs
    return docs


def retrieval_sample_summary(row, include_preview=False):
    parsed = parse_json_text(row[5], {})
    result = parsed.get("result") if isinstance(parsed, dict) else []
    if not isinstance(result, list):
        result = []
    scores = []
    docs = []
    for item in result[:10]:
        metadata = item.get("metadata") if isinstance(item, dict) else {}
        if not isinstance(metadata, dict):
            metadata = {}
        score = metadata.get("score")
        if isinstance(score, (int, float)):
            scores.append(float(score))
        elif isinstance(score, str):
            try:
                scores.append(float(score))
            except ValueError:
                pass
        doc = {
            "dataset_id": metadata.get("dataset_id"),
            "document_id": metadata.get("document_id"),
            "document_name": metadata.get("document_name"),
            "score": score,
            "data_source_type": metadata.get("data_source_type"),
        }
        if include_preview:
            doc["content_preview"] = str(item.get("content") or item.get("text") or "")[:240]
        docs.append(doc)
    return {
        "node_status": row[1],
        "run_status": row[2],
        "error": row[3],
        "elapsed_time": row[4],
        "created_at": row[6],
        "result_count": len(result),
        "scores": scores,
        "documents": docs[:5],
    }


def classify_retrieval_dataset_health(datasets):
    if not datasets:
        return "missing"
    for ds in datasets:
        if ds.get("missing"):
            return "missing"
        bad_docs = [item for item in ds.get("documents_by_status", []) if item.get("value") not in ("completed", "complete", "indexed")]
        bad_segments = [item for item in ds.get("segments_by_status", []) if item.get("value") not in ("completed", "complete", "indexed", "")]
        if bad_docs or bad_segments:
            return "partial"
    if all((ds.get("documents") or 0) == 0 and (ds.get("segments") or 0) == 0 for ds in datasets):
        return "external_or_empty"
    return "ok"


def retrieval_node_gate(node):
    runtime = node.get("runtime") or {}
    dataset_health = node.get("dataset_health")
    if dataset_health == "missing":
        return "block"
    if runtime.get("failure_rate", 0) > 0.2 and runtime.get("failed_node_and_failed_run", 0):
        return "block"
    if dataset_health == "partial":
        return "review"
    if runtime.get("empty_result_rate", 0) > 0.2:
        return "review"
    if runtime.get("low_score_rate", 0) > 0.5:
        return "review"
    if dataset_health == "external_or_empty" and runtime.get("avg_result_count", 0) == 0:
        return "review"
    return "pass"


def retrieval_node_next_action(node):
    gate = node.get("gate")
    runtime = node.get("runtime") or {}
    if node.get("dataset_health") == "missing":
        return "Resolve missing dataset references before changing this workflow."
    if runtime.get("failure_rate", 0) > 0:
        return f"Inspect retrieval node: dify-brain retrieval-node-report <app_id> {node.get('node_id')}"
    if runtime.get("empty_result_rate", 0) > 0.2:
        return "Review query variable, top_k, score threshold, and dataset content coverage."
    if node.get("dataset_health") == "partial":
        return "Wait for indexing or inspect document indexing errors."
    if gate == "pass":
        return "No immediate retrieval blocker detected."
    return "Review retrieval evidence before mutating dependent workflow."


def retrieval_gate_weight(gate):
    return {"block": 4, "review": 3, "pass": 1}.get(gate, 0)


def summarize_retrieval_map(nodes, datasets):
    by_gate = {}
    for node in nodes:
        by_gate[node.get("gate", "unknown")] = by_gate.get(node.get("gate", "unknown"), 0) + 1
    by_dataset_health = {}
    for ds in datasets:
        by_dataset_health[ds.get("health", "unknown")] = by_dataset_health.get(ds.get("health", "unknown"), 0) + 1
    worst_gate = "pass"
    if by_gate.get("block"):
        worst_gate = "block"
    elif by_gate.get("review"):
        worst_gate = "review"
    return {
        "retrieval_node_count": len(nodes),
        "dataset_count": len(datasets),
        "by_gate": by_gate,
        "by_dataset_health": by_dataset_health,
        "worst_gate": worst_gate,
    }


def endpoint_map_payload(app=None, window="30d", probe=False, timeout=3, deep=False):
    graph = resource_graph_payload(app)
    if graph.get("error"):
        return {"generated_at": now(), "kind": "dify-endpoint-map", "error": graph.get("error"), "query": app}
    listeners = listening_sockets()
    interfaces = local_ipv4_addresses()
    endpoints = {}
    app_id = (graph.get("app") or {}).get("id")
    http_node_ids = sorted({
        node.get("id")
        for wf in graph.get("workflows", [])
        for node in wf.get("nodes", [])
        if node.get("type") == "http-request" and node.get("id")
    })
    quick_stats = endpoint_node_quick_stats(app_id, http_node_ids, window)
    for wf in graph.get("workflows", []):
        for node in wf.get("nodes", []):
            if node.get("type") != "http-request":
                continue
            config = node.get("http") or {}
            url = config.get("url")
            parsed = parse_endpoint_url(url)
            key = endpoint_key(parsed)
            if not key:
                key = f"unparsed:{node.get('id')}"
            endpoints.setdefault(key, endpoint_base(parsed, url))
            node_key = f"{node.get('id')}|{url}"
            existing = endpoints[key]["node_map"].setdefault(node_key, {
                "node_id": node.get("id"),
                "title": node.get("title"),
                "method": config.get("method"),
                "workflow_refs": [],
                "failure": quick_stats.get(node.get("id"), {}),
                "impact": quick_impact(quick_stats.get(node.get("id"), {})),
                "action": quick_endpoint_action(node.get("id"), quick_stats.get(node.get("id"), {})),
            })
            existing["workflow_refs"].append({"workflow_id": wf.get("id"), "workflow_version": wf.get("version")})
    endpoint_items = []
    for endpoint in endpoints.values():
        endpoint["nodes"] = sorted(endpoint.pop("node_map").values(), key=lambda item: item.get("node_id") or "")
        if deep:
            for node in endpoint["nodes"]:
                diag = node_diagnostic_payload(app_id, node.get("node_id"), window)
                if not diag.get("error"):
                    summary = summarize_node_diagnostic(diag)
                    node["failure"] = summary.get("failure")
                    node["impact"] = summary.get("impact")
                    node["action"] = summary.get("action")
        endpoint["listener_analysis"] = analyze_endpoint_listener(endpoint, listeners, interfaces)
        endpoint["operation_gate_hint"] = endpoint_gate_hint(endpoint)
        if probe and endpoint.get("url"):
            endpoint["probe"] = safe_endpoint_probe(endpoint, timeout)
        endpoint_items.append(endpoint)
    endpoint_items.sort(key=lambda item: endpoint_sort_key(item), reverse=True)
    summary = summarize_endpoint_map(endpoint_items)
    return {
        "generated_at": now(),
        "kind": "dify-endpoint-map",
        "app": graph.get("app"),
        "window": window,
        "mode": "deep" if deep else "fast",
        "summary": summary,
        "endpoints": endpoint_items,
        "host": {
            "ipv4_addresses": interfaces,
            "listeners": listeners,
            "source": ["workflows.graph", "workflow_node_executions", "ss -ltnp", "ip -4 addr show"],
        },
    }


def parse_endpoint_url(url):
    if not url:
        return {}
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return {}
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None
    return {
        "scheme": parsed.scheme,
        "host": parsed.hostname,
        "port": port,
        "path": parsed.path or "/",
        "query_present": bool(parsed.query),
    }


def endpoint_key(parsed):
    if not parsed or not parsed.get("host") or not parsed.get("port"):
        return ""
    return f"{parsed.get('scheme')}://{parsed.get('host')}:{parsed.get('port')}"


def endpoint_base(parsed, url):
    return {
        "url": redact_key_value("url", url),
        "scheme": parsed.get("scheme"),
        "host": parsed.get("host"),
        "port": parsed.get("port"),
        "path": parsed.get("path"),
        "scope": classify_endpoint_scope(parsed.get("host")),
        "node_map": {},
    }


def endpoint_node_quick_stats(app_id, node_ids, window):
    if not app_id or not node_ids:
        return {}
    interval = normalize_window(window)
    values = ", ".join(sql_quote(item) for item in node_ids)
    rows, _ = psql_rows(f"""
        select n.node_id,
               count(*)::text,
               count(*) filter (where n.status='failed')::text,
               count(*) filter (where n.status='failed' and r.status='failed')::text,
               coalesce(avg(n.elapsed_time), 0)::text,
               coalesce(percentile_cont(0.95) within group (order by n.elapsed_time), 0)::text
        from workflow_node_executions n
        join workflow_runs r on r.id=n.workflow_run_id
        where n.app_id={sql_quote(app_id)}
          and n.node_id in ({values})
          and n.created_at >= now() - interval {sql_quote(interval)}
        group by n.node_id;
    """, timeout=30)
    stats = {}
    for row in rows:
        row = row + ["0"] * (6 - len(row))
        total = int(row[1] or 0)
        failed = int(row[2] or 0)
        fatal = int(row[3] or 0)
        stats[row[0]] = {
            "fingerprint": "http_request_node_failure" if failed else "none",
            "failure_rate": round(failed / total, 4) if total else 0,
            "total_executions": total,
            "failed_executions": failed,
            "failed_node_and_failed_run": fatal,
            "avg_elapsed_time": float(row[4] or 0),
            "p95_elapsed_time": float(row[5] or 0),
        }
    return stats


def quick_impact(stats):
    if not stats or not stats.get("failed_executions"):
        return {"classification": "none", "confidence": 0.8}
    failed = stats.get("failed_executions", 0)
    fatal = stats.get("failed_node_and_failed_run", 0)
    if fatal and fatal >= failed * 0.5:
        return {"classification": "fatal", "confidence": round(fatal / failed, 2), "evidence": [f"failed_node_and_failed_run={fatal}", f"failed_node_executions={failed}"]}
    return {"classification": "tolerated_or_unknown", "confidence": 0.5, "evidence": [f"failed_node_executions={failed}", f"failed_node_and_failed_run={fatal}"]}


def quick_endpoint_action(node_id, stats):
    failure_rate = (stats or {}).get("failure_rate", 0)
    return {
        "next_probe": f"dify-brain node-report <app_id> {node_id}",
        "why": "HTTP endpoint dependency is shared infrastructure for this workflow node.",
        "operation_gate_hint": "block" if failure_rate > 0.2 else "review" if failure_rate else "pass",
    }


def classify_endpoint_scope(host):
    if not host:
        return "unknown"
    if host in ("localhost", "host.docker.internal"):
        return "local"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "dns"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    return "public"


def local_ipv4_addresses():
    out = run(["ip", "-4", "-o", "addr", "show"], timeout=5)
    addresses = []
    if not out["ok"]:
        return addresses
    for line in out["stdout"].splitlines():
        parts = line.split()
        if len(parts) >= 4:
            addresses.append({"interface": parts[1], "address": parts[3].split("/", 1)[0], "cidr": parts[3]})
    return addresses


def listening_sockets():
    out = run(["ss", "-ltnpH"], timeout=5)
    sockets = []
    if not out["ok"]:
        return sockets
    for line in out["stdout"].splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        host, port = split_host_port(local)
        if not port:
            continue
        sockets.append({
            "local_address": host,
            "port": int(port),
            "process": " ".join(parts[5:]) if len(parts) > 5 else "",
            "raw": line,
        })
    return sockets


def split_host_port(value):
    if value.startswith("[") and "]:" in value:
        host, port = value.rsplit("]:", 1)
        return host.lstrip("["), port
    if ":" not in value:
        return value, None
    host, port = value.rsplit(":", 1)
    return host, port


def analyze_endpoint_listener(endpoint, listeners, interfaces):
    port = endpoint.get("port")
    host = endpoint.get("host")
    same_port = [item for item in listeners if item.get("port") == port]
    exact = [item for item in same_port if listener_matches_host(item.get("local_address"), host)]
    iface_addresses = {item.get("address") for item in interfaces}
    status = "external_unverified"
    reason = "Endpoint host is not a local/private address; socket map cannot prove reachability."
    if endpoint.get("scope") in ("local", "loopback", "private") or host in iface_addresses:
        if exact:
            status = "listening"
            reason = "A matching local listener or wildcard listener is present."
        elif same_port:
            status = "bind_mismatch"
            reason = "The port is listening locally, but not on the host/IP used by the workflow URL."
        else:
            status = "down"
            reason = "No local listener is present on the workflow URL port."
    return {
        "status": status,
        "reason": reason,
        "matching_listeners": exact,
        "same_port_listeners": same_port,
    }


def listener_matches_host(listener_host, endpoint_host):
    if listener_host in ("0.0.0.0", "::", "*"):
        return True
    if endpoint_host in ("localhost", "host.docker.internal"):
        return listener_host in ("127.0.0.1", "::1", "0.0.0.0", "::")
    return listener_host == endpoint_host


def endpoint_gate_hint(endpoint):
    listener_status = (endpoint.get("listener_analysis") or {}).get("status")
    fatal_nodes = [
        node for node in endpoint.get("nodes", [])
        if (node.get("impact") or {}).get("classification") == "fatal"
        and (node.get("failure") or {}).get("failure_rate", 0) > 0.2
    ]
    if listener_status in ("down", "bind_mismatch") and fatal_nodes:
        return "block"
    if listener_status in ("down", "bind_mismatch"):
        return "review"
    if fatal_nodes:
        return "review"
    return "pass"


def drift_source_payload(app=None, window="30d"):
    if not app:
        return {"generated_at": now(), "kind": "dify-drift-source", "error": "app is required"}
    endpoints = endpoint_map_payload(app, window, False, 3, False)
    if endpoints.get("error"):
        return {"generated_at": now(), "kind": "dify-drift-source", "error": endpoints.get("error"), "query": app}
    findings = [endpoint_drift_source(item) for item in endpoints.get("endpoints", [])]
    summary = summarize_drift_sources(findings)
    return {
        "generated_at": now(),
        "kind": "dify-drift-source",
        "app": endpoints.get("app"),
        "window": window,
        "status": summary.get("status"),
        "summary": summary,
        "findings": findings,
        "source": ["workflow endpoint URL", "ss -ltnp", "/proc/<pid>", "start script fingerprint", "operation ledger"],
    }


def endpoint_drift_source(endpoint):
    listener = endpoint.get("listener_analysis") or {}
    expected = {"host": endpoint.get("host"), "port": endpoint.get("port"), "url": endpoint.get("url")}
    listeners = listener.get("matching_listeners") or listener.get("same_port_listeners") or []
    process_infos = [process_info_from_listener(item) for item in listeners]
    script_infos = script_infos_for_processes(process_infos)
    env_conflicts = []
    for proc in process_infos:
        env = proc.get("env") or {}
        for key in ("DEMO_CATALOG_BIND_HOST", "HOST"):
            value = env.get(key)
            if value and endpoint.get("host") and value not in (endpoint.get("host"), "0.0.0.0"):
                env_conflicts.append({"pid": proc.get("pid"), "key": key, "value": value, "expected": endpoint.get("host")})
    file_conflicts = []
    listener_status = listener.get("status")
    attribution = classify_endpoint_drift_attribution(listener_status, env_conflicts, file_conflicts, process_infos, endpoint)
    return {
        "endpoint": expected,
        "listener_status": listener_status,
        "operation_gate_hint": endpoint.get("operation_gate_hint"),
        "expected": f"{endpoint.get('host')}:{endpoint.get('port')}",
        "actual_listeners": [
            {
                "local_address": item.get("local_address"),
                "port": item.get("port"),
                "process": item.get("process"),
            }
            for item in listeners
        ],
        "attribution": attribution,
        "processes": process_infos,
        "scripts": script_infos,
        "env_conflicts": env_conflicts,
        "file_conflicts": file_conflicts,
        "proof_impact": {
            "should_invalidate_proof": listener_status in ("down", "bind_mismatch"),
            "reason": listener.get("reason"),
        },
        "recommended_fix": drift_source_recommended_fix(attribution, endpoint),
        "recent_ledger": ledger_tail_payload(8).get("events", []),
    }


def summarize_drift_sources(findings):
    by_status = {}
    for item in findings:
        status = item.get("listener_status") or "unknown"
        by_status[status] = by_status.get(status, 0) + 1
    blocking = [item for item in findings if (item.get("proof_impact") or {}).get("should_invalidate_proof")]
    attributed = [item for item in findings if (item.get("attribution") or {}).get("source") != "none"]
    return {
        "status": "block" if blocking else "ok",
        "endpoint_count": len(findings),
        "by_listener_status": by_status,
        "blocking_count": len(blocking),
        "attributed_count": len(attributed),
        "top_sources": [
            {
                "endpoint": item.get("expected"),
                "source": (item.get("attribution") or {}).get("source"),
                "confidence": (item.get("attribution") or {}).get("confidence"),
                "reason": (item.get("attribution") or {}).get("reason"),
            }
            for item in attributed[:5]
        ],
    }


def classify_endpoint_drift_attribution(listener_status, env_conflicts, file_conflicts, process_infos, endpoint):
    if listener_status == "listening" and env_conflicts:
        return {
            "source": "neutralized_env_override",
            "confidence": 0.86,
            "reason": f"stale environment override exists, but the active listener matches {endpoint.get('host')}",
            "evidence": env_conflicts[:5],
        }
    if env_conflicts:
        return {
            "source": "process_env_override",
            "confidence": 0.92,
            "reason": f"running process environment overrides endpoint host {endpoint.get('host')}",
            "evidence": env_conflicts[:5],
        }
    if file_conflicts:
        return {
            "source": "script_default",
            "confidence": 0.84,
            "reason": "startup script contains an unguarded stale host default",
            "evidence": file_conflicts[:5],
        }
    if listener_status == "bind_mismatch" and process_infos:
        return {
            "source": "process_bind_mismatch",
            "confidence": 0.72,
            "reason": "a process owns the expected port but is bound to a different address",
            "evidence": [{"pid": item.get("pid"), "cmdline": item.get("cmdline")} for item in process_infos[:5]],
        }
    if listener_status == "down":
        return {"source": "missing_listener", "confidence": 0.7, "reason": "no local listener owns the workflow endpoint port", "evidence": []}
    if listener_status == "listening":
        guarded = any((info.get("guard") or {}).get("status") == "present" for proc in process_infos for info in script_infos_for_processes([proc]))
        return {
            "source": "none",
            "confidence": 0.78,
            "reason": "endpoint listener matches expected host; no active drift detected",
            "evidence": [{"guard_present": guarded}],
        }
    return {"source": "unknown", "confidence": 0.4, "reason": f"listener_status={listener_status}", "evidence": []}


def drift_source_recommended_fix(attribution, endpoint):
    source = (attribution or {}).get("source")
    if source == "process_env_override":
        return "Remove or ignore stale DEMO_CATALOG_BIND_HOST/HOST override, then restart the adapter on the workflow URL host."
    if source == "script_default":
        return "Patch the startup script default/guard and restart the adapter."
    if source == "process_bind_mismatch":
        return f"Restart the owning process so it binds {endpoint.get('host')}:{endpoint.get('port')} or 0.0.0.0:{endpoint.get('port')}."
    if source == "missing_listener":
        return "Start the adapter process before trusting recovery proof or publishing."
    return "No immediate endpoint drift fix required."


def process_info_from_listener(listener):
    pid = listener_pid(listener.get("process") or listener.get("raw") or "")
    info = {
        "pid": pid,
        "listener": {"local_address": listener.get("local_address"), "port": listener.get("port")},
    }
    if not pid:
        info["error"] = "pid not found in listener process string"
        return info
    proc = Path(f"/proc/{pid}")
    info["cmdline"] = proc_cmdline(pid)
    info["cwd"] = proc_readlink(pid, "cwd")
    info["exe"] = proc_readlink(pid, "exe")
    info["user"] = proc_user(pid)
    info["env"] = proc_environ(pid, allowlist=("HOST", "DEMO_CATALOG_BIND_HOST", "PORT", "PWD", "USER", "HOME"))
    info["parents"] = process_parent_chain(pid, depth=5)
    info["exists"] = proc.exists()
    return info


def listener_pid(text):
    match = re.search(r"pid=(\d+)", text or "")
    return int(match.group(1)) if match else None


def proc_cmdline(pid):
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        return " ".join(part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part)
    except Exception as exc:
        return f"<unreadable:{type(exc).__name__}>"


def proc_environ(pid, allowlist=None):
    allowed = set(allowlist or [])
    env = {}
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except Exception:
        return env
    for part in raw.split(b"\0"):
        if not part or b"=" not in part:
            continue
        key, value = part.split(b"=", 1)
        key_text = key.decode("utf-8", errors="replace")
        if allowed and key_text not in allowed:
            continue
        env[key_text] = redact_key_value(key_text, value.decode("utf-8", errors="replace"))
    return env


def proc_readlink(pid, name):
    try:
        return os.readlink(f"/proc/{pid}/{name}")
    except Exception:
        return None


def proc_user(pid):
    out = run(["ps", "-o", "user=", "-p", str(pid)], timeout=3)
    return out["stdout"].strip() if out["ok"] else None


def process_parent_chain(pid, depth=5):
    chain = []
    current = pid
    for _ in range(depth):
        out = run(["ps", "-o", "pid=,ppid=,user=,stat=,cmd=", "-p", str(current)], timeout=3)
        if not out["ok"] or not out["stdout"].strip():
            break
        parts = out["stdout"].strip().split(None, 4)
        if len(parts) < 5:
            break
        item = {"pid": int(parts[0]), "ppid": int(parts[1]), "user": parts[2], "stat": parts[3], "cmd": parts[4]}
        chain.append(item)
        if item["ppid"] in (0, 1) or item["ppid"] == current:
            break
        current = item["ppid"]
    return chain


def script_infos_for_processes(process_infos):
    infos = []
    seen = set()
    for proc in process_infos:
        candidates = []
        cwd = proc.get("cwd")
        if cwd:
            candidates.append(Path(cwd) / "start_catalog_agent.sh")
        for parent in proc.get("parents") or []:
            cmd = parent.get("cmd") or ""
            if "start_catalog_agent.sh" in cmd and cwd:
                candidates.append(Path(cwd) / "start_catalog_agent.sh")
        for path in candidates:
            if path in seen or not path.exists():
                continue
            seen.add(path)
            infos.append(script_info(path))
    return infos


def script_info(path):
    try:
        stat = path.stat()
        content = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        return {"path": str(path), "error": type(exc).__name__}
    guard_present = "Ignoring DEMO_CATALOG_BIND_HOST" in content and "172.17.0.1" in content
    return {
        "path": str(path),
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "mtime": dt.datetime.utcfromtimestamp(stat.st_mtime).replace(microsecond=0).isoformat() + "Z",
        "owner_uid": stat.st_uid,
        "mode": oct(stat.st_mode & 0o777),
        "guard": {"status": "present" if guard_present else "missing"},
        "content_preview": "\n".join(content.splitlines()[:18]),
    }


def safe_endpoint_probe(endpoint, timeout):
    method = "HEAD" if endpoint.get("scheme") in ("http", "https") else "GET"
    cmd = [
        "curl", "-sS", "-o", "/dev/null", "-w",
        "%{http_code} %{time_connect} %{time_total} %{remote_ip}",
        "--max-time", str(int(timeout)), "-X", method, endpoint.get("url"),
    ]
    out = run(cmd, timeout=int(timeout) + 3)
    parts = out["stdout"].split()
    return {
        "method_used": method,
        "ok": out["ok"],
        "http_code": parts[0] if len(parts) > 0 else "",
        "time_connect": parts[1] if len(parts) > 1 else "",
        "time_total": parts[2] if len(parts) > 2 else "",
        "remote_ip": parts[3] if len(parts) > 3 else "",
        "stderr": out["stderr"],
        "elapsed_ms": out["elapsed_ms"],
        "side_effect_guard": "Endpoint probes use HEAD only.",
    }


def endpoint_sort_key(endpoint):
    weights = {"block": 4, "review": 3, "pass": 1}
    node_count = len(endpoint.get("nodes", []))
    return (weights.get(endpoint.get("operation_gate_hint"), 0), node_count)


def summarize_endpoint_map(endpoints):
    by_status = {}
    by_gate = {}
    for endpoint in endpoints:
        status = (endpoint.get("listener_analysis") or {}).get("status", "unknown")
        gate = endpoint.get("operation_gate_hint", "unknown")
        by_status[status] = by_status.get(status, 0) + 1
        by_gate[gate] = by_gate.get(gate, 0) + 1
    worst_gate = "pass"
    if by_gate.get("block"):
        worst_gate = "block"
    elif by_gate.get("review"):
        worst_gate = "review"
    return {
        "endpoint_count": len(endpoints),
        "by_listener_status": by_status,
        "by_gate": by_gate,
        "worst_gate": worst_gate,
    }


def compare_runs_payload(failed_run_id=None, success_run_id=None, app=None):
    if not failed_run_id:
        return {"generated_at": now(), "kind": "dify-run-compare", "error": "failed_run_id is required"}
    failed_trace = workflow_run_trace_payload(failed_run_id)
    if failed_trace.get("error"):
        return {"generated_at": now(), "kind": "dify-run-compare", "error": "failed run not found", "failed_run_id": failed_run_id, "failed_trace": failed_trace}
    app_id = app or failed_trace.get("run", {}).get("app_id")
    if success_run_id in (None, "", "latest"):
        success_run_id = latest_successful_run_id(app_id)
    success_trace = workflow_run_trace_payload(success_run_id) if success_run_id else {"error": "no successful run found", "run_id": None}
    failed_nodes = node_path_summary(failed_trace)
    success_nodes = node_path_summary(success_trace) if not success_trace.get("error") else []
    failed_ids = [item["node_id"] for item in failed_nodes]
    success_ids = [item["node_id"] for item in success_nodes]
    failed_set = set(failed_ids)
    success_set = set(success_ids)
    failed_problem_nodes = [item for item in failed_nodes if item.get("status") not in ("succeeded", "success", "completed")]
    return {
        "generated_at": now(),
        "kind": "dify-run-compare",
        "app_id": app_id,
        "failed_run": run_compare_summary(failed_trace),
        "success_run": run_compare_summary(success_trace) if not success_trace.get("error") else {"error": success_trace.get("error")},
        "path_delta": {
            "failed_only_nodes": [item for item in failed_ids if item not in success_set],
            "success_only_nodes": [item for item in success_ids if item not in failed_set],
            "common_nodes": [item for item in failed_ids if item in success_set],
            "failed_path": failed_nodes,
            "success_path": success_nodes,
        },
        "failure_delta": {
            "failed_problem_nodes": failed_problem_nodes,
            "success_corresponding_nodes": [item for item in success_nodes if item.get("node_id") in {n.get("node_id") for n in failed_problem_nodes}],
        },
        "diagnosis": compare_runs_diagnosis(failed_trace, success_trace),
        "next_probe": "dify-brain node-report {app_id} {node_id}".format(app_id=app_id, node_id=failed_problem_nodes[0]["node_id"]) if failed_problem_nodes else "",
    }


def node_path_summary(trace):
    return [
        {
            "index": node.get("index"),
            "node_id": node.get("node_id"),
            "node_type": node.get("node_type"),
            "title": node.get("title"),
            "status": node.get("status"),
            "elapsed_time": node.get("elapsed_time"),
            "error": node.get("error"),
        }
        for node in trace.get("nodes", [])
    ]


def run_compare_summary(trace):
    run = trace.get("run") or {}
    return {
        "id": run.get("id"),
        "status": run.get("status"),
        "elapsed_time": run.get("elapsed_time"),
        "total_tokens": run.get("total_tokens"),
        "total_steps": run.get("total_steps"),
        "created_at": run.get("created_at"),
        "finished_at": run.get("finished_at"),
        "node_count": trace.get("node_count"),
        "failing_node_count": len(trace.get("failing_nodes", [])),
    }


def compare_runs_diagnosis(failed_trace, success_trace):
    if success_trace.get("error"):
        return {"classification": "failed_only_no_success_baseline", "confidence": 0.5, "evidence": [success_trace.get("error")]}
    failed_problem = [node for node in failed_trace.get("nodes", []) if node.get("status") not in ("succeeded", "success", "completed")]
    success_by_node = {node.get("node_id"): node for node in success_trace.get("nodes", [])}
    repeated = [node for node in failed_problem if node.get("node_id") in success_by_node]
    if repeated:
        return {
            "classification": "same_path_node_failure",
            "confidence": 0.8,
            "evidence": [f"{node.get('node_id')} failed in failed run but exists in successful baseline" for node in repeated[:5]],
        }
    return {
        "classification": "path_divergence_or_branching",
        "confidence": 0.6,
        "evidence": ["Failed path and successful path differ around failing nodes."],
    }


def http_node_probe_payload(app=None, node_id=None, timeout=5):
    diag = node_diagnostic_payload(app, node_id, "30d")
    if diag.get("error"):
        return {"generated_at": now(), "kind": "dify-http-node-probe", "error": diag.get("error"), "diagnostic": diag}
    config = diag.get("role", {}).get("config") or {}
    url = config.get("url")
    method = (config.get("method") or "get").lower()
    if not url:
        return {"generated_at": now(), "kind": "dify-http-node-probe", "error": "url not found in node config", "diagnostic": diag}
    safe_method = "HEAD" if method in ("get", "head") else "GET"
    cmd = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{time_connect} %{time_total} %{remote_ip}", "--max-time", str(int(timeout)), "-X", safe_method, url]
    out = run(cmd, timeout=int(timeout) + 3)
    parts = out["stdout"].split()
    probe = {
        "method_used": safe_method,
        "original_method": method,
        "url": url,
        "ok": out["ok"],
        "http_code": parts[0] if len(parts) > 0 else "",
        "time_connect": parts[1] if len(parts) > 1 else "",
        "time_total": parts[2] if len(parts) > 2 else "",
        "remote_ip": parts[3] if len(parts) > 3 else "",
        "stderr": out["stderr"],
        "elapsed_ms": out["elapsed_ms"],
        "side_effect_guard": "POST/PUT/PATCH/DELETE nodes are probed with GET only.",
    }
    return {
        "generated_at": now(),
        "kind": "dify-http-node-probe",
        "subject": diag.get("subject"),
        "probe": probe,
        "diagnostic_summary": summarize_node_diagnostic(diag),
    }


def recovery_proof_cached_payload(app_id):
    path = proof_path_for(app_id)
    payload = read_json_file(path)
    if not payload:
        return {"generated_at": now(), "kind": "dify-recovery-proof", "error": "cached proof not found", "app": {"id": app_id}, "path": str(path)}
    payload["cache"] = report_cache_meta(path)
    return payload


def recovery_proof_validation_payload(app=None, mode="cached"):
    if not app:
        return {"generated_at": now(), "kind": "dify-recovery-proof-validation", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-recovery-proof-validation", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    proof = recovery_proof_payload(app_id, mode)
    if proof.get("error"):
        return {"generated_at": now(), "kind": "dify-recovery-proof-validation", "app": app_obj, "status": "missing", "proof": proof}
    checks = recovery_proof_invalidation_checks(app_id, proof)
    invalid = [item for item in checks if item.get("status") == "fail"]
    review = [item for item in checks if item.get("status") == "review"]
    if invalid:
        status = "invalidated"
    elif review:
        status = "review"
    else:
        status = "valid"
    return {
        "generated_at": now(),
        "kind": "dify-recovery-proof-validation",
        "app": app_obj,
        "proof_id": proof.get("proof_id"),
        "status": status,
        "proof_status": proof.get("status"),
        "validity": proof.get("validity"),
        "checks": checks,
        "invalid_reasons": [item.get("reason") for item in invalid],
        "review_reasons": [item.get("reason") for item in review],
        "proof": {
            "proof_id": proof.get("proof_id"),
            "status": proof.get("status"),
            "verification": {
                "workflow_run_id": ((proof.get("verification") or {}).get("workflow_run_id")),
                "strength": ((proof.get("verification") or {}).get("strength")),
            },
        },
    }


def recovery_proof_invalidation_checks(app_id, proof):
    checks = []
    validity = proof.get("validity") or {}
    valid_from = validity.get("valid_from")
    proof_generated_at = validity.get("generated_at") or proof.get("generated_at")
    remediation_id = ((proof.get("remediation") or {}).get("operation_id"))
    latest_remediation = latest_remediation_event(app_id)
    current_recovery = recovery_check_payload(app_id, valid_from)

    checks.append({
        "name": "proof_not_expired",
        "status": "fail" if proof_is_expired(proof) else "pass",
        "reason": "proof expired before current preflight" if proof_is_expired(proof) else "proof ttl still active",
        "evidence": {"expires_at": validity.get("expires_at"), "checked_at": now()},
    })
    checks.append({
        "name": "proof_originally_valid",
        "status": "pass" if proof.get("status") == "valid" else "fail",
        "reason": f"proof status is {proof.get('status')}",
        "evidence": {"proof_status": proof.get("status")},
    })
    superseded = latest_remediation and latest_remediation.get("operation_id") != remediation_id and (latest_remediation.get("generated_at") or "") > (proof_generated_at or "")
    checks.append({
        "name": "not_superseded_by_remediation",
        "status": "fail" if superseded else "pass",
        "reason": "newer remediation event supersedes this proof" if superseded else "no newer remediation event",
        "evidence": {"proof_remediation_id": remediation_id, "latest_remediation_id": (latest_remediation or {}).get("operation_id")},
    })
    checks.append({
        "name": "endpoint_still_reachable",
        "status": "pass" if current_recovery.get("endpoint_current") == "pass" else "fail",
        "reason": f"endpoint_current={current_recovery.get('endpoint_current')}",
        "evidence": {"endpoint_current": current_recovery.get("endpoint_current")},
    })
    checks.append({
        "name": "no_post_fix_run_failures",
        "status": "pass" if not current_recovery.get("post_fix_failures") else "fail",
        "reason": f"post_fix_failures={current_recovery.get('post_fix_failures')}",
        "evidence": {"post_fix_runs": current_recovery.get("post_fix_runs"), "post_fix_failures": current_recovery.get("post_fix_failures")},
    })
    checks.append({
        "name": "no_post_fix_http_failures",
        "status": "pass" if not current_recovery.get("post_fix_http_failures") else "fail",
        "reason": f"post_fix_http_failures={current_recovery.get('post_fix_http_failures')}",
        "evidence": {"post_fix_http_failures": current_recovery.get("post_fix_http_failures")},
    })
    new_failures = post_proof_failures(app_id, proof_generated_at)
    checks.append({
        "name": "no_new_failures_after_proof",
        "status": "pass" if not new_failures.get("failed_runs") and not new_failures.get("failed_http_nodes") else "fail",
        "reason": f"failed_runs={new_failures.get('failed_runs')}, failed_http_nodes={new_failures.get('failed_http_nodes')}",
        "evidence": new_failures,
    })
    return checks


def endpoint_current_status_from_report_fast(report):
    endpoint_items = (((report.get("evidence") or {}).get("endpoints") or {}).get("top") or [])
    if not endpoint_items:
        return {"status": "pass", "summary": {"endpoint_count": 0}, "endpoints": [], "source": "report_endpoint_list_current_socket"}
    listeners = listening_sockets()
    interfaces = local_ipv4_addresses()
    checked = []
    for item in endpoint_items:
        url = item.get("url")
        parsed = parse_endpoint_url(url)
        endpoint = endpoint_base(parsed, url) if parsed else {"url": url}
        listener = analyze_endpoint_listener(endpoint, listeners, interfaces) if parsed else {"status": "unknown", "reason": "url could not be parsed"}
        checked.append({
            "url": url,
            "listener_status": listener.get("status"),
            "reason": listener.get("reason"),
            "gate": item.get("gate"),
        })
    statuses = [item.get("listener_status") for item in checked]
    if any(item in ("down", "bind_mismatch") for item in statuses):
        status = "fail"
    elif statuses and all(item == "listening" for item in statuses):
        status = "pass"
    else:
        status = "review"
    return {
        "status": status,
        "summary": {"endpoint_count": len(checked), "source": "report_endpoint_list_current_socket"},
        "endpoints": checked,
        "source": "report_endpoint_list_current_socket",
    }


def recovery_validation_counts(app_id, valid_from, proof_generated_at):
    if not valid_from and not proof_generated_at:
        return {"error": "valid_from and proof_generated_at missing"}
    valid_from_sql = sql_quote(valid_from or proof_generated_at)
    proof_generated_sql = sql_quote(proof_generated_at or valid_from)
    rows, out = psql_rows(f"""
        select
          (select count(*)::text from workflow_runs where app_id={sql_quote(app_id)} and created_at >= {valid_from_sql}::timestamp),
          (select count(*)::text from workflow_runs where app_id={sql_quote(app_id)} and status='failed' and created_at >= {valid_from_sql}::timestamp),
          (select count(*)::text from workflow_node_executions where app_id={sql_quote(app_id)} and node_type='http-request' and status='failed' and created_at >= {valid_from_sql}::timestamp),
          (select count(*)::text from workflow_runs where app_id={sql_quote(app_id)} and status='failed' and created_at > {proof_generated_sql}::timestamp),
          (select count(*)::text from workflow_node_executions where app_id={sql_quote(app_id)} and node_type='http-request' and status='failed' and created_at > {proof_generated_sql}::timestamp);
    """)
    if not out.get("ok") or not rows:
        return {"error": "validation counts query failed", "db_error": out.get("stderr")}
    row = rows[0] + ["0"] * (5 - len(rows[0]))
    return {
        "post_fix_runs": int(row[0] or 0),
        "post_fix_failures": int(row[1] or 0),
        "post_fix_http_failures": int(row[2] or 0),
        "post_proof_failed_runs": int(row[3] or 0),
        "post_proof_failed_http_nodes": int(row[4] or 0),
    }


def recovery_proof_validation_fast_payload(app_id, proof, report=None):
    if not app_id:
        return {"generated_at": now(), "kind": "dify-recovery-proof-validation", "error": "app_id is required"}
    if not proof or proof.get("error"):
        return {"generated_at": now(), "kind": "dify-recovery-proof-validation", "app": {"id": app_id}, "status": "missing", "proof": proof or {}}
    checks = []
    validity = proof.get("validity") or {}
    valid_from = validity.get("valid_from")
    proof_generated_at = validity.get("generated_at") or proof.get("generated_at")
    remediation_id = ((proof.get("remediation") or {}).get("operation_id"))
    latest_remediation = latest_remediation_event(app_id)
    endpoint_current = endpoint_current_status_from_report_fast(report or {})
    counts = recovery_validation_counts(app_id, valid_from, proof_generated_at)

    checks.append({
        "name": "proof_not_expired",
        "status": "fail" if proof_is_expired(proof) else "pass",
        "reason": "proof expired before current preflight" if proof_is_expired(proof) else "proof ttl still active",
        "evidence": {"expires_at": validity.get("expires_at"), "checked_at": now()},
    })
    checks.append({
        "name": "proof_originally_valid",
        "status": "pass" if proof.get("status") == "valid" else "fail",
        "reason": f"proof status is {proof.get('status')}",
        "evidence": {"proof_status": proof.get("status")},
    })
    superseded = latest_remediation and latest_remediation.get("operation_id") != remediation_id and (latest_remediation.get("generated_at") or "") > (proof_generated_at or "")
    checks.append({
        "name": "not_superseded_by_remediation",
        "status": "fail" if superseded else "pass",
        "reason": "newer remediation event supersedes this proof" if superseded else "no newer remediation event",
        "evidence": {"proof_remediation_id": remediation_id, "latest_remediation_id": (latest_remediation or {}).get("operation_id")},
    })
    checks.append({
        "name": "endpoint_still_reachable",
        "status": "pass" if endpoint_current.get("status") == "pass" else "fail",
        "reason": f"endpoint_current={endpoint_current.get('status')}",
        "evidence": {"endpoint_current": endpoint_current.get("status"), "source": endpoint_current.get("source")},
    })
    if counts.get("error"):
        checks.append({"name": "validation_counts", "status": "review", "reason": counts.get("error"), "evidence": counts})
    else:
        checks.append({
            "name": "no_post_fix_run_failures",
            "status": "pass" if not counts.get("post_fix_failures") else "fail",
            "reason": f"post_fix_failures={counts.get('post_fix_failures')}",
            "evidence": {"post_fix_runs": counts.get("post_fix_runs"), "post_fix_failures": counts.get("post_fix_failures")},
        })
        checks.append({
            "name": "no_post_fix_http_failures",
            "status": "pass" if not counts.get("post_fix_http_failures") else "fail",
            "reason": f"post_fix_http_failures={counts.get('post_fix_http_failures')}",
            "evidence": {"post_fix_http_failures": counts.get("post_fix_http_failures")},
        })
        checks.append({
            "name": "no_new_failures_after_proof",
            "status": "pass" if not counts.get("post_proof_failed_runs") and not counts.get("post_proof_failed_http_nodes") else "fail",
            "reason": f"failed_runs={counts.get('post_proof_failed_runs')}, failed_http_nodes={counts.get('post_proof_failed_http_nodes')}",
            "evidence": {"since": proof_generated_at, "failed_runs": counts.get("post_proof_failed_runs"), "failed_http_nodes": counts.get("post_proof_failed_http_nodes")},
        })
    invalid = [item for item in checks if item.get("status") == "fail"]
    review = [item for item in checks if item.get("status") == "review"]
    status = "invalidated" if invalid else "review" if review else "valid"
    return {
        "generated_at": now(),
        "kind": "dify-recovery-proof-validation",
        "app": {"id": app_id},
        "proof_id": proof.get("proof_id"),
        "status": status,
        "proof_status": proof.get("status"),
        "validity": proof.get("validity"),
        "checks": checks,
        "invalid_reasons": [item.get("reason") for item in invalid],
        "review_reasons": [item.get("reason") for item in review],
        "proof": {
            "proof_id": proof.get("proof_id"),
            "status": proof.get("status"),
            "verification": {
                "workflow_run_id": ((proof.get("verification") or {}).get("workflow_run_id")),
                "strength": ((proof.get("verification") or {}).get("strength")),
            },
        },
        "source": "fast_cached_proof_validation",
    }


def post_proof_failures(app_id, proof_generated_at):
    if not proof_generated_at:
        return {"failed_runs": None, "failed_http_nodes": None, "reason": "proof generated_at missing"}
    failed_runs = scalar_count("workflow_runs", f"app_id={sql_quote(app_id)} and status='failed' and created_at > {sql_quote(proof_generated_at)}::timestamp")
    failed_http = scalar_count("workflow_node_executions", f"app_id={sql_quote(app_id)} and node_type='http-request' and status='failed' and created_at > {sql_quote(proof_generated_at)}::timestamp")
    return {"since": proof_generated_at, "failed_runs": failed_runs, "failed_http_nodes": failed_http}


def recovery_proof_payload(app=None, mode="cached", ttl_seconds=RECOVERY_PROOF_TTL_SECONDS):
    if not app:
        return {"generated_at": now(), "kind": "dify-recovery-proof", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-recovery-proof", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    path = proof_path_for(app_id)
    if mode == "cached" and path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["cache"] = report_cache_meta(path)
        write_operation_state(app_id, proof=payload, source="recovery_proof_cached")
        return payload

    recovery = recovery_check_payload(app_id)
    remediation = recovery.get("remediation") or latest_remediation_event(app_id)
    smoke_event = latest_ledger_event("smoke_run", app_id)
    verification_run_id = ((remediation or {}).get("details") or {}).get("verification_run_id")
    if not verification_run_id:
        verification_run_id = ((smoke_event or {}).get("details") or {}).get("new_run_id")
    source_case_id = ((smoke_event or {}).get("details") or {}).get("case_id")
    trace = workflow_run_trace_payload(verification_run_id) if verification_run_id else {"error": "verification run id not found"}
    trace_ok = not trace.get("error")
    trace_summary = run_compare_summary(trace) if trace_ok else trace
    node_summary = recovery_proof_node_summary(trace) if trace_ok else {}
    proof_material = {
        "app_id": app_id,
        "remediation_id": (remediation or {}).get("operation_id"),
        "since": recovery.get("since"),
        "verification_run_id": verification_run_id,
        "recovery_status": recovery.get("status"),
        "endpoint_current": recovery.get("endpoint_current"),
        "post_fix_runs": recovery.get("post_fix_runs"),
        "post_fix_failures": recovery.get("post_fix_failures"),
        "post_fix_http_failures": recovery.get("post_fix_http_failures"),
        "trace_status": ((trace.get("run") or {}).get("status") if trace_ok else None),
        "failing_node_count": len(trace.get("failing_nodes", [])) if trace_ok else None,
    }
    proof_id = stable_hash(proof_material)[:16]
    proof_status = "valid" if (
        recovery.get("status") == "provisional_pass"
        and recovery.get("endpoint_current") == "pass"
        and not recovery.get("post_fix_failures")
        and not recovery.get("post_fix_http_failures")
        and (not trace_ok or ((trace.get("run") or {}).get("status") in ("succeeded", "success", "completed") and not trace.get("failing_nodes")))
    ) else recovery.get("status", "invalid")
    generated_at = now()
    payload = {
        "generated_at": generated_at,
        "kind": "dify-recovery-proof",
        "mode": "fresh",
        "proof_id": proof_id,
        "status": proof_status,
        "app": app_obj,
        "validity": {
            "valid_from": recovery.get("since"),
            "generated_at": generated_at,
            "expires_at": iso_plus_seconds(generated_at, ttl_seconds),
            "ttl_seconds": int(ttl_seconds),
            "invalidation_conditions": [
                "endpoint_current != pass",
                "new workflow run after valid_from has status failed",
                "new post-fix http-request node failure appears",
                "new remediation event supersedes this proof",
                "proof expires before next preflight",
            ],
        },
        "remediation": remediation,
        "verification": {
            "source_case_id": source_case_id,
            "workflow_run_id": verification_run_id,
            "trace_summary": trace_summary,
            "node_summary": node_summary,
            "strength": "run_trace" if trace_ok else "recovery_stats_only",
        },
        "evidence": {
            "recovery": summarize_payload(recovery),
            "endpoint": (recovery.get("evidence") or {}).get("endpoint"),
            "post_fix": (recovery.get("evidence") or {}).get("post_fix"),
        },
        "decision_use": {
            "publish_preflight": "may downgrade historical failures to debt when status is valid",
            "auto_publish": "not allowed; publish_app still requires rollback/human review",
        },
    }
    PROOF_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    payload["cache"] = {**report_cache_meta(path), "hit": False, "written": True}
    write_operation_state(app_id, proof=payload, source="recovery_proof_fresh")
    return payload


def recovery_proof_node_summary(trace):
    counts = {}
    slowest = []
    for node in trace.get("nodes", []):
        key = f"{node.get('node_type') or 'unknown'}:{node.get('status') or 'unknown'}"
        counts[key] = counts.get(key, 0) + 1
        try:
            elapsed = float(node.get("elapsed_time") or 0)
        except ValueError:
            elapsed = 0
        slowest.append({
            "node_id": node.get("node_id"),
            "title": node.get("title"),
            "node_type": node.get("node_type"),
            "status": node.get("status"),
            "elapsed_time": elapsed,
        })
    return {
        "counts": counts,
        "failing_nodes": [
            {"node_id": item.get("node_id"), "title": item.get("title"), "node_type": item.get("node_type"), "status": item.get("status"), "error": item.get("error")}
            for item in trace.get("failing_nodes", [])[:10]
        ],
        "slowest_nodes": sorted(slowest, key=lambda item: item.get("elapsed_time", 0), reverse=True)[:8],
    }


def recovery_check_payload(app=None, since=None):
    if not app:
        return {"generated_at": now(), "kind": "dify-recovery-check", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-recovery-check", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    remediation = latest_remediation_event(app_id)
    since_value = since or ((remediation or {}).get("details") or {}).get("effective_at") or (remediation or {}).get("generated_at")
    if not since_value:
        return {
            "generated_at": now(),
            "kind": "dify-recovery-check",
            "app": app_obj,
            "status": "no_remediation",
            "endpoint_current": endpoint_current_status(app_id).get("status"),
            "reason": "No remediation event or explicit --since timestamp was found.",
            "next_action": "Pass --since or record a remediation ledger event.",
        }
    endpoint_current = endpoint_current_status(app_id)
    post_fix = post_fix_run_stats(app_id, since_value)
    status = classify_recovery_status(endpoint_current, post_fix)
    return {
        "generated_at": now(),
        "kind": "dify-recovery-check",
        "app": app_obj,
        "since": since_value,
        "remediation": remediation,
        "status": status,
        "endpoint_current": endpoint_current.get("status"),
        "post_fix_runs": post_fix.get("run_total"),
        "post_fix_failures": post_fix.get("failed_runs"),
        "post_fix_http_failures": post_fix.get("http_failed_nodes"),
        "historical_failure_debt": post_fix.get("historical_failure_debt"),
        "reason": recovery_reason(status, endpoint_current, post_fix),
        "next_action": recovery_next_action(status),
        "evidence": {
            "endpoint": endpoint_current,
            "post_fix": post_fix,
        },
    }


def endpoint_current_status(app_id):
    endpoints = endpoint_map_payload(app_id, "30d", False)
    if endpoints.get("error"):
        return {"status": "unknown", "error": endpoints.get("error")}
    endpoint_items = endpoints.get("endpoints") or []
    listener_statuses = [(item.get("listener_analysis") or {}).get("status") for item in endpoint_items]
    if not endpoint_items:
        status = "pass"
    elif any(item in ("down", "bind_mismatch") for item in listener_statuses):
        status = "fail"
    elif all(item == "listening" for item in listener_statuses):
        status = "pass"
    else:
        status = "review"
    return {
        "status": status,
        "summary": endpoints.get("summary"),
        "endpoints": [
            {
                "url": item.get("url"),
                "listener_status": (item.get("listener_analysis") or {}).get("status"),
                "reason": (item.get("listener_analysis") or {}).get("reason"),
                "gate": item.get("operation_gate_hint"),
            }
            for item in endpoint_items
        ],
    }


def post_fix_run_stats(app_id, since_value):
    run_rows, _ = psql_rows(f"""
        select status, count(*)::text, min(created_at)::text, max(created_at)::text
        from workflow_runs
        where app_id={sql_quote(app_id)} and created_at >= {sql_quote(since_value)}::timestamp
        group by status;
    """)
    node_rows, _ = psql_rows(f"""
        select node_type, status, count(*)::text
        from workflow_node_executions
        where app_id={sql_quote(app_id)} and created_at >= {sql_quote(since_value)}::timestamp
        group by node_type, status;
    """)
    historical_failed = scalar_count("workflow_runs", f"app_id={sql_quote(app_id)} and status='failed' and created_at < {sql_quote(since_value)}::timestamp")
    run_total = 0
    failed_runs = 0
    by_status = []
    first_run = None
    last_run = None
    for row in run_rows:
        row = row + [""] * (4 - len(row))
        count = int(row[1] or 0)
        run_total += count
        if row[0] == "failed":
            failed_runs += count
        if row[2] and (first_run is None or row[2] < first_run):
            first_run = row[2]
        if row[3] and (last_run is None or row[3] > last_run):
            last_run = row[3]
        by_status.append({"status": row[0], "count": count, "first": row[2], "last": row[3]})
    node_status = []
    http_failed = 0
    for row in node_rows:
        row = row + ["0"] * (3 - len(row))
        count = int(row[2] or 0)
        if row[0] == "http-request" and row[1] == "failed":
            http_failed += count
        node_status.append({"node_type": row[0], "status": row[1], "count": count})
    return {
        "run_total": run_total,
        "failed_runs": failed_runs,
        "runs_by_status": by_status,
        "node_status": node_status,
        "http_failed_nodes": http_failed,
        "first_post_fix_run_at": first_run,
        "last_post_fix_run_at": last_run,
        "historical_failure_debt": historical_failed > 0,
        "historical_failed_runs_before_since": historical_failed,
    }


def classify_recovery_status(endpoint_current, post_fix):
    if endpoint_current.get("status") == "fail":
        return "still_failing"
    if post_fix.get("http_failed_nodes", 0) or post_fix.get("failed_runs", 0):
        return "still_failing"
    if post_fix.get("run_total", 0) == 0:
        return "needs_traffic"
    if endpoint_current.get("status") == "pass":
        return "provisional_pass"
    return "needs_review"


def recovery_reason(status, endpoint_current, post_fix):
    if status == "still_failing":
        return "Current endpoint or post-fix workflow executions still show failures."
    if status == "needs_traffic":
        return "Endpoint is currently reachable, but no post-fix workflow run proves recovery yet."
    if status == "provisional_pass":
        return "Endpoint is reachable and post-fix workflow runs show no failures in the observed window."
    if status == "no_remediation":
        return "No remediation timestamp is available."
    return "Recovery evidence needs review."


def recovery_next_action(status):
    if status == "needs_traffic":
        return "Run one smoke workflow request or wait for real traffic."
    if status == "still_failing":
        return "Inspect post-fix failures and endpoint reachability before publishing."
    if status == "provisional_pass":
        return "Proceed through preflight; keep historical debt visible separately."
    return "Inspect recovery evidence."


def smoke_run_payload(app=None, case_id=None, timeout=120):
    if not app:
        return {"generated_at": now(), "kind": "dify-smoke-run", "error": "app is required"}
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"generated_at": now(), "kind": "dify-smoke-run", "error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    app_id = app_obj.get("id")
    if not case_id or case_id == "auto":
        cases = replay_cases_payload(app_id, "30d", 20).get("cases", [])
        chosen = next((case for case in cases if case.get("status") == "failed" and case.get("uses_endpoint")), None) or (cases[0] if cases else None)
        case_id = chosen.get("run_id") if chosen else None
    if not case_id:
        return {"generated_at": now(), "kind": "dify-smoke-run", "app": app_obj, "error": "no replay case available"}
    case = smoke_case_payload(case_id)
    if case.get("error"):
        return {"generated_at": now(), "kind": "dify-smoke-run", "app": app_obj, "case_id": case_id, "error": case.get("error"), "case": case}
    token = app_api_token(app_id)
    if not token:
        return {"generated_at": now(), "kind": "dify-smoke-run", "app": app_obj, "case_id": case_id, "error": "api token not found"}
    started = time.time()
    request_payload = {
        "inputs": case.get("inputs"),
        "query": case.get("query"),
        "response_mode": "blocking",
        "user": f"dify-doctor-smoke-{app_id[:8]}",
    }
    response = call_dify_chat_api(token, request_payload, timeout)
    elapsed_ms = int((time.time() - started) * 1000)
    new_run_id = response.get("workflow_run_id") or ((response.get("metadata") or {}).get("workflow_run_id") if isinstance(response.get("metadata"), dict) else None)
    if not new_run_id:
        new_run_id = latest_run_after(app_id, case.get("started_after"))
    trace = workflow_run_trace_payload(new_run_id) if new_run_id else {"error": "new workflow run id not found"}
    recovery = recovery_check_payload(app_id)
    event = ledger_append_payload("smoke_run", app_id, f"smoke run from replay case {case_id}", {
        "case_id": case_id,
        "new_run_id": new_run_id,
        "status": (trace.get("run") or {}).get("status"),
        "elapsed_ms": elapsed_ms,
    })
    return {
        "generated_at": now(),
        "kind": "dify-smoke-run",
        "app": app_obj,
        "case": {
            "source_run_id": case_id,
            "query_chars": len(case.get("query") or ""),
            "input_keys": sorted((case.get("inputs") or {}).keys()),
        },
        "request": {
            "api_url": f"{DIFY_API_BASE}/v1/chat-messages",
            "response_mode": "blocking",
            "timeout": int(timeout),
        },
        "response": summarize_smoke_response(response),
        "new_run_id": new_run_id,
        "trace_summary": run_compare_summary(trace) if not trace.get("error") else trace,
        "failing_nodes": trace.get("failing_nodes", [])[:10] if not trace.get("error") else [],
        "recovery": {
            "status": recovery.get("status"),
            "endpoint_current": recovery.get("endpoint_current"),
            "post_fix_runs": recovery.get("post_fix_runs"),
            "post_fix_failures": recovery.get("post_fix_failures"),
            "post_fix_http_failures": recovery.get("post_fix_http_failures"),
        },
        "ledger_event": event,
        "elapsed_ms": elapsed_ms,
    }


def smoke_case_payload(run_id):
    row, out = first_row(f"""
        select replace(encode(convert_to(inputs, 'UTF8'), 'base64'), E'\\n', ''), created_at::text
        from workflow_runs
        where id={sql_quote(run_id)}
        limit 1;
    """)
    if not row:
        return {"error": "source run not found", "run_id": run_id, "db_error": out.get("stderr", "")}
    try:
        raw = base64.b64decode(row[0]).decode("utf-8")
        inputs = json.loads(raw or "{}")
    except Exception as exc:
        return {"error": f"could not decode source run inputs: {exc}", "run_id": run_id}
    query = str(inputs.get("sys.query") or inputs.get("query") or inputs.get("question") or "").strip()
    clean_inputs = {key: value for key, value in inputs.items() if not str(key).startswith("sys.")}
    if not query:
        query = "Smoke test the current workflow after endpoint recovery."
    return {"run_id": run_id, "inputs": clean_inputs, "query": query, "started_after": row[1]}


def app_api_token(app_id):
    row, _ = first_row(f"""
        select token
        from api_tokens
        where app_id={sql_quote(app_id)} and type='app'
        order by created_at desc
        limit 1;
    """)
    return row[0] if row else None


def call_dify_chat_api(token, payload, timeout):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"{DIFY_API_BASE}/v1/chat-messages",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Host": DIFY_API_HOST,
            "User-Agent": "dify-doctor-smoke/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=int(timeout)) as response:
            body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(body) if body else {}
            parsed["_http_status"] = response.status
            return parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"_http_status": exc.code, "error": body[:2000]}
    except Exception as exc:
        return {"_http_status": None, "error": str(exc)}


def latest_run_after(app_id, created_after):
    row, _ = first_row(f"""
        select id
        from workflow_runs
        where app_id={sql_quote(app_id)} and created_at >= {sql_quote(created_after)}::timestamp
        order by created_at desc
        limit 1;
    """)
    return row[0] if row else None


def workflow_run_id_for_message(app_id, message_id):
    if not message_id:
        return None
    row, _ = first_row(f"""
        select workflow_run_id::text
        from messages
        where app_id={sql_quote(app_id)}
          and id={sql_quote(message_id)}::uuid
        limit 1;
    """)
    return row[0] if row and row[0] else None


def summarize_smoke_response(response):
    return {
        "http_status": response.get("_http_status"),
        "event": response.get("event"),
        "message_id": response.get("message_id") or response.get("id"),
        "conversation_id": response.get("conversation_id"),
        "workflow_run_id": response.get("workflow_run_id") or ((response.get("metadata") or {}).get("workflow_run_id") if isinstance(response.get("metadata"), dict) else None),
        "answer_chars": len(response.get("answer") or ""),
        "error": response.get("error"),
    }


def publish_context(app):
    app_obj, out = fetch_app(app)
    if not app_obj:
        return {"error": "app not found", "query": app, "db_error": out.get("stderr", "")}
    row, out = first_row(f"""
        select id, tenant_id, name, mode, workflow_id, created_by, updated_by
        from apps
        where id={sql_quote(app_obj.get("id"))}
        limit 1;
    """)
    if not row:
        return {"error": "app not found", "query": app}
    actor = row[6] or row[5]
    if not actor:
        actor_row, _ = first_row("select id from accounts order by created_at limit 1;")
        actor = actor_row[0] if actor_row else None
    workflows = fetch_workflows(app_obj.get("id"))
    draft = next((wf for wf in workflows if wf.get("version") == "draft"), None)
    live = next((wf for wf in workflows if wf.get("id") == app_obj.get("workflow_id")), None)
    return {
        "app": {**app_obj, "created_by": row[5], "updated_by": row[6], "actor_id": actor},
        "draft": draft,
        "live": live,
        "workflows": workflows,
    }

