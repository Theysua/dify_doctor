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

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
BUNDLE_DIR = ROOT / "bundles"
REPORT_DIR = DATA_DIR / "reports"
PROOF_DIR = DATA_DIR / "proofs"
OPERATION_STATE_DIR = DATA_DIR / "operation-state"
OPERATION_LIFECYCLE_DIR = DATA_DIR / "operation-lifecycle"
POLICY_CACHE_DIR = DATA_DIR / "policy-cache"
GRAPH_BLOB_DIR = DATA_DIR / "graph-blobs"
REPLAY_RUN_DIR = DATA_DIR / "replay-runs"
REPLAY_CASE_SET_DIR = DATA_DIR / "replay-case-sets"
PROOF_BUNDLE_DIR = DATA_DIR / "proof-bundles"
EVIDENCE_READINESS_DIR = DATA_DIR / "evidence-readiness"
RESOURCE_PROOF_DIR = DATA_DIR / "resource-proofs"
RESOURCE_READINESS_DIR = DATA_DIR / "resource-readiness"
RESOURCE_REPAIR_PLAN_DIR = DATA_DIR / "resource-repair-plans"
RESOURCE_EXECUTION_DIR = DATA_DIR / "resource-executions"
JUDGE_BUNDLE_DIR = DATA_DIR / "judge-bundles"
JUDGE_RESULT_DIR = DATA_DIR / "judge-results"
CANDIDATE_DIR = DATA_DIR / "candidate-artifacts"
SAFE_BRIDGE_DIR = DATA_DIR / "envb-agent-context-bridge"
SHADOW_WORKSPACE_DIR = DATA_DIR / "shadow-workspaces"
APPLY_ROLLBACK_DIR = DATA_DIR / "apply-rollbacks"
PUBLISH_ROLLBACK_DIR = DATA_DIR / "publish-rollbacks"
LEDGER_PATH = DATA_DIR / "operation-ledger.jsonl"
CHANGE_BRAIN_DOC = ROOT / "docs" / "dify-change-brain.md"
DEFAULT_ENV = Path(os.environ.get("DIFY_DOCTOR_ENV_FILE", "./docker/.env")).expanduser()
DEFAULT_COMPOSE = Path(os.environ.get("DIFY_DOCTOR_COMPOSE_FILE", "./docker/docker-compose.yaml")).expanduser()
INSTALL_SCRIPT = Path(os.environ.get("DIFY_DOCTOR_INSTALL_SCRIPT", "")).expanduser() if os.environ.get("DIFY_DOCTOR_INSTALL_SCRIPT") else None
SENSITIVE = re.compile(r"(SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL|PRIVATE|ACCESS)", re.I)
JUDGE_SENSITIVE_KEY = re.compile(r"(secret|password|api[_-]?key|authorization|cookie|credential|access[_-]?token|refresh[_-]?token|private[_-]?key)", re.I)
SECRET_LIKE_VALUE = re.compile(r"(?i)(bearer\s+[A-Za-z0-9._=-]{10,}|sk-[A-Za-z0-9._=-]{10,}|api[_-]?key\s*[:=]|password\s*[:=]|authorization\s*[:=]|cookie\s*[:=])")
INTERESTING_TABLES = ("plugin", "tool", "provider", "workflow", "tenant", "account")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PSQL_SEP = "\x1f"
DB_CONTAINER = os.environ.get("DIFY_DOCTOR_DB_CONTAINER", "docker-db_postgres-1")
WRITE_CONTAINERS: set = set(
    c.strip()
    for c in os.environ.get("DIFY_DOCTOR_WRITE_CONTAINERS", "").split(",")
    if c.strip()
)
DIFY_API_BASE = os.environ.get("DIFY_DOCTOR_API_BASE", "http://127.0.0.1").rstrip("/")
DIFY_API_HOST = os.environ.get("DIFY_DOCTOR_API_HOST", "")
UI_NOISE_KEYS = {
    "position", "positionAbsolute", "selected", "dragging", "width", "height",
    "sourcePosition", "targetPosition", "zIndex", "extent", "parentNode",
}
LOG_SERVICES = {
    "api": "docker-api-1",
    "worker": "docker-worker-1",
    "beat": "docker-worker_beat-1",
    "plugin": "docker-plugin_daemon-1",
    "nginx": "docker-nginx-1",
    "web": "docker-web-1",
    "db": "docker-db_postgres-1",
    "redis": "docker-redis-1",
    "sandbox": "docker-sandbox-1",
}
STARTED_AT = dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
SELF_METRICS = {
    "request_count": 0,
    "error_count": 0,
    "endpoint_counts": {},
    "endpoint_errors": {},
    "endpoint_latency_ms": {},
    "last_request_at": None,
    "last_error": None,
}
REPORT_STALE_AFTER_SECONDS = 300
RECOVERY_PROOF_TTL_SECONDS = 6 * 60 * 60
FAST_SNAPSHOT_STALE_SECONDS = 10 * 60
REPLAY_REPORT_TTL_SECONDS = 6 * 60 * 60
POLICY_CACHE_TTL_SECONDS = 2 * 60
SAFE_BRIDGE_REPORT_TTL_SECONDS = int(os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_TTL_SECONDS", str(23 * 60 * 60)))
SAFE_BRIDGE_ORIGINAL_URL = os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_ORIGINAL_URL", "")
SAFE_BRIDGE_ALIAS = os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_ALIAS", "agent-context-bridge")
SAFE_BRIDGE_URL = os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_URL", f"http://{SAFE_BRIDGE_ALIAS}/api/agent/context")
SAFE_BRIDGE_API_CONTAINER = os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_API_CONTAINER", "")
SAFE_BRIDGE_SSRF_PROXY = os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_PROXY", "http://ssrf_proxy:3128")
SAFE_BRIDGE_SSRF_CONTAINER = os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_SSRF_CONTAINER", "")
SAFE_BRIDGE_POST_REVIEW_MS = int(os.environ.get("DIFY_DOCTOR_SAFE_BRIDGE_POST_REVIEW_MS", "45000"))
RESOURCE_READINESS_CACHE_TTL_SECONDS = int(os.environ.get("DIFY_DOCTOR_RESOURCE_READINESS_CACHE_TTL_SECONDS", "900"))
PHASE6_SLO_MS = {
    "resource_repair_plan_p50": 1500,
    "resource_repair_plan_max": 3000,
    "resource_repair_run_warm": 3000,
    "provider_repair_warm": 3000,
    "provider_repair_cold": 180000,
    "target_readiness": 7000,
    "complex_readiness": 10000,
    "warm_evaluation_total": 45000,
}
REQUIRED_CONTEXT_PORT = "10086"
LEGACY_CONTEXT_PORT = "88" + "88"
_legacy_host_override = os.environ.get("DIFY_DOCTOR_LEGACY_CONTEXT_HOST", "")
LEGACY_CONTEXT_HOST = _legacy_host_override or f":{LEGACY_CONTEXT_PORT}"
LEGACY_CONTEXT_URL_PREFIX = f"http://{_legacy_host_override}" if _legacy_host_override else f":{LEGACY_CONTEXT_PORT}"
ACTIVE_PORT_GUARD_EXTENSIONS = {".py", ".md", ".sh", ".txt", ".yaml", ".yml", ".json", ".conf", ".env"}
ACTIVE_PORT_GUARD_NAMES = {"README", "README.md", "dify-brain", "Dockerfile", "Makefile"}
ACTIVE_PORT_GUARD_EXCLUDE_DIRS = {
    ".git", ".pytest_cache", "__pycache__", "data", "bundles", "node_modules",
    ".venv", "venv", "dist", "build", "delivery",
}


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def run(cmd, timeout=20):
    started = dt.datetime.utcnow()
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return {
        "cmd": " ".join(shlex.quote(str(c)) for c in cmd),
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "elapsed_ms": int((dt.datetime.utcnow() - started).total_seconds() * 1000),
    }


def run_with_input(cmd, input_text="", timeout=20):
    started = dt.datetime.utcnow()
    proc = subprocess.run(
        cmd,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return {
        "cmd": " ".join(shlex.quote(str(c)) for c in cmd),
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "elapsed_ms": int((dt.datetime.utcnow() - started).total_seconds() * 1000),
    }


def sql_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def psql_rows(sql, timeout=30):
    out = run([
        "sudo", "docker", "exec", DB_CONTAINER, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -At -F $'\\x1f' -c " + shlex.quote(sql),
    ], timeout=timeout)
    rows = []
    if out["ok"]:
        for line in out["stdout"].splitlines():
            rows.append(line.split(PSQL_SEP))
    return rows, out


def psql_rows_stdin(sql, timeout=30):
    started = dt.datetime.utcnow()
    proc = subprocess.run(
        [
            "sudo", "docker", "exec", "-i", DB_CONTAINER, "sh", "-lc",
            "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -v ON_ERROR_STOP=1 -At -F $'\\x1f'",
        ],
        input=sql,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    out = {
        "cmd": f"sudo docker exec -i {DB_CONTAINER} psql <stdin>",
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "elapsed_ms": int((dt.datetime.utcnow() - started).total_seconds() * 1000),
    }
    rows = []
    if out["ok"]:
        for line in out["stdout"].splitlines():
            rows.append(line.split(PSQL_SEP))
    return rows, out


def psql_exec_stdin(sql, timeout=30):
    _, out = psql_rows_stdin(sql, timeout=timeout)
    return out


def first_row(sql):
    rows, out = psql_rows(sql)
    if rows:
        return rows[0], out
    return None, out


def psql_exec(sql, timeout=30):
    return run([
        "sudo", "docker", "exec", DB_CONTAINER, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -v ON_ERROR_STOP=1 -At -c " + shlex.quote(sql),
    ], timeout=timeout)


def redact_key_value(key, value):
    if value is None:
        return None
    if SENSITIVE.search(key):
        if value == "":
            return ""
        return f"<redacted:{len(value)} chars>"
    value = re.sub(r"(://[^:/@]+:)[^@]+(@)", r"\1<redacted>\2", value)
    value = re.sub(r"(://:)[^@]+(@)", r"\1<redacted>\2", value)
    return value


def read_env(path=DEFAULT_ENV):
    values = {}
    if not path.exists():
        return values
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"').strip("'")
    return values


def docker_ps():
    out = run(["sudo", "docker", "ps", "-a", "--format", "{{json .}}"])
    containers = []
    for line in out["stdout"].splitlines():
        try:
            containers.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return containers, out


def container_env(name):
    out = run(["sudo", "docker", "inspect", name, "--format", "{{range .Config.Env}}{{println .}}{{end}}"])
    env = {}
    if out["ok"]:
        for line in out["stdout"].splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                env[key] = value
    return env, out


def container_health(name):
    out = run([
        "sudo",
        "docker",
        "inspect",
        name,
        "--format",
        "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}",
    ])
    if not out["ok"] or "|" not in out["stdout"]:
        return {"status": "unknown", "health": "unknown", "restart_count": None}
    status, health, restarts = out["stdout"].split("|", 2)
    return {"status": status, "health": health, "restart_count": int(restarts or 0)}


def curl_probe(label, cmd):
    out = run(cmd, timeout=12)
    result = {"label": label, "ok": out["ok"], "elapsed_ms": out["elapsed_ms"]}
    if out["stdout"]:
        result["output"] = out["stdout"][:600]
    if out["stderr"]:
        result["error"] = out["stderr"][:600]
    return result


def parse_json_text(value, fallback=None):
    if fallback is None:
        fallback = {}
    if value in (None, ""):
        return fallback
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return fallback


def stable_hash(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def short_text(value, limit=600):
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return text[:limit] + f"...<truncated {len(text) - limit} chars>"


def graph_json_text(graph):
    return json.dumps(graph, ensure_ascii=False, separators=(",", ":"))


def text_md5(value):
    return hashlib.md5((value or "").encode("utf-8")).hexdigest()


def strip_ui_noise(value):
    if isinstance(value, dict):
        return {
            key: strip_ui_noise(val)
            for key, val in sorted(value.items())
            if key not in UI_NOISE_KEYS
        }
    if isinstance(value, list):
        return [strip_ui_noise(item) for item in value]
    return value


def normalize_workflow_graph(graph):
    clean = strip_ui_noise(graph or {})
    nodes = clean.get("nodes") or []
    edges = clean.get("edges") or []
    clean["nodes"] = sorted(nodes, key=lambda item: str(item.get("id", "")))
    clean["edges"] = sorted(edges, key=lambda item: (str(item.get("source", "")), str(item.get("target", "")), str(item.get("id", ""))))
    return clean


def flatten_strings(value):
    found = []
    if isinstance(value, dict):
        for val in value.values():
            found.extend(flatten_strings(val))
    elif isinstance(value, list):
        for item in value:
            found.extend(flatten_strings(item))
    elif isinstance(value, str):
        found.append(value)
    return found


def collect_key_values(value, key_pattern):
    result = []
    if isinstance(value, dict):
        for key, val in value.items():
            if key_pattern.search(str(key)):
                result.append(val)
            result.extend(collect_key_values(val, key_pattern))
    elif isinstance(value, list):
        for item in value:
            result.extend(collect_key_values(item, key_pattern))
    return result


def values_as_list(values):
    result = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, list):
            result.extend(values_as_list(value))
        elif isinstance(value, dict):
            result.extend(values_as_list(list(value.values())))
        else:
            text = str(value)
            if text and text not in result:
                result.append(text)
    return result


def meaningful_refs(values):
    ignored = {
        "string", "number", "object", "array", "boolean", "paragraph",
        "text-input", "select", "start", "llm", "code", "answer",
    }
    refs = []
    for item in values:
        text = str(item).strip()
        if not text or text.lower() in ignored:
            continue
        if len(text) > 160:
            continue
        if text not in refs:
            refs.append(text)
    return refs


def node_summary(node):
    data = node.get("data") or {}
    node_type = data.get("type") or node.get("type") or "unknown"
    model = data.get("model") if isinstance(data.get("model"), dict) else {}
    prompt_template = data.get("prompt_template") or []
    prompt_text = "\n".join(item.get("text", "") for item in prompt_template if isinstance(item, dict))
    dataset_refs = values_as_list(collect_key_values(data, re.compile(r"dataset_ids?$|knowledge_ids?$", re.I)))
    tool_refs = values_as_list([
        data.get("provider_id"), data.get("provider_name"), data.get("provider"),
        data.get("tool_name"), data.get("tool_label"), data.get("tool"),
    ])
    variable_defs = data.get("variables") or []
    outputs = data.get("outputs") or data.get("output_schema") or []
    http = {}
    if node_type == "http-request":
        http = {
            "method": data.get("method"),
            "url": data.get("url") or data.get("url_template"),
            "timeout": data.get("timeout") or data.get("read_timeout") or data.get("connect_timeout"),
            "authorization_configured": bool(data.get("authorization") or data.get("headers")),
        }
    retrieval = {}
    if node_type in ("knowledge-retrieval", "retrieval"):
        retrieval = {
            "dataset_refs": meaningful_refs(dataset_refs),
            "top_k": first_present(data, ["top_k", "retrieval_top_k", "k"]),
            "score_threshold": first_present(data, ["score_threshold", "similarity_threshold", "threshold"]),
            "reranking_enabled": bool(first_present(data, ["reranking_enable", "rerank_enabled", "reranking_enabled"])),
            "query_variable": first_present(data, ["query_variable_selector", "query_variable", "query"]),
            "retrieval_mode": first_present(data, ["retrieval_mode", "search_method", "indexing_technique"]),
        }
    return {
        "id": str(node.get("id")),
        "title": data.get("title") or node.get("id"),
        "type": node_type,
        "model": {
            "provider": model.get("provider"),
            "name": model.get("name"),
            "mode": model.get("mode"),
            "completion_params": model.get("completion_params") or {},
        },
        "prompt_hash": stable_hash(prompt_template) if prompt_template else None,
        "prompt_chars": len(prompt_text),
        "tool_refs": meaningful_refs(tool_refs),
        "dataset_refs": meaningful_refs(dataset_refs),
        "input_variables": variable_defs if isinstance(variable_defs, list) else [],
        "outputs": outputs,
        "http": http,
        "retrieval": retrieval,
        "raw_hash": stable_hash(strip_ui_noise(data)),
    }


def first_present(data, keys):
    for key in keys:
        if key in data and data.get(key) not in (None, ""):
            return data.get(key)
    return None


def workflow_summary(row):
    graph = parse_json_text(row.get("graph"), {"nodes": [], "edges": []})
    nodes = [node_summary(node) for node in graph.get("nodes", [])]
    return {
        "id": row.get("id"),
        "app_id": row.get("app_id"),
        "type": row.get("type"),
        "version": row.get("version"),
        "updated_at": row.get("updated_at"),
        "node_count": len(nodes),
        "edge_count": len(graph.get("edges", [])),
        "graph_hash": stable_hash(normalize_workflow_graph(graph)),
        "nodes": nodes,
        "edges": [
            {"source": edge.get("source"), "target": edge.get("target"), "source_handle": edge.get("sourceHandle"), "target_handle": edge.get("targetHandle")}
            for edge in graph.get("edges", [])
        ],
    }


def timed_step(name, func):
    started = time.time()
    try:
        payload = func()
        ok = not bool(payload.get("error")) if isinstance(payload, dict) else True
        error = payload.get("error", "") if isinstance(payload, dict) else ""
    except Exception as exc:
        payload = {"error": type(exc).__name__, "message": str(exc)}
        ok = False
        error = str(exc)
    elapsed_ms = int((time.time() - started) * 1000)
    size_bytes = len(json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"))
    return {
        "name": name,
        "ok": ok,
        "elapsed_ms": elapsed_ms,
        "size_bytes": size_bytes,
        "error": error,
        "kind": payload.get("kind") if isinstance(payload, dict) else None,
    }, payload


def summarize_json_text(text):
    if not text:
        return {"empty": True}
    parsed = parse_json_text(text, None)
    if parsed is None:
        return {"type": "text", "chars": len(text), "preview": text[:300]}
    if isinstance(parsed, dict):
        return {"type": "object", "keys": sorted(str(k) for k in parsed.keys())[:30], "chars": len(text)}
    if isinstance(parsed, list):
        return {"type": "array", "length": len(parsed), "chars": len(text)}
    return {"type": type(parsed).__name__, "chars": len(text)}


def number_or_none(value):
    try:
        if value is None or value == "":
            return None
        return float(value)
    except Exception:
        return None


def percent_delta(candidate_value, baseline_value):
    candidate_num = number_or_none(candidate_value)
    baseline_num = number_or_none(baseline_value)
    if candidate_num is None or baseline_num is None or baseline_num <= 0:
        return None
    return round(((candidate_num - baseline_num) / baseline_num) * 100, 2)


def extract_json_object(text):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            return None
    return None


def write_json_file(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def artifact_ref(path, payload=None):
    if not path:
        return None
    path = Path(path).expanduser()
    body = payload if payload is not None else read_json_file(path)
    return {
        "path": str(path),
        "hash": stable_hash(body) if body is not None else None,
        "bytes": path.stat().st_size if path.exists() else None,
    }


def load_json_artifact(path):
    if not path:
        return None, None
    artifact_path = Path(path).expanduser()
    return read_json_file(artifact_path), artifact_path


def graph_blob_path(graph_hash):
    safe_hash = re.sub(r"[^A-Za-z0-9_.-]+", "_", graph_hash or "unknown")
    return GRAPH_BLOB_DIR / f"{safe_hash}.json"


def write_graph_blob(graph, graph_hash=None):
    graph_hash = graph_hash or stable_hash(normalize_workflow_graph(graph))
    path = graph_blob_path(graph_hash)
    path.parent.mkdir(parents=True, exist_ok=True)
    reused = path.exists()
    if not reused:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(graph_json_text(graph), encoding="utf-8")
        tmp.replace(path)
    return {
        "hash": graph_hash,
        "path": str(path),
        "reused": reused,
        "bytes": path.stat().st_size if path.exists() else None,
    }


def read_graph_blob(ref):
    if not ref:
        return None
    path = Path(ref.get("path") or graph_blob_path(ref.get("hash")))
    graph = read_json_file(path)
    if graph is None:
        return None
    expected_hash = ref.get("hash")
    if expected_hash and stable_hash(normalize_workflow_graph(graph)) != expected_hash:
        return None
    return graph


def file_sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json_file(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def new_operation_id(operation):
    return dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + stable_hash([operation, time.time(), uuid.uuid4().hex])[:8]


def dedupe(items):
    result = []
    seen = set()
    for item in items or []:
        key = json.dumps(item, ensure_ascii=False, sort_keys=True) if isinstance(item, (dict, list)) else str(item)
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def replay_run_path_for(app_key, replay_id):
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    safe_replay = re.sub(r"[^A-Za-z0-9_.-]+", "_", replay_id or "latest")
    return REPLAY_RUN_DIR / safe_app / f"{safe_replay}.json"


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


def lifecycle_path_for(operation_id):
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", operation_id or "unknown")
    return OPERATION_LIFECYCLE_DIR / f"{safe}.json"


def summarize_policy_for_lifecycle(policy):
    if not isinstance(policy, dict):
        return policy
    preflight = policy.get("preflight") or {}
    return {
        "kind": policy.get("kind"),
        "operation": policy.get("operation"),
        "status": policy.get("status"),
        "reason": policy.get("reason"),
        "can_auto_execute": policy.get("can_auto_execute"),
        "cache": policy.get("cache"),
        "target": {"id": ((policy.get("target") or {}).get("id"))},
        "preflight": {
            "decision": preflight.get("decision"),
            "timings_ms": preflight.get("timings_ms"),
            "evidence_source": preflight.get("evidence_source"),
        } if preflight else None,
        "rules": [
            {"name": item.get("name"), "status": item.get("status"), "reason": item.get("reason")}
            for item in (policy.get("rules") or [])
        ],
    }


def summarize_preflight_for_lifecycle(preflight):
    if not isinstance(preflight, dict):
        return preflight
    return {
        "kind": preflight.get("kind"),
        "operation": preflight.get("operation"),
        "decision": preflight.get("decision"),
        "timings_ms": preflight.get("timings_ms"),
        "evidence_source": preflight.get("evidence_source"),
        "checks": [
            {"name": item.get("name"), "status": item.get("status")}
            for item in (preflight.get("checks") or [])
        ],
    }


def summarize_evidence_for_lifecycle(evidence):
    if not isinstance(evidence, dict):
        return evidence
    return {
        "kind": evidence.get("kind"),
        "operation_id": evidence.get("operation_id"),
        "status": evidence.get("status"),
        "hashes": evidence.get("hashes"),
        "published": evidence.get("published"),
        "rollback": evidence.get("rollback"),
        "rollback_file": evidence.get("rollback_file"),
        "post_checks": {
            "verify": ((evidence.get("post_checks") or {}).get("verify")),
            "io_contract": ((evidence.get("post_checks") or {}).get("io_contract")),
        } if evidence.get("post_checks") else None,
        "timings_ms": evidence.get("timings_ms"),
    }


def compact_lifecycle_details(details):
    if not isinstance(details, dict):
        return details
    compacted = {}
    for key, value in details.items():
        if key == "policy_decision":
            compacted[key] = summarize_policy_for_lifecycle(value)
        elif key == "preflight":
            compacted[key] = summarize_preflight_for_lifecycle(value)
        elif key == "evidence":
            compacted[key] = summarize_evidence_for_lifecycle(value)
        else:
            compacted[key] = value
    return compacted


def write_lifecycle_events(operation_id, events):
    OPERATION_LIFECYCLE_DIR.mkdir(parents=True, exist_ok=True)
    path = lifecycle_path_for(operation_id)
    payload = read_json_file(path) if path.exists() else None
    compacted_events = []
    for status, details in events:
        compacted_events.append({
            "at": now(),
            "status": status,
            "details": compact_lifecycle_details(details or {}),
        })
    if not compacted_events:
        return payload
    if not payload:
        payload = {
            "generated_at": compacted_events[0]["at"],
            "updated_at": compacted_events[-1]["at"],
            "kind": "dify-operation-lifecycle",
            "operation_id": operation_id,
            "status": compacted_events[-1]["status"],
            "events": compacted_events,
        }
    else:
        payload["updated_at"] = compacted_events[-1]["at"]
        payload["status"] = compacted_events[-1]["status"]
        payload.setdefault("events", []).extend(compacted_events)
    for event in compacted_events:
        details = event.get("details") or {}
        for key in ("operation", "target", "rollback_artifact", "policy_decision", "preflight", "evidence"):
            if key in details:
                payload[key] = details[key]
    write_json_file(path, payload)
    payload["path"] = str(path)
    return payload


def write_lifecycle_event(operation_id, status, details=None):
    OPERATION_LIFECYCLE_DIR.mkdir(parents=True, exist_ok=True)
    path = lifecycle_path_for(operation_id)
    payload = read_json_file(path) if path.exists() else None
    details = compact_lifecycle_details(details or {})
    event = {
        "at": now(),
        "status": status,
        "details": details,
    }
    if not payload:
        payload = {
            "generated_at": event["at"],
            "updated_at": event["at"],
            "kind": "dify-operation-lifecycle",
            "operation_id": operation_id,
            "status": status,
            "events": [event],
        }
    else:
        payload["updated_at"] = event["at"]
        payload["status"] = status
        payload.setdefault("events", []).append(event)
    for key in ("operation", "target", "rollback_artifact", "policy_decision", "preflight", "evidence"):
        if key in details:
            payload[key] = details[key]
    write_json_file(path, payload)
    payload["path"] = str(path)
    return payload


def lifecycle_payload(operation_id):
    if not operation_id:
        return {"generated_at": now(), "kind": "dify-operation-lifecycle", "error": "operation_id is required"}
    path = lifecycle_path_for(operation_id)
    payload = read_json_file(path)
    if not payload:
        return {"generated_at": now(), "kind": "dify-operation-lifecycle", "operation_id": operation_id, "error": "lifecycle not found", "path": str(path)}
    payload["path"] = str(path)
    return payload


def operation_contract_name(operation):
    aliases = {
        "apply_candidate_to_draft": "update_workflow",
        "rollback_draft": "update_workflow",
        "publish_app_controlled": "publish_app",
        "rollback_publish": "publish_app",
    }
    return aliases.get(operation, operation)


def report_path_for(app_key):
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    return REPORT_DIR / f"{safe}.json"


def operation_state_path_for(app_key):
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    return OPERATION_STATE_DIR / f"{safe}.json"


def ledger_append_payload(event_type, target=None, intent=None, details=None):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    event = {
        "operation_id": hashlib.sha256(f"{now()}|{event_type}|{target}|{intent}".encode("utf-8")).hexdigest()[:16],
        "generated_at": now(),
        "kind": "dify-ledger-event",
        "event_type": event_type,
        "target": target,
        "intent": intent,
        "details": details or {},
    }
    with LEDGER_PATH.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    event["stored_at"] = str(LEDGER_PATH)
    return event


def ledger_tail_payload(limit=50):
    if not LEDGER_PATH.exists():
        return {"generated_at": now(), "kind": "dify-ledger", "path": str(LEDGER_PATH), "events": []}
    events = []
    for line in LEDGER_PATH.read_text(encoding="utf-8", errors="replace").splitlines()[-int(limit):]:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            events.append({"parse_error": True, "raw": line[:500]})
    return {"generated_at": now(), "kind": "dify-ledger", "path": str(LEDGER_PATH), "count": len(events), "events": events}


def ledger_events_all():
    if not LEDGER_PATH.exists():
        return []
    events = []
    for line in LEDGER_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def latest_remediation_event(target=None):
    events = ledger_events_all()
    candidates = [
        e for e in events
        if e.get("event_type") == "remediation"
        and (not target or e.get("target") in (target, str(target)))
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda e: e.get("generated_at") or "")[-1]


def latest_ledger_event(event_type, target=None):
    events = ledger_events_all()
    candidates = [
        e for e in events
        if e.get("event_type") == event_type
        and (not target or e.get("target") in (target, str(target)))
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda e: e.get("generated_at") or "")[-1]


def file_age_seconds(path):
    try:
        return int(time.time() - Path(path).stat().st_mtime)
    except OSError:
        return None


def policy_cache_path(operation, app_id, fingerprint):
    safe_operation = re.sub(r"[^A-Za-z0-9_.-]+", "_", operation or "unknown")
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_id or "unknown")
    key = stable_hash({"operation": safe_operation, "app_id": safe_app, "fingerprint": fingerprint})[:24]
    return POLICY_CACHE_DIR / safe_operation / safe_app / f"{key}.json"


def workflow_hash_from_row(workflow):
    if not workflow:
        return None
    return stable_hash(normalize_workflow_graph(parse_json_text(workflow.get("graph"), {"nodes": [], "edges": []})))


def file_fingerprint(path):
    if not path:
        return None
    p = Path(path).expanduser()
    if not p.exists():
        return {"path": str(p), "exists": False}
    payload = read_json_file(p)
    return {
        "path": str(p),
        "exists": True,
        "mtime": p.stat().st_mtime,
        "hash": stable_hash(payload) if payload is not None else None,
    }


def record_self_metric(path, elapsed_ms, error=False):
    SELF_METRICS["request_count"] += 1
    SELF_METRICS["last_request_at"] = now()
    SELF_METRICS["endpoint_counts"][path] = SELF_METRICS["endpoint_counts"].get(path, 0) + 1
    values = SELF_METRICS["endpoint_latency_ms"].setdefault(path, [])
    values.append(int(elapsed_ms))
    if len(values) > 200:
        del values[:-200]
    if error:
        SELF_METRICS["error_count"] += 1
        SELF_METRICS["endpoint_errors"][path] = SELF_METRICS["endpoint_errors"].get(path, 0) + 1


def normalize_window(window):
    text = (window or "24h").strip()
    if not re.match(r"^\d+[mhd]$", text):
        return "24 hours"
    amount = int(text[:-1])
    unit = text[-1]
    if unit == "m":
        return f"{amount} minutes"
    if unit == "h":
        return f"{amount} hours"
    return f"{amount} days"


def iso_plus_seconds(ts, seconds):
    try:
        base = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        base = dt.datetime.utcnow().replace(tzinfo=dt.timezone.utc)
    return (base + dt.timedelta(seconds=int(seconds))).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso_ts(ts):
    if not ts:
        return None
    try:
        return dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def json_print(data):
    print(json.dumps(data, ensure_ascii=False, indent=2))



def proof_path_for(app_key):
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", app_key or "global")
    return PROOF_DIR / f"{safe}-recovery-proof.json"


# ── env-b setup ───────────────────────────────────────────────────────────────

def switch_to_sandbox(container: str) -> str:
    """Set the target container and register it as write-allowed in one call."""
    global DB_CONTAINER, WRITE_CONTAINERS
    DB_CONTAINER = container
    WRITE_CONTAINERS.add(container)
    return DB_CONTAINER


def allow_writes_on(container: str) -> set:
    """Register a container as write-allowed. Use this for single-env setups."""
    global WRITE_CONTAINERS
    WRITE_CONTAINERS.add(container)
    return WRITE_CONTAINERS


# ── write integrity ───────────────────────────────────────────────────────────

class WriteNotVerifiedError(RuntimeError):
    pass


def assert_write_verified(payload, context=""):
    """Raise WriteNotVerifiedError if a mutation payload lacks confirmed post-state verification.

    Prevents silent failures where status='completed' but the DB write never happened.
    """
    verification = payload.get("verification") if isinstance(payload, dict) else None
    if not isinstance(verification, dict):
        raise WriteNotVerifiedError(
            f"assert_write_verified: no verification block in payload"
            f"{' (' + context + ')' if context else ''}"
        )
    if not verification.get("verified"):
        raise WriteNotVerifiedError(
            f"assert_write_verified: verified=False"
            f"{' (' + context + ')' if context else ''}"
            f" — verification={json.dumps(verification, default=str)}"
        )
    return payload
