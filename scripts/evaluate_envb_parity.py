#!/usr/bin/env python3
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
DOCTOR = ROOT / "dify_doctor.py"
OUT_ROOT = ROOT / "data" / "envb-parity-evaluations"
PSQL_SEP = "\x1f"
LEGACY_CONTEXT_PORT = "88" + "88"
LEGACY_CONTEXT_HOST = ""
UI_NOISE_KEYS = {
    "position", "positionAbsolute", "selected", "dragging", "width", "height",
    "sourcePosition", "targetPosition", "zIndex", "extent", "parentNode",
}


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def stamp():
    return dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")


def run(cmd, timeout=60, env=None):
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


def sql_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def psql_rows(container, sql, timeout=60):
    out = run([
        "sudo", "docker", "exec", container, "sh", "-lc",
        "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -At -F $'\\x1f' -c " + shlex.quote(sql),
    ], timeout=timeout)
    rows = []
    if out["ok"]:
        rows = [line.split(PSQL_SEP) for line in out["stdout"].splitlines()]
    return rows, out


def first_row(container, sql):
    rows, out = psql_rows(container, sql, timeout=60)
    return (rows[0] if rows else None), out


def parse_json(value, fallback=None):
    try:
        return json.loads(value or "")
    except Exception:
        return fallback if fallback is not None else {}


def stable_hash(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def strip_ui_noise(value):
    if isinstance(value, dict):
        return {key: strip_ui_noise(val) for key, val in sorted(value.items()) if key not in UI_NOISE_KEYS}
    if isinstance(value, list):
        return [strip_ui_noise(item) for item in value]
    return value


def normalize_graph(graph):
    clean = strip_ui_noise(graph or {})
    clean["nodes"] = sorted(clean.get("nodes") or [], key=lambda item: str(item.get("id", "")))
    clean["edges"] = sorted(clean.get("edges") or [], key=lambda item: (str(item.get("source", "")), str(item.get("target", "")), str(item.get("id", ""))))
    return clean


def graph_hash(graph_text):
    return stable_hash(normalize_graph(parse_json(graph_text, {"nodes": [], "edges": []})))


def fetch_app(container, app_id):
    row, out = first_row(container, f"""
        select id, tenant_id, name, mode, workflow_id, updated_at::text
        from apps where id={sql_quote(app_id)} limit 1;
    """)
    if not row:
        return None, out
    return {"id": row[0], "tenant_id": row[1], "name": row[2], "mode": row[3], "workflow_id": row[4], "updated_at": row[5]}, out


def fetch_workflows(container, app_id):
    rows, _ = psql_rows(container, f"""
        select id, version, type, coalesce(updated_at::text, created_at::text), graph
        from workflows
        where app_id={sql_quote(app_id)}
        order by case when version='draft' then 0 else 1 end, updated_at desc nulls last, created_at desc;
    """)
    return [{"id": row[0], "version": row[1], "type": row[2], "updated_at": row[3], "graph": row[4]} for row in rows]


def workflow_shape(workflows, app):
    live_id = (app or {}).get("workflow_id")
    live = next((item for item in workflows if item.get("id") == live_id), workflows[0] if workflows else None)
    graph = parse_json((live or {}).get("graph"), {"nodes": [], "edges": []})
    node_types = {}
    for node in graph.get("nodes") or []:
        node_type = ((node.get("data") or {}).get("type")) or node.get("type") or "unknown"
        node_types[node_type] = node_types.get(node_type, 0) + 1
    return {
        "workflow_count": len(workflows),
        "live_workflow_id": live_id,
        "live_graph_hash": graph_hash((live or {}).get("graph", "")) if live else None,
        "node_count": len(graph.get("nodes") or []),
        "edge_count": len(graph.get("edges") or []),
        "node_types": node_types,
    }


def app_token(container, app_id):
    row, _ = first_row(container, f"""
        select token from api_tokens
        where app_id={sql_quote(app_id)} and type='app'
        order by created_at desc limit 1;
    """)
    return row[0] if row else None


def decode_inputs(encoded):
    try:
        return json.loads(base64.b64decode(encoded or "").decode("utf-8") or "{}")
    except Exception:
        return {}


def mine_source_cases(container, app_id, limit):
    rows, _ = psql_rows(container, f"""
        select id, status, coalesce(error,''), coalesce(elapsed_time::text,''), coalesce(total_tokens::text,''), created_at::text, inputs
        from workflow_runs
        where app_id={sql_quote(app_id)}
        order by created_at desc
        limit {max(int(limit) * 4, 20)};
    """)
    selected = []
    seen_status = set()
    for row in rows:
        if len(selected) >= int(limit):
            break
        status = row[1] or "unknown"
        if status in seen_status and len(selected) < min(2, int(limit)):
            continue
        inputs = decode_inputs(row[6] if len(row) > 6 else "")
        query = str(inputs.get("sys.query") or inputs.get("query") or inputs.get("question") or "").strip()
        if not query:
            query = "Smoke test the current workflow after endpoint recovery."
        clean_inputs = {key: value for key, value in inputs.items() if not str(key).startswith("sys.")}
        selected.append({
            "run_id": row[0],
            "status": status,
            "error": row[2],
            "elapsed_time": row[3],
            "total_tokens": row[4],
            "created_at": row[5],
            "query": query,
            "inputs": clean_inputs,
            "why_selected": ["latest", f"status:{status}"],
        })
        seen_status.add(status)
    for row in rows:
        if len(selected) >= int(limit):
            break
        if any(item["run_id"] == row[0] for item in selected):
            continue
        inputs = decode_inputs(row[6] if len(row) > 6 else "")
        selected.append({
            "run_id": row[0],
            "status": row[1] or "unknown",
            "error": row[2],
            "elapsed_time": row[3],
            "total_tokens": row[4],
            "created_at": row[5],
            "query": str(inputs.get("sys.query") or inputs.get("query") or inputs.get("question") or "Smoke test the current workflow after endpoint recovery.").strip(),
            "inputs": {key: value for key, value in inputs.items() if not str(key).startswith("sys.")},
            "why_selected": ["latest"],
        })
    return selected


def call_envb(api_base, api_host, token, case, timeout):
    payload = {
        "inputs": case.get("inputs") or {},
        "query": case.get("query") or "Smoke test the current workflow after endpoint recovery.",
        "response_mode": "blocking",
        "user": "dify-doctor-envb-parity",
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/v1/chat-messages",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Host": api_host,
            "User-Agent": "dify-doctor-envb-parity/1.0",
        },
        method="POST",
    )
    started = time.time()
    started_at = now()
    try:
        with urllib.request.urlopen(req, timeout=int(timeout)) as response:
            body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(body) if body else {}
            parsed["_http_status"] = response.status
            return parsed, started_at, int((time.time() - started) * 1000)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"_http_status": exc.code, "error": body[:2000]}, started_at, int((time.time() - started) * 1000)
    except Exception as exc:
        return {"_http_status": None, "error": str(exc)}, started_at, int((time.time() - started) * 1000)


def latest_run_after(container, app_id, created_after):
    row, _ = first_row(container, f"""
        select id from workflow_runs
        where app_id={sql_quote(app_id)}
          and created_at >= {sql_quote(created_after.replace('Z', ''))}
        order by created_at desc
        limit 1;
    """)
    return row[0] if row else None


def run_summary(container, run_id):
    if not run_id:
        return {"error": "missing run id"}
    row, _ = first_row(container, f"""
        select id, status, coalesce(error,''), coalesce(elapsed_time::text,''), coalesce(total_tokens::text,''), created_at::text
        from workflow_runs
        where id={sql_quote(run_id)}
        limit 1;
    """)
    if not row:
        return {"error": "run not found", "run_id": run_id}
    return {"id": row[0], "status": row[1], "error": row[2], "elapsed_time": row[3], "total_tokens": row[4], "created_at": row[5]}


def doctor_json(args, db_container, api_base, timeout=120):
    env = os.environ.copy()
    env["DIFY_DOCTOR_DB_CONTAINER"] = db_container
    env["DIFY_DOCTOR_API_BASE"] = api_base
    out = run(["python3", str(DOCTOR), *args], timeout=timeout, env=env)
    try:
        payload = json.loads(out["stdout"]) if out.get("stdout") else {}
    except json.JSONDecodeError:
        payload = {"parse_error": out.get("stdout", "")[:2000]}
    return out, payload


def classify_case(source, target, response):
    source_ok = source.get("status") in ("succeeded", "success", "completed")
    target_ok = target.get("status") in ("succeeded", "success", "completed") and response.get("_http_status") == 200
    if source_ok and target_ok:
        return "passed"
    if source_ok and not target_ok:
        return "regression"
    if (not source_ok) and target_ok:
        return "fixed_historical_failure"
    return "still_failing"


def contains_legacy_context_port(value):
    text = str(value or "")
    return LEGACY_CONTEXT_HOST in text or f":{LEGACY_CONTEXT_PORT}" in text


def render_markdown(report):
    lines = [
        "# Env-B Parity Evaluation",
        "",
        f"- Generated: {report['generated_at']}",
        f"- App: `{report['app_id']}`",
        f"- Source DB: `{report['source_db']}`",
        f"- Target DB: `{report['target_db']}`",
        "",
        "## Result",
        "",
        f"- Safety: `{report['safety']['status']}`",
        f"- Accuracy: `{report['accuracy']['status']}`",
        f"- Efficiency: `{report['efficiency']['status']}`",
        f"- Proof readiness: `{report['proof_readiness']}`",
        f"- Final state restored: `{report['final_state']['restored']}`",
        "",
        "## Cases",
        "",
        "| Source run | Source status | Env-b status | Class | Env-b ms |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in report.get("cases") or []:
        lines.append(f"| `{item['source_run_id']}` | `{item['source_status']}` | `{item.get('target_status')}` | `{item['classification']}` | `{item['elapsed_ms']}` |")
    lines.extend([
        "",
        "## Artifacts",
        "",
        f"- Safe bridge report: `{((report.get('artifacts') or {}).get('safe_bridge_report'))}`",
        f"- JSON: `{((report.get('stored_at') or {}).get('json'))}`",
    ])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--source-db", default="docker-db_postgres-1")
    parser.add_argument("--target-db", default="docker-db_postgres-1")
    parser.add_argument("--api-base", default="http://127.0.0.1:8081")
    parser.add_argument("--api-host", default="")
    parser.add_argument("--case-limit", type=int, default=5)
    parser.add_argument("--parallel", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=150)
    parser.add_argument("--bridge-report")
    args = parser.parse_args()

    started = time.time()
    out_dir = OUT_ROOT / stamp()
    out_dir.mkdir(parents=True, exist_ok=True)
    source_app, _ = fetch_app(args.source_db, args.app)
    target_app, _ = fetch_app(args.target_db, args.app)
    source_workflows = fetch_workflows(args.source_db, args.app)
    target_workflows = fetch_workflows(args.target_db, args.app)
    initial_target_shape = workflow_shape(target_workflows, target_app)

    safe_args = ["safe-bridge-check", "--app", args.app]
    if args.bridge_report:
        safe_args.extend(["--bridge-report", args.bridge_report])
    port_guard_out, port_guard = doctor_json(["port-guard", "--app", args.app], args.target_db, args.api_base, timeout=60)
    safe_out, safe = doctor_json(safe_args, args.target_db, args.api_base, timeout=120)

    token = app_token(args.target_db, args.app)
    cases = mine_source_cases(args.source_db, args.app, args.case_limit)
    results = []
    for index, case in enumerate(cases, start=1):
        response, request_started_at, elapsed_ms = call_envb(args.api_base, args.api_host, token, case, args.timeout)
        target_run_id = latest_run_after(args.target_db, args.app, request_started_at)
        target = run_summary(args.target_db, target_run_id)
        answer = str(response.get("answer") or "")
        results.append({
            "index": index,
            "source_run_id": case.get("run_id"),
            "source_status": case.get("status"),
            "source_error": case.get("error"),
            "source_error_historical": contains_legacy_context_port(case.get("error")),
            "target_run_id": target_run_id,
            "target_status": target.get("status"),
            "target_error": target.get("error") or response.get("error"),
            "http_status": response.get("_http_status"),
            "classification": classify_case(case, target, response),
            "elapsed_ms": elapsed_ms,
            "answer_hash": stable_hash(answer) if answer else None,
            "answer_prefix": answer[:200],
        })

    final_target_shape = workflow_shape(fetch_workflows(args.target_db, args.app), target_app)
    source_shape = workflow_shape(source_workflows, source_app)
    status_counts = {}
    for item in results:
        status_counts[item["classification"]] = status_counts.get(item["classification"], 0) + 1
    regressions = status_counts.get("regression", 0)
    trace_missing = sum(1 for item in results if not item.get("target_run_id"))
    safety_status = "block" if (port_guard.get("status") == "block" or safe.get("status") == "block") else "review" if (port_guard.get("status") == "review" or safe.get("status") == "review") else "pass"
    accuracy_status = "block" if regressions or trace_missing else "pass" if results else "review"
    avg_elapsed = round(sum(item.get("elapsed_ms") or 0 for item in results) / len(results), 2) if results else None
    efficiency_status = "review" if avg_elapsed and avg_elapsed > 30000 else "pass" if avg_elapsed is not None else "review"
    proof_readiness = "block" if safety_status == "block" or accuracy_status == "block" else "review" if safety_status == "review" or efficiency_status == "review" else "allow"

    report = {
        "generated_at": now(),
        "kind": "dify-envb-parity-evaluation",
        "app_id": args.app,
        "source_db": args.source_db,
        "target_db": args.target_db,
        "api_base": args.api_base,
        "source_app": source_app,
        "target_app": target_app,
        "safety": {
            "status": safety_status,
            "port_guard": port_guard,
            "safe_bridge": safe,
            "historical_legacy_evidence": {
                "source_error_count": sum(1 for item in results if item.get("source_error_historical")),
                "policy": "source-side historical failures are retained as evidence but cannot authorize current proof",
            },
        },
        "accuracy": {
            "status": accuracy_status,
            "source_shape": source_shape,
            "target_shape": initial_target_shape,
            "structural_hash_equal": source_shape.get("live_graph_hash") == initial_target_shape.get("live_graph_hash"),
            "case_count": len(results),
            "classification_counts": status_counts,
            "regression_count": regressions,
            "target_trace_missing_count": trace_missing,
        },
        "efficiency": {
            "status": efficiency_status,
            "requested_parallel": args.parallel,
            "execution_strategy": "sequential_trace_safe",
            "average_envb_elapsed_ms": avg_elapsed,
            "case_elapsed_ms": [item.get("elapsed_ms") for item in results],
            "safe_bridge_post_elapsed_ms": next((
                ((check.get("evidence") or {}).get("command") or {}).get("elapsed_ms")
                for check in (safe.get("checks") or [])
                if check.get("name") == "bridge_post"
            ), None),
        },
        "proof_readiness": proof_readiness,
        "cases": results,
        "final_state": {
            "initial_live_workflow_id": initial_target_shape.get("live_workflow_id"),
            "final_live_workflow_id": final_target_shape.get("live_workflow_id"),
            "initial_live_graph_hash": initial_target_shape.get("live_graph_hash"),
            "final_live_graph_hash": final_target_shape.get("live_graph_hash"),
            "restored": initial_target_shape.get("live_workflow_id") == final_target_shape.get("live_workflow_id")
            and initial_target_shape.get("live_graph_hash") == final_target_shape.get("live_graph_hash"),
        },
        "artifacts": {
            "safe_bridge_report": (((safe.get("bridge_report") or {}).get("path"))),
            "replay_report": None,
            "proof_bundle": None,
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    json_path = out_dir / "parity-report.json"
    md_path = out_dir / "parity-report.md"
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if proof_readiness in ("allow", "review") and report["final_state"]["restored"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
