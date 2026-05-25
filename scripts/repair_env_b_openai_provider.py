#!/usr/bin/env python3
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request


APP_ID = "09c8798a-a8e7-4ce8-b535-fbd73bd05f7f"
TENANT_ID = "b48b7036-c026-464e-bf14-12697135b491"
DB_CONTAINER = "ubt_env_b-db_postgres-1"
API_CONTAINER = "ubt_env_b-api-1"
PLUGIN_DAEMON_CONTAINER = "ubt_env_b-plugin_daemon-1"
DEFAULT_API_BASE = "http://127.0.0.1:8081"
DEFAULT_API_HOST = "naeu-demo.dify.dev"
OPENAI_PROVIDER = "langgenius/openai/openai"
OPENAI_PLUGIN_IDENTIFIER = "langgenius/openai:0.2.5@373362a028986aae53a7baf73a7f11991ba3c22c69eaf97d6cde048cfd4a9f98"
OPENAI_PLUGIN_VERSION = "0.2.5"
MARKETPLACE_API_URL = "https://marketplace.dify.ai/api/v1"
DAEMON_URL = "http://plugin_daemon:5002"


def run(cmd, timeout=30):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    return {
        "cmd": " ".join(shlex.quote(str(part)) for part in cmd),
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def docker_exec(container, inner_args, timeout=30):
    return run(["sudo", "docker", "exec", container, *inner_args], timeout=timeout)


def psql(sql):
    out = docker_exec(
        DB_CONTAINER,
        [
            "sh",
            "-lc",
            "psql -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-dify} -At -F $'\\x1f' -c " + shlex.quote(sql),
        ],
    )
    rows = []
    if out["ok"]:
        for line in out["stdout"].splitlines():
            rows.append(line.split("\x1f"))
    return rows, out


def plugin_daemon_get(path):
    script = (
        "import json, os, urllib.request, urllib.error\n"
        f"url = 'http://localhost:5002/' + {path.lstrip('/')!r}\n"
        "req = urllib.request.Request(url, method='GET')\n"
        "req.add_header('X-Api-Key', os.environ.get('SERVER_KEY') or os.environ.get('PLUGIN_DAEMON_KEY') or '')\n"
        "try:\n"
        "    with urllib.request.urlopen(req, timeout=10) as response:\n"
        "        body = response.read().decode('utf-8', errors='replace')\n"
        "        payload = json.loads(body) if body else {}\n"
        "        payload['_http_status'] = response.status\n"
        "        print(json.dumps(payload))\n"
        "except urllib.error.HTTPError as exc:\n"
        "    body = exc.read().decode('utf-8', errors='replace')\n"
        "    print(json.dumps({'_http_status': exc.code, 'error': body[:2000]}))\n"
        "except Exception as exc:\n"
        "    print(json.dumps({'_http_status': None, 'error': str(exc)}))\n"
    )
    out = docker_exec(PLUGIN_DAEMON_CONTAINER, ["python3", "-c", script])
    payload = {}
    if out["stdout"]:
        try:
            payload = json.loads(out["stdout"])
        except json.JSONDecodeError:
            payload = {"error": "plugin daemon response was not JSON", "stdout": out["stdout"][:1000]}
    if not out["ok"] and not payload:
        payload = {"error": out["stderr"] or out["stdout"] or "plugin daemon request failed"}
    return {"ok": out["ok"] and not payload.get("error") and payload.get("_http_status") == 200, "payload": payload}


def data_list(payload):
    data = (payload or {}).get("data")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("list", "items", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def runtime_inventory():
    plugin_list = plugin_daemon_get(f"plugin/{TENANT_ID}/management/list?page=1&page_size=256&response_type=paged")
    model_list = plugin_daemon_get(f"plugin/{TENANT_ID}/management/models?page=1&page_size=256")
    plugins = data_list(plugin_list.get("payload"))
    models = data_list(model_list.get("payload"))
    installed_identifiers = sorted(filter(None, [item.get("plugin_unique_identifier") for item in plugins if isinstance(item, dict)]))
    provider_names = []
    for item in models:
        if not isinstance(item, dict):
            continue
        provider = item.get("provider") or item.get("provider_name") or ((item.get("declaration") or {}).get("provider") if isinstance(item.get("declaration"), dict) else None)
        plugin_id = item.get("plugin_id")
        if provider:
            provider_names.append(provider)
        if plugin_id and provider and "/" in plugin_id and not str(provider).startswith(f"{plugin_id}/"):
            provider_names.append(f"{plugin_id}/{provider}")
    model_providers = sorted(filter(None, set(provider_names)))
    return {
        "plugin_list_ok": plugin_list.get("ok"),
        "model_list_ok": model_list.get("ok"),
        "installed_plugin_count": len(installed_identifiers),
        "installed_plugin_identifiers": installed_identifiers,
        "model_provider_count": len(model_providers),
        "model_providers": model_providers,
        "openai_plugin_installed": any(item.startswith("langgenius/openai:") for item in installed_identifiers),
        "openai_provider_available": OPENAI_PROVIDER in model_providers,
        "errors": {
            "plugins": (plugin_list.get("payload") or {}).get("error"),
            "models": (model_list.get("payload") or {}).get("error"),
        },
    }


def db_provider_summary():
    rows, out = psql(
        f"""
        select p.provider_name, p.is_valid::text, coalesce(p.credential_id::text, ''), coalesce(c.count::text, '0')
        from providers p
        left join (
          select provider_name, count(*) from provider_credentials
          where tenant_id='{TENANT_ID}'
          group by provider_name
        ) c on c.provider_name = p.provider_name
        where p.tenant_id='{TENANT_ID}' and p.provider_name='{OPENAI_PROVIDER}';
        """
    )
    return {
        "ok": out["ok"],
        "rows": [
            {
                "provider_name": row[0],
                "is_valid": row[1] == "true",
                "credential_id_present": bool(row[2]),
                "credential_count": int(row[3] or 0),
            }
            for row in rows
        ],
        "error": out["stderr"] if not out["ok"] else None,
    }


def console_request(api_base, api_host, token, path, method="GET", payload=None, timeout=30):
    data = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8") if method != "GET" else None
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Host": api_host,
            "User-Agent": "dify-doctor-env-b-repair/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(body) if body else {}
            parsed["_http_status"] = response.status
            return parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"_http_status": exc.code, "error": body[:2000]}
    except Exception as exc:
        return {"_http_status": None, "error": str(exc)}


def install_openai_plugin(api_base, api_host, token, poll_seconds=2, max_wait_seconds=120):
    started = time.time()
    install = console_request(
        api_base,
        api_host,
        token,
        "/console/api/workspaces/current/plugin/install/marketplace",
        method="POST",
        payload={"plugin_unique_identifiers": [OPENAI_PLUGIN_IDENTIFIER]},
        timeout=60,
    )
    task_id = install.get("task_id") or ((install.get("data") or {}).get("task_id") if isinstance(install.get("data"), dict) else None)
    result = {"install_http_status": install.get("_http_status"), "task_id": task_id}
    if install.get("error"):
        result["error"] = install.get("error")
        return result
    if not task_id:
        result["error"] = "console install response did not include task_id"
        result["response_keys"] = sorted(install.keys())
        return result
    deadline = started + max_wait_seconds
    last_task = None
    while time.time() < deadline:
        time.sleep(poll_seconds)
        task = console_request(api_base, api_host, token, f"/console/api/workspaces/current/plugin/tasks/{task_id}")
        last_task = task
        task_info = task.get("task") if isinstance(task.get("task"), dict) else (task.get("data") if isinstance(task.get("data"), dict) else {})
        status = task_info.get("status") or task.get("status")
        if status in ("success", "failed"):
            result["task_status"] = status
            result["task_plugins"] = [
                {
                    "plugin_id": item.get("plugin_id"),
                    "status": item.get("status"),
                    "message": item.get("message"),
                }
                for item in (task_info.get("plugins") or [])
                if isinstance(item, dict)
            ]
            return result
    result["task_status"] = "timeout"
    result["last_task_http_status"] = (last_task or {}).get("_http_status")
    result["elapsed_seconds"] = int(time.time() - started)
    return result


def json_from_output(out):
    if not out.get("stdout"):
        return {}
    try:
        return json.loads(out["stdout"])
    except json.JSONDecodeError:
        return {"error": "response was not JSON", "stdout": out["stdout"][:1000], "stderr": out.get("stderr", "")[:1000]}


def download_openai_package(version):
    package_dir = Path("tmp/plugin-packages")
    package_dir.mkdir(parents=True, exist_ok=True)
    package_path = package_dir / f"langgenius-openai-{version}.difypkg"
    url = f"{MARKETPLACE_API_URL}/plugins/langgenius/openai/{version}/download"
    req = urllib.request.Request(url, headers={"User-Agent": "dify-doctor-env-b-repair/1.0"})
    with urllib.request.urlopen(req, timeout=90) as response:
        content = response.read()
    if not content.startswith(b"PK"):
        raise RuntimeError("downloaded package is not a zip/difypkg archive")
    package_path.write_bytes(content)
    return {"path": str(package_path), "bytes": len(content), "version": version, "url": url}


def daemon_curl(api_container, method, path, data=None, file_path=None, timeout=60):
    if file_path:
        body = (
            "curl -sS "
            "-H \"X-Api-Key: $PLUGIN_DAEMON_KEY\" "
            "-F 'verify_signature=false' "
            f"-F 'dify_pkg=@{shlex.quote(file_path)};type=application/octet-stream' "
            f"{shlex.quote(DAEMON_URL + path)}"
        )
    else:
        data_part = f" --data {shlex.quote(json.dumps(data or {}))}" if data is not None else ""
        body = (
            "curl -sS "
            f"-X {method} "
            "-H \"X-Api-Key: $PLUGIN_DAEMON_KEY\" "
            "-H 'Content-Type: application/json'"
            f"{data_part} "
            f"{shlex.quote(DAEMON_URL + path)}"
        )
    return docker_exec(api_container, ["sh", "-lc", body], timeout=timeout)


def install_package_via_daemon(package_path, tenant_id, poll_seconds=2, max_wait_seconds=180):
    package_path = Path(package_path)
    tmp_pkg = f"/tmp/{package_path.name}"
    copied = run(["sudo", "docker", "cp", str(package_path), f"{API_CONTAINER}:{tmp_pkg}"], timeout=60)
    result = {"method": "daemon_package", "package_bytes": package_path.stat().st_size, "copied": copied.get("ok")}
    if not copied.get("ok"):
        result["error"] = copied.get("stderr") or copied.get("stdout") or "docker cp failed"
        return result

    upload = daemon_curl(API_CONTAINER, "POST", f"/plugin/{tenant_id}/management/install/upload/package", file_path=tmp_pkg, timeout=120)
    upload_payload = json_from_output(upload)
    result["upload"] = {"ok": upload.get("ok"), "code": upload_payload.get("code")}
    unique_identifier = ((upload_payload.get("data") or {}).get("unique_identifier") if isinstance(upload_payload.get("data"), dict) else None)
    if not unique_identifier:
        result["error"] = "package upload did not return unique_identifier"
        result["upload_error"] = upload_payload.get("error") or upload_payload
        return result
    result["unique_identifier"] = unique_identifier

    decoded = False
    last_decode = None
    for _ in range(30):
        decode = daemon_curl(
            API_CONTAINER,
            "GET",
            f"/plugin/{tenant_id}/management/decode/from_identifier",
            data={"PluginUniqueIdentifier": unique_identifier},
            timeout=30,
        )
        last_decode = json_from_output(decode)
        if last_decode.get("code") == 0:
            decoded = True
            break
        time.sleep(1)
    result["decode_ready"] = decoded
    if not decoded:
        result["error"] = "decode/from_identifier did not become ready"
        result["last_decode"] = last_decode
        return result

    install = daemon_curl(
        API_CONTAINER,
        "POST",
        f"/plugin/{tenant_id}/management/install/identifiers",
        data={"plugin_unique_identifiers": [unique_identifier], "source": "package", "metas": [{}]},
        timeout=60,
    )
    install_payload = json_from_output(install)
    install_data = install_payload.get("data") if isinstance(install_payload.get("data"), dict) else {}
    task_id = install_data.get("task_id")
    result["install"] = {"ok": install.get("ok"), "code": install_payload.get("code"), "all_installed": install_data.get("all_installed"), "task_id": task_id}
    if install_data.get("all_installed"):
        result["task_status"] = "success"
        return result
    if not task_id:
        result["error"] = "install/identifiers did not return task_id"
        result["install_error"] = install_payload.get("error") or install_payload
        return result

    deadline = time.time() + max_wait_seconds
    last_status = None
    while time.time() < deadline:
        time.sleep(poll_seconds)
        tasks = daemon_curl(API_CONTAINER, "GET", f"/plugin/{tenant_id}/management/install/tasks?page=1&page_size=100", timeout=30)
        tasks_payload = json_from_output(tasks)
        for item in tasks_payload.get("data") or []:
            if isinstance(item, dict) and item.get("id") == task_id:
                last_status = item.get("status")
                result["task_status"] = last_status
                if last_status in ("success", "failed"):
                    return result
    result["task_status"] = last_status or "timeout"
    result["error"] = "timed out waiting for install task completion"
    return result


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--execute", action="store_true")
    parser.add_argument("--api-base", default=os.environ.get("DIFY_CONSOLE_API_BASE", DEFAULT_API_BASE))
    parser.add_argument("--api-host", default=os.environ.get("DIFY_CONSOLE_API_HOST", DEFAULT_API_HOST))
    parser.add_argument("--plugin-version", default=OPENAI_PLUGIN_VERSION)
    parser.add_argument("--max-wait-seconds", type=int, default=120)
    args = parser.parse_args()

    execute = bool(args.execute)
    before = runtime_inventory()
    db_summary = db_provider_summary()
    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "kind": "env-b-openai-provider-repair",
        "mode": "execute" if execute else "dry_run",
        "tenant_id": TENANT_ID,
        "app_id": APP_ID,
        "provider": OPENAI_PROVIDER,
        "plugin_identifier": OPENAI_PLUGIN_IDENTIFIER,
        "api_base": args.api_base,
        "runtime_before": before,
        "db_provider": db_summary,
        "planned_action": None,
    }
    needs_install = not before.get("openai_provider_available")
    if not needs_install:
        payload["planned_action"] = "none"
        payload["status"] = "pass"
        payload["runtime_after"] = before
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    payload["planned_action"] = "install_openai_plugin_from_marketplace"
    if not execute:
        payload["status"] = "dry_run"
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    token = os.environ.get("DIFY_CONSOLE_TOKEN")
    if token:
        install = install_openai_plugin(args.api_base, args.api_host, token, max_wait_seconds=args.max_wait_seconds)
    else:
        package = download_openai_package(args.plugin_version)
        payload["downloaded_package"] = {k: v for k, v in package.items() if k != "url"}
        install = install_package_via_daemon(package["path"], TENANT_ID, max_wait_seconds=args.max_wait_seconds)
    after = runtime_inventory()
    payload["install"] = install
    payload["runtime_after"] = after
    payload["status"] = "pass" if after.get("openai_provider_available") else "block"
    if payload["status"] == "block" and not install.get("error"):
        payload["error"] = "OpenAI provider is still missing from plugin daemon models after install attempt"
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload["status"] == "pass" else 3


if __name__ == "__main__":
    sys.exit(main())
