#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import shlex
import subprocess
import time
import urllib.error
import urllib.request


ROOT = Path("/home/ec2-user/dify-doctor-lab")
DATA_DIR = ROOT / "data" / "envb-agent-context-bridge"
APP_ID = "d5652976-32f6-4a2a-a5d7-d6479270d823"
TENANT_ID = "b48b7036-c026-464e-bf14-12697135b491"
DB_CONTAINER = "ubt_env_b-db_postgres-1"
API_BASE = "http://127.0.0.1:8081"
API_HOST = "naeu-demo.dify.dev"
BRIDGE_CONTAINER = "ubt_env_b-agent-context-bridge-1"
BRIDGE_ALIAS = "agent-context-bridge"
BRIDGE_NETWORK = "ubt_env_b_default"
SSRF_PROXY_CONTAINER = "ubt_env_b-ssrf_proxy-1"
ORIGINAL_URL = "http://172.22.0.1:10086/api/agent/context"
ORIGINAL_BASE = "http://172.22.0.1:10086"
BRIDGE_URL = f"http://{BRIDGE_ALIAS}/api/agent/context"
REQUIRED_CONTEXT_PORT = "10086"
LEGACY_CONTEXT_PORT = "88" + "88"
LEGACY_CONTEXT_HOST = f"172.22.0.1:{LEGACY_CONTEXT_PORT}"
AGENT_BRIDGE_AUTH_MODE = os.environ.get("DEMO_AGENT_BRIDGE_AUTH_MODE", "none")
AGENT_LOGIN_USERNAME = os.environ.get("DEMO_AGENT_BRIDGE_USERNAME", "demo")
AGENT_LOGIN_PASSWORD = os.environ.get("DEMO_AGENT_BRIDGE_PASSWORD", "demo-catalog")
AGENT_SESSION_HEADER = os.environ.get("DEMO_AGENT_BRIDGE_SESSION_HEADER", "x-demo-agent-session")
SQUID_REQUEST_TIMEOUT_SECONDS = int(os.environ.get("DEMO_AGENT_BRIDGE_SQUID_REQUEST_TIMEOUT", "45"))
SQUID_READ_TIMEOUT_SECONDS = int(os.environ.get("DEMO_AGENT_BRIDGE_SQUID_READ_TIMEOUT", "45"))
SQUID_CLIENT_LIFETIME_SECONDS = int(os.environ.get("DEMO_AGENT_BRIDGE_SQUID_CLIENT_LIFETIME", "60"))


def run(cmd, timeout=30, input_text=None):
    started = time.time()
    proc = subprocess.run(
        cmd,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return {
        "cmd": " ".join(shlex.quote(str(part)) for part in cmd),
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def psql(sql, timeout=30):
    return run(
        ["sudo", "docker", "exec", "-i", DB_CONTAINER, "psql", "-U", "postgres", "-d", "dify", "-v", "ON_ERROR_STOP=1", "-At"],
        input_text=sql,
        timeout=timeout,
    )


def psql_scalar(sql):
    out = psql(sql)
    if not out["ok"]:
        return None, out
    return (out["stdout"].splitlines() or [None])[0], out


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def local_port_guard_payload():
    findings = []
    expected_original = f"http://172.22.0.1:{REQUIRED_CONTEXT_PORT}/api/agent/context"
    expected_base = f"http://172.22.0.1:{REQUIRED_CONTEXT_PORT}"
    if ORIGINAL_URL != expected_original:
        findings.append({"source": "ORIGINAL_URL", "value": ORIGINAL_URL, "expected": expected_original})
    if ORIGINAL_BASE != expected_base:
        findings.append({"source": "ORIGINAL_BASE", "value": ORIGINAL_BASE, "expected": expected_base})
    generated = {
        "nginx_config": nginx_config(session_token=""),
        "squid_acl_config": squid_acl_config(),
    }
    for source, text in generated.items():
        if LEGACY_CONTEXT_HOST in text or f":{LEGACY_CONTEXT_PORT}" in text:
            findings.append({"source": source, "match": LEGACY_CONTEXT_HOST})
    return {
        "status": "block" if findings else "pass",
        "required_context_port": REQUIRED_CONTEXT_PORT,
        "original_url": ORIGINAL_URL,
        "bridge_url": BRIDGE_URL,
        "findings": findings,
    }


def nginx_config(session_token=""):
    session_header = ""
    if session_token:
        session_header = f"      proxy_set_header {AGENT_SESSION_HEADER} {session_token};\n"
    return f"""
events {{}}
http {{
  access_log /var/log/nginx/access.log;
  error_log /var/log/nginx/error.log warn;

  server {{
    listen 80;
    server_name {BRIDGE_ALIAS};

    location = /health {{
      add_header Content-Type text/plain;
      return 200 'ok\\n';
    }}

    location = /api/agent/context {{
      limit_except GET POST OPTIONS {{
        deny all;
      }}
      proxy_set_header Host 172.22.0.1:10086;
      proxy_set_header X-Dify-Env env-b;
      proxy_set_header X-Dify-Bridge {BRIDGE_ALIAS};
      proxy_set_header X-Forwarded-Proto http;
      proxy_set_header X-Forwarded-Host {BRIDGE_ALIAS};
{session_header.rstrip()}
      proxy_connect_timeout 2s;
      proxy_read_timeout 60s;
      proxy_send_timeout 60s;
      proxy_pass http://172.22.0.1:10086/api/agent/context;
    }}

    location / {{
      return 403;
    }}
  }}
}}
""".lstrip()


def squid_acl_config():
    return f"""
# env-b-only allowlist for Dify Doctor workflow comparison.
# Do not allow private IP ranges directly; only this Docker DNS name is allowed.
acl envb_agent_context_bridge dstdomain {BRIDGE_ALIAS}
acl envb_agent_context_bridge_port port 80
http_access allow envb_agent_context_bridge envb_agent_context_bridge_port
""".lstrip()


def create_agent_session():
    if AGENT_BRIDGE_AUTH_MODE == "none":
        return {
            "ok": True,
            "token": "",
            "session_header": AGENT_SESSION_HEADER,
            "auth_mode": "none",
            "elapsed_ms": 0,
            "prefix": None,
        }
    payload = json.dumps({"username": AGENT_LOGIN_USERNAME, "password": AGENT_LOGIN_PASSWORD}).encode("utf-8")
    req = urllib.request.Request(
        f"{ORIGINAL_BASE}/api/agent/login",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "dify-doctor-agent-context-bridge/1.0"},
    )
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(body)
            token = str(parsed.get("session_token") or "")
            return {
                "ok": bool(token),
                "token": token,
                "session_header": str(parsed.get("session_header") or AGENT_SESSION_HEADER),
                "auth_mode": AGENT_BRIDGE_AUTH_MODE,
                "elapsed_ms": int((time.time() - started) * 1000),
                "prefix": token[:8] if token else None,
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "token": "",
            "auth_mode": AGENT_BRIDGE_AUTH_MODE,
            "status": exc.code,
            "error": exc.read().decode("utf-8", errors="replace")[:500],
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    except Exception as exc:
        return {"ok": False, "token": "", "auth_mode": AGENT_BRIDGE_AUTH_MODE, "error": str(exc), "elapsed_ms": int((time.time() - started) * 1000)}


def ensure_bridge_container(work_dir, session_token=""):
    conf_path = work_dir / "nginx.conf"
    conf_path.write_text(nginx_config(session_token=session_token), encoding="utf-8")
    conf_path.chmod(0o600)
    run(["sudo", "docker", "rm", "-f", BRIDGE_CONTAINER], timeout=20)
    out = run(
        [
            "sudo",
            "docker",
            "run",
            "-d",
            "--name",
            BRIDGE_CONTAINER,
            "--network",
            BRIDGE_NETWORK,
            "--network-alias",
            BRIDGE_ALIAS,
            "-v",
            f"{conf_path}:/etc/nginx/nginx.conf:ro",
            "nginx:latest",
        ],
        timeout=60,
    )
    return out


def configure_squid(work_dir):
    acl_path = work_dir / "envb-agent-context-bridge-squid.conf"
    acl_path.write_text(squid_acl_config(), encoding="utf-8")
    backup = {
        "squid_conf": run(["sudo", "docker", "cp", f"{SSRF_PROXY_CONTAINER}:/etc/squid/squid.conf", str(work_dir / "squid.conf.before")]),
        "debian_conf": run(["sudo", "docker", "cp", f"{SSRF_PROXY_CONTAINER}:/etc/squid/conf.d/debian.conf", str(work_dir / "debian.conf.before")]),
    }
    harden_debian_conf = run([
        "sudo",
        "docker",
        "exec",
        SSRF_PROXY_CONTAINER,
        "sh",
        "-lc",
        "cp /etc/squid/conf.d/debian.conf /etc/squid/conf.d/debian.conf.envb-backup && "
        "sed -i 's/^http_access allow localnet/# env-b hardened by dify-doctor: localnet is not globally allowed\\n# http_access allow localnet/' /etc/squid/conf.d/debian.conf",
    ])
    tune_timeouts = run([
        "sudo",
        "docker",
        "exec",
        SSRF_PROXY_CONTAINER,
        "sh",
        "-lc",
        "sed -i "
        f"-e 's/^request_timeout .*/request_timeout {SQUID_REQUEST_TIMEOUT_SECONDS} seconds/' "
        f"-e 's/^read_timeout .*/read_timeout {SQUID_READ_TIMEOUT_SECONDS} seconds/' "
        f"-e 's/^client_lifetime .*/client_lifetime {SQUID_CLIENT_LIFETIME_SECONDS} seconds/' "
        "/etc/squid/squid.conf",
    ])
    copy_out = run(["sudo", "docker", "cp", str(acl_path), f"{SSRF_PROXY_CONTAINER}:/etc/squid/conf.d/envb-agent-context-bridge.conf"])
    test_out = run(["sudo", "docker", "exec", SSRF_PROXY_CONTAINER, "squid", "-k", "parse"], timeout=20)
    reconfigure_out = run(["sudo", "docker", "exec", SSRF_PROXY_CONTAINER, "squid", "-k", "reconfigure"], timeout=20)
    return {
        "backup": backup,
        "harden_debian_conf": harden_debian_conf,
        "tune_timeouts": tune_timeouts,
        "timeouts": {
            "request_timeout_seconds": SQUID_REQUEST_TIMEOUT_SECONDS,
            "read_timeout_seconds": SQUID_READ_TIMEOUT_SECONDS,
            "client_lifetime_seconds": SQUID_CLIENT_LIFETIME_SECONDS,
        },
        "copy": copy_out,
        "parse": test_out,
        "reconfigure": reconfigure_out,
    }


def patch_envb_workflow_url(work_dir):
    rollback = f"""
begin;
update workflows
set graph = replace(graph, {sql_quote(BRIDGE_URL)}, {sql_quote(ORIGINAL_URL)}),
    updated_at = now()
where app_id = {sql_quote(APP_ID)}
  and graph like '%' || {sql_quote(BRIDGE_URL)} || '%';
commit;
""".lstrip()
    forward = f"""
begin;
update workflows
set graph = replace(graph, {sql_quote(ORIGINAL_URL)}, {sql_quote(BRIDGE_URL)}),
    updated_at = now()
where app_id = {sql_quote(APP_ID)}
  and graph like '%' || {sql_quote(ORIGINAL_URL)} || '%';
commit;
""".lstrip()
    (work_dir / "rollback-workflow-url.sql").write_text(rollback, encoding="utf-8")
    (work_dir / "patch-workflow-url.sql").write_text(forward, encoding="utf-8")
    before_original, _ = psql_scalar(f"select count(*) from workflows where app_id={sql_quote(APP_ID)} and graph like '%' || {sql_quote(ORIGINAL_URL)} || '%';")
    before_bridge, _ = psql_scalar(f"select count(*) from workflows where app_id={sql_quote(APP_ID)} and graph like '%' || {sql_quote(BRIDGE_URL)} || '%';")
    out = psql(forward)
    after_original, _ = psql_scalar(f"select count(*) from workflows where app_id={sql_quote(APP_ID)} and graph like '%' || {sql_quote(ORIGINAL_URL)} || '%';")
    after_bridge, _ = psql_scalar(f"select count(*) from workflows where app_id={sql_quote(APP_ID)} and graph like '%' || {sql_quote(BRIDGE_URL)} || '%';")
    return {
        "before": {"original_url_rows": int(before_original or 0), "bridge_url_rows": int(before_bridge or 0)},
        "after": {"original_url_rows": int(after_original or 0), "bridge_url_rows": int(after_bridge or 0)},
        "sql": {"ok": out["ok"], "stderr": out["stderr"], "elapsed_ms": out["elapsed_ms"]},
        "rollback": str(work_dir / "rollback-workflow-url.sql"),
    }


def sql_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def ensure_api_token():
    token, _ = psql_scalar(f"select token from api_tokens where app_id={sql_quote(APP_ID)} order by created_at desc limit 1;")
    if token:
        return token, False
    generated = "app-" + os.urandom(18).hex()[:24]
    out = psql(
        f"insert into api_tokens (id, app_id, type, token, created_at, tenant_id) values (gen_random_uuid(), {sql_quote(APP_ID)}, 'app', {sql_quote(generated)}, now(), {sql_quote(TENANT_ID)});"
    )
    return generated, bool(out["ok"])


def http_get(url, proxy=None, timeout=8):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "dify-doctor-agent-context-bridge/1.0"})
    started = time.time()
    try:
        with opener.open(req, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return {"ok": True, "status": response.status, "body": body[:500], "elapsed_ms": int((time.time() - started) * 1000)}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"ok": False, "status": exc.code, "error": body[:500], "elapsed_ms": int((time.time() - started) * 1000)}
    except Exception as exc:
        return {"ok": False, "status": None, "error": str(exc), "elapsed_ms": int((time.time() - started) * 1000)}


def test_from_container(container, script):
    return run(["sudo", "docker", "exec", container, "python3", "-c", script], timeout=30)


def test_bridge_access():
    direct_script = (
        "import urllib.request\n"
        f"u='http://{BRIDGE_ALIAS}/api/agent/context'\n"
        "with urllib.request.urlopen(u, timeout=5) as r:\n"
        " print(r.status); print(r.read(200).decode('utf-8','replace'))\n"
    )
    blocked_script = (
        "import urllib.error, urllib.request\n"
        f"u='http://{BRIDGE_ALIAS}/api/not-allowed'\n"
        "try:\n"
        " urllib.request.urlopen(u, timeout=5)\n"
        " print('unexpected-allowed')\n"
        "except urllib.error.HTTPError as e:\n"
        " print(e.code)\n"
    )
    proxy_script = (
        "import urllib.request\n"
        f"u='http://{BRIDGE_ALIAS}/api/agent/context'\n"
        "opener=urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://ssrf_proxy:3128'}))\n"
        "with opener.open(urllib.request.Request(u, method='GET'), timeout=5) as r:\n"
        " print(r.status); print(r.read(200).decode('utf-8','replace'))\n"
    )
    proxy_post_script = (
        "import json, urllib.request\n"
        f"u='http://{BRIDGE_ALIAS}/api/agent/context'\n"
        "payload=json.dumps({'question':'env-b bridge POST safety test','history_context':'','top_k':2}).encode()\n"
        "opener=urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://ssrf_proxy:3128'}))\n"
        "req=urllib.request.Request(u, data=payload, method='POST', headers={'Content-Type':'application/json'})\n"
        "with opener.open(req, timeout=60) as r:\n"
        " print(r.status); print(r.read(400).decode('utf-8','replace'))\n"
    )
    private_proxy_script = (
        "import urllib.error, urllib.request\n"
        "u='http://172.22.0.1:10086/api/agent/context'\n"
        "opener=urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://ssrf_proxy:3128'}))\n"
        "try:\n"
        " opener.open(urllib.request.Request(u, method='GET'), timeout=5)\n"
        " print('unexpected-allowed')\n"
        "except urllib.error.HTTPError as e:\n"
        " print(e.code)\n"
        "except Exception as e:\n"
        " print(type(e).__name__, str(e)[:120])\n"
    )
    return {
        "direct_allowed_path": test_from_container("ubt_env_b-api-1", direct_script),
        "direct_blocked_path": test_from_container("ubt_env_b-api-1", blocked_script),
        "ssrf_proxy_allowed_bridge": test_from_container("ubt_env_b-api-1", proxy_script),
        "ssrf_proxy_allowed_bridge_post": test_from_container("ubt_env_b-api-1", proxy_post_script),
        "ssrf_proxy_private_ip_still_blocked": test_from_container("ubt_env_b-api-1", private_proxy_script),
    }


def smoke_dify_app(token):
    payload = json.dumps({
        "inputs": {},
        "query": "env-b safe bridge smoke test",
        "response_mode": "blocking",
        "user": "dify-doctor-envb-safe-bridge",
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{API_BASE}/v1/chat-messages",
        data=payload,
        method="POST",
        headers={
            "Host": API_HOST,
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "dify-doctor-agent-context-bridge/1.0",
        },
    )
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=120) as response:
            body = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(body) if body else {}
            parsed["_http_status"] = response.status
            return {"ok": True, "http_status": response.status, "body": parsed, "elapsed_ms": int((time.time() - started) * 1000)}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"ok": False, "http_status": exc.code, "error": body[:2000], "elapsed_ms": int((time.time() - started) * 1000)}
    except Exception as exc:
        return {"ok": False, "http_status": None, "error": str(exc), "elapsed_ms": int((time.time() - started) * 1000)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()

    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    work_dir = DATA_DIR / stamp
    work_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "generated_at": now(),
        "kind": "env-b-agent-context-safe-bridge",
        "mode": "execute" if args.execute else "dry_run",
        "app_id": APP_ID,
        "auth_mode": AGENT_BRIDGE_AUTH_MODE,
        "original_url": ORIGINAL_URL,
        "bridge_url": BRIDGE_URL,
        "work_dir": str(work_dir),
    }
    report["port_guard"] = local_port_guard_payload()

    if not args.execute:
        (work_dir / "nginx.conf").write_text(nginx_config(session_token="<generated-at-execute-time>"), encoding="utf-8")
        (work_dir / "envb-agent-context-bridge-squid.conf").write_text(squid_acl_config(), encoding="utf-8")
        report["status"] = "dry_run"
        report["planned"] = [
            f"run nginx bridge container {BRIDGE_CONTAINER} on {BRIDGE_NETWORK}",
            f"use bridge auth mode {AGENT_BRIDGE_AUTH_MODE}",
            f"disable env-b squid's global localnet allow and allow only dstdomain {BRIDGE_ALIAS}:80",
            f"raise env-b squid read timeout to {SQUID_READ_TIMEOUT_SECONDS}s for allowed bridge requests",
            f"rewrite env-b workflow URL {ORIGINAL_URL} -> {BRIDGE_URL}",
        ]
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    session = create_agent_session()
    report["agent_session"] = {
        "ok": session.get("ok"),
        "session_header": session.get("session_header"),
        "auth_mode": session.get("auth_mode"),
        "prefix": session.get("prefix"),
        "elapsed_ms": session.get("elapsed_ms"),
        "error": session.get("error"),
        "status": session.get("status"),
    }
    report["bridge_container"] = ensure_bridge_container(work_dir, session_token=session.get("token") or "")
    report["squid"] = configure_squid(work_dir)
    report["workflow_patch"] = patch_envb_workflow_url(work_dir)
    token, token_created = ensure_api_token()
    report["api_token"] = {"present": bool(token), "created": token_created, "prefix": token[:8] if token else None}
    time.sleep(1)
    report["bridge_tests"] = test_bridge_access()
    report["dify_smoke"] = smoke_dify_app(token) if token else {"ok": False, "error": "missing app token"}
    bridge_tests = report.get("bridge_tests", {})
    private_block_out = bridge_tests.get("ssrf_proxy_private_ip_still_blocked", {}).get("stdout", "")
    post_out = bridge_tests.get("ssrf_proxy_allowed_bridge_post", {})
    report["status"] = "pass" if (
        report["port_guard"].get("status") == "pass"
        and session.get("ok")
        and report["bridge_container"].get("ok")
        and report["squid"]["harden_debian_conf"].get("ok")
        and report["squid"]["tune_timeouts"].get("ok")
        and report["squid"]["reconfigure"].get("ok")
        and report["workflow_patch"]["after"]["bridge_url_rows"]
        and "unexpected-allowed" not in private_block_out
        and post_out.get("ok")
        and report["dify_smoke"].get("ok")
    ) else "block"
    report_path = work_dir / "safe-bridge-report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    report["stored_at"] = str(report_path)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
