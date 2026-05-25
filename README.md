# Dify Doctor

A control plane for AI agents operating self-hosted [Dify](https://dify.ai) instances — safely, verifiably, and with full situational awareness.

---

## The problem

Agents operating Dify today fly blind.

They import workflows without knowing what they'll break. They call publish without proof the recovery path works. They have no way to know whether a dataset is indexed, whether a plugin runtime is healthy, or whether the live and draft versions of an app have diverged. When something goes wrong, they have no audit trail.

Dify Doctor is the missing layer between "agent calls Dify API" and "agent operates Dify safely."

---

## Without vs. with Dify Doctor

| Scenario | Without Dify Doctor | With Dify Doctor |
|---|---|---|
| **Session start** | Agent queries DB directly, parses raw tables, builds its own mental model. 5–10 tool calls before it knows what state it's in. | `dify_brain.status()` — one call, ~1s. All apps, recent ops, blockers, and suggested next steps in a single structured payload. |
| **Knowing what to do next** | Agent reads raw preflight JSON, decides action order manually, prone to missing dependencies or repeating steps. | `task_payload(goal, app)` returns an ordered, deduplicated plan with real IDs substituted. Copy-paste executable. |
| **Importing a workflow** | Agent calls Dify API, hopes for the best. No pre-check, no verification the write landed, no record of what changed. | Import verifies pre/post hash, records a ledger event, and returns `written` or `no-op`. Blocked if env guard isn't satisfied. |
| **Publishing an app** | Agent calls publish directly. No proof the recovery path works. If it breaks live, rollback is manual. | Requires passing preflight (9 checks), valid recovery proof, replay coverage, and rollback artifact. Gate is `allow` / `review` / `block`. |
| **Production safety** | Agent might accidentally write to production if it has DB credentials. No structural barrier. | Writes require `execute_env_b=True` AND the container must be in `WRITE_CONTAINERS`. Unlisted containers return `block` unconditionally. Single-env users opt in explicitly via `allow_writes_on()`. |
| **Broken datasets** | Agent notices retrieval nodes are failing, searches for dataset IDs across multiple API responses, calls index endpoint manually. | `resource_repair_run_payload` reads the readiness check, extracts the exact dataset IDs from blocking nodes, runs `envb_dataset_index_check_payload` for each. Automated. |
| **Plugin / provider health** | Agent has no reliable way to check if OpenAI provider runtime is loaded in env-b without making a test inference call. | `resource_readiness_payload` checks provider runtime, dataset health, endpoint safety, and tool capabilities in one pass. Broken items have mapped executors. |
| **Stuck mid-task** | Agent ran a repair, it returned 0 actions. No explanation. Agent retries the same call or gives up. | `completed_partial` — executed actions are listed with results, skipped items show `why_skipped`, and the next manual step is in the plan. |
| **Multi-app awareness** | Agent tracks one app at a time. Has to re-query to know the state of others. | `status()` always shows the top N apps from DB (not just ledger-active ones). Apps that haven't been touched recently still appear. |
| **Audit trail** | No record of what the agent did, when, or whether writes succeeded. | Append-only `operation-ledger.jsonl` + per-operation lifecycle events. Every mutation records pre-state, post-state, verification, and rollback artifact path. |
| **Silent write failure** | Agent calls a DB mutation, row count returns 0, agent moves on. Bug surfaces later as a mysterious state inconsistency. | `assert_write_verified()` raises `WriteNotVerifiedError` immediately if the post-state check fails. Fail-fast, not silent. |
| **After a bad publish** | Agent tries to reconstruct original state from memory or diffs. High risk of making things worse. | Publish creates a rollback artifact before touching live. `rollback_publish_payload` restores from the artifact with verified hash comparison. |
| **Understanding why publish is blocked** | Agent reads raw check JSON, manually interprets 9 fields, decides what to fix first. | `gap` field in `task_payload` lists only the blocking/reviewing checks, each with a human-readable fix, estimated time, and the exact call to run. |
| **Data freshness** | Agent doesn't know if the state it's reading is 10 seconds old or 10 minutes old. | `data_freshness` field in `task_payload` shows when the preflight cache was last computed and warns to re-call after running plan steps. |

---

## What it does

```python
import dify_brain

dify_brain.switch_to_sandbox("my-sandbox-db-1")  # set target + allow writes
dify_brain.status()                               # situational awareness in ~1s
```

```json
{
  "apps": [
    {
      "name": "accounts_payable_chatbot",
      "publish_app": "block",
      "update_workflow": "allow",
      "blocking": ["recovery_proof", "retrieval_dependencies"],
      "live_draft_same": false
    }
  ],
  "suggested_next": [
    "proof_run_candidate for accounts_payable_chatbot",
    "draft ≠ live — review semantic_diff before publish"
  ],
  "system": { "serve_live": true, "dag_violations": 0 }
}
```

From there, `task_payload` turns a goal into an ordered, executable plan:

```python
import dify_brain.executor as exe

exe.task_payload(goal="repair_resources", app="accounts_payable_chatbot")
```

```json
{
  "goal": "repair_resources",
  "current": { "policy": "block", "risk_status": "block" },
  "plan": [
    { "step": 1, "status": "block",  "action": "resource_repair_run_payload(app='...', execute_env_b=True)" },
    { "step": 2, "status": "block",  "action": "envb_dataset_index_check_payload(dataset='28b80708-...', execute_env_b=True)  # QUERY AP KNOWLEDGE" },
    { "step": 3, "status": "manual", "action": "# manual: tool_capabilities — generic tool mutation is not implemented" }
  ],
  "history": [
    { "ts": "2026-05-25T06:18:00", "op": "resource_repair_run", "result": "completed_partial" }
  ]
}
```

Every step is a real, copy-pasteable function call with real IDs substituted. No placeholders.

---

## Architecture

Seven layers, strict DAG — each layer may only import from layers below it.

```
util      [0]  path helpers, env-b setup, write verification
  ↓
observe   [1]  DB queries, resource readiness, app surface, retrieval/endpoint maps
  ↓
replay    [2]  regression case selection, replay runs, safe bridge checks
  ↓
proof     [3]  recovery proof bundles, resource proof, isolated judge
  ↓
policy    [4]  preflight checks, publication gate, operation contracts
  ↓
executor  [5]  env-b mutations, repair runs, import, publish, status, task layer
  ↓
serve     [6]  HTTP sidecar at :10086
```

DAG integrity is enforced by `scripts/check_dag.py`. Each layer is importable independently.

---

## Safety model

Write operations require two explicit gates: `execute_env_b=True` (intent) and a container in the write-allowed list (boundary).

**Dual-environment setup** (default — sandbox isolated from production):

```
┌────────────────────────────────────────────────────────────────┐
│  Production Dify              Sandbox                           │
│  docker-db_postgres-1  ←read  my-sandbox-db-1                  │
│  not in WRITE_CONTAINERS      WRITE ALLOWED (execute_env_b=True)│
└────────────────────────────────────────────────────────────────┘
```

**Single-environment setup** (no separate sandbox — you manage the risk):

```python
import dify_brain
dify_brain.allow_writes_on("docker-db_postgres-1")  # opt-in; you accept the risk
```

Or via env var: `DIFY_DOCTOR_WRITE_CONTAINERS=docker-db_postgres-1`

- Every mutation requires `execute_env_b=True` regardless of environment. No accidental writes.
- Writes are only allowed on containers listed in `WRITE_CONTAINERS`. Unlisted containers return `block`.
- Writes are verified post-execution via `assert_write_verified()` — silent failures raise `WriteNotVerifiedError`.
- All operations are recorded in the operation ledger with full lifecycle events.
- Secrets are never read, output, or written to artifacts. Credential proofs store metadata fingerprints only.
- The isolated LLM judge can only downgrade decisions (allow → review), never upgrade (block → allow).
- `block` decisions are never served from cache.

---

## Core capabilities

### Session startup

```python
import dify_brain
dify_brain.switch_to_sandbox("my-sandbox-db-1")  # or allow_writes_on() for single-env
dify_brain.status()            # ~1s: all apps, recent ops, system health, suggested next steps
```

### Intent-aware task planning

```python
exe.task_payload(goal="publish_app",      app=APP)  # full publish checklist
exe.task_payload(goal="update_workflow",  app=APP)  # import a new workflow JSON
exe.task_payload(goal="refresh_proof",    app=APP)  # re-run recovery proof
exe.task_payload(goal="repair_resources", app=APP)  # fix broken datasets/providers
```

Each response contains: current state, gap (blockers with concrete fixes and real IDs), ordered plan, and filtered history.

### Preflight + policy

```python
from dify_brain.policy import preflight_payload

preflight_payload("publish_app",     app=APP)   # full check suite
preflight_payload("update_workflow", app=APP)   # import safety check
```

Checks include: resource risk scan, retrieval dependency health, endpoint safety, recovery proof validity, replay coverage, rollback class, semantic diff, I/O contract.

### Resource repair

```python
exe.resource_repair_run_payload(app=APP, execute_env_b=True)
```

Automatically runs supported executors (dataset index check, safe bridge verify, provider runtime repair). Unsupported checks are surfaced as `skipped_manual` with explanations. Returns `completed_partial` when some checks require human action.

### Workflow import

```python
exe.envb_import_workflow_payload(
    app=APP,
    json_path="/path/to/workflow.json",
    execute_env_b=True
)
```

Includes pre/post hash verification. Returns `written` or `no-op`.

### Proof system

```python
from dify_brain.proof import proof_run_candidate_payload

proof_run_candidate_payload(app=APP)   # requires live Dify API
```

Generates a recovery proof bundle: applies candidate in env-b, controlled-publishes, replays regression cases, runs isolated judge, then rolls back. Proof is required for `publish_app` authorization.

### HTTP sidecar

```bash
python3 dify_doctor.py serve --port 10086 --host 0.0.0.0
```

Exposes the full function surface over HTTP. Agents can call it directly from inside Docker networks:

```
GET  /api/status
GET  /api/observe/report?app=<id>&mode=cached
GET  /api/preflight?operation=publish_app&app=<id>
POST /api/resource/repair-run
GET  /api/ledger?limit=20
GET  /ready
```

---

## Module reference

| Module | Responsibility |
|--------|----------------|
| `util.py` | Path constants, DB helpers, `switch_to_sandbox()`, `allow_writes_on()`, `assert_write_verified()`, `WriteNotVerifiedError` |
| `observe.py` | App surface, resource readiness, retrieval/endpoint maps, dataset state, observability reports |
| `replay.py` | Regression case selection, replay runs, safe bridge check, port guard |
| `proof.py` | Recovery proof bundles, resource proof, evidence refresh, isolated judge |
| `policy.py` | Preflight checks, publication gate, operation contracts, preflight decisions |
| `executor.py` | Env-b mutations (import, repair, publish), `status_payload()`, `task_payload()`, ledger |
| `serve.py` | HTTP handler, route dispatch, sidecar entrypoint |

---

## Quick start

**Requirements**: Python 3.10+, access to a self-hosted Dify PostgreSQL container via `docker exec`.

```bash
git clone https://github.com/Theysua/dify_doctor.git
cd dify_doctor
cp .env.example .env   # fill in your container names and API host
```

**Minimal session** (read-only, any environment):

```python
import dify_brain
dify_brain.status()
```

**Dual-env session** (read-write, sandbox isolated from production):

```python
import dify_brain
dify_brain.switch_to_sandbox("my-sandbox-db-1")  # sets target + registers as write-allowed
dify_brain.status()
```

**Single-env session** (read-write, same container as production — you accept the risk):

```python
import dify_brain
dify_brain.allow_writes_on("docker-db_postgres-1")  # or set DIFY_DOCTOR_WRITE_CONTAINERS
dify_brain.status()
```

**Verify DAG integrity**:

```bash
python3 scripts/check_dag.py
# OK — no DAG boundary violations found
```

**Start HTTP sidecar**:

```bash
python3 dify_doctor.py serve --port 10086 --host 0.0.0.0
```

---

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `DIFY_DOCTOR_DB_CONTAINER` | `docker-db_postgres-1` | Target PostgreSQL container |
| `DIFY_DOCTOR_API_BASE` | `http://127.0.0.1` | Dify API base for replay/proof |
| `DIFY_DOCTOR_DATA_DIR` | `./data` | Artifact storage root |
| `DIFY_DOCTOR_RESOURCE_READINESS_CACHE_TTL_SECONDS` | `900` | Readiness cache TTL (seconds) |
| `DIFY_DOCTOR_WRITE_CONTAINERS` | *(empty)* | Comma-separated list of containers where write operations are permitted. Empty = read-only. |

Or call `switch_to_sandbox(container)` (dual-env) or `allow_writes_on(container)` (single-env) at runtime without environment variables.

---

## Data artifacts

All operations produce structured JSON artifacts stored under `./data/`:

```
data/
  operation-ledger.jsonl          ← append-only audit log
  operation-lifecycle/            ← per-operation phase events
  reports/                        ← cached observability reports
  proof-bundles/                  ← recovery proof artifacts
  resource-proofs/                ← per-resource proof results
  resource-readiness/             ← readiness check snapshots
  resource-repair-plans/          ← repair action plans
  resource-executions/            ← repair run results
  replay-case-sets/               ← selected regression cases
  replay-runs/                    ← replay execution results
  judge-bundles/                  ← isolated judge input bundles
  judge-results/                  ← isolated judge verdicts
  policy-cache/                   ← preflight decision cache
  publish-rollbacks/              ← publish rollback artifacts
  envb-agent-context-bridge/      ← safe bridge setup evidence
```

---

## License

MIT
