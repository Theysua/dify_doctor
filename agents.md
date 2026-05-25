# Dify Doctor — Agent Operations Guide

This document is written for AI agents. Read it before calling any Dify Doctor function.

---

## What this system is

Dify Doctor is a control plane that sits between you and a self-hosted Dify instance. It does three things you cannot safely do directly:

1. **Situational awareness** — one call gives you the state of all apps, recent operations, system health, and suggested next steps.
2. **Safe writes** — every mutation is guarded, hash-verified, and recorded. You cannot accidentally write to the wrong container.
3. **Task planning** — given a goal and an app, it returns an ordered, executable plan with real IDs. No placeholders.

Do not call Dify APIs or touch the PostgreSQL container directly. Use this system instead.

---

## Configuration — what to check before starting

Dify Doctor reads all settings from environment variables. The operator must have set these before you start. If any required variable is missing, the relevant feature will be blocked.

| Variable | Required for | What it should contain |
|---|---|---|
| `DIFY_DOCTOR_DB_CONTAINER` | Everything | Name of the Docker container running Dify's PostgreSQL. Default: `docker-db_postgres-1` (standard Dify compose name). |
| `DIFY_DOCTOR_WRITE_CONTAINERS` | Any write operation | Comma-separated container names where writes are allowed. **Empty by default — writes are blocked until this is set.** |
| `DIFY_DOCTOR_API_BASE` | Replay, proof, API calls | Dify API base URL. Default: `http://127.0.0.1`. |
| `DIFY_DOCTOR_API_HOST` | Container health probes | Hostname for Dify's nginx (used in `Host:` headers). Leave empty if not using virtual-host routing. |
| `DIFY_DOCTOR_DATA_DIR` | Artifact storage | Path where ledger, proofs, reports, and rollback artifacts are stored. Default: `./data`. |
| `DIFY_DOCTOR_SAFE_BRIDGE_API_CONTAINER` | Safe bridge feature | API container name in the write-allowed environment. Only needed for bridge setup. |
| `DIFY_DOCTOR_SAFE_BRIDGE_SSRF_CONTAINER` | Safe bridge feature | SSRF proxy container name in the write-allowed environment. Only needed for bridge setup. |
| `DIFY_DOCTOR_SAFE_BRIDGE_ORIGINAL_URL` | Safe bridge feature | The host-side URL the bridge was registered at (e.g. `http://<docker-gateway>:10086/api/agent/context`). |

The operator should have copied `.env.example` to `.env` and filled in the values for their deployment.

---

## Session startup — always do this first

```python
import dify_brain
import dify_brain.executor as exe
from dify_brain.policy import preflight_payload
from dify_brain.proof import proof_run_candidate_payload

# If you need write access, set the target container first.
# Choose one of:
dify_brain.switch_to_sandbox("my-sandbox-db-1")   # dual-env: switches target + allows writes
dify_brain.allow_writes_on("docker-db_postgres-1") # single-env: keeps current target, allows writes

# Then always call status() first.
dify_brain.status()
```

`status()` returns a structured payload. Read it before doing anything else. It tells you:
- All known apps with their current policy (`allow` / `review` / `block`) per operation
- Suggested next steps
- Recent operations from the ledger
- System health (DAG violations, port guard, serve liveness)

---

## The write safety model

Every write operation has two independent gates. Both must pass.

**Gate 1 — explicit intent:** every mutating function has `execute_env_b=True` as a required parameter. Without it, the call returns `status: block` immediately. This is not a default you can change.

**Gate 2 — container allowlist:** at execution time, the active `DB_CONTAINER` must be in `WRITE_CONTAINERS`. If it is not, the call returns `status: block` with `write_containers` listing what is allowed. Unlisted containers are always read-only regardless of gate 1.

```
Gate 1: execute_env_b=True         ← you must pass this explicitly
Gate 2: DB_CONTAINER in WRITE_CONTAINERS  ← operator must have configured this
```

If either gate fails, the function returns a structured block payload — it does not raise an exception. Check `result["status"] == "block"` and read `result["reason"]` before proceeding.

---

## Task planning — the right starting point for every goal

Before executing anything, call `task_payload`. It inspects the current state, runs preflight, and returns an ordered executable plan.

```python
exe.task_payload(goal="repair_resources", app="accounts_payable_chatbot")
exe.task_payload(goal="publish_app",      app="accounts_payable_chatbot")
exe.task_payload(goal="update_workflow",  app="accounts_payable_chatbot")
exe.task_payload(goal="refresh_proof",    app="accounts_payable_chatbot")
```

`app` accepts either the app name or UUID.

### Output structure

```json
{
  "goal": "repair_resources",
  "app_id": "<uuid>",
  "current": {
    "policy": "block",
    "risk_status": "block"
  },
  "gap": [
    {
      "check": "retrieval_dependencies",
      "status": "block",
      "fix": "run envb_dataset_index_check_payload for each blocked dataset",
      "estimated_minutes": 2,
      "call": "envb_dataset_index_check_payload(dataset='28b80708-...', execute_env_b=True)"
    }
  ],
  "plan": [
    { "step": 1, "status": "block",  "action": "resource_repair_run_payload(app='...', execute_env_b=True)" },
    { "step": 2, "status": "block",  "action": "envb_dataset_index_check_payload(dataset='28b80708-...', execute_env_b=True)" },
    { "step": 3, "status": "manual", "action": "# manual: tool_capabilities — generic tool mutation is not implemented" }
  ],
  "history": [
    { "ts": "2026-05-25T06:18:00Z", "op": "resource_repair_run", "result": "completed_partial" }
  ],
  "data_freshness": {
    "preflight_computed_at": "2026-05-25T06:20:00Z",
    "warning": "re-call task_payload after running plan steps to get updated state"
  }
}
```

### How to use it

- `gap` lists only the blocking/reviewing checks. Each entry has `call` — a real, copy-pasteable function call with real IDs substituted. Execute these first.
- `plan` is the full ordered sequence for the goal. Steps with `status: manual` cannot be automated; surface them to the operator.
- `history` shows recent operations on this app. Use it to avoid repeating a step that just ran.
- After running any plan step, call `task_payload` again — the state will have changed and the plan will update.
- `data_freshness` tells you when the preflight was last computed. If `warning` is present, the data is stale — re-call before acting.

---

## Available goals and what they do

| Goal | What it checks | Terminal action |
|---|---|---|
| `repair_resources` | Resource risk, retrieval dependency health, endpoint safety | `resource_repair_run_payload(app, execute_env_b=True)` |
| `update_workflow` | Resource risk, retrieval dependencies, I/O contract, rollback class | `envb_import_workflow_payload(app, workflow_file=<path>, execute_env_b=True)` |
| `refresh_proof` | Resource risk, retrieval dependencies, recovery proof preconditions | `proof_run_candidate_payload(app)` |
| `publish_app` | Full 9-check suite: all of the above + proof validity, replay gate, semantic diff, rollback class | `publish_app_controlled_payload(app)` |

---

## Common flows

### Repair resources then publish

```python
# 1. Check state
plan = exe.task_payload(goal="repair_resources", app=APP)

# 2. Run repair (executes all supported actions automatically)
result = exe.resource_repair_run_payload(app=APP, execute_env_b=True)
# result["status"] will be one of:
#   "completed"         — all actions ran successfully
#   "completed_partial" — some ran; check result["skipped_manual"] for what remains
#   "blocked"           — nothing could be automated; read result["skipped_manual"]
#   "no_action"         — nothing needed repair

# 3. For completed_partial, handle skipped_manual items manually, then:
plan2 = exe.task_payload(goal="publish_app", app=APP)

# 4. When publish plan shows policy=allow, publish
result = exe.publish_app_controlled_payload(app=APP)
```

### Import a new workflow

```python
plan = exe.task_payload(goal="update_workflow", app=APP)
# Check plan["gap"] — if empty, proceed
result = exe.envb_import_workflow_payload(
    app=APP,
    workflow_file="/path/to/workflow.json",
    execute_env_b=True
)
# result["status"]: "written" (hash verified) or "no-op" (identical content)
```

### Run recovery proof

```python
# Required before publish_app can reach allow
result = proof_run_candidate_payload(app=APP)
# Requires live Dify API (DIFY_DOCTOR_API_BASE must be set and reachable)
```

### Rollback a bad publish

```python
result = exe.rollback_publish_payload(rollback_file="/path/to/rollback-artifact.json")
# Rollback artifacts are stored under data/publish-rollbacks/ — check the ledger for the path
```

---

## Individual write operations

All require `execute_env_b=True` and a write-allowed container.

```python
# Re-index a broken dataset
exe.envb_dataset_index_check_payload(dataset="<dataset-uuid>", execute_env_b=True)

# Repair a provider runtime
exe.envb_provider_runtime_repair_payload(provider="<provider-name>", execute_env_b=True)

# Repair a plugin
exe.envb_plugin_repair_payload(plugin="<plugin-id>", execute_env_b=True)

# Verify safe bridge setup
exe.envb_safe_bridge_repair_check_payload(app=APP, execute_env_b=True)
```

---

## Read-only inspection (no write permission needed)

```python
from dify_brain import observe

observe.resource_readiness_payload(app=APP)   # full resource health check with recommended executors
observe.resource_graph_payload(app=APP)        # retrieval nodes, endpoint map, tool capabilities
observe.semantic_diff_payload(app=APP)         # diff between live and draft workflow
observe.io_check_payload(app=APP)              # I/O contract validation
exe.fast_snapshot_guarded_payload(app=APP)     # current state + policy decision + next steps
exe.ledger_inspect_payload(operation_id=None)  # recent ledger entries (omit ID for latest N)
```

---

## Interpreting policy decisions

Every preflight and status call returns a decision for each operation. The values mean:

| Decision | Meaning | What to do |
|---|---|---|
| `allow` | All checks passed. Safe to proceed. | Execute the terminal action. |
| `review` | One or more checks need attention but are not hard blockers. | Read `gap` for each reviewing check. Decide whether to proceed or fix first. |
| `block` | One or more hard blockers. Execution is refused. | Fix all items in `gap` with `status: block` before retrying. |

`block` decisions are never served from cache. Every block is a fresh evaluation.

The isolated LLM judge (if involved) can only downgrade decisions — it can change `allow` to `review`, but it cannot change `block` to `allow`.

---

## Operation results

Most write operations return a `status` field. The values you will encounter:

| Status | Meaning |
|---|---|
| `written` | Write succeeded and post-state hash was verified. |
| `no-op` | Content was identical to current state; no write performed. |
| `completed` | All repair actions ran successfully. |
| `completed_partial` | Supported repair actions ran; some items require manual intervention. Check `skipped_manual`. |
| `blocked` | Nothing could be executed. Check `skipped_manual` and `reason`. |
| `no_action` | Readiness check found nothing broken. |
| `block` | Gate check failed before execution. Check `reason` and `can_execute`. |
| `allow` | Preflight passed. |
| `review` | Preflight passed with caveats. |

---

## What not to do

- Do not call Dify's HTTP API or PostgreSQL directly. Use the functions here.
- Do not pass `execute_env_b=True` to a production container. The write gate will block it, but don't try.
- Do not call `publish_app_controlled_payload` without first checking `task_payload` — it will fail if preflight is not satisfied.
- Do not ignore `completed_partial` — the `skipped_manual` field contains items that still need attention.
- Do not assume `task_payload` results are fresh after you run a step. Call it again.
- Do not read secrets from the database. The system redacts secret-like values from all snapshots and artifacts.

---

## Audit trail

Every mutation is recorded in `data/operation-ledger.jsonl`. Each entry has:
- `operation_id` — unique ID for the operation
- `operation` — what was done
- `pre_state` / `post_state` — hash snapshots before and after
- `verification` — result of `assert_write_verified()`
- `rollback_artifact` — path to the rollback file (for publish operations)

Use `exe.ledger_inspect_payload()` to read recent entries without parsing the file directly.
