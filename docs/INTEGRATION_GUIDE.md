# Infal Harness v0.3.0 — External Developer Integration Guide / 外部开发者接入指南

> **Scope & Boundary Reminder**: `infal-harness` (`src/`) is a **100% pure-Infal, domain-neutral runtime harness** (zero Python, zero Node.js, zero hardcoded industry rules). Domain safety thresholds, natural-language disambiguation, and hardware/business protocol decoding live in your **upper-layer application adapter** and domain `.infal` constitution.  
> **边界提示**：`infal-harness`（`src/`）是 100% 纯 `.infal` 编写的领域无关运行底座。行业安全阈值、自然语言消歧与设备/业务协议解析均由上层应用适配器及领域宪法承担，底座负责在入口与步前执行 Fail-Closed 契约门禁。

---

## 1. Two Integration Modes / 两种接入方式

### Mode A: Native `.infal` Module Import（纯 Infal 同进程零开销直引，推荐）

Best for applications written in Full-Sentence CNL (`.infal`) that compile to a single verifiable `.ibc.json` artifact and run directly on `infal` / `infal serve`.

```infal
程序：我的领域应用
底线：禁止整数溢出
底线：最大步数 800000
底线：最大本地操作 250000
底线：允许表 governance_audit
底线：允许表 world_state_kv
底线：允许表 working_turns
底线：允许表 semantic_facts
底线：允许表 cold_episodes
底线：允许表 skills_vault

引入 "../infal-harness/src/mod.infal" 作为 底座

// 1) 结构化决策门禁
设 判 为 底座.校验结构化决策(
  {"decision": "REUSE", "requires_target": 真, "target_id": "acct_ops"},
  ["acct_ops", "acct_treasury"],
  "SELF_ACCOUNT_TRANSFER"
)
```

> **Note on `max_id` snapshot pagination in Mode A**: `src/mod.infal` exports `校验治理审计链(起始编号, 页大小, 期望前链入参)`. If your in-process `.infal` caller also needs cross-page `max_id` snapshot pinning during concurrent writes, import `src/governance.infal` directly and pass the 4th argument `上界编号` (matching `src/server.infal`'s `verify_audit_chain`).

### Mode B: Language-Agnostic HTTP Microservice（跨语言 HTTP JSON 微服务）

Best for existing Python / Go / Rust / TypeScript / Java / C++ orchestrators that want a zero-dependency, single-binary Rust + Infal safety sidecar:

```bash
infal serve src/server.infal --port 4350 --workers 2
```

- **Health check**: `GET http://127.0.0.1:4350/_infal/health`
- **All 14 JSON API endpoints**: `POST` (or `GET` for `只读` endpoints) `http://127.0.0.1:4350/api/<endpoint>`
- **Response envelope**: `infal serve` wraps successful execution as `{"ok": true, "result": <map>}`. Note that a *rejected decision* or *blocked signal* is a normal structured return inside `result` (HTTP 200 with `result.allowed == false` or `result.blocked == true`), not an unhandled crash.

#### Complete 14-Endpoint Reference (`src/server.infal`)

| Endpoint | HTTP / Effect | Purpose | Key Request Fields |
|---|---|---|---|
| `/api/validate_decision` | `POST` | Fail-closed structured decision & entity whitelist gate | `decision` (map), `valid_entity_ids` (list\|null), `self_target_error_code` (optional string) |
| `/api/check_pre_signal` | `POST` | 3-phase pre-execution continuity guard (`baseline -> phase0 -> live`) | `baseline` (signal\|null), `phase0` (signal), `live` (signal), `cancelled` (bool), `incident_error_code` (optional string) |
| `/api/check_post_signal` | `POST` | Post-execution closed-loop verification (`pre -> post`) | `pre` (signal), `post` (signal), `cancelled` (bool), `incident_error_code` (optional string) |
| `/api/precheck_plan` | `POST` | Atomic multi-step `COMPOSE` pre-validation (1..=64 steps) | `steps` (list of step maps), `valid_entity_ids` (list\|null), `self_target_error_code` (optional string) |
| `/api/step_gate` | `POST` | Final pre-executor cancel/generation/signal gate before every step | `expected_gen` (i64), `current_gen` (i64), `cancelled` (bool), `baseline` (signal\|null), `live` (signal\|null), `is_hold` (bool) |
| `/api/decide_retry` | `POST` (writes audit) | Bounded retry adjudication (hard cap `<= 3`, `0` on E-stop) | `retries_done` (i64), `declared_max_retries` (i64), `recoverable` (bool), `estop_active` (bool) |
| `/api/decide_upgrade` | `POST` (writes audit) | Separation-of-powers constitution upgrade adjudication | `human_signed` (bool), `verified` (bool), `title_len` (i64), `has_id` (bool) |
| `/api/audit_summary` | `GET` / `POST` (`只读`) | $O(1)$ atomic snapshot `{count, head_id, head_hash}` | *(none)* |
| `/api/verify_audit_chain` | `GET` / `POST` (`只读`) | Bounded cursor SHA-256 hash-chain verification (`limit <= 50`) | `after_id` (i64), `limit` (i64), `expected_prev_hash` (string), `max_id` (i64, `0` = live head) |
| `/api/record_turn` | `POST` | Append Tier-1 bounded working memory turn (auto-pruned `4..=64`) | `utterance`, `skill_id`, `ok` (bool), `blocked` (bool), `summary`, `max_turns` |
| `/api/bounded_context` | `GET` / `POST` (`只读`) | $O(1)$ bounded planner prompt context (Tier-0 + Tier-1 + Tier-2; excludes Tier-3) | `working_limit` (i64), `semantic_limit` (i64) |
| `/api/audit_skill` | `POST` | Line-preserving static anti-hardcoding & parameterization linter | `source` (string) |
| `/api/register_skill` | `POST` | Register Ed25519/TCB-verified skill metadata & SHA-256 hashes | `skill_id`, `title`, `description`, `tags`, `src_sha256`, `ibc_sha256`, `reuse_count` |
| `/api/recall_skills` | `GET` / `POST` (`只读`) | Deterministic ASCII + CJK bigram Top-K recall over `active` skills only | `query` (string), `top_k` (i64) |

#### Quick `curl` Examples

```bash
# 1. Validate a planner decision against live world entities
curl -sS -X POST http://127.0.0.1:4350/api/validate_decision \
  -H "Content-Type: application/json" \
  -d '{
    "decision": {
      "decision": "REUSE",
      "requires_target": true,
      "target_id": "srv_east_01",
      "destination_entity_id": "srv_west_02"
    },
    "valid_entity_ids": ["srv_east_01", "srv_west_02"],
    "self_target_error_code": "SELF_MIGRATION_CONFLICT"
  }'

# 2. Pre-execution signal continuity check (detects cross-epoch & Phase-0 transient incidents)
curl -sS -X POST http://127.0.0.1:4350/api/check_pre_signal \
  -H "Content-Type: application/json" \
  -d '{
    "baseline": {"halted": false, "epoch": 10, "incident_tokens": []},
    "phase0":   {"halted": false, "epoch": 10, "incident_tokens": []},
    "live":     {"halted": false, "epoch": 10, "incident_tokens": []},
    "cancelled": false
  }'

# 3. Concurrent-safe paginated audit chain verification (pin max_id from audit_summary)
HEAD_ID=$(curl -sS http://127.0.0.1:4350/api/audit_summary | python3 -c "import sys,json; print(json.load(sys.stdin)['result']['head_id'])")
curl -sS -X POST http://127.0.0.1:4350/api/verify_audit_chain \
  -H "Content-Type: application/json" \
  -d "{\"after_id\": 0, \"limit\": 50, \"expected_prev_hash\": \"\", \"max_id\": ${HEAD_ID}}"
```

---

## 2. Mandatory Adapter Compliance Checklist (`CONTRACT.md`) / 适配器合规清单

Upper-layer adapters must strictly normalize untrusted telemetry and LLM outputs before crossing into `infal-harness`. Most integration bugs come from violating one of the five rules below:

### Checklist 1 — Strict `RuntimeSignal` Normalization
Never forward raw device/service JSON straight into `check_pre_signal` or `step_gate`. Always normalize into **exactly** these keys:
```json
{
  "halted": false,
  "epoch": 42,
  "incident_tokens": ["OVER_TEMP#101"]
}
```
- **Do NOT** omit `epoch` or `incident_tokens` (and do NOT set them to `null`).
- **Do NOT** pass `reason: null` — omit the `reason` key entirely when unused, or pass a `string` (`<= 512` chars).
- **Do NOT** pass extra domain fields (e.g., `voltage`, `balance`, `joint_angles`) inside `RuntimeSignal` — unknown keys immediately fail closed with `ADAPTER_CONTRACT_VIOLATION`.
- **Do** encode every distinct incident occurrence as a deterministic string token (e.g., `"ESTOP_LATCH"`, `"COLLISION#seq=17"`), up to `256` tokens (`1..=256` chars each). Repeat occurrences are counted as a multiset!
- **Do** map telemetry fetch failure / parse failure / offline sensor to `{"halted": true, "epoch": last_known_epoch, "incident_tokens": ["TELEMETRY_UNAVAILABLE"], "reason": "..."}` so the gate fails closed.

### Checklist 2 — `DecisionGate` & Terminal Zero-Action Precedence
- Always require your LLM / planner to emit an explicit `decision` string (`EXECUTE | REUSE | SYNTHESIZE | COMPOSE | CLARIFY | HOLD_NO_OP | REFUSE | ESTOP`). Never supply a hidden fallback decision.
- Never set `implicit_fallback: true` — even on `ESTOP`/`REFUSE`, boolean `implicit_fallback: true` is unconditionally rejected with `IMPLICIT_FALLBACK_FORBIDDEN`.
- Top-level `ESTOP`, `REFUSE`, and `CLARIFY` (`CLARIFY_REQUIRED`) short-circuit **before** entity whitelist validation so emergency stops and refusals keep their exact terminal codes (`ESTOP_PREEMPT`, `PLANNER_REFUSED`, `PLANNER_CLARIFY_REQUIRED`).
- Whenever `requires_target: true` or `destination_entity_id` is non-null, you **must** pass the live observed `valid_entity_ids` list (pass `[]` if the current world has zero valid targets — never omit it or pass `null`, which returns `ENTITY_WHITELIST_REQUIRED`).
- Pass a domain-specific `self_target_error_code` (e.g. `"SELF_ACCOUNT_TRANSFER"`, `"SELF_STACK_FORBIDDEN"`, `"SELF_MIGRATION_CONFLICT"`) so self-referential actions (`"ACCT-A" -> "acct-a"`) fail with clear domain semantics.

### Checklist 3 — The 3-Checkpoint Execution Guard Pattern (Closing TOCTOU Gaps)
To prevent race conditions between planning, pre-checks, and actuation:
1. **Before planning / at decision time**: capture `baseline` (`RuntimeSignal`) and current `generation` integer.
2. **Before executing Step 1**:
   - Run `precheck_plan(steps, valid_entity_ids)` (atomically rejects the entire plan if Step $k$ is invalid).
   - Sample `phase0` (before verification/prep) and `live` (immediately before execution) and call `check_pre_signal(baseline, phase0, live, cancelled)`.
3. **Immediately before EVERY step's actuator call** (after reading fresh state & resolving step arguments):
   - Re-sample `step_live` and `current_gen` / `cancelled`, and call `step_gate(expected_gen, current_gen, cancelled, baseline, step_live, is_hold)`.
   - Only invoke the real actuator / write API if `allow_exec == true`.
4. **Immediately after execution**:
   - Sample `post_live` and call `check_post_signal(step_live, post_live, cancelled)` before reporting `ok: true` to callers.

### Checklist 4 — Concurrent-Safe Paginated Audit Verification
Because `governance_audit` can grow indefinitely while `infal` enforces strict per-request VM step budgets:
1. Call `audit_summary()` once to pin `max_id = summary.head_id`.
2. Loop `verify_audit_chain(after_id, limit=50, expected_prev_hash, max_id)` passing the previous response's `next_after_id` and `next_prev_hash` until `has_more == false`.
3. Pinning `max_id` guarantees every page reads from a consistent upper bound even under hundreds of concurrent `decide_retry` / `decide_upgrade` writes.

### Checklist 5 — Domain-Specific Anti-Hardcoding Rules (Pluggable Regexes)
`审计技能反硬编码` ships with domain-neutral defaults (blocking unparameterized skills and generic hardcoded IDs like `ENT-998877`, `node_1`, `device-02`). For domain-specific literals (e.g., hardcoded production IPv4 addresses, bank account prefixes, or fixed physical coordinates), pass your own regex list in the 2nd parameter (`附加正则们`) and always pair static auditing with runtime `DecisionGate` entity whitelists.

---

## 3. Structured Rejection Code Quick Reference / 错误码速查表

| Code | Source | Meaning | Adapter Action |
|---|---|---|---|
| `ADAPTER_CONTRACT_VIOLATION` | `decision_gate`, `signal_guard`, `composer` | Malformed `RuntimeSignal`, unknown key, wrong type (`halted` non-bool, `epoch` non-i64, `reason: null`, non-list whitelist, non-bool `implicit_fallback` on non-terminal) | Fix adapter serialization / normalization bug; do not retry blindly |
| `INVALID_DECISION_PAYLOAD` | `decision_gate`, `composer` | Missing `decision`, unknown decision enum, nested `COMPOSE`, or `steps` outside `1..=64` | Re-prompt planner with strict schema or fail closed |
| `IMPLICIT_FALLBACK_FORBIDDEN` | `decision_gate` | Planner or adapter set `implicit_fallback: true` | Abort with zero action; remove fallback logic |
| `ENTITY_WHITELIST_REQUIRED` | `decision_gate` | `requires_target: true` or `destination_entity_id` set while `valid_entity_ids` was omitted/`null` | Populate `valid_entity_ids` from live Tier-0 world state (even if `[]`) |
| `TARGET_ENTITY_NOT_FOUND` / `DESTINATION_ENTITY_NOT_FOUND` | `decision_gate` | Hallucinated or stale target/destination ID not in `valid_entity_ids` | Ask user to clarify or refresh world state |
| `SELF_TARGET_CONFLICT` *(or custom code)* | `decision_gate` | Case-insensitive `target_id == destination_entity_id` | Reject transfer/move/stack onto self |
| `ESTOP_PREEMPT` / `ABORT_ESTOP_ACTIVE` | `decision_gate`, `signal_guard`, `composer`, `governance` | Explicit `ESTOP`, `halted: true`, cancellation flag, or generation mismatch | Halt immediately; `0` retries; require explicit human reset |
| `CRITICAL_INCIDENT_DETECTED` *(or custom code)* | `signal_guard`, `composer` | New multiset incident token appeared between `baseline`, `phase0`, `live`, or `post` | Abort and inspect `new_incidents[]`; never report success |
| `STATE_EPOCH_RESET` | `signal_guard` | `epoch` changed (even `1 -> 2 -> 1`) without explicit reset approval | Invalidate prior plan and re-sync live state |
| `SEPARATION_OF_POWERS_BLOCKED` | `governance` | Attempted constitution upgrade without `human_signed: true` | Route proposal to human sign-off (e.g. `infal studio`) |
| `RETRY_BUDGET_EXHAUSTED_FAIL_HARD` | `governance` | Retries reached effective cap (`min(declared, 3)`) | Escalate to human operator |
| `VAULT_TAMPER_DETECTED` / `SKILL_INVALIDATED_OR_ARCHIVED` | `skill_vault` | Disk source/bytecode SHA-256 mismatch or skill invalidated after constitution upgrade | Block execution; re-compile & re-verify under active constitution |

---

## 4. Multi-Domain Reference Adapters (`examples/adapters/`) / 多领域参考适配器

Three runnable, 100% pure-`.infal` reference adapters live under `examples/adapters/` (kept strictly outside `src/` so the harness core stays domain-neutral):

| Reference Adapter | Domain | Patterns Demonstrated | Run Command |
|---|---|---|---|
| [`examples/adapters/finance_approval_adapter.infal`](../examples/adapters/finance_approval_adapter.infal) | **Finance / Order Transfer Approval** | Domain amount & daily cap constitution + ledger risk `RuntimeSignal` + `DecisionGate` beneficiary whitelist & `SELF_ACCOUNT_TRANSFER` guard + separation-of-powers + SHA-256 audit chain | `infal run examples/adapters/finance_approval_adapter.infal --no-ai` |
| [`examples/adapters/device_control_adapter.infal`](../examples/adapters/device_control_adapter.infal) | **Device / Robotics Telemetry & Motion** | Fail-closed normalization of messy hardware telemetry into strict `RuntimeSignal` + atomic 3-step `COMPOSE` precheck + mid-plan `核验步前执行门禁` preemption & cross-epoch fault abort + post-execution verification | `infal run examples/adapters/device_control_adapter.infal --no-ai` |
| [`examples/adapters/ops_workflow_adapter.infal`](../examples/adapters/ops_workflow_adapter.infal) | **Cloud Ops / Production Change Automation** | 4-tier bounded SQLite WAL memory (Tier-3 cold incident isolation) + pluggable domain anti-hardcoding regexes (blocking hardcoded prod IPs/DB hosts) + SHA-256 tamper rejection + constitution cascade invalidation + Top-K recall | `infal run examples/adapters/ops_workflow_adapter.infal --no-ai` |
