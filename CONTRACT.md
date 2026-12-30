# Infal Harness v0.3.0 — Pure-Infal Runtime Responsibility Boundary & Strict Contract

`infal-harness` (`v0.3.0`) is a **100% pure Full-Sentence CNL (`.infal`) runtime harness** (zero Python, zero Node.js, zero third-party dependencies) compiled to Proof-Carrying Bytecode and executed directly on the pure-Rust `infal` / `infal serve` runtime.

## 1. What `infal-harness` Owns (Guaranteed Invariants)

1. **Structured Decision Gate (`src/decision_gate.infal`)**:
   - Fail-closed validation of structured planner decisions (`EXECUTE | REUSE | SYNTHESIZE | COMPOSE | CLARIFY | HOLD_NO_OP | REFUSE | ESTOP`).
   - Unconditional rejection of missing `decision`, `implicit_fallback: true`, missing/non-string entity whitelists when `requires_target: true` or `destination_entity_id` is set, case-insensitive self-target conflicts, and invalid outer/inner `COMPOSE` payloads — always returning structured rejection maps with zero unhandled exceptions.
2. **Strict `RuntimeSignal` & Cross-Epoch Continuity Guard (`src/signal_guard.infal`)**:
   - Enforces strict types and bounds on `halted`, `epoch`, `incident_tokens`, and `reason`.
   - Tracks distinct incident occurrences via **multiset counting** (`计数`), preserving duplicate occurrences, Phase-0 transient incidents (`baseline -> phase0 -> live`), and cross-epoch identical-name incident continuity (`epoch` change invalidates prior baseline counts).
3. **Atomic Multi-Step Plan Pre-Validation & Pre-Execution Cancel Gate (`src/composer.infal`)**:
   - Validates all steps atomically before Step 1 executes.
   - Provides a final pre-execution gate (`核验步前执行门禁`) checking generation mismatch, cancellation flag, and live `RuntimeSignal` immediately before invoking any step executor.
4. **Self-Hosted Governance Kernel & SHA-256 Hash-Chained Audit (`src/governance.infal`)**:
   - Separation of powers (`human_signed` + `verified` required for constitution upgrades; execution AI cannot self-approve).
   - Hard retry ceiling (`<= 3`, `0` during E-stop), skill distillation admission (`12/12` TCB required), and autonomous promotion thresholds.
   - Tamper-evident SQLite SHA-256 hash-chained audit ledger (`追加治理审计` / `校验治理审计链` with `crypto.constant_time_eq`).
5. **4-Tier Bounded SQLite WAL Memory (`src/memory_store.infal`)**:
   - Tier-0 live world state (`store.set`/`store.get`), Tier-1 bounded sliding-window working turns, Tier-2 upserted semantic facts, and Tier-3 isolated cold episode archive never dumped raw into planning prompts.
6. **Domain-Neutral Anti-Hardcoding Auditor & Signed Skill Vault (`src/skill_vault.infal`)**:
   - Static audit rejecting unparameterized reusable skills and hardcoded generic entity literals, plus caller-supplied pluggable regex patterns.
   - SHA-256 source/bytecode tamper checks, constitution-upgrade cascade invalidation, and deterministic lexical + CJK bigram Top-K recall.
7. **Native Microservice Surface (`src/server.infal`)**:
   - Zero-Python / zero-Node Tokio HTTP microservice (`infal serve src/server.infal`) with explicit `净化(...)` boundary sanitization and CFG-verified `只读` read endpoints.

## 2. Strict Input Contracts (Fail-Closed at Entry)

Any input violating these contracts returns a structured rejection object (`ADAPTER_CONTRACT_VIOLATION` / `INVALID_DECISION_PAYLOAD` / `ENTITY_WHITELIST_REQUIRED`) with **zero execution**:

### 2.1 `RuntimeSignal` Contract (`src/signal_guard.infal`)
| Field | Required Type & Bounds | On Violation |
|---|---|---|
| `halted` | **Required**, strict `bool` | `ADAPTER_CONTRACT_VIOLATION` |
| `epoch` | **Required**, strict `i64` integer (omitting or `null` forbidden) | `ADAPTER_CONTRACT_VIOLATION` |
| `incident_tokens` | **Required**, `list<string>`, max `256` items, each non-empty `<= 256` chars (omitting or `null` forbidden) | `ADAPTER_CONTRACT_VIOLATION` |
| `reason` | Optional key (omit when unused); when present MUST be `string` (`<= 512` chars; explicit `null` forbidden) | `ADAPTER_CONTRACT_VIOLATION` |
| Unknown keys | Forbidden | `ADAPTER_CONTRACT_VIOLATION` |

### 2.2 `DecisionGate` Contract (`src/decision_gate.infal`)
- `decision` is strictly required (no implicit default).
- `implicit_fallback: true` (strict boolean `true`) is unconditionally rejected (`IMPLICIT_FALLBACK_FORBIDDEN`).
- Top-level terminal zero-action decisions (`ESTOP`, `REFUSE`, `CLARIFY` / `CLARIFY_REQUIRED`, provided `implicit_fallback` is not boolean `true`) always short-circuit first with their own terminal codes (`ESTOP_PREEMPT`, `PLANNER_REFUSED`, `PLANNER_CLARIFY_REQUIRED`) — even when `valid_entity_ids` is missing/malformed or `implicit_fallback` has a non-boolean type — so emergency stops and explicit refusals are never downgraded to `ENTITY_WHITELIST_REQUIRED` or `ADAPTER_CONTRACT_VIOLATION`.
- For non-terminal decisions (`EXECUTE`, `REUSE`, `SYNTHESIZE`, `COMPOSE`, `HOLD_NO_OP`) or missing/malformed `decision`, any non-boolean `implicit_fallback` value fails closed with `ADAPTER_CONTRACT_VIOLATION`.
- Top-level `COMPOSE` is an executable plan container: `valid_entity_ids` format validation runs first (returning `ADAPTER_CONTRACT_VIOLATION` if malformed) before outer entity checks and atomic `steps` expansion.
- For executable and hold decisions (`EXECUTE`, `REUSE`, `SYNTHESIZE`, `COMPOSE`, `HOLD_NO_OP`), when `requires_target: true` or `destination_entity_id` is provided (including inside `COMPOSE` outer/inner steps), `valid_entity_ids` MUST be a list of non-empty strings (`<= 128` chars each): omitting `valid_entity_ids` or passing `null` returns `ENTITY_WHITELIST_REQUIRED`; passing a non-list or malformed item returns `ADAPTER_CONTRACT_VIOLATION`; passing an empty list `[]` represents an empty observed world and rejects any target/destination with `TARGET_ENTITY_NOT_FOUND` / `DESTINATION_ENTITY_NOT_FOUND` (zero action in all cases).
- Top-level `COMPOSE` validates both outer entity constraints and every inner step atomically before execution.

### 2.3 Audit Ledger Contract (`src/governance.infal`, `src/server.infal`)
- All audit appends run inside an atomic SQLite `BEGIN IMMEDIATE` write transaction (`开启事务`/`提交事务`/`回滚事务`) to prevent concurrent chain forks.
- `audit_summary` provides an $O(1)$ single-statement read snapshot of `{count, head_id, head_hash}`.
- `verify_audit_chain(after_id=0, limit=50, expected_prev_hash="", max_id=0)` enforces bounded cursor pagination (`limit <= 50`) so chains of arbitrary length verify without hitting per-request VM step budgets. For concurrent readers requiring cross-page snapshot consistency while writers are active, pin `max_id = audit_summary.head_id`; without `max_id`, each HTTP page is an independent read transaction whose total count reflects live writes.
- Note on `audit_skill` (`src/skill_vault.infal`): regex-based anti-hardcoding detection is a static linter catching common hardcoded node/entity literal patterns (declarations, typed variables, assignments, map keys, and prefixed ID literals); it is not a complete AST/semantic proof and should be paired with runtime entity-whitelist checks in `decision_gate.infal`.

## 3. Four-Layer Responsibility & Contract-Based QA Boundary

| Layer | Repository | Guaranteed (Defects Count Here) | Explicitly Out of Scope (Caller / Application Responsibility) |
|---|---|---|---|
| **1. Kernel & TCB** | `infal` binary (`pons-core`) | Static types/effects/taint non-interference, exact declared resource budgets, Ed25519 + 12/12 MIT TCB, VM/JIT parity, SQLite explicit tx atomicity | Business correctness, application algorithm complexity, caller forgetting explicit transactions |
| **2. Studio** | `infal studio` | Rule approval -> signed record -> generated `.infal` -> execution consistency, conflict & stale-proposal rejection | Domain threshold choices (financial limits, physical clearances) |
| **3. Runtime Harness** | `infal-harness` | All invariants explicitly listed in §§1–2 of this `CONTRACT.md` | Natural-language understanding/disambiguation, domain constitutions, hardware protocol decoding, physical sensor verification |
| **4. Reference Demos** | `infal/examples/*` | End-to-end integration examples only | Not a proxy for language kernel or harness contract compliance |

`infal-harness` intentionally excludes and delegates to upper-layer applications:
- **Domain-specific safety rules** (3D robot fences, financial ledgers, industry tolerances) — owned by each application's `.infal` constitution or Studio pack.
- **Natural-language parsing & intent disambiguation** (negations, conditionals, domain aliases) — owned by the Cloud/Local LLM or application intent gate.
- **Hardware telemetry decoding & actuator execution** (device HTTP/CAN/serial framing, sensor rounding, physical post-verification) — owned by domain suites and adapters.
