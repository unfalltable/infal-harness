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
| `halted` | Strict `bool` | `ADAPTER_CONTRACT_VIOLATION` |
| `epoch` | Strict `int` | `ADAPTER_CONTRACT_VIOLATION` |
| `incident_tokens` | `list<string>`, max `256` items, each non-empty `<= 256` chars | `ADAPTER_CONTRACT_VIOLATION` |
| `reason` | Optional `string` (`<= 512` chars) | `ADAPTER_CONTRACT_VIOLATION` |
| Unknown keys | Forbidden | `ADAPTER_CONTRACT_VIOLATION` |

### 2.2 `DecisionGate` Contract (`src/decision_gate.infal`)
- `decision` is strictly required (no implicit default).
- `implicit_fallback: true` is unconditionally rejected (`IMPLICIT_FALLBACK_FORBIDDEN`).
- When `requires_target: true` or `destination_entity_id` is provided, `valid_entity_ids` MUST be a list of non-empty strings (`<= 128` chars each); otherwise `ENTITY_WHITELIST_REQUIRED` or `ADAPTER_CONTRACT_VIOLATION`.
- Top-level `COMPOSE` validates both outer entity constraints and every inner step atomically before execution.

## 3. Explicit Non-Goals (Upper-Layer Application & Adapter Responsibilities)

`infal-harness` intentionally excludes and delegates to upper-layer applications:
- **Domain-specific safety rules** (3D robot fences, financial ledgers, industry tolerances) — owned by each application's `.infal` constitution or Studio pack.
- **Natural-language parsing & intent disambiguation** (negations, conditionals, domain aliases) — owned by the Cloud/Local LLM or application intent gate.
- **Hardware telemetry decoding & actuator execution** (device HTTP/CAN/serial framing, sensor rounding, physical post-verification) — owned by domain suites and adapters.
