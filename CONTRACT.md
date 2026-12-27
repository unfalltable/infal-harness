# Infal Harness v0.2.0 — Runtime Responsibility Boundary & Strict Adapter Contract

`infal-harness` is a **zero-dependency verifiable runtime and AI-agent execution harness** built on top of the Infal compiler, Ed25519 signature verifier, and 943-LOC independent MIT TCB.

## 1. What `infal-harness` Owns (Guaranteed Invariants)

1. **Verifiable Infal Execution & Signed Skill Vault (`core.py`, `distillation.py`)**:
   - Mandatory 4-stage compilation gate (`infal clarify` -> `infal check` -> `infal test` -> `infal sign` + `infal verify --tcb-audit`).
   - Fail-closed tamper detection (`VAULT_TAMPER_DETECTED`), anti-hardcoding static audit, ephemeral one-shot cleanup, and crash rollback.
2. **Self-Hosted `.infal` Governance Kernel & Tamper-Evident Audit (`governance.py`)**:
   - Separation-of-powers adjudication (constitution upgrades, retry ceiling) executed inside an Ed25519 + TCB-verified `.infal` kernel with a SHA-256 hash-chained SQLite audit log.
3. **Bounded Agent Memory & Multi-Step Atomic Composition (`core.py`, `composer.py`)**:
   - Four-tier bounded SQLite memory keeping cloud/local LLM prompt context strictly $O(1)$.
   - Top-K BM25 / optional embedding RRF skill recall, GC, and atomic multi-step `PlanComposer` with per-step dynamic re-sensing.
4. **Thin, Strictly-Typed Runtime Guard & Structured Decision Gate (`guards.py`, `decision_gate.py`)**:
   - Real-time process preemption (`ExecutionCancelToken`), pluggable pre-interlocks and closed-loop post-verifiers, governance-bounded retry, and fail-closed validation of `RuntimeSignal` and structured planner decisions.

## 2. Strict Adapter & Decision Contracts (Fail-Closed at the Entry Gate)

`infal-harness` does **not** sanitize arbitrary nested Python object graphs, resolve memory cycles, sort unbounded bigints, or run natural-language heuristics on behalf of upper-layer applications. Any input violating these contracts is rejected immediately with `ADAPTER_CONTRACT_VIOLATION` and **zero execution**:

### 2.1 `RuntimeSignal` Contract (`guards.py`)
Adapters supplying live world/device state to `ExecutionGuardPipeline` or `PlanComposer` MUST provide a `RuntimeSignal` (or a flat `dict` containing only these keys):

| Field | Required Type & Bounds | On Violation |
|---|---|---|
| `halted` | Strict `bool` (no `int`/`str`) | `ADAPTER_CONTRACT_VIOLATION` (0 execution) |
| `epoch` | Strict 64-bit `int` (`[-2^63, 2^63 - 1]`, not `bool`) | `ADAPTER_CONTRACT_VIOLATION` (0 execution) |
| `incident_tokens` | `list[str]` / `tuple[str, ...]`, max 256 items, each non-empty `str` (`<= 256` chars) | `ADAPTER_CONTRACT_VIOLATION` (0 execution) |
| `reason` | Optional `str` (`<= 512` chars) | `ADAPTER_CONTRACT_VIOLATION` (0 execution) |

- Every distinct incident occurrence is tracked via **multiset counting** (`Counter`), preserving duplicate occurrences and Phase-0 transient incidents observed against `baseline_signal`.
- Any epoch change (`epoch_after != epoch_before`) invalidates prior baselines and reports all tokens in the new epoch (or `STATE_EPOCH_RESET` if empty).

### 2.2 `DecisionGate` Contract (`decision_gate.py`)
Planners (Cloud/Local LLMs or upper-layer orchestrators) MUST pass structured decision payloads (`dict`):
- `decision` (required, no implicit default): `"EXECUTE" | "REUSE" | "SYNTHESIZE" | "COMPOSE" | "CLARIFY" | "HOLD_NO_OP" | "REFUSE" | "ESTOP"`. Omitting `decision` is rejected with `INVALID_DECISION_PAYLOAD`.
- `implicit_fallback: true` is unconditionally rejected (`IMPLICIT_FALLBACK_FORBIDDEN`).
- When `requires_target: true`, both `target_id` (strict non-empty `str`) AND `valid_entity_ids` MUST be supplied (`ENTITY_WHITELIST_REQUIRED` if omitted; `ADAPTER_CONTRACT_VIOLATION` if any whitelist item is non-string; `TARGET_ENTITY_NOT_FOUND` if absent).
- When `destination_entity_id` is provided, `valid_entity_ids` MUST be supplied, the destination MUST exist in `valid_entity_ids`, and it MUST be distinct from `target_id` (`SELF_TARGET_CONFLICT`).
- Top-level `COMPOSE` payloads are validated for both outer entity fields (`requires_target`, `target_id`, `destination_entity_id`) and every inner step atomically before Step 1 runs.

### 2.3 Front-Door Signed-Skill Execution Contract (`core.py`, `guards.py`)
- All external state-mutating / actuator operations MUST execute through `ExecutionGuardPipeline.execute_signed_skill(...)` (or `InfalKernelBridge.run_verified_skill(...)`), which enforces Ed25519 + 12/12 MIT TCB verification and pre-launch SHA-256 TOCTOU re-checking before spawning `infal run`.
- `pre_interlock` callbacks registered on `ExecutionGuardPipeline` MUST be strictly **read-only** checks; issuing raw host-language HTTP/serial actuator writes inside `pre_interlock`, `before_retry`, or host glue code violates the single-front-door constitution boundary.

## 3. Explicit Non-Goals (Upper-Layer Application & Adapter Responsibilities)

`infal-harness` intentionally excludes and delegates to the caller / domain adapter:
- **Offline natural-language regex parsing** (negation, conditionals, pronoun resolution, alias disambiguation) — owned by the Cloud/Local LLM or an application-specific frontend.
- **Raw hardware/sensor telemetry parsing & physical/domain verification** (coordinate rounding, gripper hold booleans, sensor noise compensation, duplicate raw object records) — owned by the domain adapter before producing `RuntimeSignal` and inside caller-registered `post_verifier` hooks.
- **Arbitrary unstructured Python object diffing** (cyclic memory graphs, deeply nested untyped dicts, >64-bit integers) — adapters must normalize domain events into flat string `incident_tokens` before crossing the harness boundary.
