# infal-harness

[![CI](https://github.com/unfalltable/infal-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/unfalltable/infal-harness/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(stdlib%20%2B%20SQLite)-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Zero-dependency verifiable runtime, bounded agent memory, skill distillation, multi-step atomic composition, strict `RuntimeSignal` guard, and constitutional governance harness** (`v0.2.0`) for Cloud/Local LLM [Infal](https://github.com/unfalltable/infal) agents and robots.

> **中文定位**：面向云端/本地大模型智能体与机器人的**零第三方依赖 Infal 运行时与 Agent 治理底座**（纯 Python 3 标准库 + SQLite WAL）。严格遵循**契约优先、边界拒收（Fail-Closed）**原则——详见 [CONTRACT.md](CONTRACT.md)（明确声明本层保证什么、违约如何拒收，以及离线 NLP 正则/原始硬件遥测解析归上层应用与适配器负责）。

---

## Why `infal-harness` Exists: Day 1 Demo vs. Day 60 Operation

| Failure Mode | Day 1 (5-turn demo) | Day 60 (300+ skills, 5,000+ turns) | How `infal-harness` Solves It |
|---|---|---|---|
| **Context bloat** | Full history fits in prompt | Prompt blows up, latency & cost spike, stale turns override live sensors | **4-Tier Bounded SQLite Memory (`MemoryStore`)**: Tier 0 live truth isolated from history; Tier 1 sliding window; Tier 2 upsert facts; Tier 3 cold archive never dumped raw |
| **Skill bloat & hardcoding** | 2–3 tidy scripts | Every composite request mints a bespoke hardcoded script (`pick_bottle_left_and_stack_cube`) | **Task ≠ Skill (`PlanComposer` + `SkillDistiller` + `audit_no_hardcoded_literals`)**: multi-step tasks run via `COMPOSE` with per-step re-sensing; one-off runs auto-clean (`ephemeral_once`); Gate 1 rejects hardcoded literals |
| **Silent drift & tampering** | Everything runs fresh | Cached scripts edited on disk or violating upgraded safety rules silently execute | **Fail-Closed Signed Vault (`SkillVaultManager`)**: SHA-256 + Ed25519 + 943-LOC MIT TCB (`12/12` invariants) checked on every reuse; constitution upgrades cascade-invalidate violators |
| **Open-loop false success & self-modifying AI** | Happy path looks fine | Gripper slips or downstream API fails silently; execution LLM tries to loosen its own rules | **Closed-Loop Guards (`ExecutionGuardPipeline`) + `ConstitutionGovernor`**: pluggable `pre_interlocks` / `post_verifiers` + bounded auto-retry; Separation of Powers blocks rule edits unless `human_confirmed=True` |

---

## Architecture / 三层架构分离

```mermaid
flowchart TB
    subgraph Adapter["Domain Adapter Layer (Robotics / ERP / PLC / Workflow Agent)"]
        A1["Domain .infal Constitution (e.g. 3D Fence, Ledger Rules)"]
        A2["Domain Pre-Interlocks & Closed-Loop Verifiers"]
    end

    subgraph Harness["infal-harness (Zero-Dep Python Stdlib + SQLite WAL)"]
        M["MemoryStore (4-Tier Bounded O(1) Memory)"]
        V["SkillVaultManager (BM25+CJK / Vector RRF Top-K, GC, Atomic Merge)"]
        D["SkillDistiller & Anti-Hardcoding Auditor (atomic_reusable vs ephemeral_once)"]
        C["PlanComposer (COMPOSE Multi-Step Orchestrator + Live Re-Sensing)"]
        G["ExecutionGuardPipeline (pre_interlocks -> run -> post_verifiers + retry)"]
        K["ConstitutionGovernor (L1/L2/L3 Separation of Powers + Invalidation Cascade)"]
        GK["Self-Hosted governance_kernel.infal (PROVED + 192 Property Cases + Ed25519/TCB 12/12)"]
    end

    subgraph Kernel["Infal Verifiable Kernel (infal CLI / FastVM / 943-LOC MIT TCB)"]
        I1["infal check (Static Types, Effects, Taint Non-Interference, Symbolic Safety)"]
        I2["infal test (Unit, Property & Contract Verification)"]
        I3["infal sign / verify (Ed25519 + 12-Invariant MIT TCB Audit)"]
    end

    Adapter --> Harness
    Harness --> Kernel
```

### Task ≠ Skill Flow (`COMPOSE` + Distillation + Closed-Loop Guard)

```mermaid
flowchart LR
    U["User Goal / Trigger"] --> P["Planner (O(1) Top-K Context)"]
    P -- "Composite / Multi-Step" --> COMP["PlanComposer (COMPOSE)"]
    COMP -- "Re-sense Tier 0 Live State per step" --> STEP["Atomic Step (REUSE or SYNTHESIZE)"]
    P -- "Single Atomic Step" --> STEP
    STEP -- "Cache HIT" --> VER["Fail-Closed SHA-256 + Ed25519 + 12/12 TCB"]
    STEP -- "Cache MISS" --> DIST["SkillDistiller (Gate 1 Anti-Hardcoding + check + test + sign)"]
    DIST -- "atomic_reusable" --> VAULT["Persist to Signed Skill Vault"]
    DIST -- "ephemeral_once" --> EPH["Execute Verified -> Auto-Clean (0 Vault Bloat)"]
    VER --> GUARD["ExecutionGuardPipeline (Pre-Interlocks -> Run -> Post-Verify & Retry)"]
    VAULT --> GUARD
```

---

## Reproducible Verified Metrics / 可复现的实测数据

All numbers below are measured locally using the real `infal` v0.60.0 binary (not mocked):

| Benchmark / Scenario | Measured Result | Repro Command |
|---|---|---|
| **1,000+ Skill Vault Scale (`H04`, `H16`)** | `1,001–1,003` skills → cached inverted-index BM25+CJK warm Top-6 recall in **`1.26 ms`** (cold index build `21.14 ms`), target ranked **`#1`**, planner context strictly capped at **`2,414 chars`** (`O(1)`); GC archives `803` stale skills; automatic cache invalidation on mutation | `python tests/test_infal_harness.py` |
| **Hybrid Semantic Vector RRF (`H06`)** | Zero-lexical-overlap synonym query (`"把容器挪走"` → `skill_pick_blue_cup`) ranked **`#1`** (`sim=1.0`, `0.22 ms`) via optional `embed_fn` Reciprocal Rank Fusion | `python tests/test_infal_harness.py` |
| **Full Harness Verification (`H01–H17`)** | **`17/17 PASSED`** in **`~5 s`** (real `infal check/test/sign/verify` `12/12` TCB, 8-thread SQLite RLock concurrency stress, SHA-256 hash-chained governance audit log + SQLite tamper detection, disk tamper block on skills AND on `governance_kernel.infal`, 500-episode persistence, robotics + general anti-hardcoding, dynamic re-sensing `COMPOSE`, ephemeral auto-clean, `.infal`-capped retry guard) | `python tests/test_infal_harness.py` |
| **Live DeepSeek Robotics Stress (`S1–S10`)** | Powered [Infal Demo 13](https://github.com/unfalltable/infal/tree/main/examples/13-voice-ai-robot-brain) across **`21` live `deepseek-chat` commands** (incl. 2-step move+stack & 3-step swap) → distilled into ONLY **`3` pure parameterized atomic skills** (`0` hardcoded coords, `0` composite skills added, `1` ephemeral cleaned, **`2.5×` faster** on composite task `S4`, **`13/13` PASS, `0` crashes**) | See [Demo 13 README](https://github.com/unfalltable/infal/tree/main/examples/13-voice-ai-robot-brain) |

---

## Objective Comparison / 客观横向对比

| Dimension | `infal-harness` (+ Infal Kernel) | LangGraph / CrewAI / AutoGen | Ad-hoc Python Scripts |
|---|---|---|---|
| **Dependencies** | **Zero** (Python 3 stdlib + SQLite WAL + `infal` binary) | Heavy Python/Pydantic/LLM framework stacks | Light initially, grows ad-hoc |
| **Long-run prompt scaling** | **O(1) bounded** (4-tier SQLite memory + local Top-K recall) | Requires manual memory pruning / external vector DB | Usually degrades linearly |
| **Skill reuse safety & integrity** | **SHA-256 + Ed25519 + 943-LOC MIT TCB (`12/12` invariants)** before every run | Trust-on-run Python functions (no formal proof or TCB) | None |
| **Task ≠ Skill & Anti-hardcoding** | **Built-in** (`PlanComposer`, `SkillDistiller`, `audit_no_hardcoded_literals`) | Prompt conventions only | Manual |
| **Rule upgrade governance** | **Code-enforced Separation of Powers** (`human_confirmed=True` + invalidation cascade) | Application-level only | Manual |
| **SaaS connectors & visual ecosystem** | **Minimal / early-stage** (bring your own LLM & domain adapter) | **Very mature** (hundreds of prebuilt SaaS integrations & studios) | N/A |

---

## Quick Start

### 1. Install

```bash
pip install git+https://github.com/unfalltable/infal-harness.git
# Or from a local clone:
pip install -e .
```

Download the `infal` CLI binary from [Infal Releases](https://github.com/unfalltable/infal/releases) and ensure it is on `PATH` (or set `INFAL_BIN=/path/to/infal`).

### 2. Run the 1-Minute Non-Robotics General Agent Showcase

```bash
python examples/minimal_agent.py
```

[examples/minimal_agent.py](examples/minimal_agent.py) runs all 6 pillars end-to-end on a general stateful workload (no robotics hardware required): bounded 4-tier memory, anti-hardcoding rejection, `atomic_reusable` vs `ephemeral_once` distillation, `COMPOSE` with mid-plan state re-sensing, `ExecutionGuardPipeline` pre-interlock & auto-retry recovery, and `ConstitutionGovernor` Separation of Powers.

### 3. Robotics Showcase (Powered by `infal-harness`)

See [**Infal Demo 13 — Voice AI Robot Brain & `RoArm-M2-S` Safety Console**](https://github.com/unfalltable/infal/tree/main/examples/13-voice-ai-robot-brain) (`41/41` offline regression + `13/13` live DeepSeek adversarial tests, `0` crashes):

<p align="center">
  <img src="https://raw.githubusercontent.com/unfalltable/infal/main/docs/assets/demo13-voice-ai-robot-zh.gif" alt="Infal Demo 13 Voice AI Robot Brain powered by infal-harness" width="95%">
</p>

---

## Self-Hosted Verifiable Governance Kernel (`governance_kernel.infal`)

`infal-harness` intentionally separates **Host Plumbing (Python stdlib + SQLite WAL)** from **Security-Critical Governance Verdicts (written in Infal itself)**:
- [infal_harness/policies/governance_kernel.infal](infal_harness/policies/governance_kernel.infal) (`PROVED` + `6/6` specs + `192` property test cases + Ed25519 + 943-LOC MIT TCB `12/12`) decides:
  1. **Separation of Powers** (`裁决宪法升级权责分离`): Execution AI can NEVER self-approve constitution upgrades;
  2. **Task ≠ Skill Distillation** (`裁决技能蒸馏入库`): `ephemeral_once` tasks and runtime-failing skills can NEVER persist into the Vault;
  3. **Atomic Skill Consolidation** (`裁决技能合并生命周期`): Only verified `12/12` TCB merges inherit reuse counts & archive old fragments;
  4. **Bounded Closed-Loop Retry** (`裁决闭环重试预算`): Hard `<= 3` retry cap (even if caller passes `999`) + immediate `ABORT_ESTOP_ACTIVE` abort on hardware E-stop.
- **Fail-Closed Self-Tamper Protection & Hash-Chained Audit Log (`H13`, `H15`)**: Before every verdict, `GovernanceKernelBridge` checks SHA-256 + Ed25519 + 943-LOC TCB on `governance_kernel.infal` and `.ibc.json` (any tampering raises `PermissionError("GOVERNANCE_KERNEL_TAMPERED")`). Every issued verdict is appended to a SHA-256 hash-chained SQLite `governance_audit_log` verifiable offline via `verify_audit_chain()`.

---

## Test Suite (`H01–H17`)

```bash
python tests/test_infal_harness.py
```

| Test | What It Proves |
|---|---|
| `H01` | Real 4-stage Infal gate + Ed25519 + 943-LOC MIT TCB (`12/12`) + high-frequency Fast-Path hit |
| `H02` | Fail-Closed disk tampering detection (`VAULT_TAMPER_DETECTED`, refuses execution) |
| `H03` | 4-tier bounded SQLite memory persistence across restart (`working_turns` capped, `500` cold episodes isolated, Tier 0 live world state never polluted) |
| `H04` | `1,003`-skill scale benchmark: sub-30ms cold Top-6 recall, O(1) prompt cap, cold-skill GC, duplicate cluster detection |
| `H05` | Constitution Governor Separation of Powers (`SEPARATION_OF_POWERS_BLOCKED`), human sign-off Ed25519 upgrade, and Vault invalidation cascade |
| `H06` | Optional semantic vector + BM25 Hybrid RRF zero-lexical-overlap synonym recall |
| `H07` | Fail-Closed atomic skill consolidation (rollback on broken merge; inherit reuse counts & archive duplicates on verified merge) |
| `H08` | Anti-hardcoding static auditor (`audit_no_hardcoded_literals`) rejecting hardcoded vars/moves/arrays while allowing `测试` / `性质` specs |
| `H09` | `PlanComposer` (`COMPOSE`) multi-step execution with **per-step dynamic re-sensing** (adapts when state changes *between* Step 1 and Step 2) and `0` Vault bloat |
| `H10` | `SkillDistiller` scope enforcement (`ephemeral_once` auto-cleaned after verified run; runtime-crashing skills rolled back automatically) |
| `H11` | `ExecutionGuardPipeline` pre-interlock zero-execution hard block + closed-loop post-verifier auto-retry recovery & persistent fault rejection |
| `H12` | Self-hosted `governance_kernel.infal` (`PROVED` + Ed25519 + `12/12` TCB) enforcing hard `<= 3` retry cap even when caller passes `999`, plus `0`-retry E-stop abort |
| `H13` | Red-team disk tamper attack on `governance_kernel.infal` itself → SHA-256 + Ed25519/TCB Fail-Closed `GOVERNANCE_KERNEL_TAMPERED` blocking all governance approvals |
| `H14` | **8-thread concurrency stress** across `MemoryStore`, `SkillVaultManager.retrieve_top_k`, and `GovernanceKernelBridge` (`0` SQLite lock conflicts, bounded memory, intact audit chain) |
| `H15` | **Persistent SHA-256 hash-chained `governance_audit_log`** verified across restart + immediate SQLite row forgery detection (`ENTRY_HASH_TAMPERED`) |
| `H16` | **Cached inverted-index BM25+CJK speedup**: `1,001`-skill warm Top-6 recall in **`1.26 ms`** + automatic invalidation on new skill mutation |
| `H17` | **General-purpose non-robotics anti-hardcoding preset** (`GENERAL_AGENT_ANTI_HARDCODING_PRESET`) catching hardcoded business IDs while allowing parameterized skills & specs |

---

## Honest Scope & Boundaries (What `infal-harness` Is NOT)

- **`infal-harness` is a System 2 deterministic orchestration, memory, skill-lifecycle, and safety governance layer.**
- **It does NOT replace `50–500 Hz` continuous visuomotor or force-control policies (PID / MPC / VLA / RL)** required for deformable objects (folding cloth, tying cables) or liquid stabilization. For dexterous/deformable tasks, the intended architecture is hybrid: wrap trained VLA/RL policies as bounded low-level atomic skills orchestrated and safety-enveloped by `infal-harness` + Infal's 943-LOC TCB.
- **Physical hardware status**: Robotics validation to date has been performed on the protocol-accurate `RoArm-M2-S` HTTP simulator; physical metal-arm & RGB-D camera validation is the next hardware milestone.

## Roadmap

- [ ] Publish `infal-harness` to PyPI (`pip install infal-harness`)
- [ ] Local lightweight Fast-Path intent router (zero-cloud-latency reuse for frequent atomic skills)
- [ ] Symbolic `COMPOSE` object-ID live re-sensing adapter for physical `RoArm-M2-S` + camera pipeline
- [ ] Optional ROS 2 action-server & VLA bounded-skill wrapper example

## License

MIT — see [LICENSE](LICENSE).
