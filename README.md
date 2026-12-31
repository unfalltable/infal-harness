# infal-harness

[![CI](https://github.com/unfalltable/infal-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/unfalltable/infal-harness/actions/workflows/ci.yml)
[![Language: 100% Pure Infal](https://img.shields.io/badge/language-100%25%20Pure%20Infal%20CNL-blue.svg)](src/mod.infal)
[![Runtime: Zero Python / Zero Node](https://img.shields.io/badge/runtime-Zero%20Python%20%7C%20Zero%20Node.js-brightgreen.svg)](src/server.infal)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**100% Pure-Infal verifiable runtime, structured decision gate, strict `RuntimeSignal` guard, bounded 4-tier SQLite memory, signed skill vault, multi-step atomic plan composer, and self-hosted SHA-256 hash-chained governance kernel (`v0.3.0`)** for [Infal](https://github.com/unfalltable/infal) agents and robots.

> **中文定位**：`v0.3.0` 起彻底移除全部 Python / Node.js 胶水代码，**100% 采用全句式受控自然语言（`.infal`）编写**，直接编译为可验证字节码并由零依赖单文件纯 Rust `infal` / `infal serve` 原生执行。严格保持**零业务硬编码、契约优先、违约零动作拒收（Fail-Closed）**——详见 [CONTRACT.md](CONTRACT.md)。

---

## Pure-Infal Architecture / 纯 Infal 三层职责分离

```mermaid
flowchart TB
    subgraph App["Upper-Layer Application / Domain Adapter (e.g. Robot Brain / ERP / Workflow)"]
        A1["Domain .infal Constitution (e.g. 3D Safety Fence, Ledger Rules)"]
        A2["Intent Disambiguation / Hardware Telemetry Normalization -> RuntimeSignal"]
    end

    subgraph Harness["infal-harness v0.3.0 (100% Pure .infal — Zero Python, Zero Node.js)"]
        DG["src/decision_gate.infal — Structured Decision Contract & Anti-Fallback Gate"]
        SG["src/signal_guard.infal — Strict RuntimeSignal, Multiset & Cross-Epoch Continuity"]
        CM["src/composer.infal — Atomic Multi-Step Plan Precheck & Final Pre-Exec Cancel Gate"]
        GV["src/governance.infal — Separation-of-Powers Kernel + SQLite SHA-256 Hash-Chained Audit"]
        MS["src/memory_store.infal — 4-Tier Bounded O(1) SQLite WAL Memory (Hot/Cold Isolated)"]
        SV["src/skill_vault.infal — Domain-Neutral Anti-Hardcoding Auditor + Signed Skill Recall"]
        SRV["src/server.infal — Native `infal serve` Tokio + SQLite WAL Microservice"]
    end

    subgraph Kernel["Infal Verifiable Kernel (Pure Rust Single Binary)"]
        K1["infal check — Static Types, Algebraic Effects, Taint Non-Interference, Symbolic Safety"]
        K2["infal test — Declarative Unit & Property Verification"]
        K3["infal sign / verify — Ed25519 + 943-LOC MIT TCB (12/12 Invariants)"]
        K4["infal serve — Native Multi-Worker Tokio HTTP + SQLite WAL"]
    end

    App --> Harness
    Harness --> Kernel
```

---

## Module Map / 模块清单（0 行 Python）

| File | Responsibility | Key Exports |
|---|---|---|
| [`src/decision_gate.infal`](src/decision_gate.infal) | Structured planner decision gate (Fail-Closed on missing `decision`, `implicit_fallback`, missing/invalid entity whitelist, self-target conflict, outer+inner `COMPOSE` validation) | `校验结构化决策`, `校验实体白名单` |
| [`src/signal_guard.infal`](src/signal_guard.infal) | Strict `RuntimeSignal` validator + multiset diff + Phase-0 transient & cross-epoch continuity gate | `校验运行信号`, `裁决执行前信号门禁`, `裁决执行后信号门禁` |
| [`src/composer.infal`](src/composer.infal) | Atomic multi-step plan pre-validation + final pre-execution cancel/generation/signal gate | `预审多步原子计划`, `核验步前执行门禁` |
| [`src/governance.infal`](src/governance.infal) | Separation-of-powers adjudication (constitution upgrade, skill distillation, retry ceiling ≤ 3, autonomous promotion) + SHA-256 hash-chained SQLite audit | `裁决宪法升级权责分离`, `裁决闭环重试预算`, `追加治理审计`, `查询治理审计摘要`, `校验治理审计链` |
| [`src/memory_store.infal`](src/memory_store.infal) | 4-tier bounded SQLite WAL memory (Tier-0 live state, Tier-1 sliding window turns, Tier-2 semantic facts, Tier-3 isolated cold episodes) | `更新实时世界状态`, `记录工作轮次`, `保存语义事实`, `记录冷情景日志`, `构建有界上下文` |
| [`src/skill_vault.infal`](src/skill_vault.infal) | Domain-neutral anti-hardcoding static auditor + pluggable custom regexes + SHA-256 tamper verification + CJK bigram Top-K recall + constitution cascade invalidation | `审计技能反硬编码`, `注册签名技能`, `校验技能防篡改`, `召回最相关技能`, `标废全部旧技能` |
| [`src/mod.infal`](src/mod.infal) | Unified module re-export barrel for `.infal` imports (`引入 ".../src/mod.infal" 作为 底座`) | All core harness functions |
| [`src/server.infal`](src/server.infal) | Native `infal serve` microservice exposing 14 HTTP JSON endpoints (with strict `只读` GET endpoints and boundary `净化(...)` sanitization) | `validate_decision`, `check_pre_signal`, `check_post_signal`, `precheck_plan`, `step_gate`, `decide_retry`, `decide_upgrade`, `audit_summary`, `verify_audit_chain`, `record_turn`, `bounded_context`, `audit_skill`, `register_skill`, `recall_skills` |

---

## Quick Start / 快速开始（仅需单文件 `infal`）

Download the official `infal` binary (`v0.60.1+`) from [Infal Releases](https://github.com/unfalltable/infal/releases) — **no Python, no Node.js, no Rust toolchain required**.

### 1. Static Check + Unit & Property Tests (13/13 specs, incl. 2×64 property cases)

```bash
infal check src/server.infal --no-ai
infal test tests/test_harness.infal --no-ai
```

### 2. Run the Zero-Python Minimal Agent & Multi-Domain Reference Adapters

See **[docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md)** for the full external developer onboarding guide (14 HTTP JSON endpoints, `curl` examples, `RuntimeSignal` / `DecisionGate` compliance checklists, and error-code lookup table).

```bash
infal run examples/minimal_agent.infal --no-ai
infal run examples/adapters/finance_approval_adapter.infal --no-ai
infal run examples/adapters/device_control_adapter.infal --no-ai
infal run examples/adapters/ops_workflow_adapter.infal --no-ai
```

| Reference Adapter *(outside `src/`, domain examples only)* | Domain | Highlights |
|---|---|---|
| [`examples/adapters/finance_approval_adapter.infal`](examples/adapters/finance_approval_adapter.infal) | Finance / Transfer Approval | Ledger risk `RuntimeSignal` normalization, amount constitution, beneficiary whitelist, `SELF_ACCOUNT_TRANSFER` guard, SHA-256 audit chain |
| [`examples/adapters/device_control_adapter.infal`](examples/adapters/device_control_adapter.infal) | Robotics / PLC Device Control | Fail-closed telemetry normalization, atomic 3-step `COMPOSE` precheck, mid-plan `核验步前执行门禁` preemption & cross-epoch post-check |
| [`examples/adapters/ops_workflow_adapter.infal`](examples/adapters/ops_workflow_adapter.infal) | Cloud Ops Automation | Pluggable domain anti-hardcoding regexes (forbidding hardcoded prod IPs/DB hosts), SHA-256 tamper check, cascade invalidation, 4-tier cold-episode isolation |

### 3. Ed25519 Sign & 12/12 MIT TCB Audit

```bash
infal keygen --out dev
infal sign src/server.infal --key dev.key --out server.ibc.json --no-ai
infal verify server.ibc.json --tcb-audit
```

### 4. Start the Native Pure-Rust / Pure-Infal Microservice

```bash
infal serve src/server.infal --port 4350 --workers 2
```

All 14 endpoints are immediately available at `http://127.0.0.1:4350/api/<endpoint>` with persistent SQLite WAL storage and `/_infal/health` health inspection.

### 5. Import Directly from Any `.infal` Application

```infal
引入 "../infal-harness/src/mod.infal" 作为 底座

设 判 为 底座.校验结构化决策({"decision": "REUSE", "requires_target": 真, "target_id": "node_west"}, ["node_east", "node_west"])
```

---

## Scope & Objective Limitations / 客观边界说明

- **Pure Infal & Domain-Neutral**: `infal-harness` contains **0 Python/JS files** and **0 domain-specific business/robotics rules**. Domain constitutions (e.g., robot 3D fences, finance ledgers) and hardware drivers belong in upper-layer applications (such as [Infal Demo 13](https://github.com/unfalltable/infal/tree/main/examples/13-voice-ai-robot-brain)).
- **Local Lexical + CJK Bigram Recall**: Built-in skill recall uses deterministic lexical & CJK character-bigram scoring inside pure Infal without external vector databases; teams requiring neural dense-embedding retrieval can run an external embedding step upstream before calling `register_skill` / `recall_skills`.
- **Single-Host SQLite WAL**: Built-in persistence uses local SQLite WAL (`std.db`); multi-node distributed consensus or external PostgreSQL/Redis clustering is left to the deployment layer.
