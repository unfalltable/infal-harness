# infal-harness

**Zero-dependency upper-layer cognitive, memory, skill distillation, multi-step atomic composition, closed-loop guard, and constitutional governance SDK** built on top of the [Infal](https://github.com/unfalltable/infal-public) verifiable programming language and its 943-LOC MIT TCB runtime kernel.

> **中文简介**：`infal-harness` 是构建在 Infal 可验证语言内核之上的**零第三方依赖上层 Agent / 机器人治理底座**（纯 Python 3 标准库 + SQLite WAL），解决机器人和长期运行智能体在数月持续运行中的四大核心工程难题：
> 1. **长期记忆不膨胀**：四层有界 SQLite 记忆（实时感知 Truth / 滑动工作窗口 / Upsert 语义事实 / 冷归档日志），Prompt 严格保持 `O(1)`。
> 2. **任务 ≠ 技能（技能蒸馏 + 反硬编码 + 原子组合）**：复合多步任务由 `PlanComposer`（`COMPOSE`）拆解为原子步骤并支持步间动态重感知；仅通用、纯参数化的原子能力通过 `SkillDistiller` 沉淀入库，一次性任务经 4 道 Infal 安全门禁执行后自动清理；`audit_no_hardcoded_literals` 在静态审计期硬拦截硬编码目标坐标/实体常量。
> 3. **闭环安全联锁框架**：`ExecutionGuardPipeline` 提供可插拔执行前联锁（`pre_interlocks`）与执行后闭环自检/自动重试（`post_verifiers` + `before_retry`），拒绝开环假成功。
> 4. **L1 / L2 / L3 宪法治理与权责分离**：`ConstitutionGovernor` 在代码层面强制禁止执行大脑自改宪法（必须 `human_confirmed=True` 人类签字 + 真实 `infal check/test` + Ed25519 + 943 行 MIT TCB 验签），升级后自动级联标废不合规旧技能。

---

## Architecture / 三层架构分离

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Domain Adapter (e.g., RoArm-M2-S Robotics, ERP Agent, Factory PLC)      │
│  • Domain constitution (.infal) + physical/business interlock rules      │
├──────────────────────────────────────────────────────────────────────────┤
│ infal-harness (This Repository — Pure Python 3 Stdlib + SQLite WAL)      │
│  • MemoryStore            : 4-tier bounded O(1) memory                   │
│  • SkillVaultManager      : BM25+CJK / Vector RRF Top-K recall, GC,      │
│                             atomic consolidation, Fail-Closed tamper check │
│  • SkillDistiller         : atomic_reusable vs ephemeral_once +          │
│                             audit_no_hardcoded_literals static gate      │
│  • PlanComposer           : COMPOSE multi-step atomic orchestrator w/    │
│                             per-step live world-state arg resolution     │
│  • ExecutionGuardPipeline : pre_interlocks -> run -> post_verifiers     │
│  • ConstitutionGovernor   : L1/L2/L3 Separation of Powers + invalidation │
├──────────────────────────────────────────────────────────────────────────┤
│ Infal Kernel (`infal` CLI / FastVM / 943-LOC MIT TCB)                    │
│  • Static type/effect/taint proofs, contract checks, capability budgets, │
│    failsafe E-stop blocks, Ed25519 signing, 12-invariant TCB audit       │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

```bash
pip install -e .
```

Ensure the `infal` CLI binary is in `PATH` or set `INFAL_BIN=/path/to/infal`.

```python
from infal_harness import (
    InfalHarness,
    PlanStep,
    SkillScope,
    InterlockResult,
    PostVerifyResult,
    audit_no_hardcoded_literals,
)

with InfalHarness(workspace_dir="./runtime", constitution_file="./constitution.infal") as h:
    # 1. Distill a pure parameterized atomic skill (rejects hardcoded literals via Gate 1!)
    res = h.distiller.verify_and_distill(
        skill_id="skill_pick_and_place",
        title="通用安全抓取搬运",
        description="抓取任意 (物X,物Y,物Z) 并安全放置至 (放X,放Y,放Z)",
        source_code=infal_source,
        scope=SkillScope.ATOMIC_REUSABLE,
        static_auditor=lambda src: audit_no_hardcoded_literals(src),
        execute_now=False,
    )

    # 2. Build an O(1) bounded LLM planner context (Top-K skills even at 1,000+ skills)
    pkg = h.build_planner_context("把桌上的水瓶放回原位", top_k_skills=6)

    # 3. Compose a multi-step task WITHOUT bloating the Vault with composite skills
    plan_res = h.composer.execute_plan(
        goal_utterance="先移水瓶到左侧安全区，再把方块叠到杯子上",
        steps=[
            PlanStep(skill_id="skill_pick_and_place", symbol_refs={"pick": "bottle", "dst": "left"}),
            PlanStep(skill_id="skill_pick_and_place", symbol_refs={"pick": "cube", "dst": "on_cup"}),
        ],
        world_state_provider=get_live_sensor_snapshot,
        arg_resolver=resolve_live_coords_from_symbols,
        step_executor=execute_one_atomic_step,
    )
```

---

## Running Verification Tests (`H01–H11`)

```bash
python tests/test_infal_harness.py
```

Verified coverage:
- **`H01`**: Real 4-stage Infal gate + Ed25519 + 943-LOC MIT TCB (12/12 invariants) + Fast-Path hit
- **`H02`**: Fail-Closed disk tamper detection (`VAULT_TAMPER_DETECTED`)
- **`H03`**: 4-tier bounded SQLite memory persistence across restart + Tier 0 live world-state isolation
- **`H04`**: 1,000+ skill scale benchmark — sub-50ms Top-K recall, O(1) prompt cap (`<= 6,000` chars), GC archival, duplicate cluster detection
- **`H05`**: Constitution Governor Separation of Powers (`SEPARATION_OF_POWERS_BLOCKED`), human sign-off Ed25519 upgrade, and Vault invalidation cascade
- **`H06`**: Optional semantic vector + BM25 Hybrid RRF zero-lexical-overlap synonym recall
- **`H07`**: Fail-closed atomic skill consolidation (rollback on broken merge; inherit reuse counts & archive duplicates on verified merge)
- **`H08`**: Anti-hardcoding static auditor (`audit_no_hardcoded_literals`) — blocks hardcoded coords/vars/arrays in executable code while permitting `测试` / `性质` specs
- **`H09`**: `PlanComposer` (`COMPOSE`) multi-step execution with **per-step dynamic re-sensing** (adapts cleanly when objects move *between* Step 1 and Step 2), fail-fast, and **0 composite skill Vault bloat**
- **`H10`**: `SkillDistiller` scope enforcement (`ephemeral_once` executes safely through all 4 Infal gates then auto-cleans without polluting Vault; runtime-crashing skills rolled back automatically)
- **`H11`**: `ExecutionGuardPipeline` pluggable pre-interlock hard blocking + closed-loop post-verifier auto-retry recovery & persistent fault rejection

---

## Honest Scope & Boundaries

- `infal-harness` is a **deterministic System 2 orchestration, memory, skill-lifecycle, and governance layer**. It does **not** replace low-level continuous visuomotor/force-control loops (`50–500 Hz` PID/MPC/VLA/RL policies for deformable cloth or liquid stabilization).
- Domain-specific physical safety checks (e.g., 3D kinematics, red-zone geometry, torque E-stop protocols) belong in the domain's `.infal` constitution and adapter interlocks plugged into `ExecutionGuardPipeline`, keeping both the Infal language kernel and `infal-harness` domain-agnostic.

## License

MIT — see [LICENSE](LICENSE).
