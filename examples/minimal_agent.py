#!/usr/bin/env python3
"""
Minimal General-Purpose Agent Showcase for `infal-harness` (Zero Third-Party Dependencies).

Demonstrates all 6 pillars end-to-end with the real `infal` CLI (no robotics hardware needed):
  1. 4-Tier Bounded SQLite Memory (`MemoryStore`) & O(1) planner context assembly
  2. Gate 1 Anti-Hardcoding Static Audit (`audit_no_hardcoded_literals`)
  3. Task != Skill Distillation (`SkillDistiller`: `atomic_reusable` vs `ephemeral_once`)
  4. Multi-Step Atomic Composition (`PlanComposer`) with mid-plan live state re-sensing
  5. Pluggable Closed-Loop Guards (`ExecutionGuardPipeline`: pre-interlock + auto-retry)
  6. Constitution Separation of Powers (`ConstitutionGovernor`)
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from infal_harness import (  # noqa: E402
    ExecutionGuardPipeline,
    InfalHarness,
    InterlockResult,
    PlanStep,
    PostVerifyResult,
    RuntimeSignal,
    SkillScope,
    audit_no_hardcoded_literals,
)

CONSTITUTION_SRC = """套件：通用账务与任务安全宪法
底线：禁止整数溢出
底线：最大步数 200000

导出 校验额度上限

定义方法 校验额度上限，纯函数，关键规则，接收（金额 为 整数），返回 字典<文本, 任意>
  如果 金额 低于 0 或 金额 超过 100000 则
    返回 {"safe": 假, "reason": "LIMIT_EXCEEDED"}
  返回 {"safe": 真, "reason": "OK"}

测试 校验额度边界
  设 正常 为 校验额度上限(500)
  设 超限 为 校验额度上限(200000)
  断言 正常["safe"] 等于 真 且 超限["safe"] 等于 假，说明 "合法放行、超限拦截"
"""

PURE_ATOMIC_SKILL = """程序：通用差额调拨计算技能
底线：禁止整数溢出
底线：最大步数 200000

定义方法 计算调拨差额，纯函数，接收（当前值 为 整数，目标值 为 整数），返回 整数
  返回 目标值 减去 当前值

测试 校验差额计算
  断言 计算调拨差额(120, 300) 等于 180，说明 "纯参数化计算正确"

设 参数们 为 proc.args()
如果 长度(参数们) 至少 2 则
  设 a 为 转整数(净化(参数们[0]))
  设 b 为 转整数(净化(参数们[1]))
  打印 转JSON({"ok": 真, "delta": 计算调拨差额(a, b)})
否则
  打印 转JSON({"ok": 真, "dryRun": 真})
"""


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="infal_harness_minimal_"))
    try:
        const_file = tmp_dir / "constitution.infal"
        const_file.write_text(CONSTITUTION_SRC, encoding="utf-8")

        with InfalHarness(tmp_dir / "workspace", const_file, max_working_turns=6) as h:
            assert h.kernel.available(), "Set INFAL_BIN=/path/to/infal or add `infal` to PATH"
            print(f"[1] Infal kernel ready: {h.kernel.infal_bin}")

            # 1. Anti-Hardcoding Gate rejects hardcoded entity ID literals in reusable skills
            bad_skill = (
                '程序：硬编码反例\n定义方法 执行，接收（值 为 整数），返回 整数\n'
                '  设 实体ID 为 "ENT-998877"\n  返回 值\n设 p 为 proc.args()\n'
            )
            audit_errs = audit_no_hardcoded_literals(bad_skill)
            assert audit_errs, "Expected anti-hardcoding rejection"
            print(f"[2] Anti-hardcoding gate caught hardcoded literal: {audit_errs[0][:72]}...")

            # 2. SkillDistiller: persist pure `atomic_reusable`, auto-clean `ephemeral_once`
            dist_ok = h.distiller.verify_and_distill(
                skill_id="skill_rebalance_delta",
                title="通用差额计算与调拨",
                description="按动态传入当前值与目标值计算安全调拨差额",
                source_code=PURE_ATOMIC_SKILL,
                scope=SkillScope.ATOMIC_REUSABLE,
                tags=["调拨", "差额", "库存"],
                execute_now=False,
            )
            assert dist_ok["ok"] and dist_ok["persisted"] is True and dist_ok["tcb_invariants"] == 12

            eph_ok = h.distiller.verify_and_distill(
                skill_id="skill_oneoff_audit",
                title="一次性核对计算",
                description="执行完自动清理不入永久库",
                source_code=PURE_ATOMIC_SKILL,
                scope=SkillScope.EPHEMERAL_ONCE,
                args=["50", "125"],
                execute_now=True,
            )
            assert eph_ok["ok"] and eph_ok["persisted"] is False and '"delta":75' in eph_ok["execution"]["stdout"]
            assert h.vault.stats()["total"] == 1
            print(f"[3] SkillDistiller: 1 atomic persisted (TCB 12/12), 1 ephemeral verified & auto-cleaned (Vault={h.vault.stats()['total']})")

            # 3. O(1) Bounded Memory & Top-K Recall
            h.memory.set_world_state({"warehouses": {"east": 120, "west": 80}})
            h.memory.set_fact("user_preferences", "rebalance_policy", "Prefer minimal delta adjustments")
            ctx = h.build_planner_context("帮我调拨东区库存差额", top_k_skills=4)
            print(f"[4] O(1) Planner Context: {ctx['telemetry']['context_chars']} chars, Top-K={ctx['telemetry']['recalled_skills']} ({ctx['telemetry']['retrieval_ms']}ms)")

            # 4. PlanComposer (COMPOSE) with dynamic mid-plan live state re-sensing
            live_stock = {"east": 120, "west": 80}

            def resolve_step(step: PlanStep, world: dict):
                return [str(world[step.symbol_refs["node"]]), str(step.symbol_refs["target"])]

            def run_step(step: PlanStep, idx: int, total: int):
                r = h.vault.verify_and_execute_skill(step.skill_id, args=step.args)
                if idx == 1:
                    # External event changes west stock from 80 -> 95 between Step 1 and Step 2!
                    live_stock["west"] = 95
                return {"ok": r["ok"], "skill_id": step.skill_id, "reused_from_vault": True, "stdout": r["stdout"]}

            comp = h.composer.execute_plan(
                goal_utterance="先补东区到 200，再补西区到 150",
                steps=[
                    PlanStep(skill_id="skill_rebalance_delta", utterance="补东区", symbol_refs={"node": "east", "target": 200}),
                    PlanStep(skill_id="skill_rebalance_delta", utterance="补西区", symbol_refs={"node": "west", "target": 150}),
                ],
                world_state_provider=lambda: dict(live_stock),
                arg_resolver=resolve_step,
                step_executor=run_step,
            )
            assert comp["ok"] and comp["steps"][1]["args"] == ["95", "150"] and '"delta":55' in comp["steps"][1]["raw"]["stdout"]
            assert h.vault.stats()["total"] == 1
            print(f"[5] PlanComposer (COMPOSE): 2 steps done, Step 2 re-sensed west=95->delta=55, Vault still={h.vault.stats()['total']}")

            # 5. ExecutionGuardPipeline: Pre-interlock block + closed-loop transient auto-retry (governed by `.infal` kernel!)
            pipe = ExecutionGuardPipeline(max_retries=1, governance=h.governance)
            flaky = {"fail_once": True, "synced": False}
            pipe.add_pre_interlock(
                "limit_check",
                lambda c: InterlockResult(ok=False, blocked=True, code="LIMIT_BLOCKED", message="超额拦截")
                if c.get("amount", 0) > 100000 else InterlockResult(ok=True),
            )
            pipe.add_post_verifier(
                "sync_check",
                lambda c, pre, post: PostVerifyResult(ok=True) if flaky["synced"]
                else PostVerifyResult(ok=False, should_retry=True, code="SYNC_LAG", message="下游未落库"),
            )

            def flaky_runner(_c):
                if flaky["fail_once"]:
                    flaky["fail_once"] = False
                    flaky["synced"] = False
                else:
                    flaky["synced"] = True
                return {"ok": True}

            sig_fn = lambda: RuntimeSignal(halted=False, epoch=1)
            blk = pipe.execute_guarded({"amount": 999999}, flaky_runner, signal_provider=sig_fn)
            rec = pipe.execute_guarded({"amount": 500}, flaky_runner, signal_provider=sig_fn)
            assert (not blk["ok"]) and blk["blocked"] and rec["ok"] and rec["retries"] == 1
            print(f"[6] ExecutionGuardPipeline: unsafe blocked (code={blk['error_code']}); transient lag auto-recovered (retries={rec['retries']})")

            # 6. Separation of Powers: Execution AI cannot self-approve constitution upgrades
            prop = h.constitution.draft_proposal(
                l1_rule={"id": "forbid_negative_transfer", "title": "禁止负数调拨", "behavior": "拒绝负数金额"},
                l2_infal_method=(
                    '定义方法 校验非负，纯函数，接收（值 为 整数），返回 布尔\n'
                    '  返回 值 至少 0'
                ),
                l2_infal_test='测试 非负校验\n  断言 校验非负(10) 等于 真 且 校验非负(-1) 等于 假，说明 "非负断言"',
            )
            assert prop.verification["ok"]
            denied = False
            try:
                h.constitution.approve_upgrade(prop.proposal_id, human_confirmed=False)
            except PermissionError:
                denied = True
            assert denied
            gk_stats = h.governance.stats()
            print(f"[7] ConstitutionGovernor + Self-Hosted .infal Governance Kernel: Separation of Powers enforced (TCB {gk_stats['tcb_invariants']}/12, verdicts={gk_stats['verdicts_issued']})")
            print("\n=== minimal_agent.py: ALL 7 CHECKS PASSED ===")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
