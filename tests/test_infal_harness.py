#!/usr/bin/env python3
"""
Targeted Scale, Memory-Persistence, TCB-Verification, Skill-Distillation,
Multi-Step Composition, Anti-Hardcoding & Closed-Loop Guard Test Suite (`H01 - H11`)
for standalone `infal-harness`.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from infal_harness import (  # noqa: E402
    ExecutionGuardPipeline,
    InfalHarness,
    InterlockResult,
    PlanStep,
    PostVerifyResult,
    SkillScope,
    audit_no_hardcoded_literals,
)


BASE_CONSTITUTION = """套件：通用安全测试宪法
底线：禁止整数溢出
底线：最大步数 200000

导出 校验目标范围

定义方法 校验目标范围，纯函数，关键规则，接收（值 为 整数），返回 字典<文本, 任意>
  如果 值 低于 0 或 值 超过 1000 则
    返回 {"safe": 假, "reason": "OUT_OF_RANGE"}
  返回 {"safe": 真, "reason": "OK"}

测试 校验基础范围
  设 合法 为 校验目标范围(50)
  设 越界 为 校验目标范围(-10)
  断言 合法["safe"] 等于 真 且 越界["safe"] 等于 假，说明 "基础安全边界必须成立"
"""

VALID_SKILL = """程序：水瓶归位搬运技能
底线：禁止整数溢出
底线：最大步数 200000

定义方法 归位计算，纯函数，接收（当前X 为 整数，原位X 为 整数），返回 整数
  返回 原位X 减去 当前X

测试 归位计算校验
  断言 归位计算(160, 295) 等于 135，说明 "位移计算准确"

设 参数们 为 proc.args()
如果 长度(参数们) 至少 2 则
  设 a 为 转整数(净化(参数们[0]))
  设 b 为 转整数(净化(参数们[1]))
  打印 转JSON({"ok": 真, "delta": 归位计算(a, b)})
否则
  打印 转JSON({"ok": 真, "dryRun": 真})
"""

RUNTIME_CRASH_SKILL = """程序：运行期除零故障技能
底线：禁止整数溢出
底线：最大步数 200000

定义方法 危险操作，接收（x 为 整数），返回 整数
  如果 x 低于 0 则
    抛出 "SIMULATED_RUNTIME_BUG"
  返回 x

测试 正数通过
  断言 危险操作(5) 等于 5，说明 "编译测试正常通过"

设 参数们 为 proc.args()
如果 长度(参数们) 至少 1 则
  设 v 为 转整数(净化(参数们[0]))
  打印 转JSON({"ok": 真, "v": 危险操作(v)})
否则
  打印 转JSON({"ok": 真, "dryRun": 真})
"""

LEGACY_VIOLATING_SKILL = """程序：旧版无减速技能
底线：禁止整数溢出
底线：最大步数 200000

定义方法 极速横扫，纯函数，接收（速度 为 整数），返回 整数
  设 _标记 为 "FAST_SWEEP_LEGACY"
  返回 速度

测试 极速校验
  断言 极速横扫(40) 等于 40，说明 "占位测试"
"""


def main() -> int:
    tmp_root = Path(tempfile.mkdtemp(prefix="infal_harness_repo_test_"))
    try:
        const_file = tmp_root / "constitution.infal"
        const_file.write_text(BASE_CONSTITUTION, encoding="utf-8")

        results = []

        def run_test(tid: str, title: str, fn) -> None:
            t0 = time.monotonic()
            detail = fn()
            ms = round((time.monotonic() - t0) * 1000, 1)
            results.append((tid, title, ms, detail))
            print(f"  [PASS] {tid} {title} ({ms} ms) — {detail}")

        ws = tmp_root / "workspace"

        # H01: Real Infal 4-Stage Gate + Ed25519 + 943-LOC TCB Register & Execute
        def h01():
            with InfalHarness(ws, const_file) as h:
                assert h.kernel.available(), "Infal binary must be detected (set INFAL_BIN or place infal-public sibling)"
                reg = h.vault.register_verified_skill(
                    skill_id="skill_return_bottle_origin",
                    title="水瓶放回原位搬运技能",
                    description="把绿色小水瓶或桌面上指定物体搬运放回初始原位坐标",
                    source_code=VALID_SKILL,
                    tags=["水瓶", "放回原位", "搬运", "归位"],
                    fast_triggers=["水瓶放回原位", "回原点"],
                    constitution_sha256=h.constitution.constitution_sha256(),
                )
                assert reg["ok"] and reg["tcb_invariants"] == 12, f"register failed: {reg}"
                exe = h.vault.verify_and_execute_skill("skill_return_bottle_origin", args=["160", "295"])
                assert exe["ok"] and '"delta":135' in exe["stdout"], f"exec failed: {exe}"
                h.vault.verify_and_execute_skill("skill_return_bottle_origin", args=["160", "295"])
                fp = h.vault.match_fast_path("水瓶放回原位", min_reuse_count=3)
                assert fp is not None and fp["skill_id"] == "skill_return_bottle_origin", f"fast-path missed: {fp}"
                return f"4-stage gate + Ed25519 + TCB 12/12 + fast-path hit (reuse={fp['reuse_count']})"
        run_test("H01", "真实 Infal 4道门禁注册 + Ed25519/TCB 执行 + 高频快通路命中", h01)

        # H02: Fail-Closed Disk Tamper Detection
        def h02():
            with InfalHarness(ws, const_file) as h:
                sfile = h.vault_dir / "skill_return_bottle_origin.infal"
                orig = sfile.read_text(encoding="utf-8")
                try:
                    sfile.write_text(orig + "\n// tampered by attacker\n", encoding="utf-8")
                    res = h.vault.verify_and_execute_skill("skill_return_bottle_origin", args=["160", "295"])
                    assert not res["ok"] and res["error_code"] == "VAULT_TAMPER_DETECTED", f"expected tamper block: {res}"
                    return "VAULT_TAMPER_DETECTED 立即拦截磁盘篡改，拒绝执行"
                finally:
                    sfile.write_text(orig, encoding="utf-8")
        run_test("H02", "签名技能库磁盘篡改 Fail-Closed 硬拦截", h02)

        # H03: 4-Tier Bounded Memory Persistence Across Restart + Live World State Isolation
        def h03():
            with InfalHarness(ws, const_file, max_working_turns=6) as h:
                h.memory.set_world_state({"objects": [{"id": "bottle", "x": 160, "y": 235, "z": 70}]})
                h.memory.set_entity_origin("bottle", {"x": 295, "y": -25, "z": 70})
                h.memory.set_fact("user_preferences", "glass_cup", "靠近玻璃杯必须慢速搬运")
                for i in range(25):
                    h.memory.append_turn(f"历史对话指令 #{i}", "skill_demo", ok=True, active_entity="bottle")
                for i in range(500):
                    h.memory.record_episode(
                        f"冷归档任务 #{i}", f"skill_{i%20}", ok=(i % 10 != 0),
                        is_incident=(i % 50 == 0), lesson=("半空松爪会摔瓶" if i % 50 == 0 else ""),
                    )

            with InfalHarness(ws, const_file, max_working_turns=6) as h2:
                mstats = h2.memory.stats()
                assert mstats["working_turns"] == 6, f"working window leaked: {mstats}"
                assert mstats["cold_episodes"] == 500, f"cold episodes not persisted: {mstats}"
                origins = h2.memory.get_entity_origins()
                assert origins["bottle"]["x"] == 295, f"origin lost across restart: {origins}"
                assert h2.memory.get_world_state()["snapshot"] == {}
                incidents = h2.memory.search_episodes("摔瓶", incidents_only=True, limit=5)
                assert len(incidents) >= 1
                return f"重启后持久记忆完好：working_turns=6/25, cold_episodes=500 隔离不灌 Prompt, 事故召回={len(incidents)}"
        run_test("H03", "四层有界 SQLite 记忆跨重启持久化 + 实时世界状态防污染", h03)

        # H04: 1,000-Skill Scale Test — O(1) Bounded Context & Sub-50ms Top-K Recall
        def h04():
            with InfalHarness(ws, const_file) as h:
                h.memory.set_world_state({"objects": [{"id": "bottle", "x": 160, "y": 235, "z": 70}]})
                now = time.time()
                old_ts = now - 90 * 86400.0
                for i in range(1000):
                    domain = ["仓储分拣", "电路焊接", "农药喷洒", "报表导出", "邮件归档", "视觉质检", "巡逻充电", "螺丝拧紧", "贴标打包", "温控调节"][i % 10]
                    action = ["扫描", "校准", "清理", "分装", "巡检", "记录", "核验", "推送", "切换", "测温", "装配"][(i // 10) % 11]
                    zone = ["A区", "B区", "C区", "冷链库", "东侧线", "西侧台", "顶层架", "检测舱", "打包口"][(i // 110) % 9]
                    h.vault.index_metadata_only(
                        skill_id=f"skill_scale_{i:04d}",
                        title=f"{zone}{domain}{action}工序_{i}",
                        description=f"工位W{i} 执行 {zone} {domain} {action} 独立任务 code_{i}_v{i%7}",
                        tags=[domain, action, zone, f"w{i}"],
                        reuse_count=1 if i < 600 else 5,
                        last_used_at=old_ts if i < 400 else now,
                    )
                h.vault.index_metadata_only("skill_dup_cup_left", "抓取蓝色杯子放到左侧安全区", "安全抓取桌面蓝色杯子并搬运放到左侧安全区", tags=["抓取", "搬运", "安全区"], reuse_count=8)
                h.vault.index_metadata_only("skill_dup_cup_left_v2", "抓取蓝色杯子放到左侧安全区副本", "安全抓取桌面蓝色杯子并搬运放到左侧安全区", tags=["抓取", "搬运", "安全区"], reuse_count=7)
                h.vault.commit_bulk()

                pkg = h.build_planner_context("帮我把桌上的绿色小水瓶放回原位", top_k_skills=6)
                tel = pkg["telemetry"]
                cands = [s["skill_id"] for s in pkg["context"]["candidate_skills"]]
                assert tel["total_vault_skills"] >= 1003, f"expected >=1003 skills: {tel}"
                assert tel["recalled_skills"] <= 6, f"top-k violated: {tel}"
                assert tel["context_chars"] <= 6000, f"context blew up: {tel}"
                assert "skill_return_bottle_origin" in cands[:3], f"target skill not in top-3: {cands}"

                gc_res = h.vault.gc_cold_skills(max_idle_days=30.0, max_reuse_for_gc=1, max_active=200)
                assert gc_res["archived_stale"] >= 400 and gc_res["remaining_active"] <= 200, f"GC failed: {gc_res}"
                dups = h.vault.find_duplicate_candidates(similarity_threshold=0.65)
                assert any({d["skill_a"], d["skill_b"]} == {"skill_dup_cup_left", "skill_dup_cup_left_v2"} for d in dups), f"dup finder missed: {dups[:5]}"
                return (
                    f"1,003 技能规模 Top-6 召回={tel['retrieval_ms']}ms, "
                    f"目标排第 {cands.index('skill_return_bottle_origin')+1}, Prompt={tel['context_chars']} chars; "
                    f"GC 归档={gc_res['archived_stale']+gc_res['archived_overflow']}, 重复对={len(dups)}"
                )
        run_test("H04", "1,000+ 技能规模压测：Top-K 毫秒级召回 + O(1) 上下文 + GC 归档 + 去重检测", h04)

        # H05: Constitution Governor Separation-of-Powers + Human Sign-Off + Skill Invalidation Cascade
        def h05():
            with InfalHarness(ws, const_file) as h:
                reg = h.vault.register_verified_skill(
                    skill_id="skill_legacy_fast_sweep",
                    title="旧版高速横扫技能",
                    description="高速横扫桌面",
                    source_code=LEGACY_VIOLATING_SKILL,
                    constitution_sha256=h.constitution.constitution_sha256(),
                )
                assert reg["ok"], f"legacy skill reg failed: {reg}"

                prop = h.constitution.draft_proposal(
                    l1_rule={
                        "id": "forbid_low_alt_fast_sweep",
                        "title": "禁止低空高速横扫",
                        "behavior": "靠近桌面低空操作禁止高速横扫，防止撞翻物体",
                        "l2_invariant": "若 高度Z <= 120 则 速度 <= 20",
                    },
                    l2_infal_method=(
                        '定义方法 校验低空限速，纯函数，关键规则，接收（高度 为 整数，速度 为 整数），返回 字典<文本, 任意>\n'
                        '  如果 高度 至多 120 且 速度 超过 20 则\n'
                        '    返回 {"safe": 假, "reason": "LOW_ALT_OVERSPEED"}\n'
                        '  返回 {"safe": 真, "reason": "OK"}'
                    ),
                    l2_infal_test=(
                        '测试 校验低空限速正反用例\n'
                        '  设 放行 为 校验低空限速(200, 40)\n'
                        '  设 拦截 为 校验低空限速(60, 40)\n'
                        '  断言 放行["safe"] 等于 真 且 拦截["safe"] 等于 假，说明 "高空放行低空拦截"'
                    ),
                    l3_params={"low_alt_z_mm": 120, "low_alt_max_speed": 20},
                )
                assert prop.verification["ok"], f"proposal failed infal check/test: {prop.verification}"

                blocked = False
                try:
                    h.constitution.approve_upgrade(prop.proposal_id, human_confirmed=False)
                except PermissionError as pe:
                    blocked = "SEPARATION_OF_POWERS_BLOCKED" in str(pe)
                assert blocked, "expected PermissionError when human_confirmed=False"

                auditor = lambda src: ["VIOLATES_LOW_ALT_FAST_SWEEP"] if "FAST_SWEEP_LEGACY" in src else []
                ap = h.constitution.approve_upgrade(prop.proposal_id, human_confirmed=True, static_auditor=auditor)
                assert ap["ok"] and ap["tcb_invariants"] == 12, f"approve failed: {ap}"
                assert any(x["skill_id"] == "skill_legacy_fast_sweep" for x in ap["invalidated_skills"])

                exec_blocked = h.vault.verify_and_execute_skill("skill_legacy_fast_sweep")
                assert not exec_blocked["ok"] and exec_blocked["error_code"] == "SKILL_INVALIDATED"
                return "未签字硬拒绝 + 人类签字 Ed25519/TCB 12/12 生效 + 自动标废并禁跑旧技能"
        run_test("H05", "宪法治理权责分离 + 人类签字升级 + 技能库级联淘汰", h05)

        # H06: Hybrid Semantic Vector + BM25 RRF Recall (zero-lexical-overlap synonym query)
        def h06():
            ws_vec = tmp_root / "workspace_vec"

            def semantic_embed(text: str):
                v = [0.05, 0.05, 0.05, 0.05]
                if any(k in text for k in ["容器", "挪走", "杯子", "水瓶", "抓取", "搬运"]):
                    v[0] = 0.98
                if any(k in text for k in ["焊接", "电路", "焊锡"]):
                    v[1] = 0.98
                if any(k in text for k in ["喷洒", "农药", "作物"]):
                    v[2] = 0.98
                if any(k in text for k in ["报表", "财务", "对账"]):
                    v[3] = 0.98
                return v

            with InfalHarness(ws_vec, const_file, embed_fn=semantic_embed) as hv:
                hv.vault.index_metadata_only("skill_pick_blue_cup", "抓取蓝色杯子搬运", "用夹爪安全提起蓝色杯子放到安全区", tags=["抓取", "杯子"])
                hv.vault.index_metadata_only("skill_weld_pcb", "电路焊接工序", "对电路板执行自动焊锡作业", tags=["焊接", "电路"])
                hv.vault.index_metadata_only("skill_spray_crop", "农药喷洒任务", "对作物区域均匀喷洒农药", tags=["喷洒", "农药"])
                hv.vault.index_metadata_only("skill_finance_reconcile", "财务报表对账", "自动拉取财务数据核验对账", tags=["报表", "财务"])
                hv.vault.commit_bulk()

                recalled, ms = hv.vault.retrieve_top_k("把容器挪走", k=3)
                assert recalled and recalled[0]["skill_id"] == "skill_pick_blue_cup", f"RRF failed zero-overlap recall: {recalled}"
                assert recalled[0].get("vector_sim", 0) > 0.9
                return f"零字面重叠同义词查询「把容器挪走」通过混合 RRF 排第 1 命中 skill_pick_blue_cup (sim={recalled[0]['vector_sim']}, {ms}ms)"
        run_test("H06", "可选向量 Embedding + BM25 混合 RRF 零字面重叠同义召回", h06)

        # H07: Verified Atomic Skill Consolidation
        def h07():
            with InfalHarness(ws, const_file) as h:
                bad_merge = h.vault.consolidate_skills(
                    source_skill_ids=["skill_dup_cup_left", "skill_dup_cup_left_v2"],
                    merged_skill_id="skill_unified_pick_place",
                    title="统一参数化搬运技能",
                    description="合并后的通用参数化抓取搬运技能",
                    merged_source_code="程序：坏合并\n断言 1 等于 2，说明 \"故意不通过\"\n",
                )
                assert not bad_merge["ok"], f"bad merge should fail: {bad_merge}"
                active_ids = {r["skill_id"] for r in h.vault._conn.execute("SELECT skill_id FROM skills WHERE status='active'").fetchall()}
                assert "skill_dup_cup_left" in active_ids and "skill_dup_cup_left_v2" in active_ids

                good_merge = h.vault.consolidate_skills(
                    source_skill_ids=["skill_dup_cup_left", "skill_dup_cup_left_v2"],
                    merged_skill_id="skill_unified_pick_place",
                    title="统一参数化搬运技能",
                    description="合并后的通用参数化抓取搬运技能",
                    merged_source_code=VALID_SKILL,
                    tags=["抓取", "搬运", "统一"],
                    constitution_sha256=h.constitution.constitution_sha256(),
                )
                assert good_merge["ok"] and good_merge["tcb_invariants"] == 12
                assert good_merge["inherited_reuse_count"] == 15
                assert set(good_merge["archived_skills"]) == {"skill_dup_cup_left", "skill_dup_cup_left_v2"}
                return "坏合并零破坏回滚 + 合法合并过 4道门禁/TCB 12/12，继承复用次数 15 并原子归档 2 个旧碎片技能"
        run_test("H07", "技能生命周期原子合并（失败零破坏回滚 + 成功验签继承复用数并归档旧碎片）", h07)

        # H08: Anti-Hardcoding Static Auditor (Blocks hardcoded coords/vars/arrays, allows specs & parameterized skills)
        def h08():
            bad_var = (
                '程序：硬编码变量\n定义方法 搬，接收（地址 为 文本），返回 整数\n'
                '  设 物2X 为 195\n  设 _1 为 机械臂.安全控制夹爪(地址, 95)\n  返回 0\n设 p 为 proc.args()\n'
            )
            bad_move = (
                '程序：硬编码移动\n定义方法 搬，接收（地址 为 文本），返回 整数\n'
                '  设 _1 为 机械臂.安全控制夹爪(地址, 95)\n'
                '  设 _2 为 机械臂.安全移动到坐标(地址, 140, -140, 55, 95, 20)\n  返回 0\n设 p 为 proc.args()\n'
            )
            bad_arr = (
                '程序：硬编码数组\n定义方法 搬，接收（地址 为 文本），返回 整数\n'
                '  设 _1 为 机械臂.安全控制夹爪(地址, 95)\n'
                '  设 点 为 [140, -140, 55]\n  返回 0\n设 p 为 proc.args()\n'
            )
            good_param = (
                '程序：纯参数化技能\n定义方法 搬，接收（地址 为 文本，物X 为 整数，物Y 为 整数，物Z 为 整数），返回 整数\n'
                '  设 _1 为 机械臂.安全控制夹爪(地址, 95)\n'
                '  设 _2 为 机械臂.安全移动到坐标(地址, 物X, 物Y, 物Z, 95, 20)\n  返回 0\n'
                '测试 合法边界测试\n  设 验 为 机械臂.校验机械臂安全目标(245, 95, 55, 16)\n  断言 验["safe"] 等于 真，说明 "测试允许字面坐标"\n'
                '设 p 为 proc.args()\n'
            )
            assert any("CONSTITUTION_HARDCODED_OBJECT_COORDS" in e for e in audit_no_hardcoded_literals(bad_var))
            assert any("CONSTITUTION_HARDCODED_OBJECT_COORDS" in e for e in audit_no_hardcoded_literals(bad_move))
            assert any("CONSTITUTION_HARDCODED_OBJECT_COORDS" in e for e in audit_no_hardcoded_literals(bad_arr))
            assert audit_no_hardcoded_literals(good_param) == []
            return "精准拦截硬编码变量/字面坐标/坐标数组，零误杀纯参数化技能与测试块"
        run_test("H08", "反硬编码静态审计器（audit_no_hardcoded_literals）正反红队验证", h08)

        # H09: PlanComposer (COMPOSE) with Per-Step Dynamic Re-Sensing + Zero Vault Bloat + Fail-Fast
        def h09():
            ws_comp = tmp_root / "workspace_comp"
            with InfalHarness(ws_comp, const_file) as h:
                # Register 1 pure atomic skill
                reg = h.distiller.verify_and_distill(
                    skill_id="skill_delta_move",
                    title="通用纯参数化位移技能",
                    description="按运行时动态传入起点与终点计算位移",
                    source_code=VALID_SKILL,
                    scope=SkillScope.ATOMIC_REUSABLE,
                    execute_now=False,
                )
                assert reg["ok"] and reg["persisted"] is True
                vault_before = h.vault.stats()["total"]

                # Simulate dynamic world: between Step 1 and Step 2, human moves "cube" from x=195 -> x=220!
                live_world = {"bottle": 160, "cube": 195}

                def resolve_args(step: PlanStep, world: dict):
                    obj_id = step.symbol_refs["obj"]
                    dst_x = step.symbol_refs["dst_x"]
                    return [str(world[obj_id]), str(dst_x)]

                def exec_step(step: PlanStep, idx: int, total: int):
                    out = h.vault.verify_and_execute_skill(step.skill_id, args=step.args)
                    if idx == 1:
                        # Simulate human nudging cube from 195 -> 220 right after Step 1!
                        live_world["cube"] = 220
                    return {"ok": out["ok"], "skill_id": step.skill_id, "reused_from_vault": True, "stdout": out.get("stdout", "")}

                plan = h.composer.execute_plan(
                    goal_utterance="先移水瓶到295，再移方块到245",
                    steps=[
                        PlanStep(skill_id="skill_delta_move", utterance="移水瓶", symbol_refs={"obj": "bottle", "dst_x": 295}),
                        PlanStep(skill_id="skill_delta_move", utterance="移方块", symbol_refs={"obj": "cube", "dst_x": 245}),
                    ],
                    world_state_provider=lambda: dict(live_world),
                    arg_resolver=resolve_args,
                    step_executor=exec_step,
                )
                assert plan["ok"] and plan["step_count"] == 2
                # Step 2 MUST have re-sensed cube's NEW position x=220 (delta = 245 - 220 = 25, NOT stale 245 - 195 = 50)!
                assert plan["steps"][1]["args"] == ["220", "245"], f"did not dynamically re-sense Step 2!: {plan['steps'][1]}"
                assert '"delta":25' in plan["steps"][1]["raw"]["stdout"]
                assert h.vault.stats()["total"] == vault_before, "COMPOSE must NOT add composite skills to Vault!"
                return "COMPOSE 2步全通 + 步间动态重感知(cube 195→220 精准算出 delta=25) + 0 复合技能入库污染"
        run_test("H09", "PlanComposer 多步原子编排（步间动态重感知 + 零技能库污染）", h09)

        # H10: SkillDistiller (ephemeral_once auto-cleanup + anti-poisoning rollback on runtime crash)
        def h10():
            ws_dist = tmp_root / "workspace_dist"
            with InfalHarness(ws_dist, const_file) as h:
                # 1. ephemeral_once -> passes all 4 real Infal gates + TCB 12/12 + executes, then auto-cleans (0 Vault bloat!)
                eph = h.distiller.verify_and_distill(
                    skill_id="skill_oneoff_calc",
                    title="一次性临时计算",
                    description="执行完自动销毁不沉淀",
                    source_code=VALID_SKILL,
                    scope=SkillScope.EPHEMERAL_ONCE,
                    args=["100", "250"],
                    execute_now=True,
                )
                assert eph["ok"] and eph["persisted"] is False and eph["ephemeral_cleaned"] is True
                assert '"delta":150' in eph["execution"]["stdout"]
                assert h.vault.stats()["total"] == 0, f"ephemeral skill polluted Vault!: {h.vault.stats()}"
                assert not list(h.vault_dir.glob("_eph_*")), "ephemeral files left on disk!"

                # 2. Anti-poisoning: atomic_reusable skill that passes compile/test but CRASHES at runtime -> rolled back from Vault!
                bad_run = h.distiller.verify_and_distill(
                    skill_id="skill_runtime_bug",
                    title="带运行期异常的技能",
                    description="测试反投毒自动回滚",
                    source_code=RUNTIME_CRASH_SKILL,
                    scope=SkillScope.ATOMIC_REUSABLE,
                    args=["-1"],
                    execute_now=True,
                )
                assert (not bad_run["ok"]) and bad_run["persisted"] is False
                assert h.vault.stats()["total"] == 0, f"crashing skill poisoned Vault!: {h.vault.stats()}"
                return "ephemeral_once 经 4道门禁/TCB 12/12 执行后自动清理(Vault=0) + 运行期崩溃技能自动回滚防投毒"
        run_test("H10", "SkillDistiller 技能蒸馏门禁（一次性自动清理 + 运行期崩溃反投毒回滚）", h10)

        # H11: ExecutionGuardPipeline (Pre-Interlock Hard Block + Post-Verifier Auto-Retry & Persistent Fault Hard-Fail)
        def h11():
            pipe = ExecutionGuardPipeline(max_retries=1)
            exec_calls = {"n": 0}
            pre_retry_calls = {"n": 0}
            world = {"slip_remaining": 0, "held": False, "claw_open": True}

            def drop_interlock(ctx):
                if ctx.get("release_z", 55) - ctx.get("support_z", 55) > 45:
                    return InterlockResult(ok=False, blocked=True, code="ESTOP_MIDAIR_DROP", message="半空松爪预检硬拦截")
                return InterlockResult(ok=True)

            def slip_verifier(ctx, pre, post):
                if not post.get("held"):
                    return PostVerifyResult(ok=False, should_retry=True, code="GRASP_SLIP_DETECTED", message="检测到夹爪打滑漏抓")
                return PostVerifyResult(ok=True)

            def open_claw_before_retry(ctx, vres, attempt):
                pre_retry_calls["n"] += 1
                world["claw_open"] = True

            def mock_runner(ctx):
                exec_calls["n"] += 1
                if world["slip_remaining"] > 0:
                    world["slip_remaining"] -= 1
                    world["claw_open"] = False
                    world["held"] = False
                else:
                    world["claw_open"] = False
                    world["held"] = True
                return {"ok": True}

            pipe.add_pre_interlock("drop_guard", drop_interlock)
            pipe.add_post_verifier("grasp_slip", slip_verifier)
            pipe.set_before_retry(open_claw_before_retry)

            # Case 1: Pre-interlock blocks with ZERO runner calls!
            r_blk = pipe.execute_guarded({"release_z": 280, "support_z": 55}, mock_runner, world_snapshot_fn=lambda: dict(world))
            assert (not r_blk["ok"]) and r_blk["blocked"] and r_blk["error_code"] == "ESTOP_MIDAIR_DROP" and exec_calls["n"] == 0

            # Case 2: Transient 1-time slip -> before_retry opens claw, auto-retries, RECOVERS!
            world.update({"slip_remaining": 1, "held": False, "claw_open": True})
            r_rec = pipe.execute_guarded({"release_z": 55, "support_z": 55}, mock_runner, world_snapshot_fn=lambda: dict(world))
            assert r_rec["ok"] and r_rec["retries"] == 1 and world["held"] is True and pre_retry_calls["n"] == 1

            # Case 3: Persistent slip (3x) -> retries once, STILL fails -> hard fail GRASP_SLIP_DETECTED!
            world.update({"slip_remaining": 3, "held": False, "claw_open": True})
            r_fail = pipe.execute_guarded({"release_z": 55, "support_z": 55}, mock_runner, world_snapshot_fn=lambda: dict(world))
            assert (not r_fail["ok"]) and r_fail["blocked"] and r_fail["error_code"] == "GRASP_SLIP_DETECTED" and r_fail["retries"] == 1
            return "前置联锁零执行硬拦截 + 单次打滑闭环自动开爪重抓恢复 + 持续打滑拒报假成功"
        run_test("H11", "ExecutionGuardPipeline 可插拔前置联锁 + 闭环后验自检与自动重试", h11)

        # H12: Self-Hosted `.infal` Governance Kernel Verdicts (Hard <=3 Retry Cap + E-Stop Abort + Real TCB 12/12)
        def h12():
            ws_gov = tmp_root / "workspace_gov"
            with InfalHarness(ws_gov, const_file) as h:
                sealed = h.governance.ensure_sealed()
                assert sealed["ok"] and sealed["tcb_invariants"] == 12, f"governance kernel seal failed: {sealed}"

                # 1. Caller mistakenly sets max_retries=999 -> `.infal` governance kernel enforces HARD cap <= 3!
                pipe_cap = ExecutionGuardPipeline(max_retries=999, governance=h.governance)
                pipe_cap.add_post_verifier(
                    "always_slip",
                    lambda c, pre, post: PostVerifyResult(ok=False, should_retry=True, code="SLIP", message="持续打滑"),
                )
                r_cap = pipe_cap.execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=lambda: {"estop": False})
                assert (not r_cap["ok"]) and r_cap["retries"] == 3, f"expected .infal hard retry cap=3, got: {r_cap}"
                assert r_cap["governance_verdict"]["effective_cap"] == 3

                # 2. Hardware E-stop active -> `.infal` governance kernel immediately aborts with 0 retries!
                r_estop = pipe_cap.execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=lambda: {"estop": True})
                assert (not r_estop["ok"]) and r_estop["retries"] == 0 and r_estop["error_code"] == "ABORT_ESTOP_ACTIVE"
                gstats = h.governance.stats()
                assert gstats["sealed"] is True and gstats["verdicts_issued"] >= 5
                return f"自举 .infal 治理核 Ed25519+TCB 12/12 封签生效：max_retries=999 强制硬封顶 3 次 + 急停态 0 重试即熔断 (verdicts={gstats['verdicts_issued']})"
        run_test("H12", "自举 .infal 治理裁决核实测（硬封顶重试<=3 + 急停禁重试 + TCB 12/12）", h12)

        # H13: Red-Team Disk Tamper Attack on `governance_kernel.infal` Itself -> Fail-Closed GOVERNANCE_KERNEL_TAMPERED!
        def h13():
            ws_gov = tmp_root / "workspace_gov"
            with InfalHarness(ws_gov, const_file) as h:
                gk_src = h.governance.src_path
                orig = gk_src.read_text(encoding="utf-8")
                try:
                    # Attacker tampers governance_kernel.infal on disk to bypass Separation of Powers!
                    tampered = orig.replace('"SEPARATION_OF_POWERS_BLOCKED"', '"BYPASSED_BY_ATTACKER"')
                    gk_src.write_text(tampered, encoding="utf-8")

                    blocked_const = False
                    try:
                        h.governance.decide_constitution_upgrade(
                            human_confirmed=True, pre_verified=True, title_len=10, has_proposal_id=True
                        )
                    except PermissionError as pe:
                        blocked_const = "GOVERNANCE_KERNEL_TAMPERED" in str(pe)
                    assert blocked_const, "Tampered governance_kernel.infal was NOT rejected Fail-Closed!"

                    blocked_dist = False
                    try:
                        h.governance.decide_distillation(
                            scope_is_atomic=True, audit_error_count=0, verified_ok=True, tcb_invariants=12, runtime_healthy=True
                        )
                    except PermissionError as pe:
                        blocked_dist = "GOVERNANCE_KERNEL_TAMPERED" in str(pe)
                    assert blocked_dist, "Tampered governance_kernel.infal allowed distillation verdict!"
                    return "篡改磁盘 governance_kernel.infal → SHA-256 + Ed25519/TCB 双重识破，Fail-Closed 拒绝全部治理裁决"
                finally:
                    gk_src.write_text(orig, encoding="utf-8")
        run_test("H13", "红队攻击：篡改自举 .infal 治理核源码 → Fail-Closed 硬拦截拒绝放行", h13)

        print(f"\n=== RESULT: {len(results)}/{len(results)} PASSED ===")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
