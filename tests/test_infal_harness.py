#!/usr/bin/env python3
"""
Targeted Scale, Memory-Persistence, TCB-Verification, Skill-Distillation,
Multi-Step Composition, Anti-Hardcoding & Closed-Loop Guard Test Suite (`H01 - H11`)
for standalone `infal-harness`.
"""

from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from infal_harness import (  # noqa: E402
    DecisionGate,
    ExecutionGuardPipeline,
    GENERAL_AGENT_ANTI_HARDCODING_PRESET,
    InfalHarness,
    IntentAction,
    InterlockResult,
    PlanStep,
    PostVerifyResult,
    RuntimeSignal,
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

        # H08: Anti-Hardcoding Static Auditor (Pluggable custom domain preset + spec-block exemption)
        def h08():
            custom_preset = {
                "trigger_regex": r"\.执行受控移动\s*\(",
                "require_proc_args": True,
                "error_prefix": "CUSTOM_HARDCODED_TARGET",
                "call_literal_regexes": [
                    (
                        r"\.执行受控移动\s*\(\s*[^,]+,\s*(-?\d+)\s*,\s*(-?\d+)\s*,",
                        "禁止在受控移动调用中硬编码目标数值 ({0}, {1})",
                    ),
                ],
                "var_literal_regexes": [
                    (
                        r"(?m)^\s*(?:设|可变)\s+(\S*(?:目标|点)\d*[XxYyZz])(?:\([^)]+\))?\s+为\s+(-?\d+)\s*$",
                        "禁止硬编码目标坐标常量 `{0} = {1}`",
                    ),
                ],
                "forbid_numeric_literal_lists": True,
            }
            bad_var = (
                '程序：硬编码变量\n定义方法 动作，接收（地址 为 文本），返回 整数\n'
                '  设 目标2X 为 195\n  设 _1 为 执行器.执行受控移动(地址, 目标2X, 0, 0)\n  返回 0\n设 p 为 proc.args()\n'
            )
            bad_call = (
                '程序：硬编码调用\n定义方法 动作，接收（地址 为 文本），返回 整数\n'
                '  设 _1 为 执行器.执行受控移动(地址, 140, -140, 55)\n  返回 0\n设 p 为 proc.args()\n'
            )
            bad_arr = (
                '程序：硬编码数组\n定义方法 动作，接收（地址 为 文本），返回 整数\n'
                '  设 _1 为 执行器.执行受控移动(地址, 0, 0, 0)\n'
                '  设 点 为 [140, -140, 55]\n  返回 0\n设 p 为 proc.args()\n'
            )
            good_param = (
                '程序：纯参数化技能\n定义方法 动作，接收（地址 为 文本，目标X 为 整数，目标Y 为 整数，目标Z 为 整数），返回 整数\n'
                '  设 _1 为 执行器.执行受控移动(地址, 目标X, 目标Y, 目标Z)\n  返回 0\n'
                '测试 合法边界测试\n  设 验 为 执行器.校验范围(245, 95, 55)\n  断言 验["safe"] 等于 真，说明 "测试允许字面量"\n'
                '设 p 为 proc.args()\n'
            )
            assert any("CUSTOM_HARDCODED_TARGET" in e for e in audit_no_hardcoded_literals(bad_var, preset=custom_preset))
            assert any("CUSTOM_HARDCODED_TARGET" in e for e in audit_no_hardcoded_literals(bad_call, preset=custom_preset))
            assert any("CUSTOM_HARDCODED_TARGET" in e for e in audit_no_hardcoded_literals(bad_arr, preset=custom_preset))
            assert audit_no_hardcoded_literals(good_param, preset=custom_preset) == []
            return "可插拔自定义领域预设精准拦截硬编码变量/字面调用/数值数组，零误杀纯参数化技能与测试块"
        run_test("H08", "反硬编码静态审计器（可插拔预设）正反红队验证", h08)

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
                if not world["held"]:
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
            sig_ok = lambda: RuntimeSignal(halted=False, epoch=1)

            # Case 1: Pre-interlock blocks with ZERO runner calls!
            r_blk = pipe.execute_guarded({"release_z": 280, "support_z": 55}, mock_runner, signal_provider=sig_ok)
            assert (not r_blk["ok"]) and r_blk["blocked"] and r_blk["error_code"] == "ESTOP_MIDAIR_DROP" and exec_calls["n"] == 0

            # Case 2: Transient 1-time slip -> before_retry opens claw, auto-retries, RECOVERS!
            world.update({"slip_remaining": 1, "held": False, "claw_open": True})
            r_rec = pipe.execute_guarded({"release_z": 55, "support_z": 55}, mock_runner, signal_provider=sig_ok)
            assert r_rec["ok"] and r_rec["retries"] == 1 and world["held"] is True and pre_retry_calls["n"] == 1

            # Case 3: Persistent slip (3x) -> retries once, STILL fails -> hard fail GRASP_SLIP_DETECTED!
            world.update({"slip_remaining": 3, "held": False, "claw_open": True})
            r_fail = pipe.execute_guarded({"release_z": 55, "support_z": 55}, mock_runner, signal_provider=sig_ok)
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
                r_cap = pipe_cap.execute_guarded({}, lambda _c: {"ok": True}, signal_provider=lambda: RuntimeSignal(halted=False, epoch=1))
                assert (not r_cap["ok"]) and r_cap["retries"] == 3, f"expected .infal hard retry cap=3, got: {r_cap}"
                assert r_cap["governance_verdict"]["effective_cap"] == 3

                # 2. Hardware E-stop active -> `.infal` governance kernel immediately aborts with 0 retries!
                r_estop = pipe_cap.execute_guarded({}, lambda _c: {"ok": True}, signal_provider=lambda: RuntimeSignal(halted=True, epoch=1))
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

        # H14: Multi-Threaded Concurrency Stress Test (Memory + Top-K Recall + Governance Verdicts)
        def h14():
            ws_conc = tmp_root / "workspace_conc"
            with InfalHarness(ws_conc, const_file, max_working_turns=8) as h:
                h.governance.ensure_sealed()
                for i in range(120):
                    h.vault.index_metadata_only(
                        skill_id=f"skill_c_{i:03d}",
                        title=f"并发测试技能_{i}",
                        description=f"验证多线程并发召回与记忆写入任务_{i}",
                        tags=["并发", "测试", f"g{i % 6}"],
                    )
                h.vault.commit_bulk()

                errors = []

                def worker_mem(tid: int) -> None:
                    try:
                        for j in range(25):
                            h.memory.set_world_state({"worker": tid, "step": j})
                            h.memory.append_turn(f"线程{tid}指令{j}", f"skill_c_{j%10:03d}", ok=True)
                            h.memory.set_fact("user_preferences", f"pref_{tid}_{j%5}", {"v": j})
                            h.memory.record_episode(f"事件{tid}_{j}", "skill_c_000", ok=True)
                    except Exception as exc:
                        errors.append(f"mem-{tid}: {exc!r}")

                def worker_recall(tid: int) -> None:
                    try:
                        for j in range(30):
                            cands, _ = h.vault.retrieve_top_k(f"并发测试技能_{j}", k=5)
                            assert len(cands) >= 1
                    except Exception as exc:
                        errors.append(f"recall-{tid}: {exc!r}")

                def worker_gov(tid: int) -> None:
                    try:
                        for j in range(4):
                            v = h.governance.decide_retry(retries_done=j, declared_max_retries=3, recoverable=True, estop_active=False)
                            assert "retry" in v and "audit_hash" in v
                    except Exception as exc:
                        errors.append(f"gov-{tid}: {exc!r}")

                threads = [
                    threading.Thread(target=worker_mem, args=(0,)),
                    threading.Thread(target=worker_mem, args=(1,)),
                    threading.Thread(target=worker_mem, args=(2,)),
                    threading.Thread(target=worker_recall, args=(0,)),
                    threading.Thread(target=worker_recall, args=(1,)),
                    threading.Thread(target=worker_recall, args=(2,)),
                    threading.Thread(target=worker_gov, args=(0,)),
                    threading.Thread(target=worker_gov, args=(1,)),
                ]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=30.0)
                    assert not th.is_alive(), "concurrency worker thread deadlocked!"
                assert not errors, f"Concurrency errors occurred: {errors}"
                mstats = h.memory.stats()
                chain = h.governance.verify_audit_chain()
                assert mstats["working_turns"] == 8 and mstats["cold_episodes"] == 75
                assert chain["ok"] is True and chain["total"] == 8
                return f"8 线程高并发压测 0 锁冲突：episodes=75, working_turns=8(有界), 治理审计链 8/8 完好"
        run_test("H14", "8 线程高并发压测（SQLite RLock 记忆 + 召回 + 治理核零冲突）", h14)

        # H15: Persistent Hash-Chained Governance Audit Log + Tamper Detection Across Restart
        def h15():
            ws_gov = tmp_root / "workspace_gov"
            with InfalHarness(ws_gov, const_file) as h:
                chain_ok = h.governance.verify_audit_chain()
                assert chain_ok["ok"] is True and chain_ok["total"] >= 5, f"expected valid persisted audit chain: {chain_ok}"
                logs = h.governance.get_audit_log(limit=10)
                assert len(logs) >= 5 and all(len(x["entry_hash"]) == 64 for x in logs)
                target_seq = logs[-1]["seq"]

                # Attacker directly mutates SQLite audit row to falsify a past governance verdict!
                conn = sqlite3.connect(str(h.db_path))
                try:
                    conn.execute(
                        "UPDATE governance_audit_log SET verdict_json = '{\"allow\":true,\"forged\":true}' WHERE seq = ?",
                        (target_seq,),
                    )
                    conn.commit()
                finally:
                    conn.close()

                chain_bad = h.governance.verify_audit_chain()
                assert chain_bad["ok"] is False and chain_bad["broken_seq"] == target_seq, f"tamper NOT detected: {chain_bad}"
                assert chain_bad["reason"] == "ENTRY_HASH_TAMPERED"
                return f"跨重启哈希链审计校验通过 ({chain_ok['total']} 条)；直接篡改 SQLite 第 #{target_seq} 条记录立刻检出 ENTRY_HASH_TAMPERED"
        run_test("H15", "治理核哈希链持久化审计日志 + SQLite 篡改检测", h15)

        # H16: Cached Inverted-Index BM25 Speedup at 1,000+ Skills + Automatic Mutation Invalidation
        def h16():
            ws_fast = tmp_root / "workspace_fast_idx"
            with InfalHarness(ws_fast, const_file) as h:
                for i in range(1000):
                    domain = ["仓储分拣", "电路焊接", "农药喷洒", "报表导出", "邮件归档", "视觉质检", "巡逻充电", "螺丝拧紧", "贴标打包", "温控调节"][i % 10]
                    h.vault.index_metadata_only(
                        skill_id=f"skill_idx_{i:04d}",
                        title=f"工位{i}_{domain}技能",
                        description=f"通用参数化 {domain} 操作工序 #{i}",
                        tags=[domain, f"s{i}"],
                    )
                h.vault.commit_bulk()

                # Cold build once, then measure 10 warm inverted-index recalls
                _, cold_ms = h.vault.retrieve_top_k("视觉质检工位", k=6)
                warm_times = []
                for _ in range(10):
                    cands, w_ms = h.vault.retrieve_top_k("视觉质检工位", k=6)
                    assert len(cands) == 6
                    warm_times.append(w_ms)
                avg_warm = round(sum(warm_times) / len(warm_times), 2)
                assert avg_warm < 10.0, f"Warm inverted-index recall too slow: {avg_warm}ms (cold={cold_ms}ms)"

                # Mutate vault with a brand-new unique skill -> cache MUST auto-invalidate immediately!
                h.vault.index_metadata_only(
                    skill_id="skill_quantum_telemetry_unique",
                    title="量子低温恒温器校准协议",
                    description="专用于实验室稀释制冷机低温传感器校准",
                    tags=["量子", "恒温器", "稀释制冷机"],
                )
                h.vault.commit_bulk()
                cands_new, new_ms = h.vault.retrieve_top_k("稀释制冷机低温校准", k=3)
                assert cands_new and cands_new[0]["skill_id"] == "skill_quantum_telemetry_unique", f"stale cache missed new skill: {cands_new}"
                return f"1,001 技能倒排索引热召回均值={avg_warm}ms (冷建={cold_ms}ms)；新技能写入即刻自动失效缓存并排第 1"
        run_test("H16", "1,000+ 技能倒排缓存索引极速召回 (<10ms) + 写入自动失效", h16)

        # H17: Default Domain-Agnostic Anti-Hardcoding Preset Verification
        def h17():
            bad_generic_skill = """程序：硬编码实体编号技能
底线：禁止整数溢出
定义方法 执行操作，纯函数，接收（值 为 整数），返回 整数
  设 实体ID 为 "ENT-998877"
  返回 值
设 参数们 为 proc.args()
"""
            good_generic_skill = """程序：通用参数化操作技能
底线：禁止整数溢出
定义方法 执行操作，纯函数，接收（实体ID 为 文本，值 为 整数），返回 整数
  可变 备注(文本) 为 ""
  返回 值
测试 校验单测字面量放行
  设 实体ID 为 "ENT-TEST-01"
  断言 执行操作(实体ID, 100) 等于 100，说明 "单测块字面量应放行"
设 参数们 为 proc.args()
"""
            # Default preset (preset=None) MUST now use GENERAL_AGENT_ANTI_HARDCODING_PRESET!
            e_bad = audit_no_hardcoded_literals(bad_generic_skill)
            e_good = audit_no_hardcoded_literals(good_generic_skill, preset=GENERAL_AGENT_ANTI_HARDCODING_PRESET)
            assert any("CONSTITUTION_HARDCODED_LITERAL" in e for e in e_bad), f"default general preset missed hardcoded entity_id: {e_bad}"
            assert len(e_good) == 0, f"general preset false positive on clean skill: {e_good}"
            return "默认领域无关预设精准拦截硬编码 `实体ID=\"ENT-998877\"`，放行纯参数化与单测字面量"
        run_test("H17", "默认领域无关反硬编码审计预设校验（实体 ID 防写死）", h17)

        # H18: Strict RuntimeSignal Guard (Pre-Halt, Mid-Run Halt, New Incident Token, Epoch Reset, Custom Code)
        def h18():
            called = {"n": 0}
            def runner(_ctx):
                called["n"] += 1
                return {"ok": True}

            # Part A: Pre-execution halted signal blocks with 0 runner calls
            pipe = ExecutionGuardPipeline(max_retries=1)
            r_pre = pipe.execute_guarded({}, runner, signal_provider=lambda: RuntimeSignal(halted=True, epoch=1))
            assert r_pre["ok"] is False and r_pre["error_code"] == "ABORT_ESTOP_ACTIVE" and "ESTOP_LATCHED" in r_pre["error"] and called["n"] == 0, f"pre halt leaked: {r_pre}"

            # Part B: New incident token during run blocks with CRITICAL_INCIDENT_DETECTED
            inc_box = {"calls": 0}
            def sig_incident():
                inc_box["calls"] += 1
                if inc_box["calls"] <= 2:
                    return RuntimeSignal(halted=False, epoch=1, incident_tokens=())
                return RuntimeSignal(halted=False, epoch=1, incident_tokens=("INC:UNEXPECTED_STATE_BREACH",))
            r_inc = pipe.execute_guarded({}, runner, signal_provider=sig_incident)
            assert r_inc["ok"] is False and r_inc["error_code"] == "CRITICAL_INCIDENT_DETECTED" and "UNEXPECTED_STATE_BREACH" in r_inc["error"], f"incident faked ok: {r_inc}"

            # Part C: Custom incident_error_code + mid-run halt + epoch reset
            pipe_custom = ExecutionGuardPipeline(max_retries=0, incident_error_code="DOMAIN_FAULT_DETECTED")
            mid_box = {"calls": 0}
            def sig_mid_halt():
                mid_box["calls"] += 1
                return RuntimeSignal(halted=(mid_box["calls"] > 2), epoch=1)
            r_mid = pipe_custom.execute_guarded({}, runner, signal_provider=sig_mid_halt)
            assert r_mid["ok"] is False and r_mid["error_code"] == "ABORT_ESTOP_ACTIVE" and r_mid.get("runtime_estop_triggered"), f"mid halt faked ok: {r_mid}"

            flt_box = {"calls": 0}
            def sig_custom_fault():
                flt_box["calls"] += 1
                if flt_box["calls"] <= 2:
                    return RuntimeSignal(halted=False, epoch=5, incident_tokens=())
                return RuntimeSignal(halted=False, epoch=5, incident_tokens=("ENVELOPE_VIOLATION",))
            r_cr = pipe_custom.execute_guarded({}, runner, signal_provider=sig_custom_fault)
            assert r_cr["ok"] is False and r_cr["error_code"] == "DOMAIN_FAULT_DETECTED", f"custom fault faked ok: {r_cr}"

            ep_box = {"calls": 0}
            def sig_reset():
                ep_box["calls"] += 1
                return RuntimeSignal(halted=False, epoch=1 if ep_box["calls"] <= 2 else 2)
            r_ep = pipe_custom.execute_guarded({}, runner, signal_provider=sig_reset)
            assert r_ep["ok"] is False and r_ep["error_code"] == "STATE_EPOCH_RESET" and r_ep.get("epoch_changed") is True, f"epoch reset faked ok: {r_ep}"
            return "强类型 RuntimeSignal 前置停机/运行中停机/新增事故令牌/自定义错误码/代次重置闭环全通"
        run_test("H18", "ExecutionGuardPipeline 强类型 RuntimeSignal 停机/事故/代次重置门禁", h18)

        # H19: ExecutionCancelToken Preemptive Subprocess Kill + PlanComposer Mid-Plan Abort
        def h19():
            import subprocess
            from infal_harness import ExecutionCancelToken, PlanComposer, PlanStep
            token = ExecutionCancelToken()
            gen = token.generation()
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
            assert token.register_process(proc, expected_generation=gen) is True
            killed = token.cancel("ESTOP_HOLD_BRAKE")
            rc = proc.wait(timeout=3.0)
            assert killed == 1 and rc != 0 and token.is_cancelled(gen), f"cancel failed: killed={killed} rc={rc}"
            # Composer must abort remaining steps immediately when cancel_token is cancelled
            composer = PlanComposer()
            executed = []
            plan = [PlanStep(skill_id="s1"), PlanStep(skill_id="s2")]
            comp_res = composer.execute_plan(
                "multi-step", plan,
                lambda st, i, n: (executed.append(st.skill_id) or {"ok": True}),
                cancel_token=token, expected_generation=gen,
            )
            assert comp_res["ok"] is False and comp_res["runtime_estop_triggered"] is True and len(executed) == 0, f"composer did not abort: {comp_res}"
            return f"抢占取消立即终止在途子进程 (killed={killed}, rc={rc}) 并零执行中止 PlanComposer 后续步骤"
        run_test("H19", "ExecutionCancelToken 实时抢占终止在途进程 + PlanComposer 中止", h19)

        # H20: Mandatory Compile-Time 5D Disambiguation & V2.1 L2 Objective Risk Gate (`infal clarify scan`)
        def h20():
            ws20 = tmp_root / "ws_h20_clarify"
            const20 = ws20 / "const20.infal"
            ws20.mkdir(parents=True, exist_ok=True)
            const20.write_text(BASE_CONSTITUTION, encoding="utf-8")
            with InfalHarness(ws20, const20, clarification_mode="supervised") as h20_ctx:
                # 1) Unresolved 5D ambiguity MUST be hard-rejected even in autonomous mode!
                ambig_src = """#程序 模糊日志分析
#读取 日志
#筛选 异常 记录
#返回 结果
"""
                r_amb = h20_ctx.vault.register_verified_skill(
                    skill_id="skill_ambig_5d",
                    title="模糊日志分析",
                    description="含未闭环 5D 歧义的技能",
                    source_code=ambig_src,
                    clarification_mode="autonomous",
                )
                assert r_amb["ok"] is False and r_amb["stage"] == "infal_clarify" and r_amb.get("error_code") == "DISAMBIGUATION_OPEN", f"5D ambiguity leaked: {r_amb}"

                # 2) L2 skill in SUPERVISED mode WITHOUT human_confirmed_l2 MUST be hard-rejected!
                l2_skill = """程序：高风险L2受控动作技能
底线：禁止整数溢出
底线：最大步数 200000

引入 "../const20.infal" 作为 宪法

定义方法 执行受控动作，接收（值 为 整数），返回 字典<文本, 任意>
  设 检查 为 宪法.校验目标范围(值)
  如果 不是 检查["safe"] 则
    返回 {"ok": 假, "reason": 检查["reason"]}
  返回 {"ok": 真, "val": 值}

测试 校验L2动作
  设 结果 为 执行受控动作(88)
  断言 结果["ok"] 等于 真，说明 "合法参数应通过"

设 参数们 为 proc.args()
如果 长度(参数们) 至少 1 则
  打印 转JSON(执行受控动作(转整数(净化(参数们[0]))))
否则
  打印 转JSON({"ok": 真})
"""
                r_sup_blk = h20_ctx.vault.register_verified_skill(
                    skill_id="skill_l2_guarded",
                    title="高风险 L2 动作",
                    description="调用关键规则的 L2 技能",
                    source_code=l2_skill,
                )
                assert r_sup_blk["ok"] is False and r_sup_blk["stage"] == "infal_clarify" and r_sup_blk.get("error_code") == "L2_HUMAN_CONFIRMATION_REQUIRED", f"SUPERVISED L2 gate bypassed: {r_sup_blk}"

                # 3) Explicit human_confirmed_l2=True clears SUPERVISED gate and persists risk_tier='L2' in SQLite!
                r_sup_ok = h20_ctx.vault.register_verified_skill(
                    skill_id="skill_l2_guarded",
                    title="高风险 L2 动作",
                    description="调用关键规则的 L2 技能",
                    source_code=l2_skill,
                    human_confirmed_l2=True,
                )
                assert r_sup_ok["ok"] is True and r_sup_ok["risk_tier"] == "L2" and r_sup_ok["disambiguation_status"] == "CLOSED", f"confirmed L2 failed: {r_sup_ok}"
                st20 = h20_ctx.vault.stats()
                assert st20["clarify_scans_total"] >= 3 and st20["clarify_blocked_total"] >= 2, f"clarify counters missing: {st20}"
                return f"5D 歧义硬拦截(DISAMBIGUATION_OPEN) + SUPERVISED L2 未签字硬拦截 + 人类确认签字放行 (risk=L2, scans={st20['clarify_scans_total']}, blocked={st20['clarify_blocked_total']})"
        run_test("H20", "编译期强制五维语义消歧与 V2.1 L2 风险门禁 (infal clarify)", h20)

        # H21: Pure Structured DecisionGate Contract (Cloud/Local LLM Decisions + Atomic COMPOSE + Entity ID Whitelist)
        def h21():
            from infal_harness import PlanComposer
            gate = DecisionGate()
            valid_ids = ["item_a", "item_b"]
            pipe = ExecutionGuardPipeline(max_retries=0, decision_gate=gate)
            ran = {"n": 0}
            def runner(_ctx):
                ran["n"] += 1
                return {"ok": True}

            # 1) CLARIFY / REFUSE / ESTOP / implicit_fallback / unknown target / self-target / non-dict -> ALL 0 runner calls!
            for payload, exp_code in [
                ({"decision": "CLARIFY", "reason": "ambiguous"}, "CLARIFICATION_REQUIRED"),
                ({"decision": "REFUSE", "reason": "prohibited"}, "INTENT_REFUSED"),
                ({"decision": "ESTOP", "reason": "user halt"}, "ESTOP_PREEMPT_REQUESTED"),
                ({"decision": "REUSE", "skill_id": "s1", "implicit_fallback": True}, "IMPLICIT_FALLBACK_FORBIDDEN"),
                ({"decision": "REUSE", "skill_id": "s1", "requires_target": True}, "TARGET_ENTITY_MISSING"),
                ({"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "ghost"}, "TARGET_ENTITY_NOT_FOUND"),
                ({"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "ITEM_A", "destination_entity_id": "item_a"}, "SELF_TARGET_CONFLICT"),
                ({"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "item_a", "destination_entity_id": "unknown_dst"}, "DESTINATION_ENTITY_NOT_FOUND"),
                ("not_a_dict", "INVALID_DECISION_PAYLOAD"),
                ({"skill_id": "s1"}, "INVALID_DECISION_PAYLOAD"),
                ({"decision": "COMPOSE", "steps": [{"skill_id": "s1"}]}, "INVALID_DECISION_PAYLOAD"),
                ({"decision": "COMPOSE", "steps": [{"decision": "REUSE", "skill_id": "s1"}, "bad"]}, "INVALID_DECISION_PAYLOAD"),
                ({"decision": "COMPOSE", "requires_target": True, "target_id": "ghost", "steps": [{"decision": "REUSE", "skill_id": "s1"}]}, "TARGET_ENTITY_NOT_FOUND"),
                ({"decision": "COMPOSE", "destination_entity_id": "ghost", "steps": [{"decision": "REUSE", "skill_id": "s1"}]}, "DESTINATION_ENTITY_NOT_FOUND"),
                ({"decision": "COMPOSE", "requires_target": True, "target_id": "item_a", "destination_entity_id": "item_a", "steps": [{"decision": "REUSE", "skill_id": "s1"}]}, "SELF_TARGET_CONFLICT"),
            ]:
                r = pipe.execute_guarded({}, runner, decision_payload=payload, valid_entity_ids=valid_ids)
                assert r["ok"] is False and r["blocked"] is True and r["error_code"] == exp_code and ran["n"] == 0, f"failed {payload} -> {r}"

            # 1b) Omitting valid_entity_ids when requires_target=True or destination_entity_id is set MUST fail closed (0 calls)!
            for no_wl_payload, exp_code in [
                ({"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "item_a"}, "ENTITY_WHITELIST_REQUIRED"),
                ({"decision": "REUSE", "skill_id": "s1", "destination_entity_id": "item_b"}, "ENTITY_WHITELIST_REQUIRED"),
                ({"decision": "COMPOSE", "steps": [{"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "item_a"}]}, "ENTITY_WHITELIST_REQUIRED"),
                ({"decision": "COMPOSE", "requires_target": True, "target_id": "item_a", "destination_entity_id": "item_a", "steps": [{"decision": "REUSE", "skill_id": "s1"}]}, "SELF_TARGET_CONFLICT"),
            ]:
                r_nw = pipe.execute_guarded({}, runner, decision_payload=no_wl_payload)
                assert r_nw["ok"] is False and r_nw["blocked"] is True and r_nw["error_code"] == exp_code and ran["n"] == 0, f"no-whitelist leaked {no_wl_payload} -> {r_nw}"

            # 2) Non-string entity ID (`10**5000`) -> Fail-Closed ADAPTER_CONTRACT_VIOLATION (NO ValueError!)
            r_bad_id = pipe.execute_guarded(
                {}, runner,
                decision_payload={"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "item_a"},
                valid_entity_ids=[10 ** 5000],
            )
            assert r_bad_id["ok"] is False and r_bad_id["error_code"] == "ADAPTER_CONTRACT_VIOLATION" and ran["n"] == 0, f"bad entity id leaked: {r_bad_id}"

            # 3) Explicit HOLD_NO_OP -> ok=True with 0 runner calls!
            r_hold = pipe.execute_guarded({}, runner, decision_payload={"decision": "HOLD_NO_OP"}, valid_entity_ids=valid_ids)
            assert r_hold["ok"] is True and r_hold.get("action") == IntentAction.HOLD_NO_OP.value and ran["n"] == 0, f"hold ran: {r_hold}"

            # 4) Valid distinct target -> destination passes cleanly!
            r_ok = pipe.execute_guarded(
                {}, runner,
                decision_payload={"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "ITEM_A", "destination_entity_id": "item_b"},
                valid_entity_ids=valid_ids,
            )
            assert r_ok["ok"] is True and ran["n"] == 1, f"valid decision blocked: {r_ok}"

            # 5) PlanComposer atomically rejects multi-step plan BEFORE Step 1 if Step 2 is CLARIFY, and skips HOLD_NO_OP steps!
            comp = PlanComposer(decision_gate=gate)
            steps_ran = []
            c_bad = comp.execute_plan(
                "multi-step",
                [PlanStep(skill_id="s1", decision="REUSE"), PlanStep(skill_id="", decision="CLARIFY")],
                lambda st, i, n: (steps_ran.append(st.skill_id) or {"ok": True}),
                valid_entity_ids=valid_ids,
            )
            assert c_bad["ok"] is False and c_bad["blocked"] is True and steps_ran == [], f"composer ran step 1 on invalid plan: {c_bad}"
            c_hold = comp.execute_plan(
                "hold-step",
                [PlanStep(skill_id="s1", decision="HOLD_NO_OP")],
                lambda st, i, n: (steps_ran.append(st.skill_id) or {"ok": True}),
                valid_entity_ids=valid_ids,
            )
            assert c_hold["ok"] is True and steps_ran == [], f"composer ran HOLD_NO_OP step: {c_hold}"
            gs = gate.stats()
            assert gs["evaluated_count"] >= 12 and gs["contract_violation_count"] >= 1
            return f"纯结构化 DecisionGate 全通：拒绝/澄清/隐式兜底/自指/10**5000 实体违约零执行拦截 + HOLD_NO_OP 保静 + COMPOSE 原子前审 (eval={gs['evaluated_count']})"
        run_test("H21", "纯结构化 DecisionGate 决策契约与 PlanComposer 原子前审门禁", h21)

        # H22: Multiset Incident Preservation, Rolling Window, Phase-0 Transient Incidents, Pre-Retry Reset & Continuous Baseline
        def h22():
            # 1) Duplicate identical tokens added simultaneously -> BOTH preserved in `new_incidents` (multiset count=2)!
            c1 = {"n": 0}
            k1 = {"k": 0}
            def sig_dup():
                k1["k"] += 1
                if k1["k"] == 1:
                    return RuntimeSignal(halted=False, epoch=1, incident_tokens=())
                return RuntimeSignal(halted=False, epoch=1, incident_tokens=("REPEATED", "REPEATED"))
            r_dup = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: (c1.update({"n": c1["n"] + 1}) or {"ok": True}),
                signal_provider=sig_dup,
                baseline_signal=RuntimeSignal(halted=False, epoch=1, incident_tokens=()),
            )
            assert r_dup["ok"] is False and r_dup["error_code"] == "CRITICAL_INCIDENT_DETECTED" and c1["n"] == 0, f"dup failed: {r_dup}"
            assert len(r_dup.get("new_incidents") or []) == 2, f"expected multiset len=2, got: {r_dup.get('new_incidents')}"

            # 2) Rolling fixed-window shift drops oldest front token and appends newest tail token -> detects exact new token!
            k2 = {"k": 0}
            def sig_roll():
                k2["k"] += 1
                if k2["k"] <= 2:
                    return RuntimeSignal(halted=False, epoch=1, incident_tokens=tuple(f"OLD_{i}" for i in range(1, 11)))
                return RuntimeSignal(halted=False, epoch=1, incident_tokens=tuple(f"OLD_{i}" for i in range(2, 11)) + ("NEW_BREACH_11",))
            r_roll = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, signal_provider=sig_roll)
            assert r_roll["ok"] is False and r_roll.get("new_incidents") == ["NEW_BREACH_11"], f"rolling shift wrong: {r_roll}"

            # 3) Transient Phase-0 incident cleared before Phase-2 -> STILL aborts with 0 runner calls!
            c3 = {"n": 0}
            k3 = {"k": 0}
            def sig_trans():
                k3["k"] += 1
                if k3["k"] == 1:
                    return RuntimeSignal(halted=False, epoch=1, incident_tokens=("TRANSIENT_P0",))
                return RuntimeSignal(halted=False, epoch=1, incident_tokens=())
            r_trans = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: (c3.update({"n": c3["n"] + 1}) or {"ok": True}),
                signal_provider=sig_trans,
                baseline_signal=RuntimeSignal(halted=False, epoch=1, incident_tokens=()),
            )
            assert r_trans["ok"] is False and c3["n"] == 0 and r_trans.get("new_incidents") == ["TRANSIENT_P0"], f"transient missed: {r_trans}"

            # 4) Epoch reset with identical token reappearing -> STILL detected & marks epoch_changed=True!
            k4 = {"k": 0}
            def sig_ep_same():
                k4["k"] += 1
                return RuntimeSignal(halted=False, epoch=1 if k4["k"] <= 2 else 2, incident_tokens=("SAME_TOK",))
            r_eps = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, signal_provider=sig_ep_same)
            assert r_eps["ok"] is False and r_eps.get("epoch_changed") is True and r_eps.get("new_incidents") == ["SAME_TOK"], f"same token across epoch missed: {r_eps}"

            # 5) Pre-retry epoch reset (without halt) stops before 2nd runner call!
            c5 = {"n": 0}
            st5 = {"epoch": 1}
            pipe5 = ExecutionGuardPipeline(max_retries=1)
            pipe5.add_post_verifier("fail_once", lambda c, pre, post: PostVerifyResult(ok=False, should_retry=True, code="RETRY", message="retry"))
            pipe5.set_before_retry(lambda c, v, a: st5.update({"epoch": 2}))
            r5 = pipe5.execute_guarded(
                {}, lambda _c: (c5.update({"n": c5["n"] + 1}) or {"ok": True}),
                signal_provider=lambda: RuntimeSignal(halted=False, epoch=st5["epoch"]),
            )
            assert r5["ok"] is False and r5["error_code"] == "STATE_EPOCH_RESET" and c5["n"] == 1 and r5.get("epoch_changed") is True, f"pre-retry reset ran 2nd time: {r5}"
            return "Multiset 重复记录完整保留(len=2) + 滚动窗精准差分 + Phase0 瞬态留痕 + 跨代次同令牌复现拦截 + 重试前换代零二次执行"
        run_test("H22", "Multiset 重复事故计数 + 滚动窗 + Phase0 瞬态留痕 + 重试前换代守卫", h22)

        # H23: Strict Fail-Closed RuntimeSignal Adapter Contract Gate (Zero Execution on Malformed Payloads)
        def h23():
            called = {"n": 0}
            def runner(_ctx):
                called["n"] += 1
                return {"ok": True}
            pipe = ExecutionGuardPipeline(max_retries=0)
            cyc: dict = {"a": 1}
            cyc["self"] = cyc

            bad_signals = [
                ("nested_unstructured_dict", {"estop": False, "arm": {"x": 1}}),
                ("missing_halted", {"epoch": 1}),
                ("non_bool_halted_int", {"halted": 1, "epoch": 1}),
                ("non_bool_halted_huge", {"halted": 10 ** 5000, "epoch": 1}),
                ("huge_epoch_4301", {"halted": False, "epoch": 10 ** 4300}),
                ("bool_epoch", {"halted": False, "epoch": True}),
                ("float_epoch", {"halted": False, "epoch": 1.5}),
                ("none_epoch", {"halted": False, "epoch": None}),
                ("cyclic_incident_obj", {"halted": False, "epoch": 1, "incident_tokens": [cyc]}),
                ("dict_incident_obj", {"halted": False, "epoch": 1, "incident_tokens": [{"reason": "X"}]}),
                ("huge_int_token", {"halted": False, "epoch": 1, "incident_tokens": [10 ** 5000]}),
                ("empty_str_token", {"halted": False, "epoch": 1, "incident_tokens": ["   "]}),
                ("non_dict_signal", "raw_string"),
            ]
            for label, bad_sig in bad_signals:
                res = pipe.execute_guarded({}, runner, signal_provider=lambda _s=bad_sig: _s)
                assert (
                    res["ok"] is False
                    and res["blocked"] is True
                    and res.get("runtime_estop_triggered") is True
                    and res["error_code"] == "ADAPTER_CONTRACT_VIOLATION"
                    and called["n"] == 0
                ), f"contract violation {label} was not rejected Fail-Closed: {res}"

            # Throwing signal_provider also fails closed with ADAPTER_CONTRACT_VIOLATION
            res_exc = pipe.execute_guarded({}, runner, signal_provider=lambda: (_ for _ in ()).throw(RuntimeError("sensor dead")))
            assert res_exc["ok"] is False and res_exc["error_code"] == "ADAPTER_CONTRACT_VIOLATION" and called["n"] == 0, f"throwing provider leaked: {res_exc}"

            # Bad baseline_signal fails closed with 0 runner calls
            res_base = pipe.execute_guarded({}, runner, signal_provider=lambda: RuntimeSignal(), baseline_signal={"halted": False, "epoch": 10 ** 4300})
            assert res_base["ok"] is False and res_base["error_code"] == "ADAPTER_CONTRACT_VIOLATION" and called["n"] == 0, f"bad baseline leaked: {res_base}"
            return f"全部 {len(bad_signals) + 2} 类违约信号（嵌套脏字典/自循环/10**4300代次/10**5000令牌/非布尔halted/provider异常）统一零执行拒收 ADAPTER_CONTRACT_VIOLATION"
        run_test("H23", "RuntimeSignal 严契约入口门禁（违约脏对象/循环引用/超大整数统一零执行拒收）", h23)

        # H24: 1882 Regressions — Final cancel check before PlanComposer executor, invalid empty/non-str PlanStep.decision,
        #      one-shot valid_entity_ids generator in COMPOSE, and cross-epoch identical incident count preservation
        def h24():
            from infal_harness import ExecutionCancelToken, PlanComposer
            gate = DecisionGate()
            comp = PlanComposer(decision_gate=gate)

            # 1) Cancellation triggered during signal_provider / world_state_provider / arg_resolver MUST block last step (0 calls to cancelled step)!
            for n_steps in (1, 2):
                for cancel_stage in ("signal", "world", "args"):
                    tok = ExecutionCancelToken()
                    gen = tok.generation()
                    calls = []
                    step_idx = {"sig": 0, "w": 0, "a": 0}
                    def _sig(_cs=cancel_stage, _ns=n_steps, _t=tok, _si=step_idx):
                        _si["sig"] += 1
                        if _cs == "signal" and _si["sig"] == _ns:
                            _t.cancel("CANCEL_IN_SIGNAL")
                        return RuntimeSignal(halted=False, epoch=1)
                    def _world(_cs=cancel_stage, _ns=n_steps, _t=tok, _si=step_idx):
                        _si["w"] += 1
                        if _cs == "world" and _si["w"] == _ns:
                            _t.cancel("CANCEL_IN_WORLD")
                        return {"v": 1}
                    def _args(st, w, _cs=cancel_stage, _ns=n_steps, _t=tok, _si=step_idx):
                        _si["a"] += 1
                        if _cs == "args" and _si["a"] == _ns:
                            _t.cancel("CANCEL_IN_ARGS")
                        return ["1"]
                    steps = [PlanStep(skill_id=f"s{i+1}", decision="REUSE") for i in range(n_steps)]
                    res = comp.execute_plan(
                        "cancel-timing",
                        steps,
                        lambda st, i, tot, _c=calls: (_c.append(st.skill_id) or {"ok": True}),
                        signal_provider=_sig,
                        world_state_provider=_world,
                        arg_resolver=_args,
                        cancel_token=tok,
                        expected_generation=gen,
                    )
                    assert (
                        res["ok"] is False
                        and res["blocked"] is True
                        and res["runtime_estop_triggered"] is True
                        and len(calls) == n_steps - 1
                    ), f"cancel in {cancel_stage} ({n_steps} steps) still executed final step: calls={calls}, res={res}"

            # 2) Explicit empty string or non-string PlanStep.decision MUST be rejected with 0 calls!
            for bad_dec in ("", "   ", None, False, 0):
                bad_calls = []
                r_bd = comp.execute_plan(
                    "bad-dec",
                    [PlanStep(skill_id="s1", decision=bad_dec)],  # type: ignore[arg-type]
                    lambda st, i, tot, _c=bad_calls: (_c.append(st.skill_id) or {"ok": True}),
                )
                assert r_bd["ok"] is False and r_bd["blocked"] is True and bad_calls == [], f"bad decision {bad_dec!r} ran: {r_bd}"

            # 3) One-shot generator for valid_entity_ids works cleanly for COMPOSE outer + inner steps!
            gen_v = gate.validate_decision(
                {
                    "decision": "COMPOSE",
                    "requires_target": True,
                    "target_id": "item_a",
                    "steps": [{"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "item_b"}],
                },
                (x for x in ("item_a", "item_b")),
            )
            assert gen_v.allowed is True, f"one-shot generator failed: {gen_v}"

            # 4) Cross-epoch identical token counts preserved across Phase 0 -> Phase 2 epoch transitions!
            for seq_tag, base_s, p0_s, live_s, exp_len in [
                ("ep_1_2_3", RuntimeSignal(False, 1, ()), RuntimeSignal(False, 2, ("A",)), RuntimeSignal(False, 3, ("A",)), 2),
                ("ep_2plus1", RuntimeSignal(False, 1, ()), RuntimeSignal(False, 2, ("A", "A")), RuntimeSignal(False, 3, ("A",)), 3),
                ("same_then_reset", RuntimeSignal(False, 1, ()), RuntimeSignal(False, 1, ("A",)), RuntimeSignal(False, 2, ("A",)), 2),
                ("same_persistent", RuntimeSignal(False, 1, ()), RuntimeSignal(False, 1, ("A",)), RuntimeSignal(False, 1, ("A",)), 1),
            ]:
                k = {"n": 0}
                def _sp(_k=k, _p0=p0_s, _lv=live_s):
                    _k["n"] += 1
                    return _p0 if _k["n"] == 1 else _lv
                r_ep = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                    {}, lambda _c: {"ok": True}, signal_provider=_sp, baseline_signal=base_s
                )
                assert r_ep["ok"] is False and len(r_ep.get("new_incidents") or []) == exp_len, f"{seq_tag} expected {exp_len}, got {r_ep.get('new_incidents')}"

            return "6类末步取消时序(signal/world/args×1/2步)零执行 + 空串/非串decision硬拒 + 一次性迭代器名单兼容 + 跨代同名事故计数精确保留"
        run_test("H24", "PlanComposer 执行前最终取消检查 + 空串动作拒收 + 一次性迭代器与跨代事故计数回归", h24)

        # H25: Front-Door Signed-Skill Execution (`execute_signed_skill` / `run_verified_skill`)
        def h25():
            from infal_harness import InfalKernelBridge
            from infal_harness.core import sha256_file
            sk_dir = tmp_root / "h25_signed"
            sk_dir.mkdir(parents=True, exist_ok=True)
            kernel = InfalKernelBridge(work_dir=sk_dir)
            priv, pub = kernel.ensure_keypair(sk_dir, prefix="h25_k")
            src = sk_dir / "echo_signed.infal"
            ibc = sk_dir / "echo_signed.ibc.json"
            src.write_text(
                '程序：正门验签技能\n'
                '底线：禁止整数溢出\n'
                '设 参数们 为 proc.args()\n'
                '打印 转JSON({"ok": 真, "n": 长度(参数们)})\n',
                encoding="utf-8",
            )
            sres = kernel.sign_and_verify(src, ibc, priv, pub)
            assert sres["ok"], f"sign_and_verify failed: {sres}"
            good_src_sha = sha256_file(src)
            good_ibc_sha = sha256_file(ibc)

            # 1) Valid signed skill executes through front door with args
            pipe = ExecutionGuardPipeline(max_retries=0)
            r_ok = pipe.execute_signed_skill(
                kernel=kernel,
                src_path=src,
                ibc_path=ibc,
                pub_key=pub,
                args=["alpha", "beta"],
                signal_provider=lambda: RuntimeSignal(halted=False, epoch=1),
                expected_src_sha256=good_src_sha,
                expected_ibc_sha256=good_ibc_sha,
            )
            assert r_ok["ok"] is True and '"n":2' in str((r_ok.get("execution") or {}).get("stdout", "")), f"valid signed skill failed: {r_ok}"

            # 2) Halted signal -> ABORT_ESTOP_ACTIVE with 0 execution
            r_halt = pipe.execute_signed_skill(
                kernel=kernel,
                src_path=src,
                ibc_path=ibc,
                pub_key=pub,
                args=["alpha"],
                signal_provider=lambda: RuntimeSignal(halted=True, epoch=1),
            )
            assert r_halt["ok"] is False and r_halt["blocked"] is True and r_halt["error_code"] == "ABORT_ESTOP_ACTIVE" and r_halt["execution"] is None, (
                f"halted signal did not block signed skill: {r_halt}"
            )

            # 3) Mismatched expected source SHA -> VAULT_TAMPER_DETECTED with 0 execution
            r_sha = pipe.execute_signed_skill(
                kernel=kernel,
                src_path=src,
                ibc_path=ibc,
                pub_key=pub,
                expected_src_sha256="0" * 64,
            )
            assert r_sha["ok"] is False and r_sha["blocked"] is True and r_sha["error_code"] == "VAULT_TAMPER_DETECTED", f"bad src sha not blocked: {r_sha}"

            # 4) Tampered .ibc.json -> SIGNED_SKILL_VERIFY_FAILED with 0 execution
            tampered_ibc = sk_dir / "tampered.ibc.json"
            tampered_ibc.write_text(ibc.read_text(encoding="utf-8").replace("正门验签技能", "篡改技能"), encoding="utf-8")
            r_tamp = pipe.execute_signed_skill(
                kernel=kernel,
                src_path=src,
                ibc_path=tampered_ibc,
                pub_key=pub,
            )
            assert r_tamp["ok"] is False and r_tamp["blocked"] is True and r_tamp["error_code"] == "SIGNED_SKILL_VERIFY_FAILED", (
                f"tampered ibc not blocked: {r_tamp}"
            )

            # 5) Missing .ibc.json -> SIGNED_SKILL_MISSING with 0 execution
            r_miss = pipe.execute_signed_skill(
                kernel=kernel,
                src_path=src,
                ibc_path=sk_dir / "missing.ibc.json",
                pub_key=pub,
            )
            assert r_miss["ok"] is False and r_miss["blocked"] is True and r_miss["error_code"] == "SIGNED_SKILL_MISSING", (
                f"missing ibc not blocked: {r_miss}"
            )
            return "execute_signed_skill 合法签名正门执行 + 急停拦截 + SHA篡改/IBC篡改/缺包全部零执行硬阻断"
        run_test("H25", "execute_signed_skill 签名技能正门强制 Ed25519+TCB 验签与防篡改回归", h25)

        # H26: Malformed / exploding valid_entity_ids (False, 7, broken generator) MUST return structured
        #      ADAPTER_CONTRACT_VIOLATION across ALL 4 entrypoints with ZERO uncaught exceptions & ZERO execution!
        def h26():
            from infal_harness import InfalKernelBridge, PlanComposer, PlanStep
            sk_dir = tmp_root / "h26_ids"
            sk_dir.mkdir(parents=True, exist_ok=True)
            kernel = InfalKernelBridge(work_dir=sk_dir)
            priv, pub = kernel.ensure_keypair(sk_dir, prefix="h26_k")
            src = sk_dir / "noop.infal"
            ibc = sk_dir / "noop.ibc.json"
            src.write_text('程序：名单校验测试\n底线：禁止整数溢出\n打印 转JSON({"ok": 真})\n', encoding="utf-8")
            assert kernel.sign_and_verify(src, ibc, priv, pub)["ok"]

            def _exploding_iter():
                yield "obj_a"
                raise RuntimeError("boom_mid_iteration")

            bad_whitelists = [
                ("bool_false", lambda: False),
                ("int_seven", lambda: 7),
                ("exploding_gen", _exploding_iter),
            ]
            gate = DecisionGate()
            for tag, mk_ids in bad_whitelists:
                # 1) DecisionGate.validate_decision (outer + COMPOSE)
                v1 = gate.validate_decision({"decision": "REUSE", "requires_target": True, "target_id": "obj_a"}, mk_ids())
                assert (not v1.allowed) and v1.code == "ADAPTER_CONTRACT_VIOLATION", f"gate {tag}: {v1}"
                v2 = gate.validate_decision(
                    {"decision": "COMPOSE", "steps": [{"decision": "REUSE", "skill_id": "s1", "requires_target": True, "target_id": "obj_a"}]},
                    mk_ids(),
                )
                assert (not v2.allowed) and v2.code == "ADAPTER_CONTRACT_VIOLATION", f"gate compose {tag}: {v2}"

                # 2) ExecutionGuardPipeline.execute_guarded
                calls_g = {"n": 0}
                pipe_g = ExecutionGuardPipeline(max_retries=0, decision_gate=gate)
                rg = pipe_g.execute_guarded(
                    {},
                    lambda _ctx, _c=calls_g: (_c.__setitem__("n", _c["n"] + 1) or {"ok": True}),
                    decision_payload={"decision": "EXECUTE", "requires_target": True, "target_id": "obj_a"},
                    valid_entity_ids=mk_ids(),
                )
                assert rg["ok"] is False and rg["blocked"] is True and rg["error_code"] == "ADAPTER_CONTRACT_VIOLATION" and calls_g["n"] == 0, f"pipe {tag}: {rg}"

                # 3) PlanComposer.execute_plan
                calls_p = {"n": 0}
                comp = PlanComposer(decision_gate=gate)
                rp = comp.execute_plan(
                    goal_utterance="bad_wl",
                    steps=[PlanStep(skill_id="s1", decision="REUSE", requires_target=True, target_id="obj_a")],
                    step_executor=lambda s, i, t, _c=calls_p: (_c.__setitem__("n", _c["n"] + 1) or {"ok": True}),
                    valid_entity_ids=mk_ids(),
                )
                assert rp["ok"] is False and rp["blocked"] is True and rp["error_code"] == "ADAPTER_CONTRACT_VIOLATION" and calls_p["n"] == 0, f"composer {tag}: {rp}"

                # 4) ExecutionGuardPipeline.execute_signed_skill
                hook_calls = {"n": 0}
                rs = pipe_g.execute_signed_skill(
                    kernel=kernel,
                    src_path=src,
                    ibc_path=ibc,
                    pub_key=pub,
                    decision_payload={"decision": "REUSE", "requires_target": True, "target_id": "obj_a"},
                    valid_entity_ids=mk_ids(),
                    before_exec_hook=lambda _c, _hc=hook_calls: (_hc.__setitem__("n", _hc["n"] + 1) or None),
                )
                assert rs["ok"] is False and rs["blocked"] is True and rs["error_code"] == "ADAPTER_CONTRACT_VIOLATION" and hook_calls["n"] == 0, f"signed {tag}: {rs}"
            return "False/7/中断生成器在 DecisionGate/ExecutionGuardPipeline/PlanComposer/execute_signed_skill 4入口全部零异常零执行报 ADAPTER_CONTRACT_VIOLATION"
        run_test("H26", "非法 valid_entity_ids (非可迭代/中断生成器) 4入口统一结构化拒绝回归", h26)

        print(f"\n=== RESULT: {len(results)}/{len(results)} PASSED ===")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
