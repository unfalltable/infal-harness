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
    ExecutionGuardPipeline,
    GENERAL_AGENT_ANTI_HARDCODING_PRESET,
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

        # H18: Built-in Generic E-Stop/Incident Gate + Pluggable Domain Inspector/Extractor Adapters
        def h18():
            from infal_harness import ExecutionGuardPipeline
            called = {"n": 0}
            def runner(_ctx):
                called["n"] += 1
                return {"ok": True}

            # Part A: Domain-agnostic default pipeline inspects generic top-level `estop` & `incidents`
            pipe_generic = ExecutionGuardPipeline(max_retries=1)
            r_pre_g = pipe_generic.execute_guarded({}, runner, world_snapshot_fn=lambda: {"estop": True})
            assert r_pre_g["ok"] is False and r_pre_g["error_code"] == "ABORT_ESTOP_ACTIVE" and "ESTOP_LATCHED" in r_pre_g["error"] and called["n"] == 0, f"generic pre estop leaked: {r_pre_g}"

            inc_box = {"calls": 0}
            def snap_generic_incident():
                inc_box["calls"] += 1
                if inc_box["calls"] <= 2:
                    return {"estop": False, "incidents": []}
                return {"estop": False, "incidents": [{"reason": "UNEXPECTED_STATE_BREACH"}]}
            r_inc_g = pipe_generic.execute_guarded({}, runner, world_snapshot_fn=snap_generic_incident)
            assert r_inc_g["ok"] is False and r_inc_g["error_code"] == "CRITICAL_INCIDENT_DETECTED", f"generic incident faked ok: {r_inc_g}"

            # Part B: Domain-nested schema plugged cleanly via `state_inspector` & `incident_extractor`
            pipe_adapter = ExecutionGuardPipeline(
                max_retries=1,
                state_inspector=lambda s: isinstance(s, dict) and bool((s.get("subsystem") or {}).get("locked")),
                incident_extractor=lambda s: list((s or {}).get("domain_faults") or []) if isinstance(s, dict) else [],
                incident_error_code="DOMAIN_FAULT_DETECTED",
            )
            called_b = {"n": 0}
            def runner_b(_ctx):
                called_b["n"] += 1
                return {"ok": True}
            r_pre_b = pipe_adapter.execute_guarded({}, runner_b, world_snapshot_fn=lambda: {"subsystem": {"locked": True}})
            assert r_pre_b["ok"] is False and r_pre_b["error_code"] == "ABORT_ESTOP_ACTIVE" and called_b["n"] == 0, f"adapter pre estop leaked: {r_pre_b}"

            mid_box = {"calls": 0}
            def snap_mid_lock():
                mid_box["calls"] += 1
                if mid_box["calls"] <= 2:
                    return {"subsystem": {"locked": False}, "domain_faults": []}
                return {"subsystem": {"locked": True}, "domain_faults": []}
            r_mid = pipe_adapter.execute_guarded({}, runner_b, world_snapshot_fn=snap_mid_lock)
            assert r_mid["ok"] is False and r_mid["error_code"] == "ABORT_ESTOP_ACTIVE" and r_mid.get("runtime_estop_triggered"), f"adapter mid lock faked ok: {r_mid}"

            fault_box = {"calls": 0}
            def snap_domain_fault():
                fault_box["calls"] += 1
                if fault_box["calls"] <= 2:
                    return {"subsystem": {"locked": False}, "domain_faults": []}
                return {"subsystem": {"locked": False}, "domain_faults": [{"reason": "ENVELOPE_VIOLATION"}]}
            r_cr = pipe_adapter.execute_guarded({}, runner_b, world_snapshot_fn=snap_domain_fault)
            assert r_cr["ok"] is False and r_cr["error_code"] == "DOMAIN_FAULT_DETECTED", f"adapter fault faked ok: {r_cr}"
            return "通用顶层 estop/incidents 闭环门禁 + 可插拔 state_inspector/incident_extractor 零业务侵入全通"
        run_test("H18", "ExecutionGuardPipeline 通用急停/异常门禁与可插拔领域适配器", h18)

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

        # H21: Mandatory Runtime IntentClarificationGate (Domain-Agnostic Core + Pluggable Domain Rules)
        def h21():
            from infal_harness import IntentAction, IntentClarificationGate, PlanComposer
            gate = IntentClarificationGate(
                domain_impossibility_rules=[
                    {
                        "code": "CUSTOM_DOMAIN_IMPOSSIBLE",
                        "keywords": ["穿越时间线"],
                        "reason": "自定义领域不可行规则拦截（零动作）。",
                    }
                ],
                extra_keep_still_patterns=[r"锁定当前状态"],
            )
            entities = [
                {"id": "item_a", "name": "目标A", "aliases": ["对象甲"]},
                {"id": "item_b", "name": "目标B", "aliases": ["对象乙"]},
            ]
            pipe = ExecutionGuardPipeline(max_retries=1, intent_gate=gate)
            ran = {"n": 0}
            def runner(_ctx):
                ran["n"] += 1
                return {"ok": True}

            # 1) Prohibition, conditional, pluggable domain impossibility, unknown target, implicit fallback -> ALL 0 runner calls!
            r_proh = pipe.execute_guarded({}, runner, utterance="千万不要操作目标A", known_entities=entities)
            assert r_proh["ok"] is False and r_proh["error_code"] == "PROHIBITION_HONORED" and ran["n"] == 0, f"prohibition leaked: {r_proh}"

            r_cond = pipe.execute_guarded({}, runner, utterance="如果出现未知事件，就处理目标A", known_entities=entities)
            assert r_cond["ok"] is False and r_cond["error_code"] == "CONDITIONAL_OR_DEFERRED" and ran["n"] == 0, f"conditional leaked: {r_cond}"

            r_dom = pipe.execute_guarded({}, runner, utterance="让目标A穿越时间线", known_entities=entities)
            assert r_dom["ok"] is False and r_dom["error_code"] == "CUSTOM_DOMAIN_IMPOSSIBLE" and ran["n"] == 0, f"domain rule leaked: {r_dom}"

            r_llm_ghost = pipe.execute_guarded(
                {}, runner,
                resolved_intent={"decision": "REUSE", "skill_id": "skill_process_item", "requires_target": True, "target_name": "幽灵目标"},
                known_entities=entities,
            )
            assert r_llm_ghost["ok"] is False and r_llm_ghost["error_code"] == "TARGET_OBJECT_NOT_FOUND" and ran["n"] == 0, f"ghost target leaked: {r_llm_ghost}"

            r_fb = pipe.execute_guarded(
                {}, runner,
                resolved_intent={"decision": "REUSE", "skill_id": "skill_process_item", "implicit_fallback": True},
                known_entities=entities,
            )
            assert r_fb["ok"] is False and r_fb["error_code"] == "IMPLICIT_FALLBACK_FORBIDDEN" and ran["n"] == 0, f"implicit fallback leaked: {r_fb}"

            # 2) Both generic & injected keep-still return ok=True HOLD_NO_OP with 0 runner calls!
            r_hold = pipe.execute_guarded({}, runner, utterance="保持不动", known_entities=entities)
            assert r_hold["ok"] is True and r_hold.get("action") == IntentAction.HOLD_NO_OP.value and ran["n"] == 0, f"keep-still ran: {r_hold}"
            r_hold2 = pipe.execute_guarded({}, runner, utterance="锁定当前状态", known_entities=entities)
            assert r_hold2["ok"] is True and r_hold2.get("action") == IntentAction.HOLD_NO_OP.value and ran["n"] == 0, f"custom keep-still ran: {r_hold2}"

            # 3) Contrastive negation resolves pronoun "它" cleanly
            v_con = gate.evaluate_utterance("不要把目标A移到甲区，把它移到乙区", entities)
            assert v_con.allowed is True and "目标A" in v_con.sanitized_utterance and "乙区" in v_con.sanitized_utterance, f"contrastive failed: {v_con}"

            # 4) PlanComposer atomically rejects multi-step plan BEFORE Step 1 if Step 2 requires clarification!
            comp = PlanComposer(intent_gate=gate)
            steps_ran = []
            c_res = comp.execute_plan(
                "先处理目标A，再处理幽灵目标",
                [PlanStep(skill_id="skill_process_item", utterance="处理目标A"), PlanStep(skill_id="", decision="CLARIFY", utterance="处理幽灵目标")],
                lambda st, i, n: (steps_ran.append(st.skill_id) or {"ok": True}),
                world_state_provider=lambda: {"objects": entities},
            )
            assert c_res["ok"] is False and c_res.get("blocked") is True and len(steps_ran) == 0, f"composer ran step 1 before rejecting bad step 2: {c_res}"
            gs = gate.stats()
            assert gs["evaluated_count"] >= 8 and gs["blocked_count"] >= 5, f"intent gate stats missing: {gs}"
            return f"禁止/条件/可插拔领域不可行/幻觉目标/隐式兜底 0 执行硬拒 + 保静 HOLD_NO_OP + 指代消歧 + 整单前置拒执 (eval={gs['evaluated_count']}, blocked={gs['blocked_count']})"
        run_test("H21", "运行期强制 IntentClarificationGate（领域无关内核 + 可插拔领域规则）", h21)

        # H22: Strict Boundary Hardening (11 QA Edge Cases: Empty Entities, Mismatched ID/Name, Non-Dict Payloads,
        #      Step-Level Hold, Second Snapshot & Post-Retry E-Stop, Multi-Mode E-Stop, Rolling Incident Buffers)
        def h22():
            from infal_harness import IntentClarificationGate, PlanComposer, PlanStep, PostVerifyResult
            gate = IntentClarificationGate()
            ents = [{"id": "item_a", "name": "目标A", "aliases": ["对象甲"]}]
            pipe = ExecutionGuardPipeline(max_retries=1, intent_gate=gate)
            calls = {"n": 0}
            def runner(_ctx):
                calls["n"] += 1
                return {"ok": True}

            # 1-3: Target entity edge cases (empty live list, mismatched ID+name, junk target_obj)
            r1 = pipe.execute_guarded({}, runner, resolved_intent={"skill_id": "s1", "requires_target": True, "target_id": "item_a"}, known_entities=[])
            assert r1["ok"] is False and r1["error_code"] == "TARGET_OBJECT_NOT_FOUND" and calls["n"] == 0, f"empty list leaked: {r1}"
            r2 = pipe.execute_guarded({}, runner, resolved_intent={"skill_id": "s1", "requires_target": True, "target_id": "bogus_id", "target_name": "目标A"}, known_entities=ents)
            assert r2["ok"] is False and r2["error_code"] == "TARGET_OBJECT_NOT_FOUND" and calls["n"] == 0, f"unknown id + known name leaked: {r2}"
            r3 = pipe.execute_guarded({}, runner, resolved_intent={"skill_id": "s1", "requires_target": True, "target_obj": {"foo": "bar"}}, known_entities=ents)
            assert r3["ok"] is False and r3["error_code"] == "TARGET_OBJECT_MISSING" and calls["n"] == 0, f"junk target_obj leaked: {r3}"

            # 4-6: Non-dict resolved_intent, non-dict step 2, string steps
            r4 = pipe.execute_guarded({}, runner, resolved_intent="not_a_dict", known_entities=ents)
            assert r4["ok"] is False and r4["error_code"] == "INVALID_INTENT_PAYLOAD" and calls["n"] == 0, f"non-dict intent leaked: {r4}"
            r5 = pipe.execute_guarded({}, runner, resolved_intent={"decision": "COMPOSE", "steps": [{"skill_id": "s1"}, "bad_step"]}, known_entities=ents)
            assert r5["ok"] is False and r5["error_code"] == "INVALID_INTENT_PAYLOAD" and calls["n"] == 0, f"non-dict step2 leaked: {r5}"
            r6 = pipe.execute_guarded({}, runner, resolved_intent={"decision": "COMPOSE", "steps": "not_a_list"}, known_entities=ents)
            assert r6["ok"] is False and r6["error_code"] == "INVALID_INTENT_PAYLOAD" and calls["n"] == 0, f"string steps leaked: {r6}"

            # 7: Step-level HOLD_NO_OP in PlanComposer MUST NOT invoke step_executor
            comp = PlanComposer(intent_gate=gate)
            step_calls = []
            c_hold = comp.execute_plan(
                "执行步骤",
                [PlanStep(skill_id="s1", utterance="保持不动")],
                lambda st, i, n: (step_calls.append(i) or {"ok": True}),
            )
            assert c_hold["ok"] is True and c_hold["blocked"] is False and step_calls == [], f"step hold called executor: {c_hold} {step_calls}"

            # 8: E-stop active on second pre-execution snapshot (after Phase 1) -> 0 runner calls!
            s8 = {"k": 0}
            def snap_second_estop():
                s8["k"] += 1
                return {"estop": False} if s8["k"] == 1 else {"estop": True}
            r8 = pipe.execute_guarded({}, runner, world_snapshot_fn=snap_second_estop)
            assert r8["ok"] is False and r8["error_code"] == "ABORT_ESTOP_ACTIVE" and calls["n"] == 0, f"2nd pre-exec estop ran runner: {r8} calls={calls['n']}"

            # 9: E-stop latched during before_retry -> 1 runner call total (NO 2nd call)!
            retry_calls = {"n": 0}
            estop_box = {"latched": False}
            pipe_r = ExecutionGuardPipeline(max_retries=1)
            pipe_r.add_post_verifier("fail_once", lambda c, pre, post: PostVerifyResult(ok=False, should_retry=True, code="RETRY_ME", message="retry"))
            pipe_r.set_before_retry(lambda c, v, a: estop_box.update({"latched": True}))
            r9 = pipe_r.execute_guarded({}, lambda _c: (retry_calls.update({"n": retry_calls["n"] + 1}) or {"ok": True}), world_snapshot_fn=lambda: {"estop": estop_box["latched"]})
            assert r9["ok"] is False and r9["error_code"] == "ABORT_ESTOP_ACTIVE" and retry_calls["n"] == 1, f"before_retry estop ran 2nd time: {r9} calls={retry_calls['n']}"

            # 10: Inactive halt_mode="NORMAL" MUST NOT mask active estop_mode="HOLD_BRAKE"
            r10 = pipe.execute_guarded({}, runner, world_snapshot_fn=lambda: {"halt_mode": "NORMAL", "estop_mode": "HOLD_BRAKE"})
            assert r10["ok"] is False and r10["error_code"] == "ABORT_ESTOP_ACTIVE" and calls["n"] == 0, f"halt_mode masked estop_mode: {r10}"

            # 11: Rolling fixed-capacity incidents shift while fault_events stays unchanged -> MUST detect exact new incident!
            roll = {"k": 0}
            def snap_rolling():
                roll["k"] += 1
                if roll["k"] <= 2:
                    return {
                        "estop": False,
                        "incidents": [{"seq": i, "reason": f"OLD_{i}"} for i in range(1, 11)],
                        "fault_events": [{"seq": 1, "reason": "OLD_UNRELATED_FAULT"}],
                    }
                return {
                    "estop": False,
                    "incidents": [{"seq": i, "reason": f"OLD_{i}"} for i in range(2, 11)] + [{"seq": 11, "reason": "NEW_ROLLING_BREACH"}],
                    "fault_events": [{"seq": 1, "reason": "OLD_UNRELATED_FAULT"}],
                }
            r11 = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_rolling)
            assert r11["ok"] is False and r11["error_code"] == "CRITICAL_INCIDENT_DETECTED" and "NEW_ROLLING_BREACH" in r11["error"], f"rolling incident missed or misattributed: {r11}"
            return "11 项严苛边界全通：空实体/ID冲突/非对象载荷/单步保静/二检与重试前急停/多模式不遮蔽/滚动事件窗精确归因"
        run_test("H22", "11 项高危边界门禁回归（契约严格校验 + 二次急停复检 + 分流滚动事件精准归因）", h22)

        # H23: f353 Canonical Entity Self-Target Conflict + Mid-Flight Epoch Reset + Multi-Stream Incident Aggregation
        def h23():
            from infal_harness import IntentClarificationGate
            gate = IntentClarificationGate()
            ents = [
                {"id": "id-a", "name": "实体甲", "aliases": ["甲方"]},
                {"id": "id-b", "name": "实体乙", "aliases": ["乙方"]},
            ]
            pipe = ExecutionGuardPipeline(max_retries=0, intent_gate=gate)
            calls = {"n": 0}
            def runner(_ctx):
                calls["n"] += 1
                return {"ok": True}

            # 1) Canonical self-target checks: exact ID, uppercase ID-A, unique alias 甲方, and reverse destination alias!
            for bad_intent in [
                {"skill_id": "s1", "requires_target": True, "target_id": "id-a", "destination_entity_id": "id-a"},
                {"skill_id": "s1", "requires_target": True, "target_id": "ID-A", "destination_entity_id": "id-a"},
                {"skill_id": "s1", "requires_target": True, "target_name": "甲方", "destination_entity_id": "id-a"},
                {"skill_id": "s1", "requires_target": True, "target_id": "id-a", "destination_entity_id": "ID-A"},
                {"skill_id": "s1", "requires_target": True, "target_id": "id-a", "destination_name": "甲方"},
            ]:
                r = pipe.execute_guarded({}, runner, resolved_intent=bad_intent, known_entities=ents)
                assert r["ok"] is False and r["blocked"] is True and r["error_code"] == "SELF_TARGET_CONFLICT" and calls["n"] == 0, f"self-target leaked: {bad_intent} -> {r}"

            # 2) Distinct canonical entities MUST still be allowed across case & aliases!
            for ok_intent in [
                {"skill_id": "s1", "requires_target": True, "target_id": "id-a", "destination_entity_id": "id-b"},
                {"skill_id": "s1", "requires_target": True, "target_id": "ID-A", "destination_entity_id": "id-b"},
                {"skill_id": "s1", "requires_target": True, "target_name": "甲方", "destination_entity_id": "id-b"},
            ]:
                before = calls["n"]
                r = pipe.execute_guarded({}, runner, resolved_intent=ok_intent, known_entities=ents)
                assert r["ok"] is True and calls["n"] == before + 1, f"distinct entity wrongly blocked: {ok_intent} -> {r}"

            # 3) Mid-flight epoch reset with identical same-second event MUST still fail closed (NEVER masked)!
            ep_idx = {"k": 0}
            def snap_reset_same_evt():
                ep_idx["k"] += 1
                if ep_idx["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": [{"seq": 1, "time": "12:00:00", "reason": "IDENTICAL_BREACH"}]}
                return {"epoch": 2, "estop": False, "incidents": [{"seq": 1, "time": "12:00:00", "reason": "IDENTICAL_BREACH"}]}
            r_ep = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_reset_same_evt)
            assert r_ep["ok"] is False and r_ep["blocked"] is True and r_ep["error_code"] == "CRITICAL_INCIDENT_DETECTED" and "IDENTICAL_BREACH" in r_ep["error"], f"epoch reset masked incident: {r_ep}"

            # 4) Mid-flight epoch reset with empty post incidents MUST still fail closed with STATE_EPOCH_RESET!
            ep_empty = {"k": 0}
            def snap_reset_empty():
                ep_empty["k"] += 1
                return {"epoch": 1, "estop": False, "incidents": []} if ep_empty["k"] <= 2 else {"epoch": 2, "estop": False, "incidents": []}
            r_epe = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_reset_empty)
            assert r_epe["ok"] is False and r_epe["blocked"] is True and r_epe["error_code"] == "STATE_EPOCH_RESET", f"empty epoch reset allowed: {r_epe}"

            # 5) Simultaneous multi-stream new incidents MUST report BOTH reasons (ordered chronologically by seq)!
            sim_idx = {"k": 0}
            def snap_multi():
                sim_idx["k"] += 1
                if sim_idx["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": [], "fault_events": []}
                return {
                    "epoch": 1,
                    "estop": False,
                    "incidents": [{"seq": 12, "reason": "STREAM_A_LATER_CRASH"}],
                    "fault_events": [{"seq": 11, "reason": "STREAM_B_EARLIER_DROP"}],
                }
            r_multi = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_multi)
            assert r_multi["ok"] is False and "STREAM_A_LATER_CRASH" in r_multi["error"] and "STREAM_B_EARLIER_DROP" in r_multi["error"], f"multi-stream reason omitted: {r_multi}"
            assert r_multi["error"].index("STREAM_B_EARLIER_DROP") < r_multi["error"].index("STREAM_A_LATER_CRASH"), f"chronological seq order broken: {r_multi['error']}"
            return "规范实体ID(大小写+别名)自指冲突全拦 + 跨重置代次同秒复现事件/空重置 Fail-Closed + 多流并发事件按全局序号全量归因"
        run_test("H23", "规范实体自指判重 + 跨重置代次门禁 + 多流并发事件全量归因回归", h23)

        # H24: c14a Boundary Regressions (Destination ID/Alias Mismatch, Shared Ambiguous Alias, Float Seq Order, Concurrent E-Stop+Reset Events)
        def h24():
            from infal_harness import IntentClarificationGate
            gate = IntentClarificationGate()
            ents = [
                {"id": "id-a", "name": "实体甲", "aliases": ["甲方", "共享别名"]},
                {"id": "id-b", "name": "实体乙", "aliases": ["乙方", "共享别名"]},
            ]
            pipe = ExecutionGuardPipeline(max_retries=0, intent_gate=gate)
            calls = {"n": 0}
            def runner(_ctx):
                calls["n"] += 1
                return {"ok": True}

            # P2: Destination id points to id-b while destination_name points to 甲方 (id-a) -> MUST reject!
            r_mis = pipe.execute_guarded(
                {}, runner,
                resolved_intent={"skill_id": "s1", "requires_target": True, "target_id": "id-a", "destination_entity_id": "id-b", "destination_name": "甲方"},
                known_entities=ents,
            )
            assert r_mis["ok"] is False and r_mis["error_code"] == "DESTINATION_ENTITY_MISMATCH" and calls["n"] == 0, f"mismatched dest leaked: {r_mis}"

            # P3: Target alias matches BOTH id-a and id-b (ambiguous) -> MUST reject!
            r_amb = pipe.execute_guarded(
                {}, runner,
                resolved_intent={"skill_id": "s1", "requires_target": True, "target_name": "共享别名", "destination_entity_id": "id-a"},
                known_entities=ents,
            )
            assert r_amb["ok"] is False and r_amb["error_code"] == "AMBIGUOUS_TARGET_ENTITY" and calls["n"] == 0, f"ambiguous target leaked: {r_amb}"

            # Control: shared alias disambiguated by explicit target_id="id-a" -> destination="id-b" MUST still pass!
            r_dis = pipe.execute_guarded(
                {}, runner,
                resolved_intent={"skill_id": "s1", "requires_target": True, "target_id": "id-a", "target_name": "共享别名", "destination_entity_id": "id-b"},
                known_entities=ents,
            )
            assert r_dis["ok"] is True and calls["n"] == 1, f"disambiguated shared alias blocked: {r_dis}"

            # P1: Float sequence numbers 1.9 and 1.1 MUST sort 1.1 before 1.9!
            f_idx = {"k": 0}
            def snap_float_seq():
                f_idx["k"] += 1
                if f_idx["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": [], "fault_events": []}
                return {
                    "epoch": 1,
                    "estop": False,
                    "incidents": [{"seq": 1.9, "reason": "EVT_1_9"}],
                    "fault_events": [{"seq": 1.1, "reason": "EVT_1_1"}],
                }
            r_flt = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_float_seq)
            assert r_flt["ok"] is False and r_flt["error"].index("EVT_1_1") < r_flt["error"].index("EVT_1_9"), f"float seq sort wrong: {r_flt['error']}"

            # P4: Concurrent E-stop + epoch reset + new events MUST return ABORT_ESTOP_ACTIVE AND preserve new_incidents + reasons!
            c_idx = {"k": 0}
            def snap_estop_reset_evts():
                c_idx["k"] += 1
                if c_idx["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": []}
                return {"epoch": 2, "estop": True, "incidents": [{"seq": 5, "reason": "CONCURRENT_DROP_REASON"}]}
            r_con = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_estop_reset_evts)
            assert r_con["ok"] is False and r_con["error_code"] == "ABORT_ESTOP_ACTIVE" and "CONCURRENT_DROP_REASON" in r_con["error"], f"concurrent estop dropped event reason: {r_con}"
            assert len(r_con.get("new_incidents") or []) == 1 and r_con.get("epoch_changed") is True, f"concurrent estop missing new_incidents/epoch: {r_con}"
            return "目的地 ID/别名错配硬拒 + 共享模糊别名歧义硬拒 + 浮点 seq 精确排序 + 急停并发重置完整保留异常事件与原因"
        run_test("H24", "目的地错配/共享别名歧义拦截 + 浮点序号排序 + 急停并发事件留痕回归", h24)

        # H25: b58b Regressions — Huge arbitrary-precision int seq (10**309) zero OverflowError + Continuous baseline_snapshot TOCTOU guard
        def h25():
            # 1) B13: seq=10**309 and seq=10**309 - 1 MUST sort cleanly without OverflowError!
            big = 10 ** 309
            b13_idx = {"k": 0}
            def snap_big_seq():
                b13_idx["k"] += 1
                if b13_idx["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": [], "fault_events": []}
                return {
                    "epoch": 1,
                    "estop": False,
                    "incidents": [{"seq": big, "reason": "HUGE_SECOND"}],
                    "fault_events": [{"seq": big - 1, "reason": "HUGE_FIRST"}],
                }
            r_big = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_big_seq)
            assert r_big["ok"] is False and r_big["error_code"] == "CRITICAL_INCIDENT_DETECTED", f"huge seq failed: {r_big}"
            assert r_big["error"].index("HUGE_FIRST") < r_big["error"].index("HUGE_SECOND"), f"huge seq order wrong: {r_big['error']}"

            # 2) B14: seq=10**309 + concurrent E-stop MUST return structured ABORT_ESTOP_ACTIVE with incident preserved (NO OverflowError!)
            b14_idx = {"k": 0}
            def snap_big_estop():
                b14_idx["k"] += 1
                if b14_idx["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": []}
                return {"epoch": 1, "estop": True, "incidents": [{"seq": big, "reason": "HUGE_ESTOP_INC"}]}
            r_be = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_big_estop)
            assert r_be["ok"] is False and r_be["error_code"] == "ABORT_ESTOP_ACTIVE" and "HUGE_ESTOP_INC" in r_be["error"], f"huge seq estop failed: {r_be}"

            # 3) Continuous baseline_snapshot closes TOCTOU gap: incident or reset occurring BEFORE execute_guarded starts MUST abort with 0 runner calls!
            calls = {"n": 0}
            baseline = {"epoch": 3, "estop": False, "incidents": []}
            live_after_gap = {"epoch": 3, "estop": False, "incidents": [{"seq": 9, "reason": "GAP_DROP_INCIDENT"}]}
            r_gap = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {},
                lambda _c: (calls.update({"n": calls["n"] + 1}) or {"ok": True}),
                world_snapshot_fn=lambda: live_after_gap,
                baseline_snapshot=baseline,
            )
            assert r_gap["ok"] is False and r_gap["blocked"] is True and r_gap["error_code"] == "CRITICAL_INCIDENT_DETECTED" and calls["n"] == 0, f"baseline TOCTOU leaked incident: {r_gap}"

            live_reset_gap = {"epoch": 4, "estop": False, "incidents": []}
            r_rgap = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {},
                lambda _c: (calls.update({"n": calls["n"] + 1}) or {"ok": True}),
                world_snapshot_fn=lambda: live_reset_gap,
                baseline_snapshot=baseline,
            )
            assert r_rgap["ok"] is False and r_rgap["blocked"] is True and r_rgap["error_code"] == "STATE_EPOCH_RESET" and calls["n"] == 0, f"baseline TOCTOU leaked reset: {r_rgap}"
            return "10**309 超大整数序号零 OverflowError 精准排序与并发急停留痕 + 连续 baseline_snapshot 零执行堵死 TOCTOU 窗口"
        run_test("H25", "10**309 超大整数序号无溢出排序 + 连续事务基线防 TOCTOU 回归", h25)

        # H26: 6fad Regressions — Partial baseline_snapshot missing `epoch` MUST NOT erase live epoch reset detection,
        #      4301-digit int (`10**4300`) safe serialization (no ValueError), cleared-and-reappeared incident, & pre-retry incident/reset guard
        def h26():
            # 1) Partial baseline_snapshot (missing `epoch`) + live_pre epoch=1 -> post epoch=2 (identical breach & empty reset)
            idx1 = {"k": 0}
            def snap_ident():
                idx1["k"] += 1
                if idx1["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": [{"seq": 1, "reason": "IDENTICAL_BREACH"}]}
                return {"epoch": 2, "estop": False, "incidents": [{"seq": 1, "reason": "IDENTICAL_BREACH"}]}
            r1 = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: {"ok": True},
                world_snapshot_fn=snap_ident,
                baseline_snapshot={"estop": False, "incidents": [{"seq": 1, "reason": "IDENTICAL_BREACH"}]},
            )
            assert r1["ok"] is False and r1["error_code"] == "CRITICAL_INCIDENT_DETECTED" and r1.get("epoch_changed") is True, f"partial baseline masked breach: {r1}"

            idx2 = {"k": 0}
            def snap_empty_ep():
                idx2["k"] += 1
                return {"epoch": 1, "estop": False, "incidents": []} if idx2["k"] <= 2 else {"epoch": 2, "estop": False, "incidents": []}
            r2 = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: {"ok": True},
                world_snapshot_fn=snap_empty_ep,
                baseline_snapshot={"estop": False, "incidents": []},
            )
            assert r2["ok"] is False and r2["error_code"] == "STATE_EPOCH_RESET" and r2.get("epoch_changed") is True, f"partial baseline masked empty reset: {r2}"

            # 2) Cleared-and-reappeared event across baseline -> live_pre ([]) -> post ([E])
            idx3 = {"k": 0}
            def snap_reappear():
                idx3["k"] += 1
                if idx3["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": []}
                return {"epoch": 1, "estop": False, "incidents": [{"seq": 1, "reason": "REAPPEARED_E"}]}
            r3 = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: {"ok": True},
                world_snapshot_fn=snap_reappear,
                baseline_snapshot={"epoch": 1, "estop": False, "incidents": [{"seq": 1, "reason": "REAPPEARED_E"}]},
            )
            assert r3["ok"] is False and r3["error_code"] == "CRITICAL_INCIDENT_DETECTED" and "REAPPEARED_E" in r3["error"], f"reappeared event missed: {r3}"

            # 3) 4301-digit integer (`10**4300`) MUST NOT trigger CPython ValueError in json/repr!
            huge4301 = 10 ** 4300
            idx4 = {"k": 0}
            def snap_4301():
                idx4["k"] += 1
                if idx4["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": []}
                return {"epoch": 1, "estop": True, "incidents": [{"seq": huge4301, "reason": "HUGE_4301_OK"}]}
            r4 = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_4301)
            assert r4["ok"] is False and r4["error_code"] == "ABORT_ESTOP_ACTIVE" and "HUGE_4301_OK" in r4["error"], f"4301-digit int failed: {r4}"

            # 4) Pre-retry new incident or epoch reset (WITHOUT estop) during before_retry MUST stop before 2nd runner call!
            rcalls = {"n": 0}
            st_r = {"epoch": 1, "incidents": []}
            pipe_r = ExecutionGuardPipeline(max_retries=1)
            pipe_r.add_post_verifier("fail_once", lambda c, pre, post: PostVerifyResult(ok=False, should_retry=True, code="RETRY", message="retry"))
            pipe_r.set_before_retry(lambda c, v, a: st_r.update({"epoch": 2}))
            r5 = pipe_r.execute_guarded(
                {},
                lambda _c: (rcalls.update({"n": rcalls["n"] + 1}) or {"ok": True}),
                world_snapshot_fn=lambda: {"epoch": st_r["epoch"], "estop": False, "incidents": list(st_r["incidents"])},
            )
            assert r5["ok"] is False and r5["error_code"] == "STATE_EPOCH_RESET" and rcalls["n"] == 1 and r5.get("epoch_changed") is True, f"pre-retry reset ran 2nd attempt: {r5} calls={rcalls['n']}"
            return "缺 epoch 残缺基线保留实时换代检测 + 事件清空重现检测 + 4301 位整数零 ValueError 序列化 + 重试前非急停重置零二次执行"
        run_test("H26", "残缺基线两段独立核验 + 4301 位整数安全序列化 + 重试前换代门禁回归", h26)

        # H27: 4b8a Regressions — Deep nested events (>16 depth, no seq), transient Phase-0 incident disappearance (W04/A02),
        #      intermittent omitted epoch (A04/R04), huge 4301-digit epoch (X01/X02), & circular event safety
        def h27():
            def make_deep_evt(depth: int, leaf_val: int) -> dict:
                d = {"leaf": leaf_val}
                for _ in range(depth):
                    d = {"nested": d}
                return {"reason": "SENSOR", "details": d}

            # 1) Depth-17 & Depth-25 nested leaf change without top-level seq MUST be detected pre-exec (0 calls) AND post-exec (1 call)!
            for d_lvl in (17, 25):
                c_pre = {"n": 0}
                base_d = {"epoch": 1, "estop": False, "incidents": [make_deep_evt(d_lvl, 1)]}
                live_d = {"epoch": 1, "estop": False, "incidents": [make_deep_evt(d_lvl, 2)]}
                r_pre = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                    {},
                    lambda _c: (c_pre.update({"n": c_pre["n"] + 1}) or {"ok": True}),
                    world_snapshot_fn=lambda: live_d,
                    baseline_snapshot=base_d,
                )
                assert r_pre["ok"] is False and r_pre["error_code"] == "CRITICAL_INCIDENT_DETECTED" and c_pre["n"] == 0, f"depth {d_lvl} pre-exec missed: {r_pre}"

                s_post = {"k": 0}
                def snap_post(_d=d_lvl):
                    s_post["k"] += 1
                    return {"epoch": 1, "estop": False, "incidents": [make_deep_evt(_d, 1 if s_post["k"] <= 2 else 2)]}
                r_post = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_post)
                assert r_post["ok"] is False and r_post["error_code"] == "CRITICAL_INCIDENT_DETECTED", f"depth {d_lvl} post-exec missed: {r_post}"

            # 2) W04 / A02: Transient incident observed on first sample (Phase 0) that disappears before Phase 2 MUST abort with 0 runner calls!
            c_w04 = {"n": 0}
            k_w04 = {"k": 0}
            def snap_w04():
                k_w04["k"] += 1
                if k_w04["k"] == 1:
                    return {"epoch": 1, "estop": False, "incidents": [{"seq": 9, "reason": "TRANSIENT_P0_FAULT"}]}
                return {"epoch": 1, "estop": False, "incidents": []}
            r_w04 = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {},
                lambda _c: (c_w04.update({"n": c_w04["n"] + 1}) or {"ok": True}),
                world_snapshot_fn=snap_w04,
                baseline_snapshot={"epoch": 1, "estop": False, "incidents": []},
            )
            assert r_w04["ok"] is False and r_w04["error_code"] == "CRITICAL_INCIDENT_DETECTED" and c_w04["n"] == 0 and "TRANSIENT_P0_FAULT" in r_w04["error"], f"W04 transient missed: {r_w04}"

            # 3) A04 & R04: Intermittent omitted `epoch` MUST NOT erase last known epoch!
            c_a04 = {"n": 0}
            k_a04 = {"k": 0}
            def snap_a04():
                k_a04["k"] += 1
                return {"epoch": 2, "estop": False, "incidents": []} if k_a04["k"] == 1 else {"estop": False, "incidents": []}
            r_a04 = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {},
                lambda _c: (c_a04.update({"n": c_a04["n"] + 1}) or {"ok": True}),
                world_snapshot_fn=snap_a04,
                baseline_snapshot={"epoch": 1, "estop": False, "incidents": []},
            )
            assert r_a04["ok"] is False and r_a04["error_code"] == "STATE_EPOCH_RESET" and c_a04["n"] == 0 and r_a04.get("epoch_changed") is True, f"A04 omitted epoch missed: {r_a04}"

            c_r04 = {"n": 0}
            k_r04 = {"k": 0}
            def snap_r04():
                k_r04["k"] += 1
                if k_r04["k"] <= 2:
                    return {"epoch": 1, "estop": False, "incidents": []}
                if k_r04["k"] == 3:
                    return {"estop": False, "incidents": []}
                return {"epoch": 2, "estop": False, "incidents": []}
            pipe_r04 = ExecutionGuardPipeline(max_retries=1)
            pipe_r04.add_post_verifier("fail_once", lambda c, pre, post: PostVerifyResult(ok=False, should_retry=True, code="RETRY", message="retry"))
            r_r04 = pipe_r04.execute_guarded(
                {},
                lambda _c: (c_r04.update({"n": c_r04["n"] + 1}) or {"ok": True}),
                world_snapshot_fn=snap_r04,
            )
            assert r_r04["ok"] is False and r_r04["error_code"] == "STATE_EPOCH_RESET" and c_r04["n"] == 1 and r_r04.get("epoch_changed") is True, f"R04 retry omitted epoch missed: {r_r04}"

            # 4) X01 & X02: Huge 4301-digit `epoch = 10**4300` MUST return structured result with ZERO ValueError!
            huge_ep = 10 ** 4300
            r_x01 = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: {"ok": True},
                world_snapshot_fn=lambda: {"epoch": huge_ep, "estop": True, "incidents": []},
                baseline_snapshot={"epoch": 1, "estop": False, "incidents": []},
            )
            assert r_x01["ok"] is False and r_x01["error_code"] == "ABORT_ESTOP_ACTIVE" and r_x01.get("epoch_changed") is True, f"X01 huge epoch failed: {r_x01}"

            k_x02 = {"k": 0}
            def snap_x02():
                k_x02["k"] += 1
                return {"epoch": 1, "estop": False, "incidents": []} if k_x02["k"] <= 2 else {"epoch": huge_ep, "estop": False, "incidents": []}
            r_x02 = ExecutionGuardPipeline(max_retries=0).execute_guarded({}, lambda _c: {"ok": True}, world_snapshot_fn=snap_x02)
            assert r_x02["ok"] is False and r_x02["error_code"] == "STATE_EPOCH_RESET" and r_x02.get("epoch_changed") is True, f"X02 huge epoch failed: {r_x02}"

            # 5) Circular payload safety (no RecursionError / hang)
            cyc: dict = {"reason": "CYC_EVT"}
            cyc["self"] = cyc
            k_cyc = {"k": 0}
            r_cyc = ExecutionGuardPipeline(max_retries=0).execute_guarded(
                {}, lambda _c: {"ok": True},
                world_snapshot_fn=lambda: (k_cyc.update({"k": k_cyc["k"] + 1}) or {"epoch": 1, "estop": False, "incidents": [] if k_cyc["k"] <= 2 else [cyc]}),
            )
            assert r_cyc["ok"] is False and r_cyc["error_code"] == "CRITICAL_INCIDENT_DETECTED", f"circular event failed: {r_cyc}"
            return "17/25层深嵌套无截断比对 + Phase0 瞬态事件留痕(W04/A02) + 间歇缺 epoch 保活(A04/R04) + 10**4300 超长代次零 ValueError + 自循环载荷免疫"
        run_test("H27", "深层事件无截断比对 + 首次瞬态事件留痕 + 间歇缺代次保活 + 4301位代次回归", h27)

        print(f"\n=== RESULT: {len(results)}/{len(results)} PASSED ===")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
