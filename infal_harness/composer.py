#!/usr/bin/env python3
"""
Multi-Step Atomic Plan Composer (`infal_harness.composer`)
==========================================================

Implements Task != Skill orchestration:
  - Composite / multi-step tasks are decomposed into an ordered sequence of parameterized
    atomic `PlanStep`s instead of minting bespoke composite skills.
  - Supports **per-step dynamic argument resolution** (`arg_resolver(step, live_world_state)`):
    even if live state changes between Step 1 and Step 2, Step 2 re-reads Tier 0 live world
    state to compute fresh runtime arguments!
  - Live Vault visibility across steps: if Step 1 distills a missing pure atomic skill,
    Step 2..N automatically hit the Vault immediately (`0ms` synthesis).
  - Strict Fail-Fast: halts immediately on the first blocked/failed step.
  - Zero Vault Bloat: NEVER writes a bespoke composite skill to the permanent Skill Vault.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from .clarification import IntentAction, IntentClarificationGate
from .guards import ExecutionCancelToken, is_world_estopped


@dataclass
class PlanStep:
    """One atomic capability invocation inside a multi-step `COMPOSE` plan."""
    skill_id: str
    utterance: str = ""
    decision: str = "REUSE"  # "REUSE" | "SYNTHESIZE"
    args: List[str] = field(default_factory=list)
    symbol_refs: Dict[str, Any] = field(default_factory=dict)
    skill_title: str = ""
    skill_description: str = ""
    skill_scope: str = "atomic_reusable"
    cacheable: bool = True


class PlanComposer:
    """
    Executes multi-step atomic plans cleanly on top of `InfalHarness` without creating
    one-off composite skills or hardcoding multi-step coordinates.
    """

    def __init__(
        self,
        memory: Any = None,
        intent_gate: Optional[IntentClarificationGate] = None,
        *,
        state_inspector: Optional[Callable[[Optional[Dict[str, Any]]], bool]] = None,
    ) -> None:
        self.memory = memory
        self.intent_gate = intent_gate
        self.state_inspector = state_inspector
        self.composed_tasks_executed: int = 0

    def execute_plan(
        self,
        goal_utterance: str,
        steps: Sequence[PlanStep],
        step_executor: Callable[[PlanStep, int, int], Dict[str, Any]],
        *,
        world_state_provider: Optional[Callable[[], Dict[str, Any]]] = None,
        arg_resolver: Optional[Callable[[PlanStep, Dict[str, Any]], Sequence[str]]] = None,
        fail_fast: bool = True,
        cancel_token: Optional[ExecutionCancelToken] = None,
        expected_generation: Optional[int] = None,
        state_inspector: Optional[Callable[[Optional[Dict[str, Any]]], bool]] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        total = len(steps)
        if total == 0:
            return {
                "ok": False,
                "composed_plan": True,
                "step_count": 0,
                "steps": [],
                "error": "EMPTY_COMPOSE_PLAN",
                "elapsed_ms": 0.0,
            }

        hold_step_indices: set[int] = set()
        # Atomic pre-validation across ALL steps via IntentClarificationGate BEFORE Step 1 runs!
        if self.intent_gate is not None:
            init_state = world_state_provider() if world_state_provider is not None else (
                self.memory.get_world_state().get("snapshot", {}) if self.memory is not None else {}
            )
            known_ents = init_state.get("objects") if isinstance(init_state, dict) else None
            if goal_utterance:
                gv = self.intent_gate.evaluate_utterance(goal_utterance, known_ents)
                if (not gv.allowed) or gv.action == IntentAction.HOLD_NO_OP.value:
                    return {
                        "ok": gv.action == IntentAction.HOLD_NO_OP.value,
                        "blocked": not gv.allowed,
                        "runtime_estop_triggered": gv.action == IntentAction.ESTOP.value,
                        "composed_plan": True,
                        "step_count": total,
                        "steps": [],
                        "error_code": gv.code,
                        "error": gv.reason,
                        "clarification": gv.to_dict(),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    }
            for s_idx, st in enumerate(steps, start=1):
                if str(st.decision or "").strip().upper() == "CLARIFY" or not str(st.skill_id or "").strip():
                    return {
                        "ok": False,
                        "blocked": True,
                        "composed_plan": True,
                        "step_count": total,
                        "steps": [],
                        "error_code": "COMPOUND_STEP_CLARIFY_REQUIRED",
                        "error": f"多步计划第 {s_idx} 步需要澄清或缺少技能 ID，整单提前拒绝（零动作）。",
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    }
                if st.utterance:
                    sv = self.intent_gate.evaluate_utterance(st.utterance, known_ents, record_stats=False)
                    if sv.action == IntentAction.HOLD_NO_OP.value:
                        hold_step_indices.add(s_idx)
                        continue
                    if not sv.allowed:
                        return {
                            "ok": False,
                            "blocked": True,
                            "runtime_estop_triggered": sv.action == IntentAction.ESTOP.value,
                            "composed_plan": True,
                            "step_count": total,
                            "steps": [],
                            "error_code": sv.code,
                            "error": f"多步计划第 {s_idx} 步未通过意图澄清门禁：{sv.reason}（整单拒绝，零动作）。",
                            "clarification": sv.to_dict(),
                            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                        }

        step_results: List[Dict[str, Any]] = []
        all_ok = True
        any_blocked = False
        any_estop = False
        reused_all = True

        eff_inspector = state_inspector if state_inspector is not None else self.state_inspector
        for idx, step in enumerate(steps, start=1):
            live_state = world_state_provider() if world_state_provider is not None else (
                self.memory.get_world_state().get("snapshot", {}) if self.memory is not None else {}
            )
            if (cancel_token is not None and cancel_token.is_cancelled(expected_generation)) or is_world_estopped(live_state, state_inspector=eff_inspector):
                all_ok = False
                any_blocked = True
                any_estop = True
                break

            if idx in hold_step_indices:
                step_results.append({
                    "step": idx,
                    "utterance": step.utterance or goal_utterance,
                    "skill_id": step.skill_id,
                    "args": list(step.args),
                    "reused_from_vault": True,
                    "ok": True,
                    "blocked": False,
                    "runtime_estop_triggered": False,
                    "action": IntentAction.HOLD_NO_OP.value,
                    "elapsed_ms": 0.0,
                    "raw": {"ok": True, "action": IntentAction.HOLD_NO_OP.value},
                })
                continue

            # Per-step dynamic re-sensing: refresh live world state & re-resolve symbolic object refs BEFORE executing step!
            if arg_resolver is not None:
                resolved_args = list(arg_resolver(step, live_state))
                step = PlanStep(
                    skill_id=step.skill_id,
                    utterance=step.utterance,
                    decision=step.decision,
                    args=[str(a) for a in resolved_args],
                    symbol_refs=dict(step.symbol_refs),
                    skill_title=step.skill_title,
                    skill_description=step.skill_description,
                    skill_scope=step.skill_scope,
                    cacheable=step.cacheable,
                )

            st_t0 = time.monotonic()
            res = step_executor(step, idx, total)
            st_ms = round((time.monotonic() - st_t0) * 1000, 1)
            ok_step = bool(res.get("ok"))
            blk_step = bool(res.get("blocked"))
            estop_step = bool(res.get("runtime_estop_triggered"))
            reused_step = bool(res.get("reused_from_vault"))

            if not reused_step:
                reused_all = False

            step_results.append({
                "step": idx,
                "utterance": step.utterance or goal_utterance,
                "skill_id": res.get("skill_id") or step.skill_id,
                "args": list(step.args),
                "reused_from_vault": reused_step,
                "ok": ok_step,
                "blocked": blk_step,
                "runtime_estop_triggered": estop_step,
                "elapsed_ms": res.get("elapsed_ms", st_ms),
                "raw": res,
            })

            if not ok_step:
                all_ok = False
                any_blocked = any_blocked or blk_step
                any_estop = any_estop or estop_step
                if fail_fast:
                    break

        self.composed_tasks_executed += 1
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        summary = {
            "ok": all_ok,
            "blocked": any_blocked,
            "runtime_estop_triggered": any_estop,
            "composed_plan": True,
            "goal_utterance": goal_utterance,
            "step_count": len(step_results),
            "planned_steps": total,
            "reused_from_vault": reused_all,
            "steps": step_results,
            "elapsed_ms": elapsed_ms,
        }

        if self.memory is not None:
            try:
                used = "->".join(s["skill_id"] for s in step_results)
                self.memory.append_turn(
                    utterance=goal_utterance,
                    skill_id=f"compose({len(step_results)})",
                    ok=all_ok,
                    blocked=any_blocked,
                    summary=f"COMPOSE {len(step_results)}/{total} steps ({used})",
                )
                self.memory.record_episode(
                    utterance=goal_utterance,
                    skill_id=f"compose({used})",
                    ok=all_ok,
                    blocked=any_blocked,
                    is_incident=any_estop,
                    detail={"step_count": len(step_results), "elapsed_ms": elapsed_ms},
                )
            except Exception:
                pass

        return summary
