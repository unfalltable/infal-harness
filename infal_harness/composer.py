#!/usr/bin/env python3
"""
Multi-Step Atomic Plan Composer (`infal_harness.composer`)
==========================================================

Implements Task != Skill orchestration for Cloud/Local LLM agents:
  - Composite / multi-step tasks are decomposed into an ordered sequence of parameterized
    atomic `PlanStep`s instead of minting bespoke composite skills.
  - Supports **per-step dynamic argument resolution** (`arg_resolver(step, live_world_state)`).
  - Atomic pre-validation across ALL steps via `DecisionGate` before Step 1 runs.
  - Strictly checks `ExecutionCancelToken` and `signal_provider` (`RuntimeSignal`) before each step.
  - Zero Vault Bloat: NEVER writes a bespoke composite skill to the permanent Skill Vault.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from .decision_gate import DecisionGate, IntentAction, materialize_entity_ids
from .guards import ExecutionCancelToken, SignalProviderFn, is_signal_halted


@dataclass
class PlanStep:
    """One atomic capability invocation inside a multi-step `COMPOSE` plan."""
    skill_id: str
    utterance: str = ""
    decision: str = "REUSE"  # "REUSE" | "SYNTHESIZE" | "EXECUTE" | "HOLD_NO_OP" | "CLARIFY" | "REFUSE" | "ESTOP"
    args: List[str] = field(default_factory=list)
    symbol_refs: Dict[str, Any] = field(default_factory=dict)
    skill_title: str = ""
    skill_description: str = ""
    skill_scope: str = "atomic_reusable"
    cacheable: bool = True
    requires_target: bool = False
    target_id: Optional[str] = None
    destination_entity_id: Optional[str] = None


class PlanComposer:
    """
    Executes multi-step atomic plans cleanly on top of `InfalHarness` without creating
    one-off composite skills or embedding domain NLP heuristics.
    """

    def __init__(
        self,
        memory: Any = None,
        decision_gate: Optional[DecisionGate] = None,
    ) -> None:
        self.memory = memory
        self.decision_gate = decision_gate
        self.composed_tasks_executed: int = 0

    def execute_plan(
        self,
        goal_utterance: str,
        steps: Sequence[PlanStep],
        step_executor: Callable[[PlanStep, int, int], Dict[str, Any]],
        *,
        world_state_provider: Optional[Callable[[], Dict[str, Any]]] = None,
        signal_provider: Optional[SignalProviderFn] = None,
        valid_entity_ids: Optional[Sequence[Any]] = None,
        arg_resolver: Optional[Callable[[PlanStep, Dict[str, Any]], Sequence[str]]] = None,
        fail_fast: bool = True,
        cancel_token: Optional[ExecutionCancelToken] = None,
        expected_generation: Optional[int] = None,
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

        # Materialize one-shot iterables safely once so outer & per-step validations see identical IDs without TypeError/RuntimeError
        eff_entity_ids, mat_err = materialize_entity_ids(valid_entity_ids)
        if mat_err is not None:
            return {
                "ok": False,
                "blocked": True,
                "runtime_estop_triggered": False,
                "composed_plan": True,
                "step_count": total,
                "steps": [],
                "error_code": "ADAPTER_CONTRACT_VIOLATION",
                "error": mat_err,
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            }
        hold_step_indices: set[int] = set()
        # Atomic pre-validation across ALL steps via DecisionGate BEFORE Step 1 runs!
        gate = self.decision_gate
        for s_idx, st in enumerate(steps, start=1):
            raw_dec = st.decision
            if not isinstance(raw_dec, str) or not raw_dec.strip():
                if gate is not None:
                    sv = gate.validate_decision({"decision": raw_dec, "skill_id": st.skill_id}, eff_entity_ids, record_stats=False)
                    return {
                        "ok": False,
                        "blocked": True,
                        "runtime_estop_triggered": False,
                        "composed_plan": True,
                        "step_count": total,
                        "steps": [],
                        "error_code": sv.code,
                        "error": f"多步计划第 {s_idx} 步决策字段非法：{sv.reason}（整单拒绝，零动作）。",
                        "decision": sv.to_dict(),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    }
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": False,
                    "composed_plan": True,
                    "step_count": total,
                    "steps": [],
                    "error_code": "INVALID_DECISION_PAYLOAD",
                    "error": f"多步计划第 {s_idx} 步 decision 必须为非空字符串（整单拒绝，零动作）。",
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                }
            dec_up = raw_dec.strip().upper()
            if dec_up == "HOLD_NO_OP":
                hold_step_indices.add(s_idx)
                continue
            step_payload: Dict[str, Any] = {
                "decision": dec_up,
                "skill_id": st.skill_id,
                "requires_target": st.requires_target,
            }
            if st.target_id is not None:
                step_payload["target_id"] = st.target_id
            if st.destination_entity_id is not None:
                step_payload["destination_entity_id"] = st.destination_entity_id
            if gate is not None:
                sv = gate.validate_decision(step_payload, eff_entity_ids, record_stats=False)
                if not sv.allowed:
                    return {
                        "ok": False,
                        "blocked": True,
                        "runtime_estop_triggered": sv.action == IntentAction.ESTOP.value or sv.code == "ADAPTER_CONTRACT_VIOLATION",
                        "composed_plan": True,
                        "step_count": total,
                        "steps": [],
                        "error_code": sv.code,
                        "error": f"多步计划第 {s_idx} 步未通过决策契约门禁：{sv.reason}（整单拒绝，零动作）。",
                        "decision": sv.to_dict(),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    }
            elif dec_up in ("CLARIFY", "REFUSE", "ESTOP") or not str(st.skill_id or "").strip():
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": dec_up == "ESTOP",
                    "composed_plan": True,
                    "step_count": total,
                    "steps": [],
                    "error_code": "COMPOUND_STEP_CLARIFY_REQUIRED",
                    "error": f"多步计划第 {s_idx} 步需要澄清或缺少技能 ID，整单提前拒绝（零动作）。",
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                }

        step_results: List[Dict[str, Any]] = []
        all_ok = True
        any_blocked = False
        any_estop = False
        reused_all = True
        abort_code = ""
        abort_error = ""

        for idx, step in enumerate(steps, start=1):
            if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
                all_ok = False
                any_blocked = True
                any_estop = True
                abort_code = "ABORT_ESTOP_ACTIVE"
                abort_error = f"多步计划第 {idx} 步执行前被抢占取消。"
                break
            if signal_provider is not None:
                try:
                    raw_sig = signal_provider()
                except Exception as exc:
                    all_ok = False
                    any_blocked = True
                    any_estop = True
                    abort_code = "ADAPTER_CONTRACT_VIOLATION"
                    abort_error = f"ADAPTER_CONTRACT_VIOLATION: signal_provider 异常 ({type(exc).__name__})"
                    break
                halted, sig_err = is_signal_halted(raw_sig)
                if sig_err is not None:
                    all_ok = False
                    any_blocked = True
                    any_estop = True
                    abort_code = "ADAPTER_CONTRACT_VIOLATION"
                    abort_error = sig_err
                    break
                if halted:
                    all_ok = False
                    any_blocked = True
                    any_estop = True
                    abort_code = "ABORT_ESTOP_ACTIVE"
                    abort_error = f"多步计划第 {idx} 步执行前检测到系统停机/急停锁存。"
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

            live_state = world_state_provider() if world_state_provider is not None else (
                self.memory.get_world_state().get("snapshot", {}) if self.memory is not None else {}
            )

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
                    requires_target=step.requires_target,
                    target_id=step.target_id,
                    destination_entity_id=step.destination_entity_id,
                )

            # Final cancel re-check IMMEDIATELY before invoking step_executor (catches cancellation
            # raised during signal_provider(), world_state_provider(), or arg_resolver()!).
            if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
                all_ok = False
                any_blocked = True
                any_estop = True
                abort_code = "ABORT_ESTOP_ACTIVE"
                abort_error = f"多步计划第 {idx} 步调用执行器前被抢占取消。"
                break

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
        summary: Dict[str, Any] = {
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
        if abort_code:
            summary["error_code"] = abort_code
            summary["error"] = abort_error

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
