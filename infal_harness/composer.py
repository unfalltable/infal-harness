#!/usr/bin/env python3
"""
Multi-Step Atomic Plan Composer (`infal_harness.composer`)
==========================================================

Implements Task != Skill orchestration:
  - Composite / multi-step tasks (e.g., "move bottle left, then stack cube on cup", or
    "swap cup and bottle via temporary empty staging spot") are decomposed into an ordered
    sequence of parameterized atomic `PlanStep`s instead of minting bespoke composite skills.
  - Supports **per-step dynamic argument resolution** (`arg_resolver(step, live_world_state)`):
    even if an object moves between Step 1 and Step 2, Step 2 re-reads Tier 0 live world state
    to compute fresh runtime coordinates!
  - Live Vault visibility across steps: if Step 1 distills a missing pure atomic skill
    (e.g. `skill_pick_and_place`), Step 2..N automatically hit the Vault immediately (`0ms` synthesis).
  - Strict Fail-Fast: halts immediately on the first blocked/failed step.
  - Zero Vault Bloat: NEVER writes a bespoke composite skill to the permanent Skill Vault.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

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

    def __init__(self, memory: Any = None) -> None:
        self.memory = memory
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

        step_results: List[Dict[str, Any]] = []
        all_ok = True
        any_blocked = False
        any_estop = False
        reused_all = True

        for idx, step in enumerate(steps, start=1):
            live_state = world_state_provider() if world_state_provider is not None else (
                self.memory.get_world_state().get("snapshot", {}) if self.memory is not None else {}
            )
            if (cancel_token is not None and cancel_token.is_cancelled(expected_generation)) or is_world_estopped(live_state):
                all_ok = False
                any_blocked = True
                any_estop = True
                break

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
