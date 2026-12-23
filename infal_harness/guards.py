#!/usr/bin/env python3
"""
Pluggable Pre-Execute Interlocks & Post-Execute Closed-Loop Verification Pipeline (`infal_harness.guards`)
==========================================================================================================

Decouples the universal lifecycle safety harness from domain-specific physical/business rules:
  1. `pre_interlocks`: Deterministic hooks evaluated BEFORE executing any Infal skill
     (e.g., cargo-safety stowage on task interruption, stack-stability unstacking,
      ground-truth support-surface drop height check, or financial account balance pre-lock).
     Any interlock returning `blocked=True` aborts immediately with ZERO execution.
  2. `runner_fn`: Executes the verified Infal skill inside the TCB sandbox.
  3. `post_verifiers`: Closed-loop state verifiers evaluated AFTER clean execution
     (e.g., vision grasp-slip detection or database post-condition audit).
     If a verifier detects a recoverable failure (`should_retry=True`) and retries remain:
       - Invokes optional `before_retry_fn` (e.g., re-open empty closed gripper);
       - Re-executes up to `max_retries` and re-verifies;
       - Fails HARD (`ok=False, blocked=True`) if recovery still fails — NEVER fakes success!
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class InterlockResult:
    ok: bool = True
    blocked: bool = False
    code: str = ""
    message: str = ""
    stage_name: str = ""
    elapsed_ms: float = 0.0
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PostVerifyResult:
    ok: bool = True
    should_retry: bool = False
    code: str = ""
    message: str = ""
    stage_name: str = ""
    details: Dict[str, Any] = field(default_factory=dict)


PreInterlockFn = Callable[[Dict[str, Any]], InterlockResult]
PostVerifierFn = Callable[[Dict[str, Any], Dict[str, Any], Dict[str, Any]], PostVerifyResult]
BeforeRetryFn = Callable[[Dict[str, Any], PostVerifyResult, int], None]


class ExecutionGuardPipeline:
    """
    Universal closed-loop execution guard:
      pre_interlocks -> run verified Infal skill -> post_verifiers (+ bounded auto-retry recovery).
    """

    def __init__(self, max_retries: int = 1, governance: Optional[Any] = None) -> None:
        self.max_retries = max(0, int(max_retries))
        self.governance = governance
        self._pre_interlocks: List[Tuple[str, PreInterlockFn]] = []
        self._post_verifiers: List[Tuple[str, PostVerifierFn]] = []
        self._before_retry: Optional[BeforeRetryFn] = None

    def add_pre_interlock(self, name: str, fn: PreInterlockFn) -> None:
        self._pre_interlocks.append((name, fn))

    def add_post_verifier(self, name: str, fn: PostVerifierFn) -> None:
        self._post_verifiers.append((name, fn))

    def set_before_retry(self, fn: Optional[BeforeRetryFn]) -> None:
        self._before_retry = fn

    def execute_guarded(
        self,
        context: Dict[str, Any],
        runner_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
        *,
        world_snapshot_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        stages: List[Dict[str, Any]] = []

        # Phase 1: Deterministic Pre-Execution Interlocks
        for name, fn in self._pre_interlocks:
            t0 = time.monotonic()
            res = fn(context)
            ms = res.elapsed_ms if res.elapsed_ms > 0 else round((time.monotonic() - t0) * 1000, 1)
            if res.stage_name or res.message or res.blocked or not res.ok:
                stages.append({
                    "name": res.stage_name or name,
                    "ok": bool(res.ok and not res.blocked),
                    "ms": ms,
                    "code": res.code,
                    "detail": res.message,
                })
            if res.blocked or not res.ok:
                return {
                    "ok": False,
                    "blocked": True,
                    "error_code": res.code or "PRE_INTERLOCK_BLOCKED",
                    "error": res.message,
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }

        # Phase 2 & 3: Execute + Closed-Loop Post-Verification + Bounded Auto-Retry
        pre_snap = world_snapshot_fn() if world_snapshot_fn is not None else {}
        retries_done = 0
        last_exec: Dict[str, Any] = {}

        while True:
            last_exec = runner_fn(context)
            if not last_exec.get("ok"):
                return {
                    "ok": False,
                    "blocked": bool(last_exec.get("blocked")),
                    "error_code": str(last_exec.get("error_code") or "EXECUTION_FAILED"),
                    "error": str(last_exec.get("error") or last_exec.get("stderr") or ""),
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }

            post_snap = world_snapshot_fn() if world_snapshot_fn is not None else {}
            failed_v: Optional[PostVerifyResult] = None
            failed_name = ""
            for vname, vfn in self._post_verifiers:
                vres = vfn(context, pre_snap, post_snap)
                if not vres.ok:
                    failed_v = vres
                    failed_name = vname
                    break

            if failed_v is None:
                if retries_done > 0:
                    stages.append({
                        "name": "🔁 闭环自检与自动重试恢复",
                        "ok": True,
                        "ms": 0.0,
                        "code": "CLOSED_LOOP_RECOVERED",
                        "detail": f"闭环校验检测到瞬态故障后已自动重试 {retries_done} 次并恢复成功",
                    })
                return {
                    "ok": True,
                    "blocked": False,
                    "error_code": "",
                    "error": "",
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }

            estop_active = bool(post_snap.get("estop") or (isinstance(post_snap.get("arm"), dict) and post_snap["arm"].get("estop")))
            allow_retry = False
            retry_verdict: Optional[Dict[str, Any]] = None
            if self.governance is not None:
                retry_verdict = self.governance.decide_retry(
                    retries_done=retries_done,
                    declared_max_retries=self.max_retries,
                    recoverable=bool(failed_v.should_retry),
                    estop_active=estop_active,
                )
                allow_retry = bool(retry_verdict.get("retry"))
            else:
                allow_retry = (not estop_active) and bool(failed_v.should_retry) and (retries_done < self.max_retries)

            if allow_retry:
                retries_done += 1
                if self._before_retry is not None:
                    self._before_retry(context, failed_v, retries_done)
                continue

            fail_code = (
                str(retry_verdict.get("code"))
                if (retry_verdict is not None and retry_verdict.get("code") == "ABORT_ESTOP_ACTIVE")
                else (failed_v.code or "POST_VERIFY_FAILED")
            )
            stages.append({
                "name": failed_v.stage_name or f"🚨 闭环校验失败 ({failed_name})",
                "ok": False,
                "ms": 0.0,
                "code": fail_code,
                "detail": failed_v.message,
            })
            return {
                "ok": False,
                "blocked": True,
                "error_code": fail_code,
                "error": failed_v.message,
                "stages": stages,
                "retries": retries_done,
                "governance_verdict": retry_verdict,
                "execution": last_exec,
            }
