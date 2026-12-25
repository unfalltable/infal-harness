#!/usr/bin/env python3
"""
Pluggable Pre-Execute Interlocks & Post-Execute Closed-Loop Verification Pipeline (`infal_harness.guards`)
==========================================================================================================

Decouples the universal lifecycle safety harness from domain-specific rules:
  1. `pre_interlocks`: Deterministic hooks evaluated BEFORE executing any Infal skill
     (domain invariants are registered externally via `add_pre_interlock`).
     Any interlock returning `blocked=True` aborts immediately with ZERO execution.
  2. `runner_fn`: Executes the verified Infal skill inside the TCB sandbox.
  3. `post_verifiers`: Closed-loop state verifiers evaluated AFTER clean execution
     (domain telemetry / post-condition audits are registered externally via `add_post_verifier`).
     If a verifier detects a recoverable failure (`should_retry=True`) and retries remain:
       - Invokes optional `before_retry_fn` recovery hook;
       - Re-executes up to `max_retries` and re-verifies;
       - Fails HARD (`ok=False, blocked=True`) if recovery still fails — NEVER fakes success!
  4. `state_inspector` & `incident_extractor`: Optional domain adapters for checking nested
     device/service lockout states and extracting critical fault events from world snapshots.
"""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .clarification import ClarificationVerdict, IntentAction, IntentClarificationGate


StateInspectorFn = Callable[[Optional[Dict[str, Any]]], bool]
IncidentExtractorFn = Callable[[Optional[Dict[str, Any]]], Sequence[Any]]


def is_world_estopped(
    snap: Optional[Dict[str, Any]],
    *,
    state_inspector: Optional[StateInspectorFn] = None,
) -> bool:
    """
    Return True if a Tier-0 world snapshot reports an active latched E-stop/halt/lockout state.
    Core inspects only generic top-level keys (`estop`, `halted`, `locked_out`, `halt_mode`,
    `estop_mode`, `estopMode`); domain-nested schemas plug in via `state_inspector`.
    """
    if isinstance(snap, dict):
        if bool(snap.get("estop")) or bool(snap.get("halted")) or bool(snap.get("locked_out")):
            return True
        mode = str(snap.get("halt_mode") or snap.get("estop_mode") or snap.get("estopMode") or "").upper()
        if mode in ("HOLD_BRAKE", "TORQUE_OFF", "LOCKED", "HALTED", "EMERGENCY_STOP"):
            return True
    if state_inspector is not None:
        return bool(state_inspector(snap))
    return False


def _incident_signature(
    snap: Optional[Dict[str, Any]],
    *,
    incident_extractor: Optional[IncidentExtractorFn] = None,
) -> Tuple[int, Any]:
    if incident_extractor is not None:
        evts = list(incident_extractor(snap) or [])
        return (len(evts), evts[-1] if evts else None)
    if not isinstance(snap, dict):
        return (0, None)
    evts_generic: List[Any] = []
    for key in ("incidents", "fault_events"):
        val = snap.get(key)
        if isinstance(val, list):
            evts_generic.extend(val)
    return (len(evts_generic), evts_generic[-1] if evts_generic else None)


class ExecutionCancelToken:
    """
    Thread-safe preemptive cancellation & active subprocess termination primitive.
    Allows an out-of-band E-stop / safety watchdog thread to abort in-flight Infal executions
    immediately without waiting for coarse orchestrator locks.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._procs: List[subprocess.Popen] = []
        self._generation: int = 0
        self._reason: str = ""

    def generation(self) -> int:
        with self._lock:
            return self._generation

    def is_cancelled(self, expected_generation: Optional[int] = None) -> bool:
        with self._lock:
            if expected_generation is not None and self._generation != expected_generation:
                return True
            return self._event.is_set()

    def reason(self) -> str:
        with self._lock:
            return self._reason

    def register_process(self, proc: subprocess.Popen, expected_generation: Optional[int] = None) -> bool:
        """Register an active child process; returns False and terminates immediately if already cancelled."""
        with self._lock:
            cancelled = self._event.is_set() or (
                expected_generation is not None and self._generation != expected_generation
            )
            if not cancelled:
                self._procs.append(proc)
                return True
        self._terminate_proc(proc)
        return False

    def unregister_process(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs = [p for p in self._procs if p is not proc]

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen) -> None:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=0.4)
                except Exception:
                    proc.kill()
        except Exception:
            pass

    def cancel(self, reason: str = "ESTOP_PREEMPTED") -> int:
        """Latch cancellation, bump generation, and immediately terminate all active child processes."""
        with self._lock:
            self._event.set()
            self._generation += 1
            self._reason = reason
            procs = list(self._procs)
            self._procs.clear()
        for proc in procs:
            self._terminate_proc(proc)
        return len(procs)

    def reset(self) -> None:
        with self._lock:
            self._event.clear()
            self._reason = ""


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

    def __init__(
        self,
        max_retries: int = 1,
        governance: Optional[Any] = None,
        intent_gate: Optional[IntentClarificationGate] = None,
        *,
        state_inspector: Optional[StateInspectorFn] = None,
        incident_extractor: Optional[IncidentExtractorFn] = None,
        incident_error_code: str = "CRITICAL_INCIDENT_DETECTED",
    ) -> None:
        self.max_retries = max(0, int(max_retries))
        self.governance = governance
        self.intent_gate = intent_gate
        self.state_inspector = state_inspector
        self.incident_extractor = incident_extractor
        self.incident_error_code = str(incident_error_code or "CRITICAL_INCIDENT_DETECTED")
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
        cancel_token: Optional[ExecutionCancelToken] = None,
        expected_generation: Optional[int] = None,
        intent_verdict: Optional[ClarificationVerdict] = None,
        utterance: Optional[str] = None,
        resolved_intent: Optional[Dict[str, Any]] = None,
        known_entities: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        stages: List[Dict[str, Any]] = []

        # Phase 0: Built-in Latched E-Stop & Preemptive Cancellation Gate (Fail-Closed)
        if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
            msg = f"ABORT_ESTOP_ACTIVE: 执行已被紧急抢占取消 ({cancel_token.reason() or 'ESTOP'})"
            stages.append({
                "name": "🛑 急停抢占门禁 (ABORT_ESTOP_ACTIVE)",
                "ok": False,
                "ms": 0.0,
                "code": "ABORT_ESTOP_ACTIVE",
                "detail": msg,
            })
            return {
                "ok": False,
                "blocked": True,
                "runtime_estop_triggered": True,
                "error_code": "ABORT_ESTOP_ACTIVE",
                "error": msg,
                "stages": stages,
                "retries": 0,
                "execution": None,
            }

        pre_snap = world_snapshot_fn() if world_snapshot_fn is not None else {}
        if is_world_estopped(pre_snap, state_inspector=self.state_inspector):
            gov_verdict = None
            if self.governance is not None:
                gov_verdict = self.governance.decide_retry(
                    retries_done=0,
                    declared_max_retries=self.max_retries,
                    recoverable=False,
                    estop_active=True,
                )
            msg = "ESTOP_LATCHED: 目标系统当前处于急停/安全锁存态，未经显式复位禁止执行任何操作！"
            stages.append({
                "name": "🛑 急停锁存硬门禁 (ABORT_ESTOP_ACTIVE)",
                "ok": False,
                "ms": 0.0,
                "code": "ABORT_ESTOP_ACTIVE",
                "detail": msg,
            })
            return {
                "ok": False,
                "blocked": True,
                "runtime_estop_triggered": True,
                "error_code": "ABORT_ESTOP_ACTIVE",
                "error": msg,
                "stages": stages,
                "retries": 0,
                "governance_verdict": gov_verdict,
                "execution": None,
            }

        # Phase 0.5: Mandatory Runtime Intent Clarification & Fail-Closed Disambiguation Gate
        active_gate = self.intent_gate
        eff_verdict = intent_verdict
        if eff_verdict is None and active_gate is not None:
            raw_utt = utterance if utterance is not None else context.get("utterance")
            ents = known_entities if known_entities is not None else (
                pre_snap.get("objects") if isinstance(pre_snap, dict) else None
            )
            if isinstance(raw_utt, str) and raw_utt.strip():
                v_utt = active_gate.evaluate_utterance(raw_utt, ents)
                if (not v_utt.allowed) or v_utt.action == IntentAction.HOLD_NO_OP.value:
                    eff_verdict = v_utt
            if eff_verdict is None:
                res_int = resolved_intent if resolved_intent is not None else context.get("resolved_intent")
                if isinstance(res_int, dict):
                    v_int = active_gate.validate_resolved_intent(res_int, ents)
                    if not v_int.allowed:
                        eff_verdict = v_int

        if eff_verdict is not None:
            if eff_verdict.action == IntentAction.HOLD_NO_OP.value:
                stages.append({
                    "name": f"🛡️ 意图保静门禁 ({eff_verdict.code})",
                    "ok": True,
                    "ms": 0.0,
                    "code": eff_verdict.code,
                    "detail": eff_verdict.reason,
                })
                return {
                    "ok": True,
                    "blocked": False,
                    "action": IntentAction.HOLD_NO_OP.value,
                    "clarification": eff_verdict.to_dict(),
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }
            if not eff_verdict.allowed:
                is_estop = eff_verdict.action == IntentAction.ESTOP.value
                stages.append({
                    "name": f"💬 意图消歧/澄清门禁 ({eff_verdict.code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": eff_verdict.code,
                    "detail": eff_verdict.reason,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": is_estop,
                    "error_code": eff_verdict.code,
                    "error": eff_verdict.reason,
                    "clarification": eff_verdict.to_dict(),
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }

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

        # Phase 2 & 3: Execute + Built-in E-Stop/Incident Audit + Closed-Loop Post-Verification + Bounded Auto-Retry
        pre_snap = world_snapshot_fn() if world_snapshot_fn is not None else pre_snap
        pre_incidents = _incident_signature(pre_snap, incident_extractor=self.incident_extractor)
        retries_done = 0
        last_exec: Dict[str, Any] = {}

        while True:
            if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
                msg = f"ABORT_ESTOP_ACTIVE: 运行前检测到急停抢占 ({cancel_token.reason() or 'ESTOP'})"
                stages.append({
                    "name": "🛑 急停抢占门禁 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec or None,
                }

            last_exec = runner_fn(context)
            post_snap = world_snapshot_fn() if world_snapshot_fn is not None else {}
            post_estop = is_world_estopped(post_snap, state_inspector=self.state_inspector)
            post_cancelled = bool(cancel_token is not None and cancel_token.is_cancelled(expected_generation))
            post_incidents = _incident_signature(post_snap, incident_extractor=self.incident_extractor)
            new_incident = (post_incidents != pre_incidents) and (
                post_incidents[0] > pre_incidents[0]
                or (post_incidents[0] > 0 and post_incidents[1] != pre_incidents[1])
            )

            if post_cancelled or post_estop:
                orig_err = str(last_exec.get("error") or last_exec.get("stdout") or "").strip()
                msg = "ABORT_ESTOP_ACTIVE: 执行期间触发急停锁存或强制抢占取消，已中止后续动作并拒绝上报成功！"
                if orig_err:
                    msg = f"{msg}\n{orig_err}"
                stages.append({
                    "name": "🛑 运行中急停锁存中止 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }

            if new_incident:
                latest_evt = post_incidents[1]
                if isinstance(latest_evt, dict):
                    latest_reason = str(latest_evt.get("reason") or latest_evt.get("code") or latest_evt)
                elif latest_evt is not None:
                    latest_reason = str(latest_evt)
                else:
                    latest_reason = "UNEXPECTED_CRITICAL_INCIDENT"
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 闭环状态核验检测到新增严重异常事件 ({latest_reason})，严禁虚假上报成功！"
                stages.append({
                    "name": f"🚨 闭环状态核验失败 ({inc_code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": inc_code,
                    "detail": msg,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": inc_code,
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }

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

            estop_active = is_world_estopped(post_snap, state_inspector=self.state_inspector)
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
