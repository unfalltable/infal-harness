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

import json
import math
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from .clarification import ClarificationVerdict, IntentAction, IntentClarificationGate


StateInspectorFn = Callable[[Optional[Dict[str, Any]]], bool]
IncidentExtractorFn = Callable[[Optional[Dict[str, Any]]], Union[Sequence[Any], Dict[str, Sequence[Any]]]]


def is_world_estopped(
    snap: Optional[Dict[str, Any]],
    *,
    state_inspector: Optional[StateInspectorFn] = None,
) -> bool:
    """
    Return True if a Tier-0 world snapshot reports an active latched E-stop/halt/lockout state.
    Core inspects ALL generic top-level keys independently (`estop`, `halted`, `locked_out`,
    `halt_mode`, `estop_mode`, `estopMode`) so an inactive value on one key never masks an active
    stop mode on another; domain-nested schemas plug in via `state_inspector`.
    """
    if isinstance(snap, dict):
        if bool(snap.get("estop")) or bool(snap.get("halted")) or bool(snap.get("locked_out")):
            return True
        active_modes = ("HOLD_BRAKE", "TORQUE_OFF", "LOCKED", "HALTED", "EMERGENCY_STOP")
        for key in ("halt_mode", "estop_mode", "estopMode"):
            mode = str(snap.get(key) or "").strip().upper()
            if mode in active_modes:
                return True
    if state_inspector is not None:
        return bool(state_inspector(snap))
    return False


def _extract_snapshot_epoch(snap: Optional[Dict[str, Any]]) -> Optional[Any]:
    """Extract optional monotonic state/reset epoch from a world snapshot."""
    if not isinstance(snap, dict):
        return None
    for key in ("epoch", "state_epoch", "reset_epoch", "session_epoch"):
        val = snap.get(key)
        if val is not None and val != "":
            return val
    return None


def _safe_jsonable(obj: Any, _depth: int = 0) -> Any:
    """
    Recursively convert objects into JSON-safe values without triggering CPython's
    `sys.set_int_max_str_digits` (4300-digit) ValueError on arbitrary-precision ints.
    """
    if _depth > 16:
        return "<depth_limit>"
    if isinstance(obj, bool) or obj is None or isinstance(obj, (str, float)):
        return obj
    if isinstance(obj, int):
        # 2**14000 is ~4214 decimal digits, safely below CPython's 4300-digit decimal limit;
        # base-16 `hex()` is O(N) and never subject to decimal conversion limits.
        if obj.bit_length() <= 14000:
            return obj
        return f"__huge_int__:{hex(obj)}"
    if isinstance(obj, dict):
        return {str(_safe_jsonable(k, _depth + 1)): _safe_jsonable(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_safe_jsonable(x, _depth + 1) for x in obj]
    return str(obj)


def _format_incident_reason(evt: Any) -> str:
    if isinstance(evt, dict):
        raw = evt.get("reason") or evt.get("code")
        if raw is not None:
            return str(_safe_jsonable(raw))
        return json.dumps(_safe_jsonable(evt), ensure_ascii=False, sort_keys=True, default=str)
    if evt is not None:
        return str(_safe_jsonable(evt))
    return "UNEXPECTED_CRITICAL_INCIDENT"


def _incident_sort_key(idx: int, evt: Any) -> Tuple[int, Union[int, float], int]:
    if isinstance(evt, dict):
        seq = evt.get("seq")
        if isinstance(seq, int) and not isinstance(seq, bool):
            return (0, seq, idx)
        if isinstance(seq, float) and math.isfinite(seq):
            return (0, seq, idx)
    return (1, idx, idx)


def _collect_ordered_incidents(
    new_incidents: Sequence[Tuple[str, Any]],
) -> Tuple[List[Any], List[str]]:
    ordered = sorted(
        enumerate(new_incidents),
        key=lambda pair: _incident_sort_key(pair[0], pair[1][1]),
    )
    reasons: List[str] = []
    raw_evts: List[Any] = []
    for _, (_, evt) in ordered:
        raw_evts.append(evt)
        r_txt = _format_incident_reason(evt)
        if r_txt not in reasons:
            reasons.append(r_txt)
    return raw_evts, reasons


def _canonical_event_key(evt: Any) -> str:
    try:
        return json.dumps(_safe_jsonable(evt), ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return str(_safe_jsonable(evt))


def _extract_incident_streams(
    snap: Optional[Dict[str, Any]],
    *,
    incident_extractor: Optional[IncidentExtractorFn] = None,
) -> Dict[str, List[Tuple[str, Any]]]:
    """
    Extract named incident streams independently so rolling-window shifts in one stream
    are NEVER masked or misattributed by unchanged events in another stream.
    """
    streams: Dict[str, List[Tuple[str, Any]]] = {}
    if incident_extractor is not None:
        raw = incident_extractor(snap)
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(v, (list, tuple)):
                    streams[str(k)] = [(_canonical_event_key(item), item) for item in v]
            return streams
        evts = list(raw or [])
        streams["custom"] = [(_canonical_event_key(item), item) for item in evts]
        return streams
    if not isinstance(snap, dict):
        return streams
    for key in ("incidents", "fault_events"):
        val = snap.get(key)
        if isinstance(val, list):
            streams[key] = [(_canonical_event_key(item), item) for item in val]
    return streams


def _detect_new_incidents(
    pre_streams: Dict[str, List[Tuple[str, Any]]],
    post_streams: Dict[str, List[Tuple[str, Any]]],
) -> List[Tuple[str, Any]]:
    """
    Detect newly appended events per stream via longest suffix-prefix overlap.
    Catches both growing lists and fixed-capacity rolling buffers while accurately
    identifying the exact newly-added incident(s).
    """
    new_items: List[Tuple[str, Any]] = []
    for stream_name, post_list in post_streams.items():
        if not post_list:
            continue
        pre_list = pre_streams.get(stream_name, [])
        pre_keys = [k for k, _ in pre_list]
        post_keys = [k for k, _ in post_list]
        if post_keys == pre_keys:
            continue
        # Ignore pure tail-truncation where no new items were added
        if len(post_keys) < len(pre_keys) and pre_keys[: len(post_keys)] == post_keys:
            continue
        max_ov = min(len(pre_keys), len(post_keys))
        overlap = 0
        for k in range(max_ov, 0, -1):
            if pre_keys[len(pre_keys) - k :] == post_keys[:k]:
                overlap = k
                break
        if overlap < len(post_list):
            for _, raw_item in post_list[overlap:]:
                new_items.append((stream_name, raw_item))
    return new_items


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
        baseline_snapshot: Optional[Dict[str, Any]] = None,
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
        if is_world_estopped(pre_snap, state_inspector=self.state_inspector) or (
            isinstance(baseline_snapshot, dict)
            and is_world_estopped(baseline_snapshot, state_inspector=self.state_inspector)
        ):
            gov_verdict = None
            if self.governance is not None:
                gov_verdict = self.governance.decide_retry(
                    retries_done=0,
                    declared_max_retries=self.max_retries,
                    recoverable=False,
                    estop_active=True,
                )
            p0_raw_evts: List[Any] = []
            p0_ep_changed = False
            p0_extra: List[str] = []
            if isinstance(baseline_snapshot, dict):
                b_ep0 = _extract_snapshot_epoch(baseline_snapshot)
                s_ep0 = _extract_snapshot_epoch(pre_snap)
                p0_ep_changed = (b_ep0 is not None and s_ep0 is not None and s_ep0 != b_ep0)
                b_inc0 = _extract_incident_streams(baseline_snapshot, incident_extractor=self.incident_extractor)
                s_inc0 = _extract_incident_streams(pre_snap, incident_extractor=self.incident_extractor)
                p0_new = (
                    [(sn, ri) for sn, items in s_inc0.items() for _, ri in items]
                    if p0_ep_changed
                    else _detect_new_incidents(b_inc0, s_inc0)
                )
                if p0_new:
                    p0_raw_evts, p0_reasons = _collect_ordered_incidents(p0_new)
                    if p0_reasons:
                        p0_extra.append(f"并发异常事件 ({' | '.join(p0_reasons)})")
                if p0_ep_changed:
                    p0_extra.append(f"系统重置 epoch {b_ep0}→{s_ep0}")
            p0_suf = f"（{'；'.join(p0_extra)}）" if p0_extra else ""
            msg = f"ESTOP_LATCHED: 目标系统当前处于急停/安全锁存态{p0_suf}，未经显式复位禁止执行任何操作！"
            stages.append({
                "name": "🛑 急停锁存硬门禁 (ABORT_ESTOP_ACTIVE)",
                "ok": False,
                "ms": 0.0,
                "code": "ABORT_ESTOP_ACTIVE",
                "detail": msg,
            })
            res_p0: Dict[str, Any] = {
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
            if p0_raw_evts:
                res_p0["new_incidents"] = p0_raw_evts
            if p0_ep_changed:
                res_p0["epoch_changed"] = True
            return res_p0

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
                if res_int is not None:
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
        live_pre_snap = world_snapshot_fn() if world_snapshot_fn is not None else pre_snap
        if isinstance(baseline_snapshot, dict):
            base_epoch = _extract_snapshot_epoch(baseline_snapshot)
            base_incidents = _extract_incident_streams(baseline_snapshot, incident_extractor=self.incident_extractor)
            live_epoch = _extract_snapshot_epoch(live_pre_snap)
            pre_epoch_changed = (
                base_epoch is not None
                and live_epoch is not None
                and live_epoch != base_epoch
            )
            live_incidents = _extract_incident_streams(live_pre_snap, incident_extractor=self.incident_extractor)
            if pre_epoch_changed:
                pre_new_inc = [
                    (stream_name, raw_item)
                    for stream_name, items in live_incidents.items()
                    for _, raw_item in items
                ]
            else:
                pre_new_inc = _detect_new_incidents(base_incidents, live_incidents)
            pre_raw_evts, pre_inc_reasons = _collect_ordered_incidents(pre_new_inc) if pre_new_inc else ([], [])
            if (cancel_token is not None and cancel_token.is_cancelled(expected_generation)) or is_world_estopped(
                live_pre_snap, state_inspector=self.state_inspector
            ):
                extra_p: List[str] = []
                if pre_inc_reasons:
                    extra_p.append(f"并发异常事件 ({' | '.join(pre_inc_reasons)})")
                if pre_epoch_changed:
                    extra_p.append(f"系统重置 epoch {base_epoch}→{live_epoch}")
                suf_p = f"（{'；'.join(extra_p)}）" if extra_p else ""
                msg = f"ABORT_ESTOP_ACTIVE: 运行前检测到急停锁存或抢占取消{suf_p}，已零执行中止！"
                stages.append({
                    "name": "🛑 运行前急停锁存门禁 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                res_p: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }
                if pre_raw_evts:
                    res_p["new_incidents"] = pre_raw_evts
                if pre_epoch_changed:
                    res_p["epoch_changed"] = True
                return res_p
            if pre_new_inc:
                joined_pre = " | ".join(pre_inc_reasons) if pre_inc_reasons else "UNEXPECTED_CRITICAL_INCIDENT"
                ep_note_pre = (
                    f"；且预检期间系统发生重置 epoch {base_epoch}→{live_epoch}"
                    if pre_epoch_changed
                    else ""
                )
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 执行前连续基线核验检测到决策后新增严重异常事件 ({joined_pre}{ep_note_pre})，已零执行中止！"
                stages.append({
                    "name": f"🚨 执行前基线连续性核验失败 ({inc_code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": inc_code,
                    "detail": msg,
                })
                res_pre_inc: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": inc_code,
                    "error": msg,
                    "new_incidents": pre_raw_evts,
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }
                if pre_epoch_changed:
                    res_pre_inc["epoch_changed"] = True
                return res_pre_inc
            if pre_epoch_changed:
                msg = (
                    f"STATE_EPOCH_RESET: 执行前连续基线核验检测到目标系统状态在决策后被重置 "
                    f"(epoch {base_epoch} → {live_epoch})，已零执行中止！"
                )
                stages.append({
                    "name": "🚨 执行前状态代次重置中止 (STATE_EPOCH_RESET)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "STATE_EPOCH_RESET",
                    "detail": msg,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "STATE_EPOCH_RESET",
                    "error": msg,
                    "epoch_changed": True,
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }
            # Preserve BOTH live_pre_snap AND baseline_snapshot independently so an incomplete
            # baseline_snapshot (e.g. missing `epoch`) NEVER erases live_pre_snap's epoch or
            # masks cleared-and-reappeared events!
            pre_snap = baseline_snapshot
            live_pre_epoch = live_epoch
            live_pre_incidents = live_incidents
            extra_base_epoch = base_epoch
            extra_base_incidents: Optional[Dict[str, List[Tuple[str, Any]]]] = base_incidents
        else:
            pre_snap = live_pre_snap
            live_pre_epoch = _extract_snapshot_epoch(live_pre_snap)
            live_pre_incidents = _extract_incident_streams(live_pre_snap, incident_extractor=self.incident_extractor)
            extra_base_epoch = None
            extra_base_incidents = None
        retries_done = 0
        last_exec: Dict[str, Any] = {}

        while True:
            iter_snap = live_pre_snap if retries_done == 0 else (
                world_snapshot_fn() if world_snapshot_fn is not None else {}
            )
            retry_ep_changed = False
            retry_iter_ep = None
            retry_raw_evts: List[Any] = []
            retry_reasons: List[str] = []
            if retries_done > 0:
                retry_iter_ep = _extract_snapshot_epoch(iter_snap)
                retry_ep_changed = (
                    live_pre_epoch is not None and retry_iter_ep is not None and retry_iter_ep != live_pre_epoch
                )
                iter_inc = _extract_incident_streams(iter_snap, incident_extractor=self.incident_extractor)
                r_new = (
                    [(sn, ri) for sn, items in iter_inc.items() for _, ri in items]
                    if retry_ep_changed
                    else _detect_new_incidents(live_pre_incidents, iter_inc)
                )
                if r_new:
                    retry_raw_evts, retry_reasons = _collect_ordered_incidents(r_new)

            if (cancel_token is not None and cancel_token.is_cancelled(expected_generation)) or is_world_estopped(
                iter_snap, state_inspector=self.state_inspector
            ):
                reason_txt = (
                    cancel_token.reason() or "ESTOP"
                    if (cancel_token is not None and cancel_token.is_cancelled(expected_generation))
                    else "ESTOP_LATCHED"
                )
                retry_extra: List[str] = []
                if retry_reasons:
                    retry_extra.append(f"并发异常事件 ({' | '.join(retry_reasons)})")
                if retry_ep_changed:
                    retry_extra.append(f"系统重置 epoch {live_pre_epoch}→{retry_iter_ep}")
                extra_s = f"；{'；'.join(retry_extra)}" if retry_extra else ""
                msg = f"ABORT_ESTOP_ACTIVE: 运行前检测到急停锁存或抢占取消 ({reason_txt}{extra_s})，已零执行中止！"
                stages.append({
                    "name": "🛑 运行前急停锁存门禁 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                res_pre_e: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec or None,
                }
                if retry_raw_evts:
                    res_pre_e["new_incidents"] = retry_raw_evts
                if retry_ep_changed:
                    res_pre_e["epoch_changed"] = True
                return res_pre_e
            if retries_done > 0 and retry_raw_evts:
                joined_rr = " | ".join(retry_reasons) if retry_reasons else "UNEXPECTED_CRITICAL_INCIDENT"
                ep_rr = f"；且重试前系统发生重置 epoch {live_pre_epoch}→{retry_iter_ep}" if retry_ep_changed else ""
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 重试前状态核验检测到新增严重异常事件 ({joined_rr}{ep_rr})，已中止重试！"
                stages.append({
                    "name": f"🚨 重试前状态核验失败 ({inc_code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": inc_code,
                    "detail": msg,
                })
                res_ri: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": inc_code,
                    "error": msg,
                    "new_incidents": retry_raw_evts,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec or None,
                }
                if retry_ep_changed:
                    res_ri["epoch_changed"] = True
                return res_ri
            if retries_done > 0 and retry_ep_changed:
                msg = (
                    f"STATE_EPOCH_RESET: 重试前检测到目标系统状态发生重置 "
                    f"(epoch {live_pre_epoch} → {retry_iter_ep})，已中止重试！"
                )
                stages.append({
                    "name": "🚨 重试前状态代次重置中止 (STATE_EPOCH_RESET)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "STATE_EPOCH_RESET",
                    "detail": msg,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "STATE_EPOCH_RESET",
                    "error": msg,
                    "epoch_changed": True,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec or None,
                }
            if retries_done > 0:
                pre_snap = iter_snap
                live_pre_epoch = retry_iter_ep
                live_pre_incidents = _extract_incident_streams(iter_snap, incident_extractor=self.incident_extractor)
                extra_base_epoch = None
                extra_base_incidents = None

            last_exec = runner_fn(context)
            post_snap = world_snapshot_fn() if world_snapshot_fn is not None else {}
            post_epoch = _extract_snapshot_epoch(post_snap)
            ep_changed_live = (
                live_pre_epoch is not None
                and post_epoch is not None
                and post_epoch != live_pre_epoch
            )
            ep_changed_base = (
                extra_base_epoch is not None
                and post_epoch is not None
                and post_epoch != extra_base_epoch
            )
            epoch_changed = ep_changed_live or ep_changed_base
            from_epoch = live_pre_epoch if ep_changed_live else extra_base_epoch
            post_estop = is_world_estopped(post_snap, state_inspector=self.state_inspector)
            post_cancelled = bool(cancel_token is not None and cancel_token.is_cancelled(expected_generation))
            post_incidents = _extract_incident_streams(post_snap, incident_extractor=self.incident_extractor)
            if epoch_changed:
                # Target system reset mid-flight: every event present in the new epoch occurred
                # AFTER the reset and MUST be reported (never hidden by sequence reset!).
                new_incidents = [
                    (stream_name, raw_item)
                    for stream_name, items in post_incidents.items()
                    for _, raw_item in items
                ]
            else:
                new_incidents = _detect_new_incidents(live_pre_incidents, post_incidents)
                if extra_base_incidents is not None:
                    base_diff = _detect_new_incidents(extra_base_incidents, post_incidents)
                    seen_keys = {(sn, _canonical_event_key(ev)) for sn, ev in new_incidents}
                    for sn, ev in base_diff:
                        ck = (sn, _canonical_event_key(ev))
                        if ck not in seen_keys:
                            seen_keys.add(ck)
                            new_incidents.append((sn, ev))

            raw_evts, incident_reasons = _collect_ordered_incidents(new_incidents) if new_incidents else ([], [])

            if post_cancelled or post_estop:
                orig_err = str(last_exec.get("error") or last_exec.get("stdout") or "").strip()
                extra_parts: List[str] = []
                if incident_reasons:
                    extra_parts.append(f"并发异常事件 ({' | '.join(incident_reasons)})")
                if epoch_changed:
                    extra_parts.append(f"系统重置 epoch {from_epoch}→{post_epoch}")
                suffix = f"（{'；'.join(extra_parts)}）" if extra_parts else ""
                msg = f"ABORT_ESTOP_ACTIVE: 执行期间触发急停锁存或强制抢占取消{suffix}，已中止后续动作并拒绝上报成功！"
                if orig_err:
                    msg = f"{msg}\n{orig_err}"
                stages.append({
                    "name": "🛑 运行中急停锁存中止 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                res_estop: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }
                if raw_evts:
                    res_estop["new_incidents"] = raw_evts
                if epoch_changed:
                    res_estop["epoch_changed"] = True
                return res_estop

            if new_incidents:
                joined_reasons = " | ".join(incident_reasons) if incident_reasons else "UNEXPECTED_CRITICAL_INCIDENT"
                epoch_note = (
                    f"；且执行期间系统发生重置 epoch {from_epoch}→{post_epoch}"
                    if epoch_changed
                    else ""
                )
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 闭环状态核验检测到新增严重异常事件 ({joined_reasons}{epoch_note})，严禁虚假上报成功！"
                stages.append({
                    "name": f"🚨 闭环状态核验失败 ({inc_code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": inc_code,
                    "detail": msg,
                })
                res_inc: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": inc_code,
                    "error": msg,
                    "new_incidents": raw_evts,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }
                if epoch_changed:
                    res_inc["epoch_changed"] = True
                return res_inc

            if epoch_changed:
                msg = (
                    f"STATE_EPOCH_RESET: 执行期间检测到目标系统状态发生重置 "
                    f"(epoch {from_epoch} → {post_epoch})，已中止在途任务并拒绝虚假上报成功！"
                )
                stages.append({
                    "name": "🚨 运行中状态代次重置中止 (STATE_EPOCH_RESET)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "STATE_EPOCH_RESET",
                    "detail": msg,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "STATE_EPOCH_RESET",
                    "error": msg,
                    "epoch_changed": True,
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
                live_pre_epoch = post_epoch
                live_pre_incidents = post_incidents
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
