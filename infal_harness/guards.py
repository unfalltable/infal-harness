#!/usr/bin/env python3
"""
Strict Runtime Execution Guard Pipeline (`infal_harness.guards`)
================================================================

Thin, strictly-typed runtime execution shell for Infal verifiable agents:
  1. `RuntimeSignal` Contract:
     Adapters report minimal strongly-typed status signals (`halted: bool`, `epoch: int64`,
     `incident_tokens: tuple[str, ...]`). Any malformed/unstructured payload (cycles,
     >64-bit ints, non-bool halt flags, nested dicts) fails closed immediately with
     `ADAPTER_CONTRACT_VIOLATION` and ZERO execution.
  2. `ExecutionCancelToken`:
     Thread-safe monotonic preemption token that immediately kills active `infal` subprocesses.
  3. Multiset Incident & Epoch Continuity:
     - Tracks exact multiset counts (`Counter`) across `baseline_signal -> pre_signal ->
       live_pre_signal -> post_signal -> retry`, preserving duplicate occurrences and
       Phase-0 transient incidents even if cleared before execution.
     - Detects epoch resets cleanly and reports all tokens in the new epoch.
  4. Pluggable Pre-Interlocks, Closed-Loop Post-Verifiers, & Governance-Bounded Auto-Retry.
"""

from __future__ import annotations

import collections
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .decision_gate import DecisionGate, DecisionVerdict, IntentAction, materialize_entity_ids

INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
MAX_INCIDENT_TOKENS = 256
MAX_INCIDENT_TOKEN_LEN = 256
MAX_REASON_LEN = 512

ALLOWED_SIGNAL_KEYS = frozenset({"halted", "epoch", "incident_tokens", "reason"})


@dataclass(frozen=True)
class RuntimeSignal:
    """
    Minimal strictly-typed runtime status signal crossing the adapter -> harness boundary.
    Domain adapters own raw telemetry parsing and event ID assignment.
    """
    halted: bool = False
    epoch: int = 0
    incident_tokens: Tuple[str, ...] = ()
    reason: str = ""


SignalInput = Union[RuntimeSignal, Dict[str, Any]]
SignalProviderFn = Callable[[], SignalInput]


def validate_runtime_signal(raw: Any) -> Tuple[Optional[RuntimeSignal], Optional[str]]:
    """
    Validate a `RuntimeSignal` or flat contract dict against the strict v0.2.0 schema.
    Returns `(RuntimeSignal, None)` on success or `(None, error_message)` on violation.
    NEVER calls `repr()` or `str()` on untrusted ints or arbitrary objects.
    """
    if isinstance(raw, RuntimeSignal):
        halted = raw.halted
        epoch = raw.epoch
        raw_tokens = raw.incident_tokens
        reason = raw.reason
    elif isinstance(raw, dict):
        unknown_keys = [k for k in raw.keys() if not isinstance(k, str) or k not in ALLOWED_SIGNAL_KEYS]
        if unknown_keys:
            return (
                None,
                f"ADAPTER_CONTRACT_VIOLATION: RuntimeSignal 包含契约外字段 (count={len(unknown_keys)})，请由适配器清洗为标准字段 {sorted(ALLOWED_SIGNAL_KEYS)}",
            )
        if "halted" not in raw:
            return None, "ADAPTER_CONTRACT_VIOLATION: RuntimeSignal 字典缺少必填布尔字段 'halted'"
        halted = raw["halted"]
        epoch = raw.get("epoch", 0)
        raw_tokens = raw.get("incident_tokens", ())
        reason = raw.get("reason", "")
    else:
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: RuntimeSignal 必须为 RuntimeSignal 实例或平面字典 (type={type(raw).__name__})",
        )

    if not isinstance(halted, bool):
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: halted 必须为严格 bool (type={type(halted).__name__})",
        )

    if isinstance(epoch, bool) or not isinstance(epoch, int):
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: epoch 必须为严格 64 位整数 (type={type(epoch).__name__})",
        )
    if epoch < INT64_MIN or epoch > INT64_MAX:
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: epoch 超出 64 位有符号整数契约范围 (bits={epoch.bit_length()})",
        )

    if not isinstance(raw_tokens, (list, tuple)):
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: incident_tokens 必须为字符串列表或元组 (type={type(raw_tokens).__name__})",
        )
    if len(raw_tokens) > MAX_INCIDENT_TOKENS:
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: incident_tokens 数量 ({len(raw_tokens)}) 超出契约上限 {MAX_INCIDENT_TOKENS}",
        )
    clean_tokens: List[str] = []
    for idx, tok in enumerate(raw_tokens):
        if not isinstance(tok, str) or not tok.strip() or len(tok) > MAX_INCIDENT_TOKEN_LEN:
            return (
                None,
                f"ADAPTER_CONTRACT_VIOLATION: incident_tokens[{idx}] 必须为非空短字符串 (<= {MAX_INCIDENT_TOKEN_LEN} chars, type={type(tok).__name__})",
            )
        clean_tokens.append(tok)

    if not isinstance(reason, str) or len(reason) > MAX_REASON_LEN:
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: reason 必须为短字符串 (<= {MAX_REASON_LEN} chars, type={type(reason).__name__})",
        )

    return RuntimeSignal(
        halted=halted,
        epoch=epoch,
        incident_tokens=tuple(clean_tokens),
        reason=reason,
    ), None


def is_signal_halted(raw: Any) -> Tuple[bool, Optional[str]]:
    """Validate signal and return `(halted, contract_error)`. Fail-closed on contract violation."""
    sig, err = validate_runtime_signal(raw)
    if err is not None or sig is None:
        return True, err
    return sig.halted, None


def _diff_incident_tokens(
    before: Tuple[str, ...],
    after: Tuple[str, ...],
) -> List[str]:
    """
    Detect newly added incident tokens between two snapshots while preserving exact
    duplicate occurrence counts (multiset subtraction) and arrival order.
    """
    if not after:
        return []
    if not before:
        return list(after)
    # Exact suffix overlap for fixed-capacity rolling windows where oldest tokens drop off the front
    if len(after) <= len(before):
        for overlap in range(min(len(before), len(after)), 0, -1):
            if before[-overlap:] == after[:overlap]:
                return list(after[overlap:])
    before_counts = collections.Counter(before)
    after_counts = collections.Counter(after)
    delta = after_counts - before_counts
    if not delta:
        return []
    # Preserve order from `after`, emitting each newly added occurrence count accurately
    emitted: collections.Counter = collections.Counter()
    result: List[str] = []
    # Walk `after` from the tail to pick the newest occurrences, then restore forward order
    for tok in reversed(after):
        if emitted[tok] < delta[tok]:
            emitted[tok] += 1
            result.append(tok)
    result.reverse()
    return result


def _merge_multiset_tokens(
    first: Sequence[str],
    second: Sequence[str],
) -> List[str]:
    """
    Merge incident tokens observed across two stages by taking the per-token maximum
    occurrence count (prevents losing duplicates within a stage while avoiding double-counting
    the exact same persistent token seen in both stages).
    """
    if not first:
        return list(second)
    if not second:
        return list(first)
    c1 = collections.Counter(first)
    c2 = collections.Counter(second)
    extra = c2 - c1
    out = list(first)
    if extra:
        taken: collections.Counter = collections.Counter()
        tail: List[str] = []
        for tok in reversed(second):
            if taken[tok] < extra[tok]:
                taken[tok] += 1
                tail.append(tok)
        tail.reverse()
        out.extend(tail)
    return out


class ExecutionCancelToken:
    """
    Thread-safe monotonic cancellation token for preempting in-flight Infal executions.
    Calling `cancel()` increments `generation` and immediately kills all registered subprocesses.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._generation: int = 0
        self._cancelled: bool = False
        self._reason: str = ""
        self._active_procs: List[subprocess.Popen] = []

    def generation(self) -> int:
        with self._lock:
            return self._generation

    def is_cancelled(self, expected_generation: Optional[int] = None) -> bool:
        with self._lock:
            if expected_generation is not None and self._generation != expected_generation:
                return True
            return self._cancelled

    def reason(self) -> str:
        with self._lock:
            return self._reason

    def register_process(self, proc: subprocess.Popen, expected_generation: Optional[int] = None) -> bool:
        kill_now = False
        with self._lock:
            if self._cancelled or (
                expected_generation is not None and self._generation != expected_generation
            ):
                kill_now = True
            else:
                self._active_procs.append(proc)
        if kill_now:
            try:
                proc.kill()
            except Exception:
                pass
            return False
        return True

    def unregister_process(self, proc: subprocess.Popen) -> None:
        with self._lock:
            try:
                self._active_procs.remove(proc)
            except ValueError:
                pass

    def cancel(self, reason: str = "ESTOP_PREEMPT") -> int:
        procs: List[subprocess.Popen] = []
        with self._lock:
            self._generation += 1
            self._cancelled = True
            self._reason = str(reason or "ESTOP_PREEMPT")
            procs = list(self._active_procs)
            self._active_procs.clear()
        killed = 0
        for p in procs:
            try:
                if p.poll() is None:
                    p.kill()
                    killed += 1
            except Exception:
                pass
        return killed

    def reset(self) -> int:
        with self._lock:
            self._cancelled = False
            self._reason = ""
            return self._generation


@dataclass
class InterlockResult:
    """Outcome of a pre-execution interlock hook."""
    ok: bool
    blocked: bool = False
    code: str = ""
    message: str = ""
    stage_name: str = ""
    elapsed_ms: float = 0.0


@dataclass
class PostVerifyResult:
    """Outcome of a closed-loop post-execution verification hook."""
    ok: bool
    should_retry: bool = False
    code: str = ""
    message: str = ""
    stage_name: str = ""
    details: Dict[str, Any] = field(default_factory=dict)


PreInterlockFn = Callable[[Dict[str, Any]], InterlockResult]
PostVerifierFn = Callable[[Dict[str, Any], RuntimeSignal, RuntimeSignal], PostVerifyResult]
BeforeRetryFn = Callable[[Dict[str, Any], PostVerifyResult, int], None]


class ExecutionGuardPipeline:
    """
    Domain-agnostic, strictly-typed execution guard pipeline for Infal agents:
      Phase 0:   Preemptive CancelToken + Strict `RuntimeSignal` validation + Halt check
      Phase 0.5: Optional structured `DecisionGate` contract validation
      Phase 1:   Pluggable pre-execution interlocks (e.g. cargo stowage, quota lock)
      Phase 2:   Pre-execution continuity check (baseline -> Phase 0 -> live_pre)
      Phase 3:   Execute -> Post `RuntimeSignal` audit (halt / multiset incidents / epoch)
                 -> Pluggable post-verifiers -> Governance-bounded auto-retry
    """

    def __init__(
        self,
        max_retries: int = 1,
        governance: Any = None,
        decision_gate: Optional[DecisionGate] = None,
        *,
        incident_error_code: str = "CRITICAL_INCIDENT_DETECTED",
    ) -> None:
        self.max_retries = max(0, int(max_retries))
        self.governance = governance
        self.decision_gate = decision_gate
        self.incident_error_code = str(incident_error_code or "CRITICAL_INCIDENT_DETECTED")
        self._pre_interlocks: List[Tuple[str, PreInterlockFn]] = []
        self._post_verifiers: List[Tuple[str, PostVerifierFn]] = []
        self._before_retry: Optional[BeforeRetryFn] = None

    def add_pre_interlock(self, name: str, fn: PreInterlockFn) -> None:
        self._pre_interlocks.append((name, fn))

    def add_post_verifier(self, name: str, fn: PostVerifierFn) -> None:
        self._post_verifiers.append((name, fn))

    def set_before_retry(self, fn: BeforeRetryFn) -> None:
        self._before_retry = fn

    def _read_signal(
        self,
        provider: Optional[SignalProviderFn],
    ) -> Tuple[Optional[RuntimeSignal], Optional[str]]:
        if provider is None:
            return RuntimeSignal(), None
        try:
            raw = provider()
        except Exception as exc:
            return None, f"ADAPTER_CONTRACT_VIOLATION: signal_provider 抛出异常 ({type(exc).__name__})"
        return validate_runtime_signal(raw)

    @staticmethod
    def _contract_violation_result(
        err_msg: str,
        stages: List[Dict[str, Any]],
        retries: int = 0,
        execution: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        stages.append({
            "name": "🚨 适配器信号契约校验失败 (ADAPTER_CONTRACT_VIOLATION)",
            "ok": False,
            "ms": 0.0,
            "code": "ADAPTER_CONTRACT_VIOLATION",
            "detail": err_msg,
        })
        return {
            "ok": False,
            "blocked": True,
            "runtime_estop_triggered": True,
            "error_code": "ADAPTER_CONTRACT_VIOLATION",
            "error": err_msg,
            "stages": stages,
            "retries": retries,
            "execution": execution,
        }

    def execute_guarded(
        self,
        context: Dict[str, Any],
        runner_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
        signal_provider: Optional[SignalProviderFn] = None,
        *,
        cancel_token: Optional[ExecutionCancelToken] = None,
        expected_generation: Optional[int] = None,
        decision_payload: Optional[Dict[str, Any]] = None,
        valid_entity_ids: Optional[Sequence[Any]] = None,
        decision_verdict: Optional[DecisionVerdict] = None,
        baseline_signal: Optional[SignalInput] = None,
    ) -> Dict[str, Any]:
        stages: List[Dict[str, Any]] = []

        # Phase 0: Preemptive Cancellation + Strict Baseline & Phase-0 Signal Validation
        if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
            msg = f"ABORT_ESTOP_ACTIVE: 运行前检测到抢占取消 ({cancel_token.reason() or 'ESTOP'})，已零执行中止！"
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
                "execution": None,
            }

        base_sig: Optional[RuntimeSignal] = None
        if baseline_signal is not None:
            base_sig, b_err = validate_runtime_signal(baseline_signal)
            if b_err is not None or base_sig is None:
                return self._contract_violation_result(b_err or "ADAPTER_CONTRACT_VIOLATION", stages)

        p0_sig, p0_err = self._read_signal(signal_provider)
        if p0_err is not None or p0_sig is None:
            return self._contract_violation_result(p0_err or "ADAPTER_CONTRACT_VIOLATION", stages)

        p0_ep_changed = base_sig is not None and p0_sig.epoch != base_sig.epoch
        p0_new_tokens: List[str] = []
        if base_sig is not None:
            p0_new_tokens = (
                list(p0_sig.incident_tokens)
                if p0_ep_changed
                else _diff_incident_tokens(base_sig.incident_tokens, p0_sig.incident_tokens)
            )

        if p0_sig.halted or (base_sig is not None and base_sig.halted):
            gov_verdict = None
            if self.governance is not None:
                gov_verdict = self.governance.decide_retry(
                    retries_done=0,
                    declared_max_retries=self.max_retries,
                    recoverable=False,
                    estop_active=True,
                )
            p0_extra: List[str] = []
            if p0_new_tokens:
                p0_extra.append(f"并发异常事件 ({' | '.join(dict.fromkeys(p0_new_tokens))})")
            if p0_ep_changed and base_sig is not None:
                p0_extra.append(f"系统重置 epoch {base_sig.epoch}→{p0_sig.epoch}")
            p0_suf = f"（{'；'.join(p0_extra)}）" if p0_extra else ""
            msg = f"ESTOP_LATCHED: 目标系统处于停机/急停锁存态{p0_suf}，未经显式复位禁止执行！"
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
            if p0_new_tokens:
                res_p0["new_incidents"] = p0_new_tokens
            if p0_ep_changed:
                res_p0["epoch_changed"] = True
            return res_p0

        # Phase 0.5: Optional Structured Decision Contract Gate
        eff_verdict: Optional[DecisionVerdict] = decision_verdict
        if eff_verdict is None and decision_payload is not None:
            gate = self.decision_gate if self.decision_gate is not None else DecisionGate()
            eff_verdict = gate.validate_decision(decision_payload, valid_entity_ids)

        if eff_verdict is not None:
            if eff_verdict.action == IntentAction.HOLD_NO_OP.value:
                stages.append({
                    "name": "🛡️ 决策门禁：显式保持不动 (HOLD_NO_OP)",
                    "ok": True,
                    "ms": 0.0,
                    "code": eff_verdict.code,
                    "detail": eff_verdict.reason,
                })
                return {
                    "ok": True,
                    "blocked": False,
                    "runtime_estop_triggered": False,
                    "action": IntentAction.HOLD_NO_OP.value,
                    "error_code": "",
                    "error": "",
                    "decision": eff_verdict.to_dict(),
                    "stages": stages,
                    "retries": 0,
                    "execution": {"ok": True, "action": IntentAction.HOLD_NO_OP.value},
                }
            if not eff_verdict.allowed:
                is_estop = eff_verdict.action == IntentAction.ESTOP.value
                stages.append({
                    "name": f"🛑 决策契约门禁拦截 ({eff_verdict.code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": eff_verdict.code,
                    "detail": eff_verdict.reason,
                })
                return {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": is_estop or (eff_verdict.code == "ADAPTER_CONTRACT_VIOLATION"),
                    "action": eff_verdict.action,
                    "error_code": eff_verdict.code,
                    "error": eff_verdict.reason,
                    "decision": eff_verdict.to_dict(),
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }

        # Phase 1: Pluggable Pre-Execution Interlocks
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

        # Phase 2: Pre-Execution Signal Continuity Check (baseline -> Phase 0 -> live_pre)
        live_sig, live_err = self._read_signal(signal_provider)
        if live_err is not None or live_sig is None:
            return self._contract_violation_result(live_err or "ADAPTER_CONTRACT_VIOLATION", stages)

        if base_sig is not None:
            live_ep_vs_base = live_sig.epoch != base_sig.epoch
            live_ep_vs_p0 = live_sig.epoch != p0_sig.epoch
            pre_ep_changed = p0_ep_changed or live_ep_vs_base or live_ep_vs_p0
            pre_from_ep = base_sig.epoch if (p0_ep_changed or live_ep_vs_base) else p0_sig.epoch
            pre_to_ep = live_sig.epoch if (live_ep_vs_base or live_ep_vs_p0) else p0_sig.epoch

            if live_ep_vs_p0:
                # Epoch changed between Phase 0 and Phase 2: tokens in the new epoch are distinct
                # occurrences from prior-epoch tokens even when carrying identical token strings.
                pre_new_tokens = list(p0_new_tokens) + list(live_sig.incident_tokens)
            elif live_ep_vs_base:
                pre_new_tokens = _merge_multiset_tokens(p0_new_tokens, list(live_sig.incident_tokens))
            else:
                from_base = _diff_incident_tokens(base_sig.incident_tokens, live_sig.incident_tokens)
                from_p0 = _diff_incident_tokens(p0_sig.incident_tokens, live_sig.incident_tokens)
                live_new = _merge_multiset_tokens(from_base, from_p0)
                pre_new_tokens = _merge_multiset_tokens(p0_new_tokens, live_new)

            if (cancel_token is not None and cancel_token.is_cancelled(expected_generation)) or live_sig.halted:
                extra_p: List[str] = []
                if pre_new_tokens:
                    extra_p.append(f"并发异常事件 ({' | '.join(dict.fromkeys(pre_new_tokens))})")
                if pre_ep_changed:
                    extra_p.append(f"系统重置 epoch {pre_from_ep}→{pre_to_ep}")
                suf_p = f"（{'；'.join(extra_p)}）" if extra_p else ""
                msg = f"ABORT_ESTOP_ACTIVE: 运行前检测到停机锁存或抢占取消{suf_p}，已零执行中止！"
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
                if pre_new_tokens:
                    res_p["new_incidents"] = pre_new_tokens
                if pre_ep_changed:
                    res_p["epoch_changed"] = True
                return res_p

            if pre_new_tokens:
                joined_pre = " | ".join(dict.fromkeys(pre_new_tokens))
                ep_note = f"；且系统重置 epoch {pre_from_ep}→{pre_to_ep}" if pre_ep_changed else ""
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 执行前基线连续性核验检测到新增异常事件 ({joined_pre}{ep_note})，已零执行中止！"
                stages.append({
                    "name": f"🚨 执行前基线连续性核验失败 ({inc_code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": inc_code,
                    "detail": msg,
                })
                res_pi: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": inc_code,
                    "error": msg,
                    "new_incidents": pre_new_tokens,
                    "stages": stages,
                    "retries": 0,
                    "execution": None,
                }
                if pre_ep_changed:
                    res_pi["epoch_changed"] = True
                return res_pi

            if pre_ep_changed:
                msg = f"STATE_EPOCH_RESET: 执行前检测到目标系统状态重置 (epoch {pre_from_ep} → {pre_to_ep})，已零执行中止！"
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

        # Phase 3: Execute + Post-Signal Audit + Post-Verifiers + Governance-Bounded Auto-Retry
        pre_sig = live_sig
        extra_base_sig = base_sig
        retries_done = 0
        last_exec: Dict[str, Any] = {}

        while True:
            if retries_done == 0:
                iter_sig = pre_sig
            else:
                iter_sig, iter_err = self._read_signal(signal_provider)
                if iter_err is not None or iter_sig is None:
                    return self._contract_violation_result(
                        iter_err or "ADAPTER_CONTRACT_VIOLATION", stages, retries=retries_done, execution=last_exec or None
                    )

            retry_ep_changed = retries_done > 0 and (iter_sig.epoch != pre_sig.epoch)
            retry_new_tokens: List[str] = []
            if retries_done > 0:
                retry_new_tokens = (
                    list(iter_sig.incident_tokens)
                    if retry_ep_changed
                    else _diff_incident_tokens(pre_sig.incident_tokens, iter_sig.incident_tokens)
                )

            if (cancel_token is not None and cancel_token.is_cancelled(expected_generation)) or iter_sig.halted:
                reason_txt = (
                    cancel_token.reason() or "ESTOP"
                    if (cancel_token is not None and cancel_token.is_cancelled(expected_generation))
                    else "ESTOP_LATCHED"
                )
                extra_r: List[str] = []
                if retry_new_tokens:
                    extra_r.append(f"并发异常事件 ({' | '.join(dict.fromkeys(retry_new_tokens))})")
                if retry_ep_changed:
                    extra_r.append(f"系统重置 epoch {pre_sig.epoch}→{iter_sig.epoch}")
                suf_r = f"；{'；'.join(extra_r)}" if extra_r else ""
                msg = f"ABORT_ESTOP_ACTIVE: 运行前检测到停机锁存或抢占取消 ({reason_txt}{suf_r})，已中止执行！"
                stages.append({
                    "name": "🛑 运行前急停锁存门禁 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                res_re: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec or None,
                }
                if retry_new_tokens:
                    res_re["new_incidents"] = retry_new_tokens
                if retry_ep_changed:
                    res_re["epoch_changed"] = True
                return res_re

            if retries_done > 0 and retry_new_tokens:
                joined_rr = " | ".join(dict.fromkeys(retry_new_tokens))
                ep_rr = f"；且系统重置 epoch {pre_sig.epoch}→{iter_sig.epoch}" if retry_ep_changed else ""
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 重试前状态核验检测到新增异常事件 ({joined_rr}{ep_rr})，已中止重试！"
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
                    "new_incidents": retry_new_tokens,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec or None,
                }
                if retry_ep_changed:
                    res_ri["epoch_changed"] = True
                return res_ri

            if retries_done > 0 and retry_ep_changed:
                msg = f"STATE_EPOCH_RESET: 重试前检测到目标系统状态重置 (epoch {pre_sig.epoch} → {iter_sig.epoch})，已中止重试！"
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
                pre_sig = iter_sig
                extra_base_sig = None

            last_exec = runner_fn(context)
            post_sig, post_err = self._read_signal(signal_provider)
            if post_err is not None or post_sig is None:
                return self._contract_violation_result(
                    post_err or "ADAPTER_CONTRACT_VIOLATION", stages, retries=retries_done, execution=last_exec
                )

            ep_changed_live = post_sig.epoch != pre_sig.epoch
            ep_changed_base = extra_base_sig is not None and post_sig.epoch != extra_base_sig.epoch
            epoch_changed = ep_changed_live or ep_changed_base
            from_ep = pre_sig.epoch if ep_changed_live else (extra_base_sig.epoch if extra_base_sig is not None else pre_sig.epoch)

            post_cancelled = bool(cancel_token is not None and cancel_token.is_cancelled(expected_generation))
            if epoch_changed:
                new_tokens = list(post_sig.incident_tokens)
            else:
                from_live = _diff_incident_tokens(pre_sig.incident_tokens, post_sig.incident_tokens)
                if extra_base_sig is not None:
                    from_base_post = _diff_incident_tokens(extra_base_sig.incident_tokens, post_sig.incident_tokens)
                    new_tokens = _merge_multiset_tokens(from_live, from_base_post)
                else:
                    new_tokens = from_live

            if post_cancelled or post_sig.halted:
                orig_err = str(last_exec.get("error") or last_exec.get("stdout") or "").strip()
                extra_parts: List[str] = []
                if new_tokens:
                    extra_parts.append(f"并发异常事件 ({' | '.join(dict.fromkeys(new_tokens))})")
                if epoch_changed:
                    extra_parts.append(f"系统重置 epoch {from_ep}→{post_sig.epoch}")
                suffix = f"（{'；'.join(extra_parts)}）" if extra_parts else ""
                msg = f"ABORT_ESTOP_ACTIVE: 执行期间触发急停锁存或抢占取消{suffix}，拒绝上报成功！"
                if orig_err:
                    msg = f"{msg}\n{orig_err}"
                stages.append({
                    "name": "🛑 运行中急停锁存中止 (ABORT_ESTOP_ACTIVE)",
                    "ok": False,
                    "ms": 0.0,
                    "code": "ABORT_ESTOP_ACTIVE",
                    "detail": msg,
                })
                res_e: Dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "runtime_estop_triggered": True,
                    "error_code": "ABORT_ESTOP_ACTIVE",
                    "error": msg,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }
                if new_tokens:
                    res_e["new_incidents"] = new_tokens
                if epoch_changed:
                    res_e["epoch_changed"] = True
                return res_e

            if new_tokens:
                joined_reasons = " | ".join(dict.fromkeys(new_tokens))
                ep_note = f"；且系统重置 epoch {from_ep}→{post_sig.epoch}" if epoch_changed else ""
                inc_code = self.incident_error_code
                msg = f"{inc_code}: 闭环状态核验检测到新增严重异常事件 ({joined_reasons}{ep_note})，严禁虚假上报成功！"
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
                    "new_incidents": new_tokens,
                    "stages": stages,
                    "retries": retries_done,
                    "execution": last_exec,
                }
                if epoch_changed:
                    res_inc["epoch_changed"] = True
                return res_inc

            if epoch_changed:
                msg = f"STATE_EPOCH_RESET: 执行期间检测到目标系统状态重置 (epoch {from_ep} → {post_sig.epoch})，拒绝虚假上报成功！"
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
                vres = vfn(context, pre_sig, post_sig)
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

            allow_retry = False
            retry_verdict: Optional[Dict[str, Any]] = None
            if self.governance is not None:
                retry_verdict = self.governance.decide_retry(
                    retries_done=retries_done,
                    declared_max_retries=self.max_retries,
                    recoverable=bool(failed_v.should_retry),
                    estop_active=post_sig.halted,
                )
                allow_retry = bool(retry_verdict.get("retry"))
            else:
                allow_retry = (not post_sig.halted) and bool(failed_v.should_retry) and (retries_done < self.max_retries)

            if allow_retry:
                retries_done += 1
                pre_sig = post_sig
                extra_base_sig = None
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

    def execute_signed_skill(
        self,
        *,
        kernel: Any,
        src_path: Any,
        ibc_path: Any,
        pub_key: Any,
        args: Sequence[str] = (),
        context: Optional[Dict[str, Any]] = None,
        signal_provider: Optional[Callable[[], Any]] = None,
        cancel_token: Optional[ExecutionCancelToken] = None,
        expected_generation: Optional[int] = None,
        baseline_signal: Optional[Any] = None,
        decision_payload: Optional[Dict[str, Any]] = None,
        valid_entity_ids: Optional[Iterable[str]] = None,
        expected_src_sha256: str = "",
        expected_ibc_sha256: str = "",
        before_exec_hook: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
        result_classifier: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        cwd: Optional[Any] = None,
        timeout: float = 25.0,
    ) -> Dict[str, Any]:
        """
        Front-door verifiable execution entrypoint:
          1. Fail-closed Ed25519 + 12/12 MIT TCB + SHA-256 verification BEFORE touching any runner;
          2. Full Phase 0/1/2/3 `ExecutionGuardPipeline` checks (read-only pre-interlocks, baseline
             signal continuity, halt/cancel preemption, post-verify, governance-bounded retry);
          3. Re-verifies artifact SHA-256 immediately before launching `infal run` (closing TOCTOU).
        """
        if kernel is None or not hasattr(kernel, "verify_signed_artifacts") or not hasattr(kernel, "_spawn_verified_process"):
            return self._contract_violation_result(
                "ADAPTER_CONTRACT_VIOLATION: execute_signed_skill requires a valid InfalKernelBridge instance",
                [],
            )

        eff_valid_ids, mat_err = materialize_entity_ids(valid_entity_ids)
        if mat_err is not None:
            return self._contract_violation_result(mat_err, [])

        verify_res = kernel.verify_signed_artifacts(
            src_path,
            ibc_path,
            pub_key,
            expected_src_sha256=expected_src_sha256,
            expected_ibc_sha256=expected_ibc_sha256,
        )
        if not verify_res.get("ok"):
            err_code = str(verify_res.get("error_code") or "SIGNED_SKILL_VERIFY_FAILED")
            err_msg = str(verify_res.get("error") or err_code)
            return {
                "ok": False,
                "blocked": True,
                "runtime_estop_triggered": err_code == "VAULT_TAMPER_DETECTED",
                "error_code": err_code,
                "error": err_msg,
                "stages": [{
                    "name": f"🔐 签名技能正门验签拦截 ({err_code})",
                    "ok": False,
                    "ms": 0.0,
                    "code": err_code,
                    "detail": err_msg,
                }],
                "retries": 0,
                "execution": None,
            }

        verified_src_sha = str(verify_res["src_sha256"])
        verified_ibc_sha = str(verify_res["ibc_sha256"])

        def _signed_runner(ctx: Dict[str, Any]) -> Dict[str, Any]:
            if before_exec_hook is not None:
                pre_abort = before_exec_hook(ctx)
                if isinstance(pre_abort, dict) and (not pre_abort.get("ok", True)):
                    return pre_abort
            raw_exec = kernel._spawn_verified_process(
                src_path,
                ibc_path,
                verified_src_sha,
                verified_ibc_sha,
                args=args,
                cwd=cwd,
                timeout=timeout,
                cancel_token=cancel_token,
                expected_generation=expected_generation,
            )
            if result_classifier is not None:
                return result_classifier(raw_exec)
            return raw_exec

        return self.execute_guarded(
            context if isinstance(context, dict) else {},
            _signed_runner,
            signal_provider=signal_provider,
            cancel_token=cancel_token,
            expected_generation=expected_generation,
            baseline_signal=baseline_signal,
            decision_payload=decision_payload,
            valid_entity_ids=eff_valid_ids,
        )
