#!/usr/bin/env python3
"""
Structured Planner Decision Gate (`infal_harness.decision_gate`)
================================================================

Thin, strictly-typed, domain-agnostic Fail-Closed contract validator for structured
decisions emitted by Cloud/Local LLMs or upper-layer agent planners.

Explicit Non-Goal:
  This module NEVER parses raw natural-language sentences with regexes or maintains
  domain alias tables. Natural-language understanding belongs to the LLM planner (or
  an application-specific offline frontend); `infal-harness` strictly enforces the
  resulting structured decision contract with zero silent fallback.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

MAX_ID_LEN = 128
MAX_REASON_LEN = 512
MAX_COMPOSE_STEPS = 64

VALID_DECISIONS = frozenset({
    "EXECUTE",
    "REUSE",
    "SYNTHESIZE",
    "COMPOSE",
    "CLARIFY",
    "HOLD_NO_OP",
    "REFUSE",
    "ESTOP",
})


class IntentAction(str, Enum):
    EXECUTE = "EXECUTE"
    CLARIFY_REQUIRED = "CLARIFY_REQUIRED"
    ESTOP = "ESTOP"
    HOLD_NO_OP = "HOLD_NO_OP"


@dataclass(frozen=True)
class DecisionVerdict:
    allowed: bool
    action: str
    code: str
    reason: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "code": self.code,
            "reason": self.reason,
            "metadata": dict(self.metadata),
        }


def _is_strict_nonempty_str(val: Any, max_len: int = MAX_ID_LEN) -> bool:
    return isinstance(val, str) and bool(val.strip()) and len(val) <= max_len


def materialize_entity_ids(
    valid_entity_ids: Any,
) -> Tuple[Optional[List[Any]], Optional[str]]:
    """
    Safely materialize a caller-supplied entity ID iterable ONCE without leaking
    `TypeError` (e.g. `False`, `7`) or mid-iteration `RuntimeError` exceptions.
    Returns `(items_or_none, error_or_none)`.
    """
    if valid_entity_ids is None:
        return None, None
    if isinstance(valid_entity_ids, (str, bytes, dict, bool, int, float)):
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: valid_entity_ids 必须为字符串 ID 列表或集合 (type={type(valid_entity_ids).__name__})",
        )
    try:
        items = list(valid_entity_ids)
    except Exception as exc:
        return (
            None,
            f"ADAPTER_CONTRACT_VIOLATION: valid_entity_ids 不可迭代或迭代异常 ({type(exc).__name__}: {str(exc)[:120]})",
        )
    return items, None


def validate_entity_ids(
    valid_entity_ids: Optional[Iterable[Any]],
) -> Tuple[Optional[Set[str]], Optional[str]]:
    """
    Strictly validate caller-supplied canonical entity ID collection.
    Every ID MUST be a non-empty `str` (<= 128 chars). Non-string / malformed values
    (e.g. `10**5000`, dicts, None, non-iterables, failing iterators) fail closed with
    `ADAPTER_CONTRACT_VIOLATION`.
    """
    items, mat_err = materialize_entity_ids(valid_entity_ids)
    if mat_err is not None:
        return None, mat_err
    if items is None:
        return None, None
    out: Set[str] = set()
    for idx, item in enumerate(items):
        if not _is_strict_nonempty_str(item, MAX_ID_LEN):
            return (
                None,
                f"ADAPTER_CONTRACT_VIOLATION: valid_entity_ids[{idx}] 必须为非空短字符串 (type={type(item).__name__})",
            )
        out.add(item.strip().lower())
    return out, None


class DecisionGate:
    """
    Fail-Closed structured decision validator wired into `ExecutionGuardPipeline`
    and `PlanComposer`. Zero NLP regexes, zero domain strings, zero implicit fallbacks.
    """

    def __init__(self, *, self_target_error_code: str = "SELF_TARGET_CONFLICT") -> None:
        self._self_target_error_code = str(self_target_error_code or "SELF_TARGET_CONFLICT")
        self._lock = threading.Lock()
        self._stats: Dict[str, Any] = {
            "evaluated_count": 0,
            "blocked_count": 0,
            "estop_preempt_count": 0,
            "clarify_count": 0,
            "contract_violation_count": 0,
            "by_code": {},
        }

    def _record(self, verdict: DecisionVerdict) -> DecisionVerdict:
        with self._lock:
            self._stats["evaluated_count"] += 1
            if not verdict.allowed:
                self._stats["blocked_count"] += 1
            if verdict.action == IntentAction.ESTOP.value:
                self._stats["estop_preempt_count"] += 1
            elif verdict.action == IntentAction.CLARIFY_REQUIRED.value:
                self._stats["clarify_count"] += 1
            if verdict.code == "ADAPTER_CONTRACT_VIOLATION":
                self._stats["contract_violation_count"] += 1
            by_code = self._stats["by_code"]
            by_code[verdict.code] = int(by_code.get(verdict.code, 0)) + 1
        return verdict

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "evaluated_count": self._stats["evaluated_count"],
                "blocked_count": self._stats["blocked_count"],
                "estop_preempt_count": self._stats["estop_preempt_count"],
                "clarify_count": self._stats["clarify_count"],
                "contract_violation_count": self._stats["contract_violation_count"],
                "by_code": dict(self._stats["by_code"]),
            }

    def validate_decision(
        self,
        decision_payload: Any,
        valid_entity_ids: Optional[Iterable[Any]] = None,
        *,
        record_stats: bool = True,
    ) -> DecisionVerdict:
        """Validate a structured planner/LLM decision dict against the strict contract."""

        def _emit(v: DecisionVerdict) -> DecisionVerdict:
            return self._record(v) if record_stats else v

        # Materialize one-shot iterables safely once so recursive COMPOSE step checks don't exhaust iterators or raise
        eff_valid_ids, mat_err = materialize_entity_ids(valid_entity_ids)
        if mat_err is not None:
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="ADAPTER_CONTRACT_VIOLATION",
                reason=mat_err,
            ))
        id_set, id_err = validate_entity_ids(eff_valid_ids)
        if id_err is not None:
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="ADAPTER_CONTRACT_VIOLATION",
                reason=id_err,
            ))

        if not isinstance(decision_payload, dict):
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="INVALID_DECISION_PAYLOAD",
                reason=f"规划决策载荷必须为字典对象 (type={type(decision_payload).__name__})，已零动作拦截。",
            ))

        if decision_payload.get("implicit_fallback") is True:
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="IMPLICIT_FALLBACK_FORBIDDEN",
                reason="规划器试图隐式兜底选择默认目标或动作，已被运行时门禁硬拦截（零动作）。",
            ))

        if "decision" not in decision_payload:
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="INVALID_DECISION_PAYLOAD",
                reason="规划决策载荷缺少必填字段 decision（严禁静默按 EXECUTE 放行）。",
            ))
        raw_dec = decision_payload.get("decision")
        if not isinstance(raw_dec, str) or not raw_dec.strip():
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="INVALID_DECISION_PAYLOAD",
                reason="decision 字段必须为非空字符串。",
            ))
        dec = raw_dec.strip().upper()
        if dec not in VALID_DECISIONS:
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="INVALID_DECISION_PAYLOAD",
                reason=f"不支持的 decision 枚举值 '{dec[:32]}'。",
            ))

        raw_reason = decision_payload.get("reason")
        if raw_reason is not None and (not isinstance(raw_reason, str) or len(raw_reason) > MAX_REASON_LEN):
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="ADAPTER_CONTRACT_VIOLATION",
                reason=f"ADAPTER_CONTRACT_VIOLATION: reason 字段必须为短字符串 (type={type(raw_reason).__name__})",
            ))
        reason_txt = raw_reason.strip() if isinstance(raw_reason, str) and raw_reason.strip() else ""

        if dec == "ESTOP":
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.ESTOP.value,
                code="ESTOP_PREEMPT_REQUESTED",
                reason=reason_txt or "规划器发出急停抢占指令，立即中止执行。",
            ))

        if dec == "HOLD_NO_OP":
            return _emit(DecisionVerdict(
                allowed=True,
                action=IntentAction.HOLD_NO_OP.value,
                code="HOLD_NO_OP",
                reason=reason_txt or "显式保持当前状态（零副作用）。",
            ))

        if dec in ("CLARIFY", "REFUSE"):
            code = "CLARIFICATION_REQUIRED" if dec == "CLARIFY" else "INTENT_REFUSED"
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code=code,
                reason=reason_txt or "规划器判定需要澄清或拒绝执行，已零动作拦截。",
            ))

        def _validate_entity_fields(payload: Dict[str, Any]) -> Optional[DecisionVerdict]:
            requires_target = payload.get("requires_target", False)
            if not isinstance(requires_target, bool):
                return DecisionVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code="ADAPTER_CONTRACT_VIOLATION",
                    reason="ADAPTER_CONTRACT_VIOLATION: requires_target 必须为严格布尔值",
                )

            raw_target = payload.get("target_id")
            target_norm: Optional[str] = None
            if raw_target is not None:
                if not _is_strict_nonempty_str(raw_target, MAX_ID_LEN):
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="ADAPTER_CONTRACT_VIOLATION",
                        reason=f"ADAPTER_CONTRACT_VIOLATION: target_id 必须为非空短字符串 (type={type(raw_target).__name__})",
                    )
                target_norm = raw_target.strip().lower()

            raw_dest = payload.get("destination_entity_id")
            dest_norm: Optional[str] = None
            if raw_dest is not None:
                if not _is_strict_nonempty_str(raw_dest, MAX_ID_LEN):
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="ADAPTER_CONTRACT_VIOLATION",
                        reason=f"ADAPTER_CONTRACT_VIOLATION: destination_entity_id 必须为非空短字符串 (type={type(raw_dest).__name__})",
                    )
                dest_norm = raw_dest.strip().lower()

            if target_norm is not None and dest_norm is not None and dest_norm == target_norm:
                return DecisionVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code=self._self_target_error_code,
                    reason=f"目标实体与目的地指向同一实体 '{raw_target.strip()}'，拒绝自指冲突操作。",
                )

            if requires_target:
                if target_norm is None:
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="TARGET_ENTITY_MISSING",
                        reason="该动作需要明确目标实体 target_id，拒绝自动兜底猜测。",
                    )
                if id_set is None:
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="ENTITY_WHITELIST_REQUIRED",
                        reason="requires_target=True 时必须提供合法实体白名单 valid_entity_ids，拒绝跳过成员校验。",
                    )
                if target_norm not in id_set:
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="TARGET_ENTITY_NOT_FOUND",
                        reason=f"目标实体 ID '{raw_target.strip()}' 不在当前合法实体白名单中，拒绝执行。",
                    )

            if dest_norm is not None:
                if id_set is None:
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="ENTITY_WHITELIST_REQUIRED",
                        reason="提供 destination_entity_id 时必须提供合法实体白名单 valid_entity_ids，拒绝跳过成员校验。",
                    )
                if dest_norm not in id_set:
                    return DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="DESTINATION_ENTITY_NOT_FOUND",
                        reason=f"目标容器/目的地 ID '{raw_dest.strip()}' 不在当前合法实体白名单中，拒绝执行。",
                    )
            return None

        if dec == "COMPOSE":
            top_ent_err = _validate_entity_fields(decision_payload)
            if top_ent_err is not None:
                return _emit(top_ent_err)
            steps = decision_payload.get("steps")
            if not isinstance(steps, list) or not steps or len(steps) > MAX_COMPOSE_STEPS:
                return _emit(DecisionVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code="INVALID_DECISION_PAYLOAD",
                    reason="COMPOSE 计划的 steps 必须为非空列表（上限 64 步）。",
                ))
            for idx, st in enumerate(steps, start=1):
                if not isinstance(st, dict):
                    return _emit(DecisionVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="INVALID_DECISION_PAYLOAD",
                        reason=f"多步计划第 {idx} 步载荷必须为字典对象，整单拒绝（零动作）。",
                    ))
                sub = self.validate_decision(st, eff_valid_ids, record_stats=False)
                if not sub.allowed:
                    return _emit(DecisionVerdict(
                        allowed=False,
                        action=sub.action,
                        code=sub.code,
                        reason=f"多步计划第 {idx} 步未通过决策门禁：{sub.reason}",
                        metadata={"failed_step": idx, "sub_code": sub.code},
                    ))
            return _emit(DecisionVerdict(
                allowed=True,
                action=IntentAction.EXECUTE.value,
                code="OK",
                reason="COMPOSE 计划所有步骤均通过结构化契约校验。",
            ))

        # EXECUTE / REUSE / SYNTHESIZE
        skill_id = decision_payload.get("skill_id")
        if not _is_strict_nonempty_str(skill_id, MAX_ID_LEN):
            return _emit(DecisionVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="MISSING_SKILL_ID",
                reason="可执行决策缺少合法的非空字符串 skill_id，拒绝盲目执行。",
            ))

        ent_err = _validate_entity_fields(decision_payload)
        if ent_err is not None:
            return _emit(ent_err)

        return _emit(DecisionVerdict(
            allowed=True,
            action=IntentAction.EXECUTE.value,
            code="OK",
            reason="结构化规划决策校验通过。",
        ))
