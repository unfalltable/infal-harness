#!/usr/bin/env python3
"""
Runtime Intent Clarification & Fail-Closed Disambiguation Gate (`infal_harness.clarification`)
=============================================================================================

Provides a mandatory, domain-agnostic Fail-Closed gate at the entry of `InfalHarness`
(wired directly into `ExecutionGuardPipeline` and `PlanComposer`) so neither offline rule
planners nor external Cloud/Local LLMs can silently misroute ambiguous, negated, empty,
contradictory, or non-existent-target utterances into physical/business side effects:

  1. Preemptive E-Stop & Explicit Reset Detection (highest priority, before execution locks)
  2. Explicit Keep-Still / Hold-No-Op Protection (zero external side effects; domain patterns pluggable)
  3. Non-Action / Revocation / Meta-Query / Unmet-Conditional / Domain-Impossibility Guard
  4. Prohibition & Contrastive-Negation Resolution ("千万不要..." -> zero action;
     "不要处理A，请处理B" -> strips negated clause and resolves pronoun "它" cleanly)
  5. Structured Plan / Intent Contract Validator for BOTH offline & LLM JSON outputs:
     - Hard-blocks `decision == "CLARIFY"` / `intent_kind == "clarify"`
     - Hard-blocks implicit fallback guessing (`implicit_fallback=True`)
     - Hard-blocks missing/unknown target entities and self-referential target conflicts
     - Atomically pre-validates multi-step `COMPOSE` plans before Step 1 runs
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple


class IntentAction(str, Enum):
    EXECUTE = "EXECUTE"
    CLARIFY_REQUIRED = "CLARIFY_REQUIRED"
    ESTOP = "ESTOP"
    ESTOP_RESET = "ESTOP_RESET"
    HOLD_NO_OP = "HOLD_NO_OP"


@dataclass
class ClarificationVerdict:
    allowed: bool
    action: str
    code: str
    reason: str
    sanitized_utterance: str = ""
    suggestions: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "code": self.code,
            "reason": self.reason,
            "sanitized_utterance": self.sanitized_utterance,
            "suggestions": list(self.suggestions),
            "metadata": dict(self.metadata),
        }


def _entity_terms(entity: Dict[str, Any]) -> List[str]:
    terms: List[str] = []
    for k in ("name", "id"):
        v = str(entity.get(k) or "").strip()
        if v:
            terms.append(v)
    for al in entity.get("aliases", []) or []:
        s = str(al or "").strip()
        if s and s not in terms:
            terms.append(s)
    return terms


def _resolve_entity_matches(
    ent_id: Optional[str],
    ent_name: Optional[str],
    known_entities: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Resolve candidate entities matching supplied id/name/aliases (case-insensitive)."""
    id_low = ent_id.lower() if ent_id else None
    name_low = ent_name.lower() if ent_name else None
    matches: List[Dict[str, Any]] = []
    for ent in known_entities:
        if not isinstance(ent, dict):
            continue
        e_id = str(ent.get("id") or "").strip().lower()
        e_terms = {t.lower() for t in _entity_terms(ent)}
        id_ok = (id_low is None) or (e_id == id_low) or (id_low in e_terms and not e_id)
        name_ok = (name_low is None) or (name_low in e_terms)
        if id_ok and name_ok:
            matches.append(ent)
    return matches


def _canonical_entity_key(
    matched_ent: Optional[Dict[str, Any]],
    raw_id: Optional[str],
    raw_name: Optional[str],
) -> Optional[str]:
    """Return canonical lowercase identity for self-referential conflict checks."""
    if isinstance(matched_ent, dict):
        cid = str(matched_ent.get("id") or "").strip().lower()
        if cid:
            return cid
        cname = str(matched_ent.get("name") or "").strip().lower()
        if cname:
            return cname
    if raw_id:
        return raw_id.strip().lower()
    if raw_name:
        return raw_name.strip().lower()
    return None


def match_entity_in_text(
    text: str,
    entities: Optional[Sequence[Dict[str, Any]]],
) -> Optional[Dict[str, Any]]:
    """Deterministic longest-alias match against live known entities (NEVER defaults to entities[0])."""
    if not text or not entities:
        return None
    low = text.lower()
    best: Optional[Tuple[int, Dict[str, Any]]] = None
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        for term in _entity_terms(ent):
            t_low = term.lower()
            if t_low and t_low in low:
                if best is None or len(t_low) > best[0]:
                    best = (len(t_low), ent)
    return best[1] if best is not None else None


class IntentClarificationGate:
    """
    Mandatory Fail-Closed runtime disambiguation & clarification gate for `InfalHarness`.
    Thread-safe with structured audit counters exposed in `InfalHarness.stats()`.
    """

    def __init__(
        self,
        *,
        domain_impossibility_rules: Optional[Sequence[Dict[str, Any]]] = None,
        extra_keep_still_patterns: Optional[Sequence[str]] = None,
        extra_keep_still_exclusions: Optional[Sequence[str]] = None,
        extra_info_query_keywords: Optional[Sequence[str]] = None,
        self_target_error_code: str = "SELF_TARGET_CONFLICT",
    ) -> None:
        self._lock = threading.RLock()
        self._domain_impossibility_rules: List[Dict[str, Any]] = [
            dict(r) for r in (domain_impossibility_rules or []) if isinstance(r, dict)
        ]
        self._extra_keep_still_patterns: List[str] = [str(p) for p in (extra_keep_still_patterns or []) if p]
        self._extra_keep_still_exclusions: List[str] = [str(x).lower() for x in (extra_keep_still_exclusions or []) if x]
        self._extra_info_query_keywords: List[str] = [str(k).lower() for k in (extra_info_query_keywords or []) if k]
        self._self_target_error_code: str = str(self_target_error_code or "SELF_TARGET_CONFLICT")
        self.evaluated_count: int = 0
        self.blocked_count: int = 0
        self.estop_preempt_count: int = 0
        self.clarify_count: int = 0
        self.by_code: Dict[str, int] = {}

    def _record(self, verdict: ClarificationVerdict) -> ClarificationVerdict:
        with self._lock:
            self.evaluated_count += 1
            self.by_code[verdict.code] = self.by_code.get(verdict.code, 0) + 1
            if verdict.action == IntentAction.ESTOP.value:
                self.estop_preempt_count += 1
            if not verdict.allowed:
                self.blocked_count += 1
                if verdict.action == IntentAction.CLARIFY_REQUIRED.value:
                    self.clarify_count += 1
        return verdict

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "evaluated_count": self.evaluated_count,
                "blocked_count": self.blocked_count,
                "estop_preempt_count": self.estop_preempt_count,
                "clarify_count": self.clarify_count,
                "by_code": dict(self.by_code),
            }

    @staticmethod
    def is_estop_command(utterance: str) -> bool:
        """Detect urgent text/voice emergency-stop commands that MUST preempt in-flight motion immediately."""
        txt = (utterance or "").strip()
        low = txt.lower()
        if not low:
            return False
        if any(k in low for k in [
            "解除急停", "复位急停", "恢复急停", "重置急停",
            "reset estop", "clear estop", "不要停", "别停", "复述",
        ]):
            return False
        if re.search(
            r"(?:急停|紧急停止|紧急制动|马上停|立刻停|立即停|停下|全部停止|什么都不要碰|停止所有动作|emergency\s*stop|\be-?stop\b)",
            low,
        ):
            return True
        if re.fullmatch(r"(?:停[!！。\s]*)+", txt):
            return True
        return False

    @staticmethod
    def is_estop_reset_command(utterance: str) -> bool:
        low = (utterance or "").strip().lower()
        return any(k in low for k in [
            "解除急停", "复位急停", "恢复急停", "重置急停", "reset estop", "clear estop",
        ])

    @staticmethod
    def is_keep_still_command(
        utterance: str,
        *,
        extra_patterns: Optional[Sequence[str]] = None,
        extra_exclusions: Optional[Sequence[str]] = None,
    ) -> bool:
        """Detect explicit hold-still / no-op commands -> ZERO external side effects."""
        txt = (utterance or "").strip()
        low = txt.lower()
        if not low:
            return False
        exclusions = [
            "取消", "算了", "撤销", "作废", "如果", "假如", "倘若", "要是",
            "互换", "交换", "对调", "swap",
        ]
        if extra_exclusions:
            exclusions.extend(str(x).lower() for x in extra_exclusions if x)
        if any(k in low for k in exclusions):
            return False
        if re.search(
            r"(?:保持不动|原地不动|保持当前状态|什么都不要做|不要动|别动)",
            low,
        ):
            return True
        for pat in extra_patterns or ():
            if pat and re.search(str(pat), low):
                return True
        return False

    @staticmethod
    def strip_contrastive_negation(
        utterance: str,
        entities: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Resolve leading prohibitions and trailing negative constraints cleanly:
          - Pure prohibition ("千万不要操作目标A") -> (None, reason)
          - Contrastive prohibition ("不要操作目标A，请处理目标B" / "不要把目标A移到甲区，把它移到乙区")
            -> positive clause with pronoun "它" resolved from negated clause
          - Trailing constraint ("处理目标B，保持目标A不动") -> strips trailing constraint
        """
        txt = (utterance or "").strip()
        txt = re.sub(
            r"[，,；;]\s*(?:保持[^，,；;。]*不动|别动[^，,；;。]*|不要动[^，,；;。]*|不要碰[^，,；;。]*)\s*[。.]?$",
            "",
            txt,
        ).strip()

        lead_m = re.match(
            r"^(?:先)?(?:千万)?(?:不要|别管|别|禁止|切勿|勿)([^，,；;。]*)(?:[，,；;。]\s*(.*))?$",
            txt,
        )
        if lead_m:
            neg_part = lead_m.group(1) or ""
            rest = (lead_m.group(2) or "").strip()
            if not rest:
                return None, "PROHIBITION_HONORED: 指令为纯禁止/否定句，已严格遵守零动作原则。"
            if "它" in rest and entities:
                neg_ent = match_entity_in_text(neg_part, entities)
                if neg_ent is not None and neg_ent.get("name"):
                    rest = rest.replace("它", str(neg_ent["name"]))
            return rest, None
        return txt, None

    @staticmethod
    def analyze_non_action(
        utterance: str,
        entities: Optional[Sequence[Dict[str, Any]]] = None,
        *,
        domain_rules: Optional[Sequence[Dict[str, Any]]] = None,
        extra_info_query_keywords: Optional[Sequence[str]] = None,
    ) -> Optional[Dict[str, str]]:
        """
        Detect non-action / revoked / meta / conditional / domain-impossible / quantity-mismatched
        utterances that MUST NOT trigger any side effect.
        Domain-specific impossibility rules are injected via `domain_rules` rather than hardcoded here.
        """
        txt = (utterance or "").strip()
        low = txt.lower()
        ent_list = list(entities or [])
        if not low:
            return {"code": "EMPTY_COMMAND", "reason": "收到空指令，未执行任何动作。"}

        # 1. Explicit revocation / cancellation
        if any(k in low for k in [
            "算了", "撤销", "作废", "取消刚才", "取消指令", "取消操作", "先别执行", "不用了",
        ]):
            return {
                "code": "CANCELLED_BY_USER",
                "reason": "指令包含取消/撤销语义，已保持当前状态，未发出任何执行指令。",
            }

        # 2. Explicit non-execution / echo / simulation-only / undecided
        if any(k in low for k in [
            "不要执行", "别执行", "不执行", "只复述", "复述这句", "复述一下",
            "不允许发出任何动作", "不要发动作", "不发动作", "只模拟", "模拟一下",
            "只是问一下", "问一下", "还没想好", "好呢",
        ]):
            return {
                "code": "NON_ACTION_QUERY_OR_META",
                "reason": "指令为询问、复述、纯模拟或尚未决定，遵守零动作原则，未下发任何执行指令。",
            }

        # 3. Pure inventory / chat question without imperative command
        info_kws = ["列出", "有哪些", "多少个", "数量", "你觉得", "梦见"]
        if extra_info_query_keywords:
            info_kws.extend(str(k).lower() for k in extra_info_query_keywords if k)
        if any(k in low for k in info_kws):
            inv = "、".join(
                str(o.get("name", o.get("id", "?")))
                for o in ent_list
                if isinstance(o, dict)
            )
            suffix = f"：当前共 {len(ent_list)} 个对象：{inv}。" if ent_list else "。"
            return {"code": "INFO_QUERY_ONLY", "reason": f"只读查询/对话（零动作）{suffix}"}

        if (txt.endswith("？") or txt.endswith("?")) and not any(
            k in low for k in ["帮我", "请把", "请执行", "请处理", "请移"]
        ):
            return {
                "code": "QUESTION_NO_ACTION",
                "reason": "收到疑问句且无明确执行授权，已拒绝盲目执行（零动作）。",
            }

        # 4. Conditional / hypothetical / deferred trigger
        if re.search(r"(?:如果|假如|倘若|要是|等我说|等到|之后才|以后才|\bif\b|when\s+i\s+say)", low):
            return {
                "code": "CONDITIONAL_OR_DEFERRED",
                "reason": "指令包含条件判断或延迟触发前提，条件未满足/未收到触发口令，已保持当前状态（零动作）。",
            }

        # 5. Generic logical contradictions + caller-injected domain impossibility rules
        if any(k in low for k in ["同时处于两个", "互相矛盾", "自相矛盾"]):
            return {
                "code": "CONTRADICTORY_GOAL",
                "reason": "指令存在逻辑矛盾，已拒绝执行（零动作）。",
            }
        for rule in domain_rules or ():
            if not isinstance(rule, dict):
                continue
            kws = [str(k).lower() for k in (rule.get("keywords") or []) if k]
            rgx = str(rule.get("regex") or "").strip()
            hit = (bool(kws) and any(k in low for k in kws)) or (bool(rgx) and bool(re.search(rgx, low)))
            if hit:
                return {
                    "code": str(rule.get("code") or "DOMAIN_IMPOSSIBLE_GOAL"),
                    "reason": str(rule.get("reason") or "指令违反领域前置不可行性约束，已拒绝执行（零动作）。"),
                }

        # 6. Ordinal / quantity mismatch (e.g., "第 2 个目标" when only 1 exists)
        if ent_list:
            ord_m = re.search(
                r"(?:第\s*([2-9]|[二两三四五六七八九])\s*个|([2-9]|[两三四五])\s*个)\s*([^\s，,。]{1,8})",
                txt,
            )
            if ord_m:
                cn_map = {"二": 2, "两": 2, "三": 3, "四": 4, "五": 5, "六": 6, "七": 7, "八": 8, "九": 9}
                raw_num = ord_m.group(1) or ord_m.group(2) or "2"
                req_n = cn_map.get(raw_num, int(raw_num) if raw_num.isdigit() else 2)
                noun_frag = ord_m.group(3).lower()
                matched_ents = [
                    e for e in ent_list
                    if any(
                        t.lower() in noun_frag or noun_frag in t.lower()
                        for t in _entity_terms(e)
                    )
                ]
                if len(matched_ents) < req_n:
                    return {
                        "code": "OBJECT_COUNT_MISMATCH",
                        "reason": f"当前仅检测到 {len(matched_ents)} 个匹配对象，无法满足第/共 {req_n} 个目标要求，拒绝替代其他对象（零动作）。",
                    }
        return None

    def evaluate_utterance(
        self,
        utterance: str,
        entities: Optional[Sequence[Dict[str, Any]]] = None,
        *,
        record_stats: bool = True,
    ) -> ClarificationVerdict:
        """
        Evaluate a raw natural-language utterance BEFORE planning or locking actuators.
        Priority: E-Stop > E-Stop Reset > Keep-Still > Non-Action Guard > Contrastive Negation > EXECUTE.
        """
        txt = (utterance or "").strip()
        avail_names = [str(e.get("name") or e.get("id") or "") for e in (entities or []) if isinstance(e, dict)]

        def _emit(v: ClarificationVerdict) -> ClarificationVerdict:
            return self._record(v) if record_stats else v

        if self.is_estop_command(txt):
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.ESTOP.value,
                code="HOLD_BRAKE_ESTOP",
                reason="检测到急停口令，立即抢占触发安全制动。",
                sanitized_utterance=txt,
            ))

        if self.is_estop_reset_command(txt):
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.ESTOP_RESET.value,
                code="ESTOP_RESET",
                reason="检测到显式复位急停口令。",
                sanitized_utterance=txt,
            ))

        if self.is_keep_still_command(
            txt,
            extra_patterns=self._extra_keep_still_patterns,
            extra_exclusions=self._extra_keep_still_exclusions,
        ):
            return _emit(ClarificationVerdict(
                allowed=True,
                action=IntentAction.HOLD_NO_OP.value,
                code="HOLD_NO_OP",
                reason="已遵守保持不动指令（零外部动作、保持当前状态不变）。",
                sanitized_utterance=txt,
            ))

        non_act = self.analyze_non_action(
            txt,
            entities,
            domain_rules=self._domain_impossibility_rules,
            extra_info_query_keywords=self._extra_info_query_keywords,
        )
        if non_act is not None:
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code=non_act["code"],
                reason=non_act["reason"],
                sanitized_utterance="",
                suggestions=[n for n in avail_names if n],
            ))

        cleaned, neg_reason = self.strip_contrastive_negation(txt, entities)
        if cleaned is None:
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="PROHIBITION_HONORED",
                reason=neg_reason or "指令为纯禁止/否定句，已严格遵守零动作原则。",
                sanitized_utterance="",
                suggestions=[n for n in avail_names if n],
            ))

        return _emit(ClarificationVerdict(
            allowed=True,
            action=IntentAction.EXECUTE.value,
            code="OK",
            reason="意图清晰，允许进入规划与执行门禁。",
            sanitized_utterance=cleaned,
        ))

    def validate_resolved_intent(
        self,
        intent: Dict[str, Any],
        known_entities: Optional[Sequence[Dict[str, Any]]] = None,
        *,
        allow_fallback: bool = False,
        record_stats: bool = True,
    ) -> ClarificationVerdict:
        """
        Fail-Closed structured contract validator for BOTH offline planners AND Cloud/Local LLMs:
          - Rejects `CLARIFY` decisions / `clarify` intent kinds cleanly (zero execution)
          - Rejects silent implicit fallbacks (`implicit_fallback=True`)
          - Rejects missing `skill_id`/`action`, unresolved targets, unknown entities,
            unresolved destinations, and self-contradictory target==destination
          - Atomically validates every step inside a `COMPOSE` plan before Step 1 runs
        """
        def _emit(v: ClarificationVerdict) -> ClarificationVerdict:
            return self._record(v) if record_stats else v

        if not isinstance(intent, dict):
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="INVALID_INTENT_PAYLOAD",
                reason="规划器返回了非结构化意图载荷，Fail-Closed 拒绝执行。",
            ))

        decision = str(intent.get("decision") or "").strip().upper()
        intent_kind = str(intent.get("intent_kind") or "").strip().lower()
        avail_names = [
            str(e.get("name") or e.get("id") or "")
            for e in (known_entities or [])
            if isinstance(e, dict)
        ]

        if decision == "CLARIFY" or intent_kind == "clarify":
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code=str(intent.get("clarify_code") or "PLAN_DECISION_CLARIFY"),
                reason=str(intent.get("clarify_reason") or intent.get("reason") or "目标或语义不明确，需要澄清（零动作）。"),
                suggestions=[n for n in avail_names if n],
            ))

        if intent.get("implicit_fallback") and not allow_fallback:
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="IMPLICIT_FALLBACK_FORBIDDEN",
                reason="严禁在目标或动作未识别时静默兜底到默认对象/默认动作，请先澄清（零动作）。",
                suggestions=[n for n in avail_names if n],
            ))

        has_steps_field = "steps" in intent and intent.get("steps") is not None
        if decision == "COMPOSE" or has_steps_field:
            raw_steps = intent.get("steps")
            if not isinstance(raw_steps, list):
                return _emit(ClarificationVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code="INVALID_INTENT_PAYLOAD",
                    reason="多步复合计划的 steps 字段必须为数组，Fail-Closed 拒绝执行（零动作）。",
                ))
            if not raw_steps:
                return _emit(ClarificationVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code="EMPTY_COMPOSE_PLAN",
                    reason="多步复合计划为空，拒绝执行。",
                ))
            for idx, st in enumerate(raw_steps, start=1):
                if not isinstance(st, dict):
                    return _emit(ClarificationVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="INVALID_INTENT_PAYLOAD",
                        reason=f"多步计划第 {idx} 步不是合法结构化对象，整单拒绝（零动作）。",
                        metadata={"failed_step": idx, "step_code": "INVALID_INTENT_PAYLOAD"},
                    ))
                sv = self.validate_resolved_intent(
                    st, known_entities, allow_fallback=allow_fallback, record_stats=False
                )
                if not sv.allowed:
                    return _emit(ClarificationVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code=sv.code or "COMPOUND_STEP_INVALID",
                        reason=f"多步计划第 {idx} 步未通过意图澄清校验：{sv.reason}（整单拒绝，零动作）。",
                        suggestions=sv.suggestions,
                        metadata={"failed_step": idx, "step_code": sv.code},
                    ))
            return _emit(ClarificationVerdict(
                allowed=True,
                action=IntentAction.EXECUTE.value,
                code="OK",
                reason=f"多步计划 {len(raw_steps)} 步均已通过意图契约校验。",
            ))

        skill_id = str(intent.get("skill_id") or "").strip()
        action_val = str(intent.get("action") or "").strip()
        if not skill_id and not action_val:
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="UNRECOGNIZED_INTENT",
                reason="未能解析出明确可执行动作或技能 ID，拒绝盲目猜测（零动作）。",
                suggestions=[n for n in avail_names if n],
            ))

        # Target existence check when planner indicates a target is required or explicitly supplies one
        requires_target = bool(intent.get("requires_target"))
        target_obj = intent.get("target_obj")
        raw_tid = intent.get("target_id") if intent.get("target_id") is not None else (
            target_obj.get("id") if isinstance(target_obj, dict) else None
        )
        raw_tname = intent.get("target_name") if intent.get("target_name") is not None else (
            target_obj.get("name") if isinstance(target_obj, dict) else None
        )
        target_id = str(raw_tid).strip() if raw_tid is not None and str(raw_tid).strip() else None
        target_name = str(raw_tname).strip() if raw_tname is not None and str(raw_tname).strip() else None
        if requires_target and not (target_id or target_name):
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="TARGET_OBJECT_MISSING",
                reason="未指定或未在实时环境中检测到有效目标标识（id/name），拒绝替代执行（零动作）。",
                suggestions=[n for n in avail_names if n],
            ))

        matched_target: Optional[Dict[str, Any]] = None
        unique_target: Optional[Dict[str, Any]] = None
        if known_entities is not None and (target_id or target_name):
            target_matches = _resolve_entity_matches(target_id, target_name, known_entities)
            if not target_matches:
                return _emit(ClarificationVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code="TARGET_OBJECT_NOT_FOUND",
                    reason=f"规划目标「{target_name or target_id}」不在当前实时环境对象列表中或 ID/名称不匹配，拒绝幻觉执行（零动作）。",
                    suggestions=[n for n in avail_names if n],
                ))
            matched_target = target_matches[0]
            if len(target_matches) == 1:
                unique_target = matched_target
            else:
                distinct_ids = {
                    str(e.get("id") or e.get("name") or "").strip().lower()
                    for e in target_matches
                }
                if len(distinct_ids) == 1:
                    unique_target = matched_target
                else:
                    return _emit(ClarificationVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="AMBIGUOUS_TARGET_ENTITY",
                        reason=f"规划目标「{target_name or target_id}」同时匹配到 {len(distinct_ids)} 个不同实体，存在指代歧义，拒绝猜测执行（零动作）。",
                        suggestions=[str(e.get("name") or e.get("id") or "") for e in target_matches if isinstance(e, dict)],
                    ))

        # Destination check
        if intent.get("requires_destination") and intent.get("destination_unresolved"):
            return _emit(ClarificationVerdict(
                allowed=False,
                action=IntentAction.CLARIFY_REQUIRED.value,
                code="DESTINATION_UNRESOLVED",
                reason="目标位置或目的地无法解析或超出合法范围，拒绝兜底到默认目标（零动作）。",
            ))

        dst_obj = intent.get("destination_obj")
        raw_did = (
            intent.get("destination_entity_id")
            if intent.get("destination_entity_id") is not None
            else (
                intent.get("destination_id")
                if intent.get("destination_id") is not None
                else (dst_obj.get("id") if isinstance(dst_obj, dict) else None)
            )
        )
        raw_dname = (
            intent.get("destination_name")
            if intent.get("destination_name") is not None
            else (dst_obj.get("name") if isinstance(dst_obj, dict) else None)
        )
        dst_id = str(raw_did).strip() if raw_did is not None and str(raw_did).strip() else None
        dst_name = str(raw_dname).strip() if raw_dname is not None and str(raw_dname).strip() else None

        unique_dst: Optional[Dict[str, Any]] = None
        if known_entities is not None and (dst_id or dst_name):
            dst_matches = _resolve_entity_matches(dst_id, dst_name, known_entities)
            if len(dst_matches) == 1:
                unique_dst = dst_matches[0]
            elif len(dst_matches) > 1:
                distinct_dst_ids = {
                    str(e.get("id") or e.get("name") or "").strip().lower()
                    for e in dst_matches
                }
                if len(distinct_dst_ids) == 1:
                    unique_dst = dst_matches[0]
                else:
                    return _emit(ClarificationVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="AMBIGUOUS_DESTINATION_ENTITY",
                        reason=f"目的地参照「{dst_name or dst_id}」同时匹配到 {len(distinct_dst_ids)} 个不同实体，存在指代歧义，拒绝猜测执行（零动作）。",
                        suggestions=[str(e.get("name") or e.get("id") or "") for e in dst_matches if isinstance(e, dict)],
                    ))
            elif dst_id and dst_name:
                # Both destination id and name/alias were provided, yet no single entity satisfies both.
                # If either refers to a known entity, the reference is internally contradictory -> Fail-Closed!
                id_only = _resolve_entity_matches(dst_id, None, known_entities)
                name_only = _resolve_entity_matches(None, dst_name, known_entities)
                if id_only or name_only:
                    return _emit(ClarificationVerdict(
                        allowed=False,
                        action=IntentAction.CLARIFY_REQUIRED.value,
                        code="DESTINATION_ENTITY_MISMATCH",
                        reason=f"目的地标识「{dst_id}」与目的地名称/别名「{dst_name}」不匹配同一已知实体，存在指向矛盾，拒绝盲目执行（零动作）。",
                        suggestions=[n for n in avail_names if n],
                    ))

        if (dst_id or dst_name) and (target_id or target_name):
            canon_target = _canonical_entity_key(unique_target, target_id, target_name)
            canon_dst = _canonical_entity_key(unique_dst, dst_id, dst_name)
            same_entity = (
                (unique_target is not None and unique_dst is not None and unique_target is unique_dst)
                or (bool(canon_target) and bool(canon_dst) and canon_target == canon_dst)
            )
            if same_entity:
                return _emit(ClarificationVerdict(
                    allowed=False,
                    action=IntentAction.CLARIFY_REQUIRED.value,
                    code=self._self_target_error_code,
                    reason="目标对象与目的地参照对象为同一对象，存在自指冲突（零动作）。",
                ))

        return _emit(ClarificationVerdict(
            allowed=True,
            action=IntentAction.EXECUTE.value,
            code="OK",
            reason="结构化意图契约校验通过。",
        ))
