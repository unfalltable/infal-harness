#!/usr/bin/env python3
"""
Skill Distillation & Anti-Hardcoding Static Auditor (`infal_harness.distillation`)
==================================================================================

Enforces two foundational agent/robotics engineering laws:
  1. Task != Skill:
       - Only general, reusable, purely parameterized atomic capabilities (`atomic_reusable`)
         are distilled into the permanent Ed25519 Signed Skill Vault.
       - One-off ad-hoc commands (`ephemeral_once`) still run through all 4 Infal safety gates
         (static audit -> `infal check` -> `infal test` -> Ed25519 + 943-LOC TCB) before execution,
         and are then automatically cleaned up without polluting the permanent Skill Vault.
  2. Zero Hardcoded World/Target Literals in Reusable Skills:
       - Strips comments, string literals, and top-level `测试` / `性质` spec blocks (where literal
         boundary test inputs are valid), then statically rejects hardcoded coordinates or entity
         literals inside executable methods.
"""

from __future__ import annotations

import re
import shutil
import time
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


class SkillScope(str, Enum):
    ATOMIC_REUSABLE = "atomic_reusable"
    EPHEMERAL_ONCE = "ephemeral_once"

    @classmethod
    def parse(cls, value: Optional[str]) -> "SkillScope":
        low = (value or "atomic_reusable").strip().lower()
        if low in ("ephemeral_once", "ephemeral", "once", "ad_hoc", "temporary"):
            return cls.EPHEMERAL_ONCE
        return cls.ATOMIC_REUSABLE


def strip_comments_and_strings(source: str) -> Tuple[str, str]:
    """
    Strip single-line `//` comments (preserving string literals) to produce `no_comments`,
    and also replace string literal bodies with empty `""` to produce `code_only`.
    Prevents attackers or LLMs from spoofing policies or failsafe clauses inside comments/strings.
    """
    no_comments_lines: List[str] = []
    for line in source.splitlines():
        out: List[str] = []
        in_str = False
        esc = False
        i = 0
        while i < len(line):
            ch = line[i]
            if in_str:
                out.append(ch)
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                i += 1
            else:
                if ch == '"':
                    in_str = True
                    out.append(ch)
                    i += 1
                elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                    break
                else:
                    out.append(ch)
                    i += 1
        no_comments_lines.append("".join(out))
    no_comments = "\n".join(no_comments_lines)
    code_only = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_comments)
    return no_comments, code_only


def strip_spec_blocks(code_only: str) -> str:
    """
    Strip top-level `测试 ...` / `性质 ...` / `#测试` / `#性质` specification blocks so that
    literal boundary test inputs inside unit/property specs never false-trigger executable code audits.
    """
    exec_lines: List[str] = []
    in_spec_block = False
    for raw_ln in code_only.splitlines():
        stripped = raw_ln.strip()
        if not stripped:
            if not in_spec_block:
                exec_lines.append(raw_ln)
            continue
        is_indented = raw_ln[:1] in (" ", "\t")
        if not is_indented:
            if (
                stripped.startswith("测试 ")
                or stripped.startswith("性质 ")
                or stripped.startswith("#测试")
                or stripped.startswith("#性质")
            ):
                in_spec_block = True
                continue
            in_spec_block = False
        if not in_spec_block:
            exec_lines.append(raw_ln)
    return "\n".join(exec_lines)


# Built-in domain presets for zero-hardcoding static audits
ROBOTICS_ANTI_HARDCODING_PRESET: Dict[str, Any] = {
    "trigger_regex": r"\.安全控制夹爪\s*\([^,]+,\s*(?:[5-9]\d|100)\s*\)",
    "require_proc_args": True,
    "call_literal_regexes": [
        (
            r"\.安全移动到坐标\s*\(\s*[^,]+,\s*(-?\d+)\s*,\s*(-?\d+)\s*,",
            "严禁在抓取/搬运技能中把桌面坐标 ({0}, {1}) 硬编码进 `安全移动到坐标`！"
            "所有抓取/放置/暂存目标坐标必须由参数传入；多物体或复合任务请由大脑拆解为多步原子技能组合（COMPOSE）执行！",
        ),
    ],
    "var_literal_regexes": [
        (
            r"(?m)^\s*(?:设|可变)\s+(\S*(?:(?:物|放|点|目标|暂存|杯|瓶|块|中心|起|终)\d*[XxYyZz]|(?:obj|pos|pick|place|dst|src|tmp|target)\d*_?[xyzXYZ]))(?:\([^)]+\))?\s+为\s+(-?\d+)\s*$",
            "严禁在抓取/搬运技能中硬编码物体坐标常量 `{0} = {1}`！"
            "请提炼为纯参数化原子技能（全部坐标经 `proc.args()` 动态传入），复合任务由上层大脑分步组合调用！",
        ),
    ],
    "forbid_numeric_coord_lists": True,
}

# General-purpose (non-robotics) agent preset: requires `proc.args()` and blocks hardcoded entity/account/order/URL targets
GENERAL_AGENT_ANTI_HARDCODING_PRESET: Dict[str, Any] = {
    "trigger_regex": r"定义方法\s+\S+",
    "require_proc_args": True,
    "call_literal_regexes": [],
    "var_literal_regexes": [
        (
            r"(?m)^\s*(?:设|可变)\s+(\S*(?:(?:订单|账户|客户|用户|目标|任务|文档|工单|资产)\d*(?:号|ID|Id|id|编号)|(?:order|account|customer|user|target|ticket|doc|task)\d*_?id))(?:\([^)]+\))?\s+为\s+(-?\d+|\"[^\"]+\")\s*$",
            "严禁在通用可复用技能中硬编码具体实体编号常量 `{0} = {1}`！"
            "请通过 `proc.args()` 动态传参，一次性特定任务请标记为 `ephemeral_once`！",
        ),
    ],
    "forbid_numeric_coord_lists": False,
}


def audit_no_hardcoded_literals(
    source: str,
    *,
    preset: Optional[Dict[str, Any]] = None,
    trigger_regex: Optional[str] = None,
    require_proc_args: Optional[bool] = None,
    call_literal_regexes: Optional[Sequence[Tuple[str, str]]] = None,
    var_literal_regexes: Optional[Sequence[Tuple[str, str]]] = None,
    forbid_numeric_coord_lists: Optional[bool] = None,
) -> List[str]:
    """
    Static parameterization & anti-hardcoding gate for Infal `.infal` skills.
    Returns a list of error strings prefixed with `CONSTITUTION_HARDCODED_OBJECT_COORDS:` (empty = PASS).
    """
    cfg = dict(ROBOTICS_ANTI_HARDCODING_PRESET if preset is None else preset)
    if trigger_regex is not None:
        cfg["trigger_regex"] = trigger_regex
    if require_proc_args is not None:
        cfg["require_proc_args"] = require_proc_args
    if call_literal_regexes is not None:
        cfg["call_literal_regexes"] = list(call_literal_regexes)
    if var_literal_regexes is not None:
        cfg["var_literal_regexes"] = list(var_literal_regexes)
    if forbid_numeric_coord_lists is not None:
        cfg["forbid_numeric_coord_lists"] = forbid_numeric_coord_lists

    no_comments, code_only = strip_comments_and_strings(source)
    exec_only = strip_spec_blocks(code_only)
    exec_with_strings = strip_spec_blocks(no_comments)

    trig = cfg.get("trigger_regex", "")
    if trig and not re.search(trig, exec_only):
        return []

    errs: List[str] = []
    if cfg.get("require_proc_args", True) and "proc.args()" not in exec_only:
        errs.append(
            "CONSTITUTION_HARDCODED_OBJECT_COORDS: 可复用原子技能必须通过 `proc.args()` 接收动态运行时参数，严禁无参硬编码！"
        )

    for pat, msg_tpl in cfg.get("call_literal_regexes", []):
        m = re.search(pat, exec_only)
        if m:
            errs.append("CONSTITUTION_HARDCODED_OBJECT_COORDS: " + msg_tpl.format(*m.groups()))

    for pat, msg_tpl in cfg.get("var_literal_regexes", []):
        target_src = exec_with_strings if '\\"' in pat or '"' in pat else exec_only
        m = re.search(pat, target_src)
        if m:
            errs.append("CONSTITUTION_HARDCODED_OBJECT_COORDS: " + msg_tpl.format(*m.groups()))

    if cfg.get("forbid_numeric_coord_lists", True):
        lit_list = re.search(r"\[\s*-?(?:[3-9]\d|\d{3,})\s*,\s*-?(?:[3-9]\d|\d{3,})", exec_only)
        if lit_list:
            errs.append(
                f"CONSTITUTION_HARDCODED_OBJECT_COORDS: 严禁在技能可执行代码中硬编码坐标数组 `{lit_list.group(0)}...]`！"
                "请改由 `proc.args()` 动态传参！"
            )

    return errs


class SkillDistiller:
    """
    Enforces the Task != Skill distillation boundary on top of `SkillVaultManager` & `InfalKernelBridge`:
      - `SkillScope.ATOMIC_REUSABLE`: verifies through all 4 Infal gates (including anti-hardcoding audit),
        executes with optional runner/guards, and persists ONLY on clean execution into the Signed Skill Vault.
      - `SkillScope.EPHEMERAL_ONCE`: still runs all 4 Infal gates + Ed25519 + 943-LOC TCB verification before
        running, then immediately removes ephemeral `.infal` / `.ibc.json` files without bloating the Vault.
    """

    def __init__(self, vault: Any, kernel: Any, governance: Optional[Any] = None) -> None:
        self.vault = vault
        self.kernel = kernel
        self.governance = governance
        self.ephemeral_cleaned_count: int = 0
        self.distilled_count: int = 0

    def verify_and_distill(
        self,
        skill_id: str,
        title: str,
        description: str,
        source_code: str,
        *,
        scope: SkillScope | str = SkillScope.ATOMIC_REUSABLE,
        args: Sequence[str] = (),
        tags: Sequence[str] = (),
        fast_triggers: Sequence[str] = (),
        constitution_sha256: str = "",
        static_auditor: Optional[Callable[[str], List[str]]] = None,
        execute_now: bool = True,
        timeout: float = 25.0,
        clarification_mode: Optional[str] = None,
        human_confirmed_l2: bool = False,
    ) -> Dict[str, Any]:
        parsed_scope = scope if isinstance(scope, SkillScope) else SkillScope.parse(scope)
        safe_id = re.sub(r"[^a-z0-9_]", "_", skill_id.strip().lower()).strip("_")
        if not safe_id:
            return {"ok": False, "stage": "id", "error": "Invalid empty skill_id"}

        # Gate 1: Static constitution + anti-hardcoding audit
        auditor = static_auditor if static_auditor is not None else (lambda s: audit_no_hardcoded_literals(s))
        audit_errs = auditor(source_code)
        if audit_errs:
            if self.governance is not None and self.kernel.available():
                verdict = self.governance.decide_distillation(
                    scope_is_atomic=(parsed_scope == SkillScope.ATOMIC_REUSABLE),
                    audit_error_count=len(audit_errs),
                    verified_ok=False,
                    tcb_invariants=0,
                    runtime_healthy=False,
                )
                return {"ok": False, "stage": "constitution_audit", "errors": audit_errs, "persisted": False, "governance_verdict": verdict}
            return {"ok": False, "stage": "constitution_audit", "errors": audit_errs, "persisted": False}

        eff_mode = (
            "supervised"
            if str(clarification_mode or getattr(self.vault, "clarification_mode", "autonomous")).strip().lower() == "supervised"
            else "autonomous"
        )

        # Ephemeral one-off path: verify through real Infal clarify + check + test + Ed25519/TCB, execute, then clean!
        if parsed_scope == SkillScope.EPHEMERAL_ONCE:
            eph_tag = f"_eph_{safe_id}_{int(time.time() * 1000) % 100000}"
            eph_src = self.vault.vault_dir / f"{eph_tag}.infal"
            eph_ibc = self.vault.vault_dir / f"{eph_tag}.ibc.json"
            eph_src.write_text(source_code, encoding="utf-8")
            try:
                clar = self.kernel.clarify_scan(eph_src, mode=eff_mode)
                if hasattr(self.vault, "clarify_scans_total"):
                    self.vault.clarify_scans_total += 1
                if not clar["ok"]:
                    if hasattr(self.vault, "clarify_blocked_total"):
                        self.vault.clarify_blocked_total += 1
                    return {
                        "ok": False,
                        "stage": "infal_clarify",
                        "error_code": clar["error_code"] or "CLARIFICATION_BLOCKED",
                        "error": clar["reason"],
                        "detail": clar,
                        "persisted": False,
                    }
                if eff_mode == "supervised" and clar["max_risk_tier"] == "L2" and not human_confirmed_l2:
                    if hasattr(self.vault, "clarify_blocked_total"):
                        self.vault.clarify_blocked_total += 1
                    return {
                        "ok": False,
                        "stage": "infal_clarify",
                        "error_code": "L2_HUMAN_CONFIRMATION_REQUIRED",
                        "error": "SUPERVISED 模式拦截：一次性技能包含 L2 高风险操作，需人类确认 (human_confirmed_l2=True) 方可执行。",
                        "detail": clar,
                        "persisted": False,
                    }

                chk = self.kernel.check_file(eph_src)
                if not chk["ok"]:
                    return {"ok": False, "stage": "infal_check", "detail": chk, "clarification": clar, "persisted": False}
                tst = self.kernel.test_file(eph_src)
                if not tst["ok"]:
                    return {"ok": False, "stage": "infal_test", "detail": tst, "clarification": clar, "persisted": False}
                priv, pub = self.vault._ensure_keys()
                sig = self.kernel.sign_and_verify(eph_src, eph_ibc, priv, pub)
                if not sig["ok"]:
                    return {"ok": False, "stage": "ed25519_tcb", "detail": sig, "clarification": clar, "persisted": False}

                tcb_cnt = int(sig.get("invariantsPassed", 12))
                gov_verdict: Optional[Dict[str, Any]] = None
                if self.governance is not None and self.kernel.available():
                    gov_verdict = self.governance.decide_distillation(
                        scope_is_atomic=False,
                        audit_error_count=0,
                        verified_ok=True,
                        tcb_invariants=tcb_cnt,
                        runtime_healthy=True,
                    )
                    if not gov_verdict.get("allow_exec"):
                        return {"ok": False, "stage": "governance_kernel", "persisted": False, "governance_verdict": gov_verdict}

                exec_res: Dict[str, Any] = {"ok": True, "skipped": True}
                if execute_now:
                    exec_res = self.kernel.run_file(eph_src, args=args, timeout=timeout)
                self.ephemeral_cleaned_count += 1
                return {
                    "ok": bool(exec_res["ok"]),
                    "skill_id": safe_id,
                    "scope": parsed_scope.value,
                    "persisted": False,
                    "ephemeral_cleaned": True,
                    "tcb_invariants": tcb_cnt,
                    "risk_tier": clar["max_risk_tier"],
                    "disambiguation_status": clar["disambiguation_status"],
                    "clarification": clar,
                    "governance_verdict": gov_verdict,
                    "execution": exec_res,
                }
            finally:
                eph_src.unlink(missing_ok=True)
                eph_ibc.unlink(missing_ok=True)

        # Atomic reusable path: full 5-stage gate (incl. clarify) + register in Vault (+ optional immediate execution)
        reg = self.vault.register_verified_skill(
            skill_id=safe_id,
            title=title,
            description=description,
            source_code=source_code,
            tags=tags,
            fast_triggers=fast_triggers,
            constitution_sha256=constitution_sha256,
            static_auditor=auditor,
            clarification_mode=eff_mode,
            human_confirmed_l2=human_confirmed_l2,
        )
        if not reg["ok"]:
            return {**reg, "scope": parsed_scope.value, "persisted": False}

        exec_res = {"ok": True, "skipped": True}
        runtime_ok = True
        if execute_now:
            exec_res = self.vault.verify_and_execute_skill(safe_id, args=args, timeout=timeout)
            runtime_ok = bool(exec_res["ok"])

        gov_verdict = None
        should_persist = runtime_ok
        if self.governance is not None and self.kernel.available():
            gov_verdict = self.governance.decide_distillation(
                scope_is_atomic=True,
                audit_error_count=0,
                verified_ok=True,
                tcb_invariants=int(reg.get("tcb_invariants", 12)),
                runtime_healthy=runtime_ok,
            )
            should_persist = bool(gov_verdict.get("persist"))

        if not should_persist:
            # Anti-poisoning: do NOT leave a runtime-crashing or governance-rejected skill active in the Vault!
            self.vault.archive_or_remove_skill(safe_id, delete_files=True)
            return {
                "ok": False,
                "stage": "runtime_execution" if not runtime_ok else "governance_kernel",
                "skill_id": safe_id,
                "scope": parsed_scope.value,
                "persisted": False,
                "governance_verdict": gov_verdict,
                "execution": exec_res,
            }

        self.distilled_count += 1
        return {
            **reg,
            "scope": parsed_scope.value,
            "persisted": True,
            "governance_verdict": gov_verdict,
            "execution": exec_res,
        }
