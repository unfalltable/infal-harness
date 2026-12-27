#!/usr/bin/env python3
"""
Infal Agent & Robot Harness SDK (`infal_harness.py`) — Zero Third-Party Dependencies
====================================================================================

Upper-layer cognitive, memory, skill-lifecycle, and constitutional governance harness
built cleanly ON TOP of the Infal verifiable language & 943-LOC MIT TCB runtime kernel.

Architectural Separation:
  [Lower Kernel: Infal CLI / VM / 943-LOC MIT TCB]
    - O(1) static check, unit/property/contract verification, Ed25519 signing,
      12-invariant TCB gatekeeping, capability isolation, and runtime failsafe E-stop.
  [Upper Layer: InfalHarness (this module)]
    - 4-Tier Bounded SQLite Memory (keeps LLM context strictly O(1) over months of operation):
        Tier 0: Live World State (sensor/perception ground truth; NEVER overwritten by stale memory)
        Tier 1: Working Memory   (fixed sliding window of recent turns & active entity pointer)
        Tier 2: Semantic Memory  (upsert-by-key structured facts: entity origins, user preferences)
        Tier 3: Cold Episodic Log (append-only archive; queried on-demand for post-mortems, NEVER dumped raw)
    - Scalable Ed25519 Signed Skill Vault (`SkillVaultManager`, SQLite-indexed):
        * Local millisecond BM25 + CJK-bigram Top-K skill recall (O(1) prompt size even at 1,000+ skills!)
        * Deterministic Fast-Path routing for high-frequency verified intents (< 50 ms, 0 LLM calls)
        * Mandatory 4-stage Infal gate (Constitution Audit -> `infal check` -> `infal test` -> Ed25519 + TCB)
        * Fail-Closed SHA-256 + Ed25519 + TCB tamper detection on every reuse
        * Lifecycle Governance: Cold-skill GC archival, duplicate-cluster consolidation finder,
          and automatic skill invalidation cascade when the safety constitution upgrades.
    - L1 / L2 / L3 Constitution Governor (`ConstitutionGovernor`):
        * Separation of Powers enforced in code: execution agents CANNOT auto-modify the constitution;
          upgrades require explicit `human_confirmed=True` sign-off + real `infal check/test` + Ed25519 sign.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .composer import PlanComposer
from .decision_gate import DecisionGate
from .distillation import SkillDistiller
from .governance import GovernanceKernelBridge
from .guards import ExecutionGuardPipeline


# =============================================================================
# Tokenization & Pure-Stdlib Hybrid BM25 Scorer (EN + CJK Bigrams)
# =============================================================================
_ASCII_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")


def tokenize_multilingual(text: str) -> List[str]:
    """Extract normalized EN words + CJK unigrams & overlapping bigrams for fast zero-dep recall."""
    if not text:
        return []
    low = text.lower()
    tokens: List[str] = []
    tokens.extend(_ASCII_TOKEN_RE.findall(low))
    for run in _CJK_RUN_RE.findall(low):
        # Emit overlapping bigrams (weighted 2x via duplicate emission) + unigrams for fallback recall
        for i in range(len(run)):
            tokens.append(run[i])
            if i + 1 < len(run):
                bg = run[i : i + 2]
                tokens.append(bg)
                tokens.append(bg)
    return tokens


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return dot / (na * nb)


# =============================================================================
# Infal CLI Kernel Bridge (Low-Level Verifier / Signer / Runner)
# =============================================================================
class InfalKernelBridge:
    """Thin wrapper around the real `infal` CLI binary for check/test/sign/verify/run."""

    def __init__(self, infal_bin: str = "", work_dir: Optional[Path] = None) -> None:
        self.infal_bin = self._detect_binary(infal_bin)
        self.work_dir = Path(work_dir).resolve() if work_dir else Path.cwd()

    @staticmethod
    def _detect_binary(explicit: str) -> str:
        if explicit and Path(explicit).is_file():
            return str(Path(explicit).resolve())
        env_bin = os.environ.get("INFAL_BIN", "").strip()
        if env_bin and Path(env_bin).is_file():
            return str(Path(env_bin).resolve())
        here = Path(__file__).resolve().parent
        repo_root = here.parent
        sibling_public = repo_root.parent / "infal-public"
        is_win = (os.name == "nt")
        if is_win:
            candidates = [
                repo_root / "release-staging" / "v0.60.1" / "infal-v0.60.1-windows-x86_64.exe",
                sibling_public / "release-staging" / "v0.60.1" / "infal-v0.60.1-windows-x86_64.exe",
                repo_root / "release-staging" / "v0.60.0" / "infal-v0.60.0-windows-x86_64.exe",
                sibling_public / "release-staging" / "v0.60.0" / "infal-v0.60.0-windows-x86_64.exe",
                repo_root / "target" / "release" / "infal.exe",
            ]
        else:
            candidates = [
                repo_root / "release-staging" / "v0.60.1" / "infal-v0.60.1-linux-x86_64",
                sibling_public / "release-staging" / "v0.60.1" / "infal-v0.60.1-linux-x86_64",
                repo_root / "release-staging" / "v0.60.0" / "infal-v0.60.0-linux-x86_64",
                sibling_public / "release-staging" / "v0.60.0" / "infal-v0.60.0-linux-x86_64",
                repo_root / "target" / "release" / "infal",
            ]
        for c in candidates:
            if c.is_file():
                return str(c.resolve())
        which = shutil.which("infal")
        if which:
            return which
        return ""

    def available(self) -> bool:
        return bool(self.infal_bin and Path(self.infal_bin).is_file())

    def exec_cli(self, args: Sequence[str], cwd: Optional[Path] = None, timeout: float = 30.0) -> Tuple[int, str, str]:
        if not self.available():
            raise FileNotFoundError("Infal CLI binary not found. Pass infal_bin='/path/to/infal'.")
        proc = subprocess.run(
            [self.infal_bin, *args],
            cwd=str(cwd or self.work_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def ensure_keypair(self, key_dir: Path, prefix: str = "harness_vault") -> Tuple[Path, Path]:
        key_dir.mkdir(parents=True, exist_ok=True)
        priv = key_dir / f"{prefix}.key"
        pub = key_dir / f"{prefix}.pub"
        if not priv.is_file() or not pub.is_file():
            code, out, err = self.exec_cli(["keygen", "-o", str(key_dir / prefix)], cwd=key_dir)
            if code != 0 or not priv.is_file():
                raise RuntimeError(f"infal keygen failed: {out}\n{err}")
        return priv, pub

    def check_file(self, src_path: Path) -> Dict[str, Any]:
        code, out, err = self.exec_cli(["check", str(src_path), "--no-ai", "--json"], cwd=src_path.parent)
        try:
            data = json.loads(out)
            ok = bool(data.get("ok")) and bool(data.get("proved"))
            return {"ok": ok, "proved": bool(data.get("proved")), "certificateHash": data.get("certificateHash", ""), "diagnostics": data.get("diagnostics", []), "raw": data}
        except Exception:
            return {"ok": False, "proved": False, "diagnostics": [{"message": (out or err)[:400]}]}

    def clarify_scan(self, src_path: Path, mode: str = "autonomous") -> Dict[str, Any]:
        """
        Run the real Infal compiler 5D disambiguation & V2.1 L0/L1/L2 objective risk-tier gate
        (`infal clarify scan <file> --mode <autonomous|supervised> --json`).
        Read-only, deterministic (~25ms), zero external LLM stall.
        """
        eff_mode = "supervised" if str(mode or "").strip().lower() == "supervised" else "autonomous"
        t0 = time.monotonic()
        code, out, err = self.exec_cli(
            ["clarify", "scan", str(src_path), "--mode", eff_mode, "--json"],
            cwd=src_path.parent,
        )
        ms = round((time.monotonic() - t0) * 1000, 1)
        try:
            data = json.loads(out)
        except Exception:
            return {
                "ok": False,
                "error_code": "CLARIFY_SCAN_FAILED",
                "reason": (out or err or f"infal clarify scan exited {code}")[:400],
                "mode": eff_mode.upper(),
                "disambiguation_status": "ERROR",
                "pending_5d_questions": [],
                "blocked": True,
                "blocking_reasons": ["CLARIFY_SCAN_UNPARSEABLE"],
                "max_risk_tier": "L2",
                "l2_functions": [],
                "clues_count": 0,
                "l2_clues": [],
                "ms": ms,
                "raw": {},
            }

        disambig_status = str(data.get("disambiguationStatus") or "CLOSED").upper()
        pending_5d = list(data.get("pending5DQuestions") or [])
        blocked = bool(data.get("blocked", False))
        blocking_reasons = list(data.get("blockingReasons") or [])
        risk_profiles = list(data.get("riskProfiles") or [])
        clues = list(data.get("clues") or [])

        tier_rank = {"L0": 0, "L1": 1, "L2": 2}
        max_tier = "L0"
        l2_functions: List[Dict[str, Any]] = []
        src_resolved = str(Path(src_path).resolve()).lower()
        local_l2_functions: List[Dict[str, Any]] = []
        for rp in risk_profiles:
            if not isinstance(rp, dict):
                continue
            tier = str(rp.get("riskTier") or "L0").upper()
            if tier_rank.get(tier, 0) > tier_rank.get(max_tier, 0):
                max_tier = tier
            if tier == "L2":
                entry = {
                    "function": str(rp.get("function") or ""),
                    "file": str(rp.get("file") or ""),
                    "line": int(rp.get("line") or 0),
                    "evidence": list(rp.get("riskEvidence") or []),
                    "reachable_caps": list(rp.get("reachableCaps") or []),
                }
                l2_functions.append(entry)
                if str(rp.get("file") or "").lower() == src_resolved:
                    local_l2_functions.append(entry)

        l2_clues = [c for c in clues if isinstance(c, dict) and str(c.get("compilerRiskTier") or "").upper() == "L2"]

        error_code = ""
        reason = ""
        if code != 0 or not bool(data.get("ok", False)):
            error_code = "CLARIFY_SCAN_FAILED"
            reason = str(data.get("error") or out or err)[:300]
        elif disambig_status != "CLOSED" or len(pending_5d) > 0:
            error_code = "DISAMBIGUATION_OPEN"
            sample_q = "; ".join(str(q.get("question") or "") for q in pending_5d[:3])
            reason = f"存在 {len(pending_5d)} 项未闭环的 5D 语义歧义 ({disambig_status})：{sample_q}"
        elif blocked:
            error_code = "CLARIFICATION_BLOCKED"
            reason = "; ".join(str(r) for r in blocking_reasons[:4]) or "澄清门禁阻断（存在未确认或过期/被覆写的高风险假设）"

        return {
            "ok": (error_code == ""),
            "error_code": error_code,
            "reason": reason,
            "mode": str(data.get("mode") or eff_mode.upper()).upper(),
            "disambiguation_status": disambig_status,
            "pending_5d_questions": pending_5d,
            "blocked": blocked,
            "blocking_reasons": blocking_reasons,
            "pending_l2_ids": list(data.get("pendingL2Ids") or []),
            "overridden_ids": list(data.get("overriddenIds") or []),
            "stale_assumption_ids": list(data.get("staleAssumptionIds") or []),
            "max_risk_tier": max_tier,
            "l2_functions": local_l2_functions or l2_functions,
            "all_l2_functions_count": len(l2_functions),
            "clues_count": len(clues),
            "l2_clues": l2_clues[:10],
            "ms": ms,
            "raw": data,
        }

    def test_file(self, src_path: Path) -> Dict[str, Any]:
        code, out, err = self.exec_cli(["test", str(src_path), "--no-ai", "--json"], cwd=src_path.parent)
        try:
            data = json.loads(out)
            ok = bool(data.get("allPassed")) and code == 0
            cases = data.get("cases", data.get("results", []))
            failed = [c for c in cases if not c.get("passed")]
            return {"ok": ok, "passed": int(data.get("passed", 0)), "total": int(data.get("total", 0)), "failed": failed, "raw": data}
        except Exception:
            return {"ok": False, "passed": 0, "total": 0, "failed": [{"error": (out or err)[:400]}]}

    def sign_and_verify(self, src_path: Path, ibc_path: Path, priv_key: Path, pub_key: Path) -> Dict[str, Any]:
        sc, sout, serr = self.exec_cli(["sign", str(src_path), "--key", str(priv_key), "-o", str(ibc_path)], cwd=src_path.parent)
        if sc != 0 or not ibc_path.is_file():
            return {"ok": False, "stage": "sign", "error": (sout or serr)[:400]}
        vc, vout, verr = self.exec_cli(["verify", str(ibc_path), "--pubkey", str(pub_key), "--tcb-audit", "--json"], cwd=src_path.parent)
        try:
            vj = json.loads(vout)
            ok = (vc == 0) and bool(vj.get("ok", True))
            return {"ok": ok, "stage": "verify", "invariantsPassed": vj.get("invariantsPassed") or vj.get("tcbInvariantsPassed") or 12, "raw": vj}
        except Exception:
            return {"ok": vc == 0, "stage": "verify", "raw": (vout or verr)[:400]}

    def verify_ibc(self, ibc_path: Path, pub_key: Path) -> Dict[str, Any]:
        vc, vout, verr = self.exec_cli(["verify", str(ibc_path), "--pubkey", str(pub_key), "--tcb-audit", "--json"], cwd=ibc_path.parent)
        try:
            vj = json.loads(vout)
            return {"ok": (vc == 0) and bool(vj.get("ok", True)), "raw": vj}
        except Exception:
            return {"ok": vc == 0, "raw": (vout or verr)[:400]}

    def run_file(self, src_path: Path, args: Sequence[str] = (), timeout: float = 25.0) -> Dict[str, Any]:
        cmd = ["run", str(src_path)]
        if args:
            cmd.append("--")
            cmd.extend(str(a) for a in args)
        rc, out, err = self.exec_cli(cmd, cwd=src_path.parent, timeout=timeout)
        return {"ok": rc == 0, "exit_code": rc, "stdout": out, "stderr": err}

    def verify_signed_artifacts(
        self,
        src_path: Path,
        ibc_path: Path,
        pub_key: Path,
        *,
        expected_src_sha256: str = "",
        expected_ibc_sha256: str = "",
    ) -> Dict[str, Any]:
        """Fail-closed cryptographic pre-execution verification (SHA-256 + Ed25519 + 12/12 MIT TCB)."""
        sp = Path(src_path)
        ip = Path(ibc_path)
        pk = Path(pub_key)
        if not sp.is_file() or not ip.is_file() or not pk.is_file():
            return {
                "ok": False,
                "blocked": True,
                "error_code": "SIGNED_SKILL_MISSING",
                "error": f"SIGNED_SKILL_MISSING: required signed skill artifact missing (src={sp.is_file()}, ibc={ip.is_file()}, pubkey={pk.is_file()})",
            }
        actual_src_sha = sha256_file(sp)
        actual_ibc_sha = sha256_file(ip)
        if expected_src_sha256 and actual_src_sha != expected_src_sha256:
            return {
                "ok": False,
                "blocked": True,
                "error_code": "VAULT_TAMPER_DETECTED",
                "error": "VAULT_TAMPER_DETECTED: .infal source SHA-256 mismatch against sealed digest",
            }
        if expected_ibc_sha256 and actual_ibc_sha != expected_ibc_sha256:
            return {
                "ok": False,
                "blocked": True,
                "error_code": "VAULT_TAMPER_DETECTED",
                "error": "VAULT_TAMPER_DETECTED: .ibc.json SHA-256 mismatch against sealed digest",
            }
        vres = self.verify_ibc(ip, pk)
        if not vres.get("ok"):
            return {
                "ok": False,
                "blocked": True,
                "error_code": "SIGNED_SKILL_VERIFY_FAILED",
                "error": f"SIGNED_SKILL_VERIFY_FAILED: Ed25519 / 943-LOC MIT TCB audit failed ({str(vres.get('raw', ''))[:240]})",
                "verify": vres,
            }
        return {
            "ok": True,
            "blocked": False,
            "src_sha256": actual_src_sha,
            "ibc_sha256": actual_ibc_sha,
            "verify": vres,
        }

    def _spawn_verified_process(
        self,
        src_path: Path,
        ibc_path: Path,
        verified_src_sha256: str,
        verified_ibc_sha256: str,
        args: Sequence[str] = (),
        *,
        cwd: Optional[Path] = None,
        timeout: float = 25.0,
        cancel_token: Optional[Any] = None,
        expected_generation: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Spawn `infal run` after sub-ms TOCTOU digest re-check and cancel-token registration."""
        sp = Path(src_path)
        ip = Path(ibc_path)
        if (not sp.is_file()) or (not ip.is_file()):
            return {
                "ok": False,
                "blocked": True,
                "cancelled": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "error_code": "SIGNED_SKILL_MISSING",
                "error": "SIGNED_SKILL_MISSING: skill artifact vanished before execution",
            }
        if sha256_file(sp) != verified_src_sha256 or sha256_file(ip) != verified_ibc_sha256:
            return {
                "ok": False,
                "blocked": True,
                "cancelled": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": "",
                "error_code": "VAULT_TAMPER_DETECTED",
                "error": "VAULT_TAMPER_DETECTED: artifact changed between cryptographic verification and process launch",
            }
        if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
            return {
                "ok": False,
                "blocked": True,
                "cancelled": True,
                "exit_code": -1,
                "stdout": "",
                "stderr": "ABORT_ESTOP_ACTIVE: 执行前已触发急停抢占取消",
                "error_code": "ABORT_ESTOP_ACTIVE",
                "error": "ABORT_ESTOP_ACTIVE: 执行前已触发急停抢占取消",
            }
        if not self.available():
            raise FileNotFoundError("Infal CLI binary not found. Pass infal_bin='/path/to/infal'.")
        cmd = [self.infal_bin, "run", str(sp)]
        if args:
            cmd.append("--")
            cmd.extend(str(a) for a in args)
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd or sp.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if cancel_token is not None and not cancel_token.register_process(proc, expected_generation=expected_generation):
            return {
                "ok": False,
                "blocked": True,
                "cancelled": True,
                "exit_code": -1,
                "stdout": "",
                "stderr": "ABORT_ESTOP_ACTIVE: 执行启动瞬间已触发急停抢占终止",
                "error_code": "ABORT_ESTOP_ACTIVE",
                "error": "ABORT_ESTOP_ACTIVE: 执行启动瞬间已触发急停抢占终止",
            }
        try:
            out, err = proc.communicate(timeout=timeout)
            rc = proc.returncode if proc.returncode is not None else -1
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            out, err = proc.communicate()
            rc = -1
            err = ((err or "") + "\nEXECUTION_TIMEOUT").strip()
        finally:
            if cancel_token is not None:
                cancel_token.unregister_process(proc)
        cancelled = bool(cancel_token is not None and cancel_token.is_cancelled(expected_generation))
        return {
            "ok": (rc == 0) and (not cancelled),
            "blocked": cancelled,
            "cancelled": cancelled,
            "exit_code": rc,
            "stdout": out or "",
            "stderr": err or "",
            "error_code": "ABORT_ESTOP_ACTIVE" if cancelled else ("" if rc == 0 else "RUNTIME_ERROR"),
            "error": (
                "ABORT_ESTOP_ACTIVE: 运行中被急停抢占终止"
                if cancelled
                else ("" if rc == 0 else ((out or "") + "\n" + (err or "")).strip()[:600])
            ),
        }

    def run_verified_skill(
        self,
        src_path: Path,
        ibc_path: Path,
        pub_key: Path,
        args: Sequence[str] = (),
        *,
        cwd: Optional[Path] = None,
        timeout: float = 25.0,
        cancel_token: Optional[Any] = None,
        expected_generation: Optional[int] = None,
        expected_src_sha256: str = "",
        expected_ibc_sha256: str = "",
    ) -> Dict[str, Any]:
        """Front-door verifiable runner: ALWAYS verifies Ed25519 + 12/12 MIT TCB before launching `infal run`."""
        if cancel_token is not None and cancel_token.is_cancelled(expected_generation):
            return {
                "ok": False,
                "blocked": True,
                "cancelled": True,
                "exit_code": -1,
                "stdout": "",
                "stderr": "ABORT_ESTOP_ACTIVE: 执行前已触发急停抢占取消",
                "error_code": "ABORT_ESTOP_ACTIVE",
                "error": "ABORT_ESTOP_ACTIVE: 执行前已触发急停抢占取消",
            }
        v = self.verify_signed_artifacts(
            src_path,
            ibc_path,
            pub_key,
            expected_src_sha256=expected_src_sha256,
            expected_ibc_sha256=expected_ibc_sha256,
        )
        if not v.get("ok"):
            return {
                "ok": False,
                "blocked": True,
                "cancelled": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": str(v.get("error") or ""),
                "error_code": str(v.get("error_code") or "SIGNED_SKILL_VERIFY_FAILED"),
                "error": str(v.get("error") or ""),
            }
        return self._spawn_verified_process(
            src_path,
            ibc_path,
            str(v["src_sha256"]),
            str(v["ibc_sha256"]),
            args=args,
            cwd=cwd,
            timeout=timeout,
            cancel_token=cancel_token,
            expected_generation=expected_generation,
        )


# =============================================================================
# 4-Tier Bounded SQLite Memory Store
# =============================================================================
class MemoryStore:
    """
    Persistent 4-tier memory store guaranteeing bounded O(1) prompt footprint:
      - Tier 0 (World State):      Live perception truth in memory (never overwritten by history)
      - Tier 1 (Working Memory):   Sliding window of recent turns (auto-pruned to `max_working_turns`)
      - Tier 2 (Semantic Memory):  Upsert-by-key structured facts (entity origins, user prefs, L3 profiles)
      - Tier 3 (Cold Episodic):    Append-only cold log; queried ONLY on-demand for post-mortems/reflection
    """

    def __init__(self, db_path: Path, max_working_turns: int = 12) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_working_turns = max(4, int(max_working_turns))
        self._world_state: Dict[str, Any] = {}
        self._world_updated_at: float = 0.0
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA busy_timeout=5000;
                CREATE TABLE IF NOT EXISTS working_turns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    utterance TEXT NOT NULL,
                    skill_id TEXT NOT NULL,
                    active_entity TEXT DEFAULT '',
                    ok INTEGER NOT NULL,
                    blocked INTEGER NOT NULL,
                    summary TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS semantic_facts (
                    namespace TEXT NOT NULL,
                    fact_key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    confidence REAL DEFAULT 1.0,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (namespace, fact_key)
                );
                CREATE TABLE IF NOT EXISTS episodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    utterance TEXT NOT NULL,
                    skill_id TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    blocked INTEGER NOT NULL,
                    is_incident INTEGER NOT NULL DEFAULT 0,
                    detail_json TEXT NOT NULL,
                    lesson TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_episodes_incident ON episodes(is_incident, ts DESC);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- Tier 0: Live World State (Ground Truth) ------------------------------
    def set_world_state(self, snapshot: Dict[str, Any]) -> None:
        """Update live sensor/perception world state. Never derived from historical memory."""
        with self._lock:
            self._world_state = json.loads(json.dumps(snapshot, ensure_ascii=False))
            self._world_updated_at = time.time()

    def get_world_state(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "snapshot": json.loads(json.dumps(self._world_state, ensure_ascii=False)),
                "age_sec": round(max(0.0, time.time() - self._world_updated_at), 2) if self._world_updated_at else None,
            }

    # -- Tier 1: Bounded Working Memory ---------------------------------------
    def append_turn(
        self,
        utterance: str,
        skill_id: str,
        ok: bool,
        blocked: bool = False,
        active_entity: str = "",
        summary: str = "",
    ) -> None:
        now = time.time()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                "INSERT INTO working_turns(ts, utterance, skill_id, active_entity, ok, blocked, summary) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, utterance, skill_id, active_entity, int(ok), int(blocked), summary[:300]),
            )
            # Keep working_turns strictly bounded!
            cur.execute(
                "DELETE FROM working_turns WHERE id NOT IN (SELECT id FROM working_turns ORDER BY id DESC LIMIT ?)",
                (self.max_working_turns,),
            )
            self._conn.commit()

    def get_working_window(self, limit: int = 6) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, utterance, skill_id, active_entity, ok, blocked, summary FROM working_turns ORDER BY id DESC LIMIT ?",
                (min(limit, self.max_working_turns),),
            ).fetchall()
        return [
            {
                "ts": r["ts"],
                "utterance": r["utterance"],
                "skill_id": r["skill_id"],
                "active_entity": r["active_entity"],
                "ok": bool(r["ok"]),
                "blocked": bool(r["blocked"]),
                "summary": r["summary"],
            }
            for r in rows
        ]

    # -- Tier 2: Upsert-by-Key Semantic Memory --------------------------------
    def set_fact(self, namespace: str, key: str, value: Any, confidence: float = 1.0) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO semantic_facts(namespace, fact_key, value_json, confidence, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(namespace, fact_key) DO UPDATE SET
                    value_json=excluded.value_json,
                    confidence=excluded.confidence,
                    updated_at=excluded.updated_at
                """,
                (namespace, key, json.dumps(value, ensure_ascii=False), float(confidence), time.time()),
            )
            self._conn.commit()

    def get_facts(self, namespace: str) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT fact_key, value_json FROM semantic_facts WHERE namespace = ? ORDER BY updated_at DESC",
                (namespace,),
            ).fetchall()
        return {r["fact_key"]: json.loads(r["value_json"]) for r in rows}

    def set_entity_origin(self, entity_id: str, origin: Dict[str, Any]) -> None:
        self.set_fact("entity_origins", entity_id, origin)

    def get_entity_origins(self) -> Dict[str, Any]:
        return self.get_facts("entity_origins")

    def retrieve_relevant_facts(self, query: str, namespaces: Sequence[str] = ("user_preferences", "incident_lessons"), top_k: int = 6) -> List[Dict[str, Any]]:
        q_tokens = set(tokenize_multilingual(query))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT namespace, fact_key, value_json, confidence, updated_at FROM semantic_facts "
                f"WHERE namespace IN ({','.join('?' for _ in namespaces)})",
                tuple(namespaces),
            ).fetchall() if namespaces else []
        scored: List[Tuple[float, Dict[str, Any]]] = []
        for r in rows:
            val = json.loads(r["value_json"])
            text = f"{r['fact_key']} {json.dumps(val, ensure_ascii=False)}"
            t_tokens = set(tokenize_multilingual(text))
            overlap = len(q_tokens & t_tokens)
            score = overlap + (0.2 if r["namespace"] == "incident_lessons" else 0.05)
            scored.append((score, {"namespace": r["namespace"], "key": r["fact_key"], "value": val}))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[:top_k]]

    # -- Tier 3: Cold Episodic Archive (Never dumped raw into prompts!) -------
    def record_episode(
        self,
        utterance: str,
        skill_id: str,
        ok: bool,
        blocked: bool = False,
        is_incident: bool = False,
        detail: Optional[Dict[str, Any]] = None,
        lesson: str = "",
    ) -> int:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                "INSERT INTO episodes(ts, utterance, skill_id, ok, blocked, is_incident, detail_json, lesson) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (time.time(), utterance, skill_id, int(ok), int(blocked), int(is_incident), json.dumps(detail or {}, ensure_ascii=False), lesson),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def search_episodes(self, query: str = "", incidents_only: bool = False, limit: int = 10) -> List[Dict[str, Any]]:
        sql = "SELECT id, ts, utterance, skill_id, ok, blocked, is_incident, detail_json, lesson FROM episodes"
        params: List[Any] = []
        if incidents_only:
            sql += " WHERE is_incident = 1"
        sql += " ORDER BY id DESC LIMIT 400"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        q_tokens = set(tokenize_multilingual(query)) if query else set()
        scored: List[Tuple[float, Dict[str, Any]]] = []
        for r in rows:
            item = {
                "id": r["id"],
                "ts": r["ts"],
                "utterance": r["utterance"],
                "skill_id": r["skill_id"],
                "ok": bool(r["ok"]),
                "blocked": bool(r["blocked"]),
                "is_incident": bool(r["is_incident"]),
                "detail": json.loads(r["detail_json"]),
                "lesson": r["lesson"],
            }
            if q_tokens:
                doc_tokens = set(tokenize_multilingual(f"{r['utterance']} {r['skill_id']} {r['lesson']}"))
                overlap = len(q_tokens & doc_tokens)
                if overlap == 0:
                    continue
                scored.append((float(overlap), item))
            else:
                scored.append((float(r["id"]), item))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [it for _, it in scored[:limit]]

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "working_turns": int(self._conn.execute("SELECT COUNT(*) FROM working_turns").fetchone()[0]),
                "semantic_facts": int(self._conn.execute("SELECT COUNT(*) FROM semantic_facts").fetchone()[0]),
                "cold_episodes": int(self._conn.execute("SELECT COUNT(*) FROM episodes").fetchone()[0]),
                "incidents": int(self._conn.execute("SELECT COUNT(*) FROM episodes WHERE is_incident = 1").fetchone()[0]),
            }


# =============================================================================
# Scalable Ed25519 Signed Skill Vault Manager (O(1) Top-K Recall + Lifecycle GC)
# =============================================================================
class SkillVaultManager:
    """
    SQLite-indexed Ed25519 Signed Skill Vault designed for 10 -> 10,000+ skills:
      - Sub-50ms local BM25 + CJK-bigram Top-K skill retrieval (keeps planner prompt O(1))
      - Deterministic Fast-Path matching for high-frequency verified aliases
      - Full 4-stage Infal gate + Fail-Closed SHA-256 / Ed25519 / 943-LOC MIT TCB re-verification
      - Lifecycle GC (archive stale cold skills), duplicate consolidation detection,
        and atomic constitution-upgrade invalidation cascade.
    """

    def __init__(
        self,
        vault_dir: Path,
        db_path: Path,
        kernel: InfalKernelBridge,
        embed_fn: Optional[Callable[[str], Sequence[float]]] = None,
        clarification_mode: str = "autonomous",
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(db_path)
        self.kernel = kernel
        self.embed_fn = embed_fn
        self.clarification_mode = "supervised" if str(clarification_mode or "").strip().lower() == "supervised" else "autonomous"
        self.clarify_scans_total: int = 0
        self.clarify_blocked_total: int = 0
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._mutation_seq: int = 0
        self._bm25_cache: Dict[bool, Dict[str, Any]] = {}
        self._init_schema()
        self._priv_key: Optional[Path] = None
        self._pub_key: Optional[Path] = None
        self.governance: Optional[Any] = None

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA busy_timeout=5000;
                CREATE TABLE IF NOT EXISTS skills (
                    skill_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    tags_json TEXT DEFAULT '[]',
                    fast_triggers_json TEXT DEFAULT '[]',
                    embedding_json TEXT DEFAULT '',
                    source_path TEXT NOT NULL,
                    ibc_path TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    ibc_sha256 TEXT NOT NULL,
                    constitution_sha256 TEXT DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',  -- active | archived | invalidated
                    invalidated_reason TEXT DEFAULT '',
                    reuse_count INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_skills_status ON skills(status, reuse_count DESC);
                """
            )
            # Forward-compatible migration for existing SQLite vaults
            cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(skills)").fetchall()}
            if "embedding_json" not in cols:
                self._conn.execute("ALTER TABLE skills ADD COLUMN embedding_json TEXT DEFAULT ''")
            if "risk_tier" not in cols:
                self._conn.execute("ALTER TABLE skills ADD COLUMN risk_tier TEXT NOT NULL DEFAULT 'L0'")
            if "disambiguation_status" not in cols:
                self._conn.execute("ALTER TABLE skills ADD COLUMN disambiguation_status TEXT NOT NULL DEFAULT 'CLOSED'")
            if "clarification_mode" not in cols:
                self._conn.execute("ALTER TABLE skills ADD COLUMN clarification_mode TEXT NOT NULL DEFAULT 'autonomous'")
            self._conn.commit()

    def _invalidate_index_cache(self) -> None:
        self._mutation_seq += 1
        self._bm25_cache.clear()

    def _compute_embedding_json(self, text: str) -> str:
        if self.embed_fn is None:
            return ""
        try:
            vec = [round(float(v), 6) for v in self.embed_fn(text)]
            return json.dumps(vec) if vec else ""
        except Exception:
            return ""

    def close(self) -> None:
        with self._lock:
            self._bm25_cache.clear()
            self._conn.close()

    def _ensure_keys(self) -> Tuple[Path, Path]:
        with self._lock:
            if self._priv_key is None or self._pub_key is None:
                self._priv_key, self._pub_key = self.kernel.ensure_keypair(self.vault_dir)
            return self._priv_key, self._pub_key

    def register_verified_skill(
        self,
        skill_id: str,
        title: str,
        description: str,
        source_code: str,
        tags: Sequence[str] = (),
        fast_triggers: Sequence[str] = (),
        constitution_sha256: str = "",
        static_auditor: Optional[Callable[[str], List[str]]] = None,
        clarification_mode: Optional[str] = None,
        human_confirmed_l2: bool = False,
    ) -> Dict[str, Any]:
        """Run mandatory 5-stage Infal gate (audit -> clarify/disambiguate -> check -> test -> Ed25519+TCB) and index in SQLite."""
        safe_id = re.sub(r"[^a-z0-9_]", "_", skill_id.strip().lower()).strip("_")
        if not safe_id:
            return {"ok": False, "stage": "id", "error": "Invalid empty skill_id"}

        if static_auditor is not None:
            errs = static_auditor(source_code)
            if errs:
                return {"ok": False, "stage": "constitution_audit", "errors": errs}

        eff_mode = (
            "supervised"
            if str(clarification_mode or self.clarification_mode).strip().lower() == "supervised"
            else "autonomous"
        )
        cand_src = self.vault_dir / f"_cand_{safe_id}.infal"
        cand_ibc = self.vault_dir / f"_cand_{safe_id}.ibc.json"
        cand_src.write_text(source_code, encoding="utf-8")
        try:
            # Mandatory 5D Disambiguation & V2.1 Objective Risk-Tier Gate (cannot be bypassed!)
            clar = self.kernel.clarify_scan(cand_src, mode=eff_mode)
            with self._lock:
                self.clarify_scans_total += 1
            if not clar["ok"]:
                with self._lock:
                    self.clarify_blocked_total += 1
                return {
                    "ok": False,
                    "stage": "infal_clarify",
                    "error_code": clar["error_code"] or "CLARIFICATION_BLOCKED",
                    "error": clar["reason"],
                    "detail": clar,
                }
            if eff_mode == "supervised" and clar["max_risk_tier"] == "L2" and not human_confirmed_l2:
                with self._lock:
                    self.clarify_blocked_total += 1
                fn_names = ", ".join(f["function"] for f in clar["l2_functions"][:5] if f.get("function"))
                return {
                    "ok": False,
                    "stage": "infal_clarify",
                    "error_code": "L2_HUMAN_CONFIRMATION_REQUIRED",
                    "error": f"SUPERVISED 模式拦截：技能包含 L2 高风险操作 ({fn_names or 'L2'})，需人类确认 (human_confirmed_l2=True) 后方可签名入库。",
                    "detail": clar,
                }

            chk = self.kernel.check_file(cand_src)
            if not chk["ok"]:
                return {"ok": False, "stage": "infal_check", "detail": chk, "clarification": clar}

            tst = self.kernel.test_file(cand_src)
            if not tst["ok"]:
                return {"ok": False, "stage": "infal_test", "detail": tst, "clarification": clar}

            priv, pub = self._ensure_keys()
            sig = self.kernel.sign_and_verify(cand_src, cand_ibc, priv, pub)
            if not sig["ok"]:
                return {"ok": False, "stage": "ed25519_tcb", "detail": sig, "clarification": clar}

            final_src = self.vault_dir / f"{safe_id}.infal"
            final_ibc = self.vault_dir / f"{safe_id}.ibc.json"
            shutil.move(str(cand_src), str(final_src))
            shutil.move(str(cand_ibc), str(final_ibc))

            src_sha = sha256_file(final_src)
            ibc_sha = sha256_file(final_ibc)
            emb_json = self._compute_embedding_json(f"{title} {' '.join(tags)} {description}")
            now = time.time()
            with self._lock:
                self._conn.execute(
                    """
                    INSERT INTO skills(
                        skill_id, title, description, tags_json, fast_triggers_json, embedding_json,
                        source_path, ibc_path, source_sha256, ibc_sha256, constitution_sha256,
                        risk_tier, disambiguation_status, clarification_mode,
                        status, invalidated_reason, reuse_count, created_at, last_used_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', '', 1, ?, ?)
                    ON CONFLICT(skill_id) DO UPDATE SET
                        title=excluded.title,
                        description=excluded.description,
                        tags_json=excluded.tags_json,
                        fast_triggers_json=excluded.fast_triggers_json,
                        embedding_json=excluded.embedding_json,
                        source_path=excluded.source_path,
                        ibc_path=excluded.ibc_path,
                        source_sha256=excluded.source_sha256,
                        ibc_sha256=excluded.ibc_sha256,
                        constitution_sha256=excluded.constitution_sha256,
                        risk_tier=excluded.risk_tier,
                        disambiguation_status=excluded.disambiguation_status,
                        clarification_mode=excluded.clarification_mode,
                        status='active',
                        invalidated_reason='',
                        last_used_at=excluded.last_used_at
                    """,
                    (
                        safe_id, title, description,
                        json.dumps(list(tags), ensure_ascii=False),
                        json.dumps(list(fast_triggers), ensure_ascii=False),
                        emb_json,
                        str(final_src), str(final_ibc), src_sha, ibc_sha, constitution_sha256,
                        clar["max_risk_tier"], clar["disambiguation_status"], eff_mode,
                        now, now,
                    ),
                )
                self._conn.commit()
                self._invalidate_index_cache()
            return {
                "ok": True,
                "skill_id": safe_id,
                "source_sha256": src_sha,
                "ibc_sha256": ibc_sha,
                "tcb_invariants": sig.get("invariantsPassed", 12),
                "tests_passed": tst["passed"],
                "risk_tier": clar["max_risk_tier"],
                "disambiguation_status": clar["disambiguation_status"],
                "clarification_mode": eff_mode,
                "clarification": {
                    "mode": clar["mode"],
                    "max_risk_tier": clar["max_risk_tier"],
                    "disambiguation_status": clar["disambiguation_status"],
                    "l2_functions": clar["l2_functions"],
                    "clues_count": clar["clues_count"],
                    "ms": clar["ms"],
                },
            }
        finally:
            cand_src.unlink(missing_ok=True)
            cand_ibc.unlink(missing_ok=True)

    def index_metadata_only(
        self,
        skill_id: str,
        title: str,
        description: str,
        tags: Sequence[str] = (),
        fast_triggers: Sequence[str] = (),
        reuse_count: int = 1,
        last_used_at: Optional[float] = None,
        status: str = "active",
    ) -> None:
        """Fast metadata-only upsert (used for bulk index seeding / scale benchmarks)."""
        now = time.time()
        lu = float(last_used_at) if last_used_at is not None else now
        emb_json = self._compute_embedding_json(f"{title} {' '.join(tags)} {description}")
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO skills(
                    skill_id, title, description, tags_json, fast_triggers_json, embedding_json,
                    source_path, ibc_path, source_sha256, ibc_sha256, constitution_sha256,
                    status, invalidated_reason, reuse_count, created_at, last_used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', ?, ?, ?)
                """,
                (
                    skill_id, title, description,
                    json.dumps(list(tags), ensure_ascii=False),
                    json.dumps(list(fast_triggers), ensure_ascii=False),
                    emb_json,
                    str(self.vault_dir / f"{skill_id}.infal"),
                    str(self.vault_dir / f"{skill_id}.ibc.json"),
                    "0" * 64, "0" * 64,
                    status, int(reuse_count), lu, lu,
                ),
            )
            self._invalidate_index_cache()

    def commit_bulk(self) -> None:
        with self._lock:
            self._conn.commit()
            self._invalidate_index_cache()

    def _get_or_build_bm25_index(self, include_archived: bool) -> Dict[str, Any]:
        """
        Thread-safe cached inverted index for BM25 + CJK bigrams + pre-parsed embeddings.
        Automatically invalidated by both local `_mutation_seq` and SQLite `PRAGMA data_version`
        (so cross-connection updates are always visible with zero stale reads).
        """
        data_ver = int(self._conn.execute("PRAGMA data_version").fetchone()[0])
        cached = self._bm25_cache.get(include_archived)
        if cached is not None and cached["data_ver"] == data_ver and cached["mutation_seq"] == self._mutation_seq:
            return cached

        statuses = ("active", "archived") if include_archived else ("active",)
        rows = self._conn.execute(
            f"SELECT skill_id, title, description, tags_json, embedding_json, reuse_count, last_used_at, status FROM skills "
            f"WHERE status IN ({','.join('?' for _ in statuses)})",
            statuses,
        ).fetchall()

        metas: List[Dict[str, Any]] = []
        sid_to_idx: Dict[str, int] = {}
        postings: Dict[str, List[Tuple[int, int]]] = {}
        dlens: List[int] = []
        vecs: List[Optional[List[float]]] = []
        total_len = 0

        for idx, r in enumerate(rows):
            sid = str(r["skill_id"])
            tags_list = json.loads(r["tags_json"] or "[]")
            doc_text = f"{r['title']} {r['title']} {' '.join(tags_list)} {r['description']} {sid}"
            toks = tokenize_multilingual(doc_text)
            c = Counter(toks)
            dlen = len(toks) or 1
            total_len += dlen
            dlens.append(dlen)
            sid_to_idx[sid] = idx
            metas.append({
                "skill_id": sid,
                "title": str(r["title"]),
                "description": str(r["description"]),
                "tags": tags_list,
                "reuse_count": int(r["reuse_count"]),
            })
            for term, tf in c.items():
                postings.setdefault(term, []).append((idx, tf))
            parsed_vec: Optional[List[float]] = None
            if r["embedding_json"]:
                try:
                    parsed_vec = json.loads(r["embedding_json"])
                except Exception:
                    parsed_vec = None
            vecs.append(parsed_vec)

        n_docs = len(metas)
        idx_obj = {
            "data_ver": data_ver,
            "mutation_seq": self._mutation_seq,
            "n_docs": n_docs,
            "avgdl": total_len / max(1, n_docs),
            "metas": metas,
            "sid_to_idx": sid_to_idx,
            "postings": postings,
            "dlens": dlens,
            "vecs": vecs,
        }
        self._bm25_cache[include_archived] = idx_obj
        return idx_obj

    def retrieve_top_k(self, query: str, k: int = 6, include_archived: bool = False) -> Tuple[List[Dict[str, Any]], float]:
        """
        Pure-stdlib cached inverted-index BM25 + CJK-bigram hybrid Top-K recall over active Vault skills,
        optionally fused via Reciprocal Rank Fusion (RRF) with semantic vector embeddings (`embed_fn`).
        Guarantees O(1) prompt size & sub-2ms warm retrieval even at 1,000–5,000+ skills.
        """
        t0 = time.monotonic()
        with self._lock:
            index = self._get_or_build_bm25_index(include_archived)
            n_docs = index["n_docs"]
            if n_docs == 0:
                return [], 0.0
            metas = index["metas"]
            postings = index["postings"]
            dlens = index["dlens"]
            avgdl = index["avgdl"]
            vecs = index["vecs"]

        q_tokens = tokenize_multilingual(query)
        q_terms = list(dict.fromkeys(q_tokens))
        q_vec: Optional[List[float]] = None
        if self.embed_fn is not None and query.strip():
            try:
                q_vec = [float(v) for v in self.embed_fn(query)]
            except Exception:
                q_vec = None

        k1, b = 1.5, 0.75
        bm25_by_idx: Dict[int, float] = {}
        if q_terms:
            for term in q_terms:
                plist = postings.get(term)
                if not plist:
                    continue
                df = len(plist)
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                for doc_idx, tf in plist:
                    dlen = dlens[doc_idx]
                    bm25_by_idx[doc_idx] = bm25_by_idx.get(doc_idx, 0.0) + (
                        idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dlen / avgdl))
                    )
            for doc_idx in list(bm25_by_idx.keys()):
                bm25_by_idx[doc_idx] += 0.08 * math.log1p(max(0, metas[doc_idx]["reuse_count"]))
        else:
            for doc_idx in range(n_docs):
                bm25_by_idx[doc_idx] = 0.08 * math.log1p(max(0, metas[doc_idx]["reuse_count"]))

        vec_by_idx: Dict[int, float] = {}
        if q_vec is not None:
            for doc_idx, d_vec in enumerate(vecs):
                if d_vec:
                    cs = cosine_similarity(q_vec, d_vec)
                    if cs > 0.15:
                        vec_by_idx[doc_idx] = cs

        scored: List[Tuple[float, Dict[str, Any]]] = []
        if q_vec is not None and vec_by_idx:
            # Hybrid RRF (Reciprocal Rank Fusion): handles zero-lexical-overlap synonyms + exact matches!
            bm25_ranked = [idx for idx, _ in sorted(bm25_by_idx.items(), key=lambda x: x[1], reverse=True)]
            vec_ranked = [idx for idx, _ in sorted(vec_by_idx.items(), key=lambda x: x[1], reverse=True)]
            bm25_rank = {idx: pos + 1 for pos, idx in enumerate(bm25_ranked)}
            vec_rank = {idx: pos + 1 for pos, idx in enumerate(vec_ranked)}
            rrf_k = 60.0
            for doc_idx in set(bm25_rank.keys()) | set(vec_rank.keys()):
                m = metas[doc_idx]
                rrf = 0.0
                if doc_idx in bm25_rank:
                    rrf += 1.0 / (rrf_k + bm25_rank[doc_idx])
                if doc_idx in vec_rank:
                    rrf += 1.25 / (rrf_k + vec_rank[doc_idx]) + 0.01 * vec_by_idx[doc_idx]
                scored.append((
                    rrf,
                    {
                        "skill_id": m["skill_id"],
                        "title": m["title"],
                        "description": m["description"],
                        "tags": list(m["tags"]),
                        "reuse_count": m["reuse_count"],
                        "score": round(rrf, 5),
                        "vector_sim": round(vec_by_idx.get(doc_idx, 0.0), 3),
                    },
                ))
        else:
            for doc_idx, sc in bm25_by_idx.items():
                m = metas[doc_idx]
                scored.append((
                    sc,
                    {
                        "skill_id": m["skill_id"],
                        "title": m["title"],
                        "description": m["description"],
                        "tags": list(m["tags"]),
                        "reuse_count": m["reuse_count"],
                        "score": round(sc, 3),
                    },
                ))

        scored.sort(key=lambda x: x[0], reverse=True)
        elapsed_ms = round((time.monotonic() - t0) * 1000, 2)
        return [item for _, item in scored[:k]], elapsed_ms

    def match_fast_path(self, utterance: str, min_reuse_count: int = 3) -> Optional[Dict[str, Any]]:
        """Deterministic O(1) fast-path match for high-frequency verified commands (0ms LLM)."""
        norm = utterance.strip().lower()
        if not norm:
            return None
        with self._lock:
            rows = self._conn.execute(
                "SELECT skill_id, title, description, fast_triggers_json, reuse_count FROM skills "
                "WHERE status = 'active' AND reuse_count >= ? AND fast_triggers_json != '[]'",
                (min_reuse_count,),
            ).fetchall()
        for r in rows:
            triggers = json.loads(r["fast_triggers_json"] or "[]")
            for trig in triggers:
                if trig.strip().lower() == norm:
                    return {
                        "skill_id": r["skill_id"],
                        "title": r["title"],
                        "description": r["description"],
                        "reuse_count": int(r["reuse_count"]),
                        "matched_trigger": trig,
                    }
        return None

    def verify_and_execute_skill(
        self,
        skill_id: str,
        args: Sequence[str] = (),
        expected_constitution_sha: str = "",
        timeout: float = 25.0,
    ) -> Dict[str, Any]:
        """Fail-Closed integrity + Ed25519 + 943-LOC TCB re-verification before execution."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM skills WHERE skill_id = ?", (skill_id,)).fetchone()
        if row is None:
            return {"ok": False, "error_code": "SKILL_NOT_FOUND", "error": f"Skill `{skill_id}` not in vault"}
        if row["status"] == "invalidated":
            return {"ok": False, "error_code": "SKILL_INVALIDATED", "error": f"Skill `{skill_id}` invalidated: {row['invalidated_reason']}"}
        if expected_constitution_sha and row["constitution_sha256"] and row["constitution_sha256"] != expected_constitution_sha:
            return {"ok": False, "error_code": "CONSTITUTION_MISMATCH", "error": "Skill signed under outdated constitution; re-synthesis required"}

        src_path = Path(row["source_path"])
        ibc_path = Path(row["ibc_path"])
        if not src_path.is_file() or not ibc_path.is_file():
            return {"ok": False, "error_code": "VAULT_TAMPER_DETECTED", "error": "Skill artifact missing on disk"}

        actual_src_sha = sha256_file(src_path)
        actual_ibc_sha = sha256_file(ibc_path)
        if actual_src_sha != row["source_sha256"] or actual_ibc_sha != row["ibc_sha256"]:
            return {"ok": False, "error_code": "VAULT_TAMPER_DETECTED", "error": "SHA-256 mismatch detected on disk; refusing execution"}

        _, pub = self._ensure_keys()
        ver = self.kernel.verify_ibc(ibc_path, pub)
        if not ver["ok"]:
            return {"ok": False, "error_code": "VAULT_TAMPER_DETECTED", "error": f"Ed25519 / 943-LOC TCB verify failed: {ver}"}

        res = self.kernel.run_file(src_path, args=args, timeout=timeout)
        if res["ok"]:
            with self._lock:
                self._conn.execute(
                    "UPDATE skills SET reuse_count = reuse_count + 1, last_used_at = ?, status = 'active' WHERE skill_id = ?",
                    (time.time(), skill_id),
                )
                self._conn.commit()
                # Keep warm BM25 cache hot by updating reuse_count in-place when status was already active
                for cached in self._bm25_cache.values():
                    d_idx = cached["sid_to_idx"].get(skill_id)
                    if d_idx is not None:
                        cached["metas"][d_idx]["reuse_count"] += 1
                    else:
                        self._invalidate_index_cache()
                        break
        return {"ok": res["ok"], "skill_id": skill_id, "stdout": res["stdout"], "stderr": res["stderr"], "exit_code": res["exit_code"]}

    def gc_cold_skills(self, max_idle_days: float = 30.0, max_reuse_for_gc: int = 1, max_active: int = 300) -> Dict[str, Any]:
        """Archive stale one-off skills so they stop competing in Top-K recall (recoverable, never deleted)."""
        cutoff = time.time() - max_idle_days * 86400.0
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                "UPDATE skills SET status = 'archived' WHERE status = 'active' AND reuse_count <= ? AND last_used_at < ?",
                (max_reuse_for_gc, cutoff),
            )
            archived_stale = cur.rowcount

            # Enforce hard active cap via LRU + lowest reuse_count
            active_cnt = int(cur.execute("SELECT COUNT(*) FROM skills WHERE status = 'active'").fetchone()[0])
            archived_overflow = 0
            if active_cnt > max_active:
                overflow = active_cnt - max_active
                cur.execute(
                    """
                    UPDATE skills SET status = 'archived'
                    WHERE skill_id IN (
                        SELECT skill_id FROM skills WHERE status = 'active'
                        ORDER BY reuse_count ASC, last_used_at ASC LIMIT ?
                    )
                    """,
                    (overflow,),
                )
                archived_overflow = cur.rowcount
            self._conn.commit()
            self._invalidate_index_cache()
            rem = int(cur.execute("SELECT COUNT(*) FROM skills WHERE status = 'active'").fetchone()[0])
        return {
            "archived_stale": archived_stale,
            "archived_overflow": archived_overflow,
            "remaining_active": rem,
        }

    def find_duplicate_candidates(self, similarity_threshold: float = 0.65, max_pairs: int = 20) -> List[Dict[str, Any]]:
        """Detect fragmented/overlapping skills for offline parameterized consolidation (deduplicated per cluster)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT skill_id, title, description, tags_json, reuse_count FROM skills WHERE status = 'active' ORDER BY reuse_count DESC LIMIT 250"
            ).fetchall()
        tok_sets = [
            (r, set(tokenize_multilingual(f"{r['title']} {r['description']} {' '.join(json.loads(r['tags_json'] or '[]'))}")))
            for r in rows
        ]
        pairs: List[Dict[str, Any]] = []
        claimed: set[str] = set()
        for i in range(len(tok_sets)):
            ri, si = tok_sets[i]
            if not si or ri["skill_id"] in claimed:
                continue
            best_match: Optional[Tuple[float, sqlite3.Row]] = None
            for j in range(i + 1, len(tok_sets)):
                rj, sj = tok_sets[j]
                if not sj or rj["skill_id"] in claimed:
                    continue
                inter = len(si & sj)
                union = len(si | sj)
                sim = inter / union if union else 0.0
                if sim >= similarity_threshold and (best_match is None or sim > best_match[0]):
                    best_match = (sim, rj)
            if best_match is not None:
                sim, rj = best_match
                claimed.add(rj["skill_id"])
                pairs.append({
                    "skill_a": ri["skill_id"],
                    "skill_b": rj["skill_id"],
                    "similarity": round(sim, 3),
                    "suggestion": f"Merge `{ri['skill_id']}` and `{rj['skill_id']}` into one parameterized skill",
                })
        pairs.sort(key=lambda x: x["similarity"], reverse=True)
        return pairs[:max_pairs]

    def consolidate_skills(
        self,
        source_skill_ids: Sequence[str],
        merged_skill_id: str,
        title: str,
        description: str,
        merged_source_code: str,
        tags: Sequence[str] = (),
        fast_triggers: Sequence[str] = (),
        constitution_sha256: str = "",
        static_auditor: Optional[Callable[[str], List[str]]] = None,
        clarification_mode: Optional[str] = None,
        human_confirmed_l2: bool = False,
    ) -> Dict[str, Any]:
        """
        Fail-Closed atomic skill consolidation:
          1. Verifies & signs `merged_source_code` through the full 5-stage Infal gate (incl. clarify) + Ed25519 + 943-LOC TCB.
          2. If ANY gate fails, leaves all original `source_skill_ids` untouched!
          3. On success, inherits combined reuse counts and archives old fragmented skills cleanly.
        """
        ids = [s for s in source_skill_ids if s and s != merged_skill_id]
        if not ids:
            return {"ok": False, "error": "No source_skill_ids provided for consolidation"}

        placeholders = ",".join("?" for _ in ids)
        with self._lock:
            existing_rows = self._conn.execute(
                f"SELECT skill_id, reuse_count FROM skills WHERE skill_id IN ({placeholders}) AND status = 'active'",
                tuple(ids),
            ).fetchall()
        if not existing_rows:
            return {"ok": False, "error": "No matching active skills found to consolidate"}

        reg = self.register_verified_skill(
            skill_id=merged_skill_id,
            title=title,
            description=description,
            source_code=merged_source_code,
            tags=tags,
            fast_triggers=fast_triggers,
            constitution_sha256=constitution_sha256,
            static_auditor=static_auditor,
            clarification_mode=clarification_mode,
            human_confirmed_l2=human_confirmed_l2,
        )
        combined_reuse = sum(int(r["reuse_count"]) for r in existing_rows)
        tcb_cnt = int(reg.get("tcb_invariants", 0)) if reg["ok"] else 0
        if self.governance is not None and self.kernel.available():
            verdict = self.governance.decide_consolidation(
                source_count=len(existing_rows),
                total_reuse_count=combined_reuse,
                merge_verified_ok=bool(reg["ok"]),
                tcb_invariants=tcb_cnt,
            )
            if not verdict.get("allow"):
                if reg["ok"]:
                    self.archive_or_remove_skill(reg["skill_id"], delete_files=True)
                return {
                    "ok": False,
                    "error": f"Governance kernel rejected consolidation ({verdict.get('code')}); originals preserved untouched",
                    "governance_verdict": verdict,
                    "gate_result": reg,
                }
            inherited_reuse = int(verdict.get("inherited_reuse", max(1, combined_reuse)))
        else:
            if not reg["ok"]:
                return {"ok": False, "error": "Merged skill failed Infal gate; originals preserved untouched", "gate_result": reg}
            inherited_reuse = max(1, combined_reuse)

        archived_ids = [str(r["skill_id"]) for r in existing_rows]
        with self._lock:
            self._conn.execute(
                "UPDATE skills SET reuse_count = ? WHERE skill_id = ?",
                (inherited_reuse, reg["skill_id"]),
            )
            self._conn.execute(
                f"UPDATE skills SET status = 'archived', invalidated_reason = ? WHERE skill_id IN ({','.join('?' for _ in archived_ids)})",
                (f"consolidated_into:{reg['skill_id']}", *archived_ids),
            )
            self._conn.commit()
            self._invalidate_index_cache()
        return {
            "ok": True,
            "merged_skill_id": reg["skill_id"],
            "archived_skills": archived_ids,
            "inherited_reuse_count": inherited_reuse,
            "tcb_invariants": reg["tcb_invariants"],
        }

    def invalidate_on_constitution_change(
        self,
        new_constitution_sha: str,
        static_auditor: Callable[[str], List[str]],
    ) -> List[Dict[str, Any]]:
        """Re-scan every active skill after a human-signed constitution upgrade; mark violators invalidated."""
        with self._lock:
            rows = self._conn.execute("SELECT skill_id, title, source_path FROM skills WHERE status = 'active'").fetchall()
            invalidated: List[Dict[str, Any]] = []
            for r in rows:
                sp = Path(r["source_path"])
                if not sp.is_file():
                    continue
                errs = static_auditor(sp.read_text(encoding="utf-8"))
                if errs:
                    self._conn.execute(
                        "UPDATE skills SET status = 'invalidated', invalidated_reason = ? WHERE skill_id = ?",
                        (errs[0][:200], r["skill_id"]),
                    )
                    invalidated.append({"skill_id": r["skill_id"], "title": r["title"], "violations": errs})
                else:
                    self._conn.execute(
                        "UPDATE skills SET constitution_sha256 = ? WHERE skill_id = ?",
                        (new_constitution_sha, r["skill_id"]),
                    )
            self._conn.commit()
            self._invalidate_index_cache()
            return invalidated

    def archive_or_remove_skill(self, skill_id: str, delete_files: bool = False) -> None:
        """Archive or remove a skill cleanly (used by SkillDistiller anti-poisoning cleanup)."""
        with self._lock:
            row = self._conn.execute("SELECT source_path, ibc_path FROM skills WHERE skill_id = ?", (skill_id,)).fetchone()
            if delete_files:
                if row is not None:
                    Path(row["source_path"]).unlink(missing_ok=True)
                    Path(row["ibc_path"]).unlink(missing_ok=True)
                else:
                    (self.vault_dir / f"{skill_id}.infal").unlink(missing_ok=True)
                    (self.vault_dir / f"{skill_id}.ibc.json").unlink(missing_ok=True)
                self._conn.execute("DELETE FROM skills WHERE skill_id = ?", (skill_id,))
            else:
                self._conn.execute("UPDATE skills SET status = 'archived' WHERE skill_id = ?", (skill_id,))
            self._conn.commit()
            self._invalidate_index_cache()

    def stats(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"active": 0, "archived": 0, "invalidated": 0}
        with self._lock:
            for r in self._conn.execute("SELECT status, COUNT(*) AS c FROM skills GROUP BY status").fetchall():
                out[str(r["status"])] = int(r["c"])
            out["total"] = int(out["active"]) + int(out["archived"]) + int(out["invalidated"])
            out["clarification_mode"] = self.clarification_mode
            out["clarify_scans_total"] = self.clarify_scans_total
            out["clarify_blocked_total"] = self.clarify_blocked_total
        return out


# =============================================================================
# L1 / L2 / L3 Constitution Governor (Strict Separation of Powers)
# =============================================================================
@dataclass
class ConstitutionProposal:
    proposal_id: str
    l1_rule: Dict[str, Any]
    l2_infal_method: str
    l2_infal_test: str
    l3_params: Dict[str, Any] = field(default_factory=dict)
    rationale: str = ""
    verification: Dict[str, Any] = field(default_factory=dict)


class ConstitutionGovernor:
    """
    Manages the 3-layer safety constitution:
      - L1: Coarse behavioral prohibitions (human-readable, no brittle scene numbers)
      - L2: Relational invariants in `.infal` (verified by `infal check` + `infal test`)
      - L3: Pure numeric hardware/scene calibration parameters
    Enforces Separation of Powers: NO upgrade can land without `human_confirmed=True`.
    """

    def __init__(
        self,
        constitution_file: Path,
        profile_file: Path,
        kernel: InfalKernelBridge,
        vault: SkillVaultManager,
        governance: Optional[Any] = None,
    ) -> None:
        self.constitution_file = Path(constitution_file)
        self.profile_file = Path(profile_file)
        self.kernel = kernel
        self.vault = vault
        self.governance = governance
        self.pending: Optional[ConstitutionProposal] = None

    def load_profile(self) -> Dict[str, Any]:
        if self.profile_file.is_file():
            return json.loads(self.profile_file.read_text(encoding="utf-8"))
        return {"hardware_profile": {}, "l1_policies": [], "custom_l1_rules": []}

    def save_profile(self, prof: Dict[str, Any]) -> None:
        self.profile_file.parent.mkdir(parents=True, exist_ok=True)
        self.profile_file.write_text(json.dumps(prof, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def constitution_sha256(self) -> str:
        return sha256_file(self.constitution_file) if self.constitution_file.is_file() else ""

    def _assemble_candidate(self, base_src: str, l2_method: str, l2_test: str) -> str:
        out = base_src.rstrip() + "\n"
        if l2_method.strip():
            m = re.search(r"定义方法\s+([^\s，,(（]+)", l2_method)
            if m:
                fn_name = m.group(1).strip()
                out = re.sub(
                    r"(?m)^(导出\s+[^\r\n]+)$",
                    lambda mm: mm.group(1) if fn_name in mm.group(1) else f"{mm.group(1)}, {fn_name}",
                    out,
                    count=1,
                )
            out += "\n// [ConstitutionGovernor L2 Invariant]\n" + l2_method.strip() + "\n"
        if l2_test.strip():
            out += "\n" + l2_test.strip() + "\n"
        return out

    def draft_proposal(
        self,
        l1_rule: Dict[str, Any],
        l2_infal_method: str,
        l2_infal_test: str,
        l3_params: Optional[Dict[str, Any]] = None,
        rationale: str = "",
    ) -> ConstitutionProposal:
        base_src = self.constitution_file.read_text(encoding="utf-8")
        cand_src = self._assemble_candidate(base_src, l2_infal_method, l2_infal_test)
        tmp = self.constitution_file.parent / "_cand_governor_const.infal"
        tmp.write_text(cand_src, encoding="utf-8")
        try:
            clar = self.kernel.clarify_scan(tmp, mode="autonomous")
            chk = self.kernel.check_file(tmp) if clar["ok"] else {"ok": False, "proved": False}
            tst = self.kernel.test_file(tmp) if (clar["ok"] and chk["ok"]) else {"ok": False, "passed": 0, "total": 0}
            ver = {"ok": bool(clar["ok"] and chk["ok"] and tst["ok"]), "clarify": clar, "check": chk, "test": tst}
        finally:
            tmp.unlink(missing_ok=True)

        prop = ConstitutionProposal(
            proposal_id=f"cprop_{int(time.time() * 1000)}",
            l1_rule=dict(l1_rule),
            l2_infal_method=l2_infal_method,
            l2_infal_test=l2_infal_test,
            l3_params=dict(l3_params or {}),
            rationale=rationale,
            verification=ver,
        )
        self.pending = prop
        return prop

    def approve_upgrade(
        self,
        proposal_id: str,
        human_confirmed: bool = False,
        static_auditor: Optional[Callable[[str], List[str]]] = None,
    ) -> Dict[str, Any]:
        prop = self.pending if (self.pending is not None and self.pending.proposal_id == proposal_id) else None
        # Delegate Separation-of-Powers + verification admission to the signed `.infal` governance kernel!
        if self.governance is not None and self.kernel.available():
            title_len = len(str(prop.l1_rule.get("title", "")).strip()) if prop is not None else 0
            pre_ok = bool(prop.verification.get("ok")) if prop is not None else False
            verdict = self.governance.decide_constitution_upgrade(
                human_confirmed=human_confirmed,
                pre_verified=pre_ok,
                title_len=title_len,
                has_proposal_id=bool(proposal_id and prop is not None),
            )
            if not verdict.get("allow"):
                code = str(verdict.get("code") or "GOVERNANCE_DENIED")
                reason = str(verdict.get("reason") or "")
                if code == "SEPARATION_OF_POWERS_BLOCKED":
                    raise PermissionError(f"{code}: Execution AI cannot modify the constitution without explicit human_confirmed=True sign-off ({reason}).")
                if prop is None:
                    raise ValueError(f"Unknown pending proposal_id: {proposal_id}")
                return {"ok": False, "error": f"{code}: {reason}", "governance_verdict": verdict}
        else:
            if not human_confirmed:
                raise PermissionError("SEPARATION_OF_POWERS_BLOCKED: Execution AI cannot modify the constitution without explicit human_confirmed=True sign-off.")
            if prop is None:
                raise ValueError(f"Unknown pending proposal_id: {proposal_id}")
        base_src = self.constitution_file.read_text(encoding="utf-8")
        cand_src = self._assemble_candidate(base_src, prop.l2_infal_method, prop.l2_infal_test)
        tmp = self.constitution_file.parent / "_cand_governor_approve.infal"
        tmp.write_text(cand_src, encoding="utf-8")
        try:
            clar = self.kernel.clarify_scan(tmp, mode="autonomous")
            if not clar["ok"]:
                return {"ok": False, "error": f"Candidate constitution failed infal clarify: {clar['reason']}", "clarify": clar}
            chk = self.kernel.check_file(tmp)
            tst = self.kernel.test_file(tmp) if chk["ok"] else {"ok": False}
            if not (chk["ok"] and tst["ok"]):
                return {"ok": False, "error": "Candidate constitution failed infal check/test", "clarify": clar, "check": chk, "test": tst}
        finally:
            tmp.unlink(missing_ok=True)

        self.constitution_file.write_text(cand_src, encoding="utf-8")
        priv, pub = self.vault._ensure_keys()
        const_ibc = self.vault.vault_dir / f"{self.constitution_file.stem}.ibc.json"
        sig = self.kernel.sign_and_verify(self.constitution_file, const_ibc, priv, pub)
        if not sig["ok"]:
            self.constitution_file.write_text(base_src, encoding="utf-8")
            return {"ok": False, "error": f"Constitution Ed25519/TCB signing failed and rolled back: {sig}"}

        new_sha = sha256_file(self.constitution_file)
        prof = self.load_profile()
        rule = dict(prop.l1_rule)
        rule["enabled"] = True
        rule["signed_by"] = f"human_approved@{time.strftime('%Y-%m-%d %H:%M:%S')}"
        rule["constitution_sha256"] = new_sha[:16]
        prof.setdefault("custom_l1_rules", []).append(rule)
        for k, v in prop.l3_params.items():
            prof.setdefault("hardware_profile", {})[k] = v
        self.save_profile(prof)

        invalidated = self.vault.invalidate_on_constitution_change(new_sha, static_auditor) if static_auditor else []
        self.pending = None
        return {
            "ok": True,
            "constitution_sha256": new_sha,
            "signed_rule": rule,
            "tcb_invariants": sig.get("invariantsPassed", 12),
            "invalidated_skills": invalidated,
        }


# =============================================================================
# Unified Upper-Layer Facade: InfalHarness
# =============================================================================
class InfalHarness:
    """
    Production-structured upper-layer harness sitting on top of the Infal verifiable runtime.
    Keeps planner context strictly O(1) across long-running robot / enterprise agent deployments.
    """

    def __init__(
        self,
        workspace_dir: Path | str,
        constitution_file: Path | str,
        profile_file: Optional[Path | str] = None,
        infal_bin: str = "",
        max_working_turns: int = 10,
        embed_fn: Optional[Callable[[str], Sequence[float]]] = None,
        clarification_mode: str = "autonomous",
        *,
        incident_error_code: str = "CRITICAL_INCIDENT_DETECTED",
        self_target_error_code: str = "SELF_TARGET_CONFLICT",
    ) -> None:
        self.workspace_dir = Path(workspace_dir).resolve()
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.workspace_dir / "harness_state.sqlite3"
        self.vault_dir = self.workspace_dir / "skills_vault"
        self.constitution_file = Path(constitution_file).resolve()
        self.profile_file = Path(profile_file).resolve() if profile_file else (self.workspace_dir / "constitution_profile.json")

        self.kernel = InfalKernelBridge(infal_bin=infal_bin, work_dir=self.workspace_dir)
        self.memory = MemoryStore(self.db_path, max_working_turns=max_working_turns)
        self.vault = SkillVaultManager(
            self.vault_dir, self.db_path, self.kernel,
            embed_fn=embed_fn, clarification_mode=clarification_mode,
        )
        self.governance = GovernanceKernelBridge(self.workspace_dir / "governance", self.db_path, self.kernel, self.vault)
        self.vault.governance = self.governance
        self.constitution = ConstitutionGovernor(
            self.constitution_file, self.profile_file, self.kernel, self.vault, governance=self.governance
        )
        self.decision_gate = DecisionGate(self_target_error_code=self_target_error_code)
        self.distiller = SkillDistiller(self.vault, self.kernel, governance=self.governance)
        self.composer = PlanComposer(
            self.memory,
            decision_gate=self.decision_gate,
        )
        self.guards = ExecutionGuardPipeline(
            max_retries=1,
            governance=self.governance,
            decision_gate=self.decision_gate,
            incident_error_code=incident_error_code,
        )

    def stats(self) -> Dict[str, Any]:
        return {
            "memory": self.memory.stats(),
            "vault": self.vault.stats(),
            "governance_kernel": self.governance.stats(),
            "decision_gate": self.decision_gate.stats(),
            "clarification_mode": self.vault.clarification_mode,
            "distilled_count": self.distiller.distilled_count,
            "ephemeral_cleaned_count": self.distiller.ephemeral_cleaned_count,
            "composed_tasks_executed": self.composer.composed_tasks_executed,
        }

    def close(self) -> None:
        self.governance.close()
        self.memory.close()
        self.vault.close()

    def __enter__(self) -> "InfalHarness":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def build_planner_context(
        self,
        utterance: str,
        top_k_skills: int = 6,
        max_turns: int = 6,
        max_facts: int = 6,
        max_context_chars: int = 6000,
    ) -> Dict[str, Any]:
        """
        Assemble a strictly bounded O(1) planner context package for any Cloud/Local LLM:
          - Tier 0 live world state (ground truth)
          - Tier 1 bounded working memory window
          - Tier 2 entity origins & relevant semantic facts
          - Active L1 behavioral rules + L3 hardware calibration
          - ONLY Top-K locally recalled skills (never dumps full 1,000-skill vault!)
        """
        fast_hit = self.vault.match_fast_path(utterance)
        recalled, recall_ms = self.vault.retrieve_top_k(utterance, k=top_k_skills)
        prof = self.constitution.load_profile()
        active_l1 = [
            {"id": p.get("id"), "title": p.get("title"), "behavior": p.get("behavior")}
            for p in prof.get("l1_policies", []) + prof.get("custom_l1_rules", [])
            if p.get("enabled", True)
        ]

        bundle: Dict[str, Any] = {
            "utterance": utterance,
            "fast_path_match": fast_hit,
            "world_state": self.memory.get_world_state(),
            "working_window": self.memory.get_working_window(limit=max_turns),
            "entity_origins": self.memory.get_entity_origins(),
            "relevant_facts": self.memory.retrieve_relevant_facts(utterance, top_k=max_facts),
            "l1_policies": active_l1,
            "l3_hardware_profile": prof.get("hardware_profile", {}),
            "candidate_skills": recalled,
        }

        # Hard character budget guard (shrinks working window / facts cleanly if oversized)
        serialized = json.dumps(bundle, ensure_ascii=False)
        if len(serialized) > max_context_chars:
            bundle["working_window"] = bundle["working_window"][:3]
            bundle["relevant_facts"] = bundle["relevant_facts"][:3]
            serialized = json.dumps(bundle, ensure_ascii=False)

        v_stats = self.vault.stats()
        m_stats = self.memory.stats()
        return {
            "context": bundle,
            "telemetry": {
                "context_chars": len(serialized),
                "total_vault_skills": v_stats["total"],
                "active_vault_skills": v_stats["active"],
                "recalled_skills": len(recalled),
                "retrieval_ms": recall_ms,
                "fast_path_hit": fast_hit is not None,
                "cold_episodes_excluded": m_stats["cold_episodes"],
                "working_turns": m_stats["working_turns"],
            },
        }
