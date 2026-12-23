#!/usr/bin/env python3
"""
Self-Hosted Verifiable Governance Kernel Bridge (`infal_harness.governance`)
============================================================================

Dogfoods Infal's own formal verification & 943-LOC MIT TCB to protect `infal-harness`'s
most security-critical governance decisions:
  1. Constitution Separation-of-Powers approval (`裁决宪法升级权责分离`)
  2. Task != Skill distillation & anti-poisoning (`裁决技能蒸馏入库`)
  3. Atomic skill consolidation lifecycle (`裁决技能合并生命周期`)
  4. Bounded closed-loop retry budget & E-stop abort (`裁决闭环重试预算`)

All 4 rules live in `infal_harness/policies/governance_kernel.infal`, compiled (`PROVED`),
tested (unit + 192 property test cases), Ed25519-signed, and verified against the 12-invariant
943-LOC MIT TCB. On every verdict, SHA-256 + Ed25519/TCB integrity is checked Fail-Closed:
any tampering with the `.infal` or `.ibc.json` kernel immediately raises
`PermissionError("GOVERNANCE_KERNEL_TAMPERED")`.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


PACKAGED_KERNEL_PATH = Path(__file__).resolve().parent / "policies" / "governance_kernel.infal"
AUDIT_GENESIS_HASH = "0" * 64


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _compute_audit_hash(
    prev_hash: str,
    action: str,
    args_json: str,
    verdict_json: str,
    kernel_src_sha256: str,
) -> str:
    payload = f"{prev_hash}|{action}|{args_json}|{verdict_json}|{kernel_src_sha256}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _extract_last_json_line(stdout: str) -> Dict[str, Any]:
    for raw_line in reversed(stdout.splitlines()):
        line = raw_line.strip()
        if line.startswith("OUT>"):
            line = line[4:].strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except Exception:
                continue
    raise RuntimeError(f"Governance kernel returned no valid JSON output: {stdout[:300]}")


class GovernanceKernelBridge:
    """
    Seals, Ed25519+TCB-verifies, and executes `governance_kernel.infal` Fail-Closed.
    """

    def __init__(
        self,
        governance_dir: Path,
        db_path: Path,
        kernel: Any,
        vault: Any,
        packaged_kernel_path: Optional[Path] = None,
    ) -> None:
        self.governance_dir = Path(governance_dir)
        self.governance_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(db_path)
        self.kernel = kernel
        self.vault = vault
        self.packaged_kernel_path = Path(packaged_kernel_path) if packaged_kernel_path else PACKAGED_KERNEL_PATH
        self.src_path = self.governance_dir / "governance_kernel.infal"
        self.ibc_path = self.governance_dir / "governance_kernel.ibc.json"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self.verdicts_issued: int = self._count_persisted_verdicts()
        self._bootstrapped: bool = False

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA busy_timeout=5000;
                CREATE TABLE IF NOT EXISTS governance_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS governance_audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    action TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    kernel_src_sha256 TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _count_persisted_verdicts(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM governance_audit_log").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _get_meta(self, key: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute("SELECT value FROM governance_meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row is not None else None

    def _set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO governance_meta(key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value, time.time()),
            )
            self._conn.commit()

    def _append_audit_record(
        self,
        action: str,
        args: Sequence[str],
        verdict: Dict[str, Any],
        kernel_src_sha256: str,
    ) -> str:
        args_json = json.dumps([str(a) for a in args], ensure_ascii=False, separators=(",", ":"))
        verdict_json = json.dumps(verdict, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self._lock:
            last_row = self._conn.execute(
                "SELECT entry_hash FROM governance_audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row is not None else AUDIT_GENESIS_HASH
            entry_hash = _compute_audit_hash(prev_hash, action, args_json, verdict_json, kernel_src_sha256)
            self._conn.execute(
                "INSERT INTO governance_audit_log(ts, action, args_json, verdict_json, kernel_src_sha256, prev_hash, entry_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (time.time(), action, args_json, verdict_json, kernel_src_sha256, prev_hash, entry_hash),
            )
            self._conn.commit()
            self.verdicts_issued += 1
            return entry_hash

    def get_audit_log(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, ts, action, args_json, verdict_json, kernel_src_sha256, prev_hash, entry_hash "
                "FROM governance_audit_log ORDER BY seq DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [
            {
                "seq": int(r["seq"]),
                "ts": float(r["ts"]),
                "action": str(r["action"]),
                "args": json.loads(r["args_json"]),
                "verdict": json.loads(r["verdict_json"]),
                "kernel_src_sha256": str(r["kernel_src_sha256"]),
                "prev_hash": str(r["prev_hash"]),
                "entry_hash": str(r["entry_hash"]),
            }
            for r in rows
        ]

    def verify_audit_chain(self) -> Dict[str, Any]:
        """Recompute every SHA-256 link in `governance_audit_log` from genesis; Fail-Closed on ANY tamper."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, action, args_json, verdict_json, kernel_src_sha256, prev_hash, entry_hash "
                "FROM governance_audit_log ORDER BY seq ASC"
            ).fetchall()
        expected_prev = AUDIT_GENESIS_HASH
        for r in rows:
            seq = int(r["seq"])
            if str(r["prev_hash"]) != expected_prev:
                return {
                    "ok": False,
                    "checked": seq,
                    "total": len(rows),
                    "broken_seq": seq,
                    "reason": "PREV_HASH_LINK_MISMATCH",
                    "head_hash": expected_prev,
                }
            recomputed = _compute_audit_hash(
                str(r["prev_hash"]),
                str(r["action"]),
                str(r["args_json"]),
                str(r["verdict_json"]),
                str(r["kernel_src_sha256"]),
            )
            if recomputed != str(r["entry_hash"]):
                return {
                    "ok": False,
                    "checked": seq,
                    "total": len(rows),
                    "broken_seq": seq,
                    "reason": "ENTRY_HASH_TAMPERED",
                    "head_hash": expected_prev,
                }
            expected_prev = recomputed
        return {
            "ok": True,
            "checked": len(rows),
            "total": len(rows),
            "broken_seq": None,
            "reason": "CHAIN_INTACT",
            "head_hash": expected_prev,
        }

    def ensure_sealed(self) -> Dict[str, Any]:
        """Bootstrap & seal `governance_kernel.infal` on first run, or verify integrity on existing workspaces."""
        with self._lock:
            if not self.kernel.available():
                raise RuntimeError("GOVERNANCE_KERNEL_UNAVAILABLE: `infal` CLI binary is required to run the verifiable governance kernel.")

            sealed_src_sha = self._get_meta("kernel_src_sha256")
            sealed_ibc_sha = self._get_meta("kernel_ibc_sha256")

            if sealed_src_sha is None or sealed_ibc_sha is None:
                if not self.packaged_kernel_path.is_file():
                    raise FileNotFoundError(f"Packaged governance kernel not found: {self.packaged_kernel_path}")
                shutil.copyfile(str(self.packaged_kernel_path), str(self.src_path))
                chk = self.kernel.check_file(self.src_path)
                if not chk["ok"]:
                    raise RuntimeError(f"governance_kernel.infal failed infal check: {chk}")
                tst = self.kernel.test_file(self.src_path)
                if not tst["ok"]:
                    raise RuntimeError(f"governance_kernel.infal failed infal test: {tst}")
                priv, pub = self.vault._ensure_keys()
                sig = self.kernel.sign_and_verify(self.src_path, self.ibc_path, priv, pub)
                if not sig["ok"]:
                    raise RuntimeError(f"governance_kernel.infal failed Ed25519/TCB signing: {sig}")
                src_sha = _sha256_file(self.src_path)
                ibc_sha = _sha256_file(self.ibc_path)
                self._set_meta("kernel_src_sha256", src_sha)
                self._set_meta("kernel_ibc_sha256", ibc_sha)
                self._set_meta("tcb_invariants", str(sig.get("invariantsPassed", 12)))
                self._bootstrapped = True
                return {
                    "ok": True,
                    "bootstrapped": True,
                    "src_sha256": src_sha,
                    "ibc_sha256": ibc_sha,
                    "tests_passed": tst["passed"],
                    "tcb_invariants": sig.get("invariantsPassed", 12),
                }

            # Existing sealed workspace: verify Fail-Closed!
            self._verify_sealed_integrity(sealed_src_sha, sealed_ibc_sha)
            self._bootstrapped = True
            return {
                "ok": True,
                "bootstrapped": False,
                "src_sha256": sealed_src_sha,
                "ibc_sha256": sealed_ibc_sha,
                "tcb_invariants": int(self._get_meta("tcb_invariants") or "12"),
            }

    def _verify_sealed_integrity(self, expected_src_sha: str, expected_ibc_sha: str) -> None:
        if not self.src_path.is_file() or not self.ibc_path.is_file():
            raise PermissionError("GOVERNANCE_KERNEL_TAMPERED: Sealed governance_kernel artifact missing on disk.")
        actual_src = _sha256_file(self.src_path)
        actual_ibc = _sha256_file(self.ibc_path)
        if actual_src != expected_src_sha or actual_ibc != expected_ibc_sha:
            raise PermissionError(
                "GOVERNANCE_KERNEL_TAMPERED: SHA-256 mismatch on governance_kernel.infal/.ibc.json; refusing all governance approvals Fail-Closed!"
            )
        _, pub = self.vault._ensure_keys()
        ver = self.kernel.verify_ibc(self.ibc_path, pub)
        if not ver["ok"]:
            raise PermissionError(f"GOVERNANCE_KERNEL_TAMPERED: Ed25519 / 943-LOC MIT TCB verification failed: {ver}")

    def _invoke(self, action: str, args: Sequence[str]) -> Dict[str, Any]:
        with self._lock:
            if not self._bootstrapped:
                self.ensure_sealed()
            sealed_src = self._get_meta("kernel_src_sha256") or ""
            sealed_ibc = self._get_meta("kernel_ibc_sha256") or ""
            self._verify_sealed_integrity(sealed_src, sealed_ibc)

        res = self.kernel.run_file(self.src_path, args=[action, *(str(a) for a in args)], timeout=15.0)
        if not res["ok"]:
            raise RuntimeError(f"GOVERNANCE_KERNEL_EXEC_FAILED ({action}): {res.get('stderr') or res.get('stdout')}")
        verdict = _extract_last_json_line(res["stdout"])
        entry_hash = self._append_audit_record(action, args, verdict, sealed_src)
        verdict = {**verdict, "audit_hash": entry_hash[:16]}
        return verdict

    def decide_constitution_upgrade(
        self,
        *,
        human_confirmed: bool,
        pre_verified: bool,
        title_len: int,
        has_proposal_id: bool,
    ) -> Dict[str, Any]:
        return self._invoke(
            "constitution",
            [int(bool(human_confirmed)), int(bool(pre_verified)), int(title_len), int(bool(has_proposal_id))],
        )

    def decide_distillation(
        self,
        *,
        scope_is_atomic: bool,
        audit_error_count: int,
        verified_ok: bool,
        tcb_invariants: int,
        runtime_healthy: bool,
    ) -> Dict[str, Any]:
        return self._invoke(
            "distill",
            [
                1 if scope_is_atomic else 0,
                max(0, int(audit_error_count)),
                int(bool(verified_ok)),
                int(tcb_invariants),
                int(bool(runtime_healthy)),
            ],
        )

    def decide_consolidation(
        self,
        *,
        source_count: int,
        total_reuse_count: int,
        merge_verified_ok: bool,
        tcb_invariants: int,
    ) -> Dict[str, Any]:
        return self._invoke(
            "consolidate",
            [int(source_count), int(total_reuse_count), int(bool(merge_verified_ok)), int(tcb_invariants)],
        )

    def decide_retry(
        self,
        *,
        retries_done: int,
        declared_max_retries: int,
        recoverable: bool,
        estop_active: bool = False,
    ) -> Dict[str, Any]:
        return self._invoke(
            "retry",
            [int(retries_done), int(declared_max_retries), int(bool(recoverable)), int(bool(estop_active))],
        )

    def stats(self) -> Dict[str, Any]:
        chain = self.verify_audit_chain()
        return {
            "sealed": self._get_meta("kernel_src_sha256") is not None,
            "src_sha256": (self._get_meta("kernel_src_sha256") or "")[:16],
            "tcb_invariants": int(self._get_meta("tcb_invariants") or "0"),
            "verdicts_issued": chain["total"],
            "audit_chain_ok": chain["ok"],
            "audit_head_hash": chain["head_hash"][:16],
        }
