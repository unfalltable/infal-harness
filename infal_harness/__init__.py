"""
Infal Harness (`infal-harness` v0.2.0) — Zero-Dependency Verifiable Runtime &
Cloud/Local LLM Agent Execution Harness for Infal.

Core layers:
  1. Verifiable Infal compilation, Ed25519 + 943-LOC MIT TCB signed Skill Vault & Distillation
  2. Self-hosted `.infal` Governance Kernel + SHA-256 hash-chained SQLite audit
  3. Bounded 4-tier SQLite Agent Memory, Top-K BM25/RRF recall, & atomic multi-step `PlanComposer`
  4. Thin, strictly-typed `ExecutionGuardPipeline` (`RuntimeSignal` contract) & `DecisionGate`
"""

from .composer import PlanComposer, PlanStep
from .core import (
    ConstitutionGovernor,
    ConstitutionProposal,
    InfalHarness,
    InfalKernelBridge,
    MemoryStore,
    SkillVaultManager,
    cosine_similarity,
    sha256_bytes,
    sha256_file,
    tokenize_multilingual,
)
from .decision_gate import (
    DecisionGate,
    DecisionVerdict,
    IntentAction,
    validate_entity_ids,
)
from .distillation import (
    GENERAL_AGENT_ANTI_HARDCODING_PRESET,
    SkillDistiller,
    SkillScope,
    audit_no_hardcoded_literals,
    strip_comments_and_strings,
    strip_spec_blocks,
)
from .governance import GovernanceKernelBridge, PACKAGED_KERNEL_PATH
from .guards import (
    ExecutionCancelToken,
    ExecutionGuardPipeline,
    InterlockResult,
    PostVerifyResult,
    RuntimeSignal,
    is_signal_halted,
    validate_runtime_signal,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "InfalHarness",
    "InfalKernelBridge",
    "MemoryStore",
    "SkillVaultManager",
    "ConstitutionGovernor",
    "ConstitutionProposal",
    "GovernanceKernelBridge",
    "PACKAGED_KERNEL_PATH",
    "SkillScope",
    "SkillDistiller",
    "GENERAL_AGENT_ANTI_HARDCODING_PRESET",
    "audit_no_hardcoded_literals",
    "strip_comments_and_strings",
    "strip_spec_blocks",
    "PlanStep",
    "PlanComposer",
    "IntentAction",
    "DecisionVerdict",
    "DecisionGate",
    "validate_entity_ids",
    "RuntimeSignal",
    "validate_runtime_signal",
    "is_signal_halted",
    "ExecutionCancelToken",
    "ExecutionGuardPipeline",
    "InterlockResult",
    "PostVerifyResult",
    "tokenize_multilingual",
    "sha256_bytes",
    "sha256_file",
    "cosine_similarity",
]
