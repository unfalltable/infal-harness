"""
Infal Harness (`infal-harness`) — Zero-Dependency Upper-Layer Cognitive, Memory,
Skill Distillation, Multi-Step Atomic Composition, Closed-Loop Guard, and
Constitutional Governance SDK for Infal Verifiable Agents & Robots.
"""

from .clarification import (
    ClarificationVerdict,
    IntentAction,
    IntentClarificationGate,
    match_entity_in_text,
)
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
from .distillation import (
    GENERAL_AGENT_ANTI_HARDCODING_PRESET,
    ROBOTICS_ANTI_HARDCODING_PRESET,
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
    is_world_estopped,
)

__version__ = "0.1.0"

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
    "ROBOTICS_ANTI_HARDCODING_PRESET",
    "GENERAL_AGENT_ANTI_HARDCODING_PRESET",
    "audit_no_hardcoded_literals",
    "strip_comments_and_strings",
    "strip_spec_blocks",
    "PlanStep",
    "PlanComposer",
    "IntentAction",
    "ClarificationVerdict",
    "IntentClarificationGate",
    "match_entity_in_text",
    "ExecutionCancelToken",
    "ExecutionGuardPipeline",
    "InterlockResult",
    "PostVerifyResult",
    "is_world_estopped",
    "tokenize_multilingual",
    "sha256_bytes",
    "sha256_file",
    "cosine_similarity",
]
