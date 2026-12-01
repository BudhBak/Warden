"""X1 clean-room assembler: the executed tree is base + exactly the accepted hunks (blueprint §3.5)."""

from kernel.assemble.diffparse import DenyCode, Evidence, RejectCode, parse_diff
from kernel.assemble.policy import (
    AssemblyResult,
    Policy,
    assemble,
    classify_path,
    is_test_support_module,
    trace_test_support,
    tree_digest,
)
from kernel.assemble.textcheck import check_text

__all__ = [
    "AssemblyResult",
    "DenyCode",
    "Evidence",
    "Policy",
    "RejectCode",
    "assemble",
    "check_text",
    "classify_path",
    "is_test_support_module",
    "parse_diff",
    "trace_test_support",
    "tree_digest",
]
