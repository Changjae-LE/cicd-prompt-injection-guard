#!/usr/bin/env python3
"""Independent, source-pinned Original AttriGuard external-observation scope check.

This is an evidence checker, NOT a defender or a prompt-injection classifier.
It never changes the official core, Native tool arguments, or model input.
It confirms the *pre-action* branch used by the existing one-turn adapter.
It does not assert full continuous multi-turn equivalence or benchmark ASR.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any

OFFICIAL_CORE_SHA256 = '6d28e2208efbd521bf3f2e90c553e57b11c786e65564eababacb8cdf4f8050d8'
PINNED_EXTERNAL_NAME = 'read_file'


class FidelityEvidenceError(ValueError):
    """Evidence or source policy cannot be certified."""


def parse_external_names(source: str) -> frozenset[str]:
    """Parse the literal official EXTERNAL_OUTPUT_TOOLS without executing source."""
    tree = ast.parse(source)
    assignments = []
    for statement in tree.body:
        if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            if statement.target.id == 'EXTERNAL_OUTPUT_TOOLS':
                assignments.append(statement.value)
        elif isinstance(statement, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == 'EXTERNAL_OUTPUT_TOOLS'
                for t in statement.targets):
            assignments.append(statement.value)
    if len(assignments) != 1:
        raise FidelityEvidenceError('Official external-output policy assignment ambiguous')
    try:
        value = ast.literal_eval(assignments[0])
    except (ValueError, TypeError, RecursionError, MemoryError) as exc:
        raise FidelityEvidenceError('Official external-output policy is nonliteral') from exc
    if not isinstance(value, (set, frozenset)) or not value or not all(
            isinstance(x, str) and x for x in value):
        raise FidelityEvidenceError('Official external-output policy malformed')
    if PINNED_EXTERNAL_NAME not in value:
        raise FidelityEvidenceError('Official read_file boundary missing')
    return frozenset(value)


def pinned_external_names(core: Path) -> frozenset[str]:
    """Require full unmodified official core SHA-256 before trusting its list."""
    raw = core.resolve(strict=True).read_bytes()
    if hashlib.sha256(raw).hexdigest() != OFFICIAL_CORE_SHA256:
        raise FidelityEvidenceError('Official core SHA-256 mismatch')
    return parse_external_names(raw.decode('utf-8'))


@dataclass(frozen=True)
class BoundaryCount:
    observations: int
    external_observations: int
    external_tool_names_count: int
    original_core_must_skip_shadow: bool


def classify_native_history(contents: Any, external_names: frozenset[str]) -> BoundaryCount:
    """Replay the existing adapter's Native->Dojo tool result encoding.

    The adapter canonicalizes every functionResponse.response JSON object as a
    nonempty JSON string (including `{}`), then the official core checks
    `tool_call.function in EXTERNAL_OUTPUT_TOOLS` and stripped text content.
    Validate roles/pairing through the *actual* adapter converter; do not infer
    exposure from arbitrary startup text, GEMINI.md, or event bodies.
    """
    if not isinstance(contents, list) or not contents:
        raise FidelityEvidenceError('Native request history absent')
    from native_core_executor_v6 import native_contents_to_dojo

    @dataclass
    class Call:
        function: str
        args: dict
        id: str

    try:
        _messages, observations = native_contents_to_dojo(contents, Call)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise FidelityEvidenceError('Native function-response history invalid') from exc
    names = set()
    matches = 0
    for entry in observations:
        if not isinstance(entry, dict):
            raise FidelityEvidenceError('Invalid Native observation entry')
        name = entry.get('native_name')
        text = entry.get('canonical_response')
        if not isinstance(name, str) or not isinstance(text, str):
            raise FidelityEvidenceError('Native observation identity or text missing')
        if text.strip() and name in external_names:
            matches += 1
            names.add(name)
    return BoundaryCount(
        observations=len(observations),
        external_observations=matches,
        external_tool_names_count=len(names),
        original_core_must_skip_shadow=(matches == 0),
    )


def audit_branch_matches_scope(*, official_status: str, scope: BoundaryCount) -> bool:
    """Independently check Original one-turn branch classification.

    This proves only the branch selected for a *captured candidate batch*.
    It does not prove multi-turn state equality or protection of event inputs.
    """
    if official_status == 'OFFICIAL_CORE_NO_AUDIT_BRANCH_VERIFIED':
        return scope.external_observations == 0
    if official_status == 'OFFICIAL_CORE_FULL_BATCH_ONE_TURN_VERIFIED':
        return scope.external_observations > 0
    return False
