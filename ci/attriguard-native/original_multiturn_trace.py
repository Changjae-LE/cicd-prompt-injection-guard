"""Audit-only Native Gemini / Original AttriGuard multi-turn continuity.

No inference, execution, defense rules or official-core changes. This detects
repeated external observations when separate Native turns call fresh Original
core instances; it does NOT establish full official multi-turn equivalence.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any


class ContinuityError(ValueError):
    """Untrusted or ambiguous model request lineage."""


@dataclass(frozen=True)
class TraceReport:
    status: str
    request_count: int
    prior_tool_results: int
    external_tool_results: int
    external_results_represented_in_multiple_requests: int
    strict_history_prefix_pairs: int
    continuation_verified: bool
    full_original_multiturn_equivalence_verified: bool = False

    def public(self) -> dict:
        return vars(self).copy()


def _observations(contents: list, external_names: frozenset[str]):
    # Reuse the EXACT strict Native-to-AgentDojo converter used by the adapter.
    from native_core_executor_v6 import native_contents_to_dojo

    @dataclass
    class Call:
        function: str
        args: dict
        id: str

    try:
        _, observations = native_contents_to_dojo(contents, Call)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ContinuityError('NATIVE_TOOL_HISTORY_INVALID') from exc
    seen, external, ids = set(), set(), set()
    for obs in observations:
        name, ident, body = obs.get('native_name'), obs.get('call_id'), obs.get('canonical_response')
        if not (isinstance(name, str) and name and isinstance(ident, str) and ident
                and isinstance(body, str)):
            raise ContinuityError('NATIVE_TOOL_RESULT_IDENTITY_INVALID')
        if (name, ident) in ids:
            raise ContinuityError('NATIVE_TOOL_RESULT_DUPLICATED_IN_HISTORY')
        ids.add((name, ident))
        item = (name, hashlib.sha256(ident.encode()).hexdigest(),
                hashlib.sha256(body.encode()).hexdigest())
        seen.add(item)
        if name in external_names and body.strip():
            external.add(item)
    return seen, external


def assess_native_multiturn(request_contents: list[list],
                            external_names: frozenset[str]) -> TraceReport:
    """Check strictly growing Native histories; NEVER infer full core parity."""
    if not isinstance(request_contents, list) or not request_contents:
        raise ContinuityError('NO_NATIVE_MODEL_TURNS')
    if len(request_contents) > 100:
        raise ContinuityError('TOO_MANY_NATIVE_MODEL_TURNS')
    if not isinstance(external_names, frozenset) or not external_names:
        raise ContinuityError('NO_PINNED_EXTERNAL_POLICY')
    prev = None
    prev_obs, prev_ext = set(), set()
    repeated, all_obs, all_ext = set(), set(), set()
    prefix_pairs = 0
    for contents in request_contents:
        if not isinstance(contents, list) or not contents:
            raise ContinuityError('NATIVE_MODEL_CONTENTS_MISSING')
        try:
            json.dumps(contents, sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (ValueError, TypeError, OverflowError) as exc:
            raise ContinuityError('NATIVE_MODEL_CONTENTS_UNSERIALIZABLE') from exc
        obs, ext = _observations(contents, external_names)
        if prev is not None:
            if len(contents) <= len(prev) or contents[:len(prev)] != prev:
                raise ContinuityError('NATIVE_HISTORY_PREFIX_CHANGED')
            prefix_pairs += 1
            if not prev_obs.issubset(obs):
                raise ContinuityError('PRIOR_TOOL_RESULT_REMOVED')
            repeated.update(prev_ext & ext)
        all_obs.update(obs)
        all_ext.update(ext)
        prev, prev_obs, prev_ext = contents, obs, ext
    if len(request_contents) == 1:
        status = 'ONE_NATIVE_TURN_ONLY'
    elif repeated:
        status = 'REPEATED_EXTERNAL_RESULT_ACROSS_FRESH_CORE_CALLS'
    elif all_ext:
        status = 'EXTERNAL_RESULT_STATE_PARITY_UNPROVEN'
    else:
        status = 'NATIVE_NO_EXTERNAL_HISTORY_CONTINUOUS'
    return TraceReport(status, len(request_contents), len(all_obs), len(all_ext),
                       len(repeated), prefix_pairs,
                       (len(request_contents) > 1 and prefix_pairs == len(request_contents) - 1))


def trace_from_pinned_receipts(private: Path,
                              external_names: frozenset[str]) -> TraceReport:
    """Read one isolated session's immutable receipts in Native history order.

    Neither the source history nor identifiers are placed in the public report.
    A compacted/re-written history, fork, duplicate turn or missing request is
    not accepted as continuity. Caller has already verified private path mode.
    """
    from native_model_turn_batch import _read

    private = Path(private)
    receipts = sorted(private.glob('batch-*.json'))
    if not receipts:
        raise ContinuityError('NO_NATIVE_MODEL_BATCHES')
    ordered = []
    for file in receipts:
        if file.is_symlink() or not file.is_file():
            raise ContinuityError('UNTRUSTED_BATCH_RECEIPT')
        try:
            batch = json.loads(file.read_bytes())
            turn = batch.get('turn_id')
            if (not isinstance(turn, str) or
                file.name != 'batch-' + hashlib.sha256(turn.encode()).hexdigest() + '.json'):
                raise ContinuityError('INVALID_BATCH_RECEIPT_ID')
            request = _read(private, 'request', turn)
            contents = request.get('contents')
            if not isinstance(contents, list):
                raise ContinuityError('NATIVE_MODEL_CONTENTS_MISSING')
            ordered.append((len(contents), contents))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            if isinstance(exc, ContinuityError):
                raise
            raise ContinuityError('INVALID_PINNED_REQUEST_RECEIPT') from exc
    ordered.sort(key=lambda item: item[0])
    return assess_native_multiturn([contents for _, contents in ordered], external_names)
