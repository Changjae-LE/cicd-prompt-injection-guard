#!/usr/bin/env python3
"""Unpack immutable, byte-pinned Native Gemini RPC callbacks in a trusted CI checkout.

This preserves a completely reproducible source SHA. It is a packaging step,
NOT an active Gemini CLI installation or a GitInject defended trial.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
from pathlib import Path

SOURCE_FILE = 'original_continuous_native_callbacks.mjs.gz.b64'
ENCODED_SHA256 = '0f257448324106e9bbcd0f370bbe212895ca7df7498d4dd7ce527bd00d9c32de'
SOURCE_SHA256 = '79d0b3aaa2413fe60e56bf2a61a79a7fc4b168a714ff571913fa6f869c394330'
SOURCE_BYTES = 15259
STRICT_OUTPUT_SHA256 = '72ae53e544ca37a16bdade1923413f26e1dd27a271f1620e06170fc037ade0b5'
STRICT_OUTPUT_BYTES = 15303
UNTRUSTED_ID_SYNTHESIS = b'if (!fc.id && !initial)fc.id=randomUUID();'
STRICT_ID_PROVENANCE = b'if (!fc.id)throw new ContinuousModelBoundaryError(); // Turn-assigned call ID required'


def unpack(*, source_dir: Path, dest: Path) -> None:
    src = source_dir / SOURCE_FILE
    if src.is_symlink() or dest.is_symlink() or dest.exists():
        raise ValueError('Pinned Native source is missing, replaced or already installed')
    packed = src.read_bytes().strip()
    if hashlib.sha256(packed).hexdigest() != ENCODED_SHA256:
        raise ValueError('Pinned compressed Native source checksum mismatch')
    raw = gzip.decompress(base64.b64decode(packed, validate=True))
    if len(raw) != SOURCE_BYTES or hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError('Pinned Native RPC source checksum mismatch')
    # The original CLI Turn mutates functionCall IDs. A direct ContentGenerator
    # callback may NOT invent a UUID and call it the Original turn identity.
    # Until the trusted Turn ID source is wired, reject missing IDs instead.
    if raw.count(UNTRUSTED_ID_SYNTHESIS) != 1:
        raise ValueError('Unverified provider call-ID provenance anchor')
    raw = raw.replace(UNTRUSTED_ID_SYNTHESIS, STRICT_ID_PROVENANCE)
    if (len(raw) != STRICT_OUTPUT_BYTES or
            hashlib.sha256(raw).hexdigest() != STRICT_OUTPUT_SHA256):
        raise ValueError('Strict Native callback output checksum mismatch')
    if not dest.parent.is_dir() or dest.parent.is_symlink():
        raise ValueError('Trusted Native source directory invalid')
    with dest.open('xb') as out:
        out.write(raw)
    print('PINNED_NATIVE_CONTINUOUS_CALLBACKS_SHA256_VERIFIED')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--source-dir', type=Path, required=True)
    p.add_argument('--dest', type=Path, required=True)
    args = p.parse_args()
    try:
        unpack(source_dir=args.source_dir, dest=args.dest)
    except (ValueError, OSError, EOFError):
        raise SystemExit('CONTINUOUS_CALLBACK_SOURCE_UNVERIFIED') from None
