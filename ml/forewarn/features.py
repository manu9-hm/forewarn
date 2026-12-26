"""Turn contract bytecode into model inputs, using integers only.

Every step here is repeated in Solidity (contracts/src/Forewarn.sol) and TypeScript
(web/src/model.ts). All three must give the same integers, so do not change one alone.
"""

from math import isqrt

import numpy as np

BUCKETS = 1024
HASH = 0x9E3779B1
MIN_CODE = 100  # shorter code is a proxy stub or a fragment, not a program to judge


def strip_metadata(code: bytes) -> bytes:
    """Drop the CBOR block that solc appends. It is a hash of the source, not behaviour."""
    if len(code) < 2:
        return code
    size = int.from_bytes(code[-2:], "big") + 2
    if 2 < size < len(code) and code[-size] >> 4 == 0xA:
        return code[:-size]
    return code


def opcodes(code: bytes) -> bytes:
    """The opcode sequence, without the data that PUSH1..PUSH32 carry."""
    out = bytearray()
    i = 0
    while i < len(code):
        op = code[i]
        out.append(op)
        i += op - 0x5E if 0x60 <= op <= 0x7F else 1
    return bytes(out)


def pair_counts(ops: bytes) -> np.ndarray:
    """How often each pair of neighbouring opcodes occurs, hashed into BUCKETS."""
    x = np.frombuffer(ops, np.uint8).astype(np.int64)
    pair = (x[:-1] << 8) | x[1:]
    return np.bincount(((pair * HASH) >> 16) & (BUCKETS - 1), minlength=BUCKETS)


def quantized(counts: np.ndarray) -> np.ndarray:
    """floor(sqrt(2^24 * count / total)): the square root of each frequency, from 0 to 4096."""
    total = int(counts.sum())
    if total == 0:
        raise ValueError("no opcode pairs")
    return np.array([isqrt((int(c) << 24) // total) for c in counts], dtype=np.int64)


def features(code: bytes) -> np.ndarray:
    return quantized(pair_counts(opcodes(strip_metadata(code))))
