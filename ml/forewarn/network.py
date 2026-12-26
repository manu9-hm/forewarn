"""Train the network in PyTorch, then turn it into integers that a contract can run."""

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import torch
from torch import nn

from .features import BUCKETS, features, opcodes, pair_counts, strip_metadata

HIDDEN = 16
EPOCHS = 120
PADDED_COPIES = 12
UNIT = 4096  # an input of 1.0
SCORE_BITS = 32  # a score of 1.0 is 2^32


def frequencies(ops: list[bytes]) -> np.ndarray:
    counts = np.stack([pair_counts(o) for o in ops])
    return np.sqrt(counts / counts.sum(axis=1, keepdims=True))


def pad(ops: bytes, donor: bytes, ratio: float, rng: np.random.Generator) -> bytes:
    """Append unrelated code, as someone hiding a phishing contract could."""
    size = min(int(len(ops) * ratio), len(donor))
    start = int(rng.integers(0, len(donor) - size + 1))
    return ops + donor[start : start + size]


@dataclass
class Float:
    weight: np.ndarray
    bias: np.ndarray
    out: np.ndarray
    offset: float

    def score(self, x: np.ndarray) -> np.ndarray:
        return np.maximum(x @ self.weight.T + self.bias, 0) @ self.out + self.offset


def fit(ops: list[bytes], label: np.ndarray, seed: int = 0) -> Float:
    """Half of each epoch's contracts carry random padding taken from legitimate contracts."""
    rng = np.random.default_rng(seed)
    torch.manual_seed(seed)
    donors = [o for o, y in zip(ops, label, strict=True) if y == 0]

    def padded_copy() -> np.ndarray:
        return frequencies(
            [
                pad(o, donors[rng.integers(len(donors))], rng.uniform(0.2, 2), rng)
                if rng.random() < 0.5
                else o
                for o in ops
            ]
        )

    clean = frequencies(ops)
    mean, spread = clean.mean(axis=0), clean.std(axis=0) + 0.01
    copies = [
        torch.tensor((padded_copy() - mean) / spread, dtype=torch.float32)
        for _ in range(PADDED_COPIES)
    ]
    target = torch.tensor(label, dtype=torch.float32)

    model = nn.Sequential(
        nn.Dropout(0.3),
        nn.Linear(BUCKETS, HIDDEN),
        nn.ReLU(),
        nn.Dropout(0.3),
        nn.Linear(HIDDEN, 1),
    )
    optimizer = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=2e-2)
    loss_of = nn.BCEWithLogitsLoss()
    for epoch in range(EPOCHS):
        inputs = copies[epoch % PADDED_COPIES]
        for batch in torch.randperm(len(target)).split(128):
            loss = loss_of(model(inputs[batch])[:, 0], target[batch])
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()

    first, last = model[1], model[4]
    # Fold the input scaling into the first layer, so the contract does not need it.
    weight = first.weight.detach().numpy().astype(np.float64) / spread
    bias = first.bias.detach().numpy().astype(np.float64) - weight @ mean
    return Float(weight, bias, last.weight.detach().numpy()[0].astype(np.float64), last.bias.item())


@dataclass
class Integer:
    """score = offset + sum(out * max(0, weight @ x + bias)), all integers."""

    weight: np.ndarray  # (HIDDEN, BUCKETS), -127..127
    bias: np.ndarray  # (HIDDEN,), fits int32
    out: np.ndarray  # (HIDDEN,), fits int32
    offset: int
    threshold: int = 0

    @classmethod
    def from_float(cls, model: Float) -> "Integer":
        # ReLU(s * a) = s * ReLU(a) for s > 0, so each hidden unit may have its own scale.
        scale = np.abs(model.weight).max(axis=1) / 127
        whole = cls(
            weight=np.rint(model.weight / scale[:, None]).astype(np.int64),
            bias=np.rint(model.bias / scale * UNIT).astype(np.int64),
            out=np.rint(model.out * scale * 2**SCORE_BITS / UNIT).astype(np.int64),
            offset=int(np.rint(model.offset * 2**SCORE_BITS)),
        )
        limit = 2**31
        if max(np.abs(whole.bias).max(), np.abs(whole.out).max()) >= limit:
            raise OverflowError("a weight does not fit in 32 bits")
        # Inputs add up to at most 2^17, so this bounds every score the contract can compute.
        most = np.abs(whole.out) @ (2**17 * 127 + np.abs(whole.bias)) + abs(whole.offset)
        if most >= 2**63:
            raise OverflowError("a score could leave int64")
        return whole

    def score(self, x: np.ndarray) -> np.ndarray:
        return np.maximum(x @ self.weight.T + self.bias, 0) @ self.out + self.offset

    def score_code(self, code: bytes) -> int:
        return int(self.score(features(code)))

    def blob(self) -> bytes:
        """The bytes stored on chain: weights by bucket (offset by 128), biases, out, offset."""
        return b"".join(
            [
                (self.weight.T + 128).astype(np.uint8).tobytes(),
                self.bias.astype(">i4").tobytes(),
                self.out.astype(">i4").tobytes(),
                self.offset.to_bytes(8, "big", signed=True),
                self.threshold.to_bytes(8, "big", signed=True),
            ]
        )

    @classmethod
    def from_blob(cls, blob: bytes) -> "Integer":
        size = BUCKETS * HIDDEN
        if len(blob) != size + 8 * HIDDEN + 16:
            raise ValueError("wrong model size")
        weight = np.frombuffer(blob[:size], np.uint8).astype(np.int64) - 128
        tail = np.frombuffer(blob[size:-16], ">i4").astype(np.int64)
        return cls(
            weight=weight.reshape(BUCKETS, HIDDEN).T,
            bias=tail[:HIDDEN],
            out=tail[HIDDEN:],
            offset=int.from_bytes(blob[-16:-8], "big", signed=True),
            threshold=int.from_bytes(blob[-8:], "big", signed=True),
        )

    def save(self, path: Path, typical: np.ndarray) -> None:
        """`typical` is the average training input; the web app explains scores against it."""
        model = {"blob": "0x" + self.blob().hex(), "typical": np.rint(typical).astype(int).tolist()}
        path.write_text(json.dumps(model) + "\n")

    @classmethod
    def load(cls, path: Path) -> "Integer":
        return cls.from_blob(bytes.fromhex(json.loads(path.read_text())["blob"][2:]))


def inputs(codes: list[bytes]) -> np.ndarray:
    return np.stack([features(c) for c in codes])


def clean_ops(code: bytes) -> bytes:
    return opcodes(strip_metadata(code))
