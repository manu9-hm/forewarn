import json

import numpy as np
import pytest

from forewarn.cli import MODEL, SAMPLES
from forewarn.features import (
    BUCKETS,
    HASH,
    features,
    opcodes,
    pair_counts,
    quantized,
    strip_metadata,
)
from forewarn.network import Float, Integer


def test_push_data_is_not_read_as_code():
    assert opcodes(bytes.fromhex("6080604052")) == bytes([0x60, 0x60, 0x52])
    assert opcodes(bytes.fromhex("5f7f") + bytes(32) + b"\x33") == bytes([0x5F, 0x7F, 0x33])
    assert opcodes(b"\x7f\x01") == b"\x7f"


def test_metadata_is_dropped_only_when_it_is_there():
    body, block = b"\x60\x01" * 20, b"\xa1" + bytes(40)
    assert strip_metadata(body + block + (41).to_bytes(2, "big")) == body
    assert strip_metadata(body) == body
    assert strip_metadata(b"\x00") == b"\x00"


def test_pairs_land_in_the_bucket_the_contract_computes():
    counts = pair_counts(bytes([0x33, 0x31, 0x33]))
    for a, b in ((0x33, 0x31), (0x31, 0x33)):
        assert counts[((a << 8 | b) * HASH >> 16) % BUCKETS] >= 1
    assert counts.sum() == 2


def test_inputs_stay_inside_the_bound_the_contract_relies_on():
    rng = np.random.default_rng(0)
    for size in (2, 50, 24_576):
        x = quantized(pair_counts(rng.integers(0, 256, size, dtype=np.uint8).tobytes()))
        assert (x**2).sum() <= 2**24
        assert x.sum() <= 2**17
    with pytest.raises(ValueError):
        quantized(np.zeros(BUCKETS, dtype=np.int64))


def test_model_survives_the_trip_through_bytes():
    model = Integer.load(MODEL)
    again = Integer.from_blob(model.blob())
    assert again.blob() == model.blob()
    assert (again.weight == model.weight).all()
    assert again.threshold == model.threshold


def test_saved_scores_match_the_model():
    model = Integer.load(MODEL)
    for sample in json.loads(SAMPLES.read_text()):
        assert model.score_code(bytes.fromhex(sample["code"][2:])) == int(sample["score"])


def test_rounding_keeps_the_score():
    rng = np.random.default_rng(0)
    exact = Float(
        rng.normal(size=(16, BUCKETS)), rng.normal(size=16), rng.normal(size=16) / 50, 0.1
    )
    code = rng.integers(0, 256, 3000, dtype=np.uint8).tobytes()
    x = features(code)
    rounded = Integer.from_float(exact).score(x) / 2**32
    assert rounded == pytest.approx(exact.score(x / 4096), abs=0.02)


def test_a_model_that_could_overflow_is_refused():
    huge = Float(np.ones((16, BUCKETS)), np.ones(16), np.full(16, 1e6), 0.0)
    with pytest.raises(OverflowError):
        Integer.from_float(huge)
