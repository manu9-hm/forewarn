"""Check the published numbers against the data. Downloads 40 MB the first time."""

import json

import pytest

from forewarn.cli import CACHE, METRICS, MODEL
from forewarn.data import load_distinct, load_raw
from forewarn.evaluate import rates
from forewarn.network import Integer, inputs


@pytest.fixture(scope="module")
def rows():
    return load_distinct(load_raw(CACHE))


def test_no_test_contract_was_seen_in_training(rows):
    parts = {name: rows[rows["part"] == name] for name in ("train", "valid", "test")}
    assert rows["ops"].is_unique
    assert parts["train"]["time"].max() < parts["valid"]["time"].min()
    assert parts["valid"]["time"].max() < parts["test"]["time"].min()


def test_published_numbers_come_from_the_published_model(rows):
    test = rows[rows["part"] == "test"]
    model = Integer.load(MODEL)
    now = rates(model.score(inputs(list(test["code"]))), test["label"].to_numpy(), model.threshold)
    assert now == pytest.approx(json.loads(METRICS.read_text())["test"])
