"""The labelled contracts, with clones collapsed so that no test contract was seen in training.

Source: the time-resistance dataset of PhishingHook (De Rosa et al., IEEE DSN 2025), MIT licence.
"""

import hashlib
import io
import urllib.request
import zipfile
from pathlib import Path

import pandas as pd

from .features import MIN_CODE, opcodes, strip_metadata

URL = (
    "https://raw.githubusercontent.com/quapsale/phishinghook/"
    "9b117d1e9e4ad76e63e904e26bf5cdbb44f47d9c/"
    "artifact/model_evaluation_module/time_resistance/dataset.zip"
)
SHA256 = "c3fdb00a003f30ab26f75cdeb719b708e4d906a1c6d02f22d47e001581f36a61"
FILES = ["train", *(f"test_set_{i}" for i in range(1, 10))]

VALID_FROM = "2024-05-19"
TEST_FROM = "2024-07-18"


def download(cache: Path) -> Path:
    path = cache / "phishinghook.zip"
    if not path.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(URL) as response:
            path.write_bytes(response.read())
    if hashlib.sha256(path.read_bytes()).hexdigest() != SHA256:
        raise ValueError(f"{path} is not the expected file; delete it and try again")
    return path


def load_raw(cache: Path) -> pd.DataFrame:
    """All 7,000 rows as published: address, time, code, label (1 = phishing), file."""
    frames = []
    with zipfile.ZipFile(download(cache)) as archive:
        for name in FILES:
            frame = pd.read_csv(io.BytesIO(archive.read(f"dataset/raw/{name}.csv")))
            frames.append(frame.assign(file=name))
    rows = pd.concat(frames, ignore_index=True)
    rows["code"] = [bytes.fromhex(c.removeprefix("0x")) for c in rows["bytecode"]]
    rows["ops"] = [opcodes(strip_metadata(c)) for c in rows["code"]]
    rows = rows.rename(columns={"contract_address": "address", "creation_timestamp": "time"})
    return rows[["address", "time", "code", "ops", "label", "file"]]


def load_distinct(raw: pd.DataFrame) -> pd.DataFrame:
    """One row per distinct program, dated by its first appearance.

    Contracts with the same opcodes are clones: only constants such as an owner address differ.
    Programs that carry both labels are dropped, as are stubs that are too short to judge.
    """
    big = raw[raw["code"].map(len) >= MIN_CODE].sort_values("time", kind="stable")
    group = big.groupby("ops", sort=False)
    rows = group.agg(
        address=("address", "first"),
        time=("time", "first"),
        code=("code", "first"),
        label=("label", "first"),
        kinds=("label", "nunique"),
        copies=("label", "size"),
    )
    rows = rows[rows["kinds"] == 1].drop(columns="kinds").reset_index()
    rows["part"] = "train"
    rows.loc[rows["time"] >= VALID_FROM, "part"] = "valid"
    rows.loc[rows["time"] >= TEST_FROM, "part"] = "test"
    return rows
