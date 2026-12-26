"""forewarn train | evaluate | score"""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from . import evaluate as ev
from .data import load_distinct, load_raw
from .features import MIN_CODE
from .network import Integer, fit, frequencies, inputs

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "model" / "model.json"
METRICS = ROOT / "model" / "metrics.json"
SAMPLES = ROOT / "model" / "samples.json"
EXAMPLES = ROOT / "model" / "examples.json"
CACHE = ROOT / "ml" / ".cache"


def train() -> None:
    rows = load_distinct(load_raw(CACHE))
    fitting = rows[rows["part"] == "train"]
    valid = rows[rows["part"] == "valid"]
    model = Integer.from_float(fit(list(fitting["ops"]), fitting["label"].to_numpy()))
    score = model.score(inputs(list(valid["code"])))
    model.threshold = ev.pick_threshold(score, valid["label"].to_numpy())
    model.save(MODEL, typical=inputs(list(fitting["code"])).mean(axis=0))
    print(f"saved {MODEL.relative_to(ROOT)}, validation AUC", end=" ")
    print(round(ev.roc_auc_score(valid["label"], score), 3))


def evaluate() -> None:
    raw = load_raw(CACHE)
    rows = load_distinct(raw)
    parts = {name: rows[rows["part"] == name] for name in ("train", "valid", "test")}
    fitting, test = parts["train"], parts["test"]
    label = test["label"].to_numpy()

    model = Integer.load(MODEL)
    score = model.score(inputs(list(test["code"])))
    valid_score = model.score(inputs(list(parts["valid"]["code"])))

    # The same training run before rounding, and four more seeds, to show the spread.
    x_test, x_valid = frequencies(list(test["ops"])), frequencies(list(parts["valid"]["ops"]))
    floats = [fit(list(fitting["ops"]), fitting["label"].to_numpy(), s) for s in range(5)]
    same = floats[0].score(x_test) > model.threshold / 2**32

    trees = ev.forest().fit(frequencies(list(fitting["ops"])), fitting["label"])
    tree_valid, tree_test = trees.predict_proba(x_valid)[:, 1], trees.predict_proba(x_test)[:, 1]
    tree_line = np.quantile(tree_valid[parts["valid"]["label"] == 0], 1 - ev.FALSE_ALARMS)

    metrics = {
        "data": {
            "published": len(raw),
            "too_short": int((raw["code"].map(len) < MIN_CODE).sum()),
            "distinct": len(rows),
            "train": len(fitting),
            "valid": len(parts["valid"]),
            "test": len(test),
        },
        "valid": ev.rates(valid_score, parts["valid"]["label"].to_numpy(), model.threshold),
        "test": ev.rates(score, label, model.threshold),
        "test_auc_95": ev.auc_interval(score, label),
        "test_auc_by_seed": [float(ev.roc_auc_score(label, f.score(x_test))) for f in floats],
        "rounding": {
            "float_auc": float(ev.roc_auc_score(label, floats[0].score(x_test))),
            "same_verdict": float((same == (score > model.threshold)).mean()),
        },
        "random_forest": ev.rates(tree_test, label, tree_line),
        "clone_effect": ev.clone_effect(raw, rows),
        "by_similarity": ev.by_similarity(fitting, test, score, model.threshold),
        "padding_attack": ev.padding_attack(model, fitting, test),
    }
    METRICS.write_text(json.dumps(metrics, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))


def samples() -> None:
    """Held-out contracts with the scores Python gives, used to check Solidity and TypeScript."""
    rows = load_distinct(load_raw(CACHE))
    test = rows[rows["part"] == "test"].copy()
    model = Integer.load(MODEL)
    test["size"] = test["code"].map(len)
    test["score"] = [model.score_code(c) for c in test["code"]]
    test = test.sort_values("size", kind="stable")

    def save(path: Path, chosen: pd.DataFrame) -> None:
        entries = [
            {
                "address": r.address,
                "phishing": bool(r.label),
                "score": str(r.score),
                "code": "0x" + r.code.hex(),
            }
            for r in chosen.itertuples()
        ]
        path.write_text(json.dumps(entries, indent=1) + "\n")
        print(f"saved {path.relative_to(ROOT)}")

    # Evenly spaced by size, so that small, typical and 24 KB contracts are all covered.
    groups = [test[test["label"] == label] for label in (0, 1)]
    spaced = [g.iloc[np.linspace(0, len(g) - 1, 20).round().astype(int)] for g in groups]
    save(SAMPLES, pd.concat(spaced))

    # Three for the web app: one caught, one cleared, and one that the network gets wrong.
    flagged = test["score"] > model.threshold
    usual = test["size"].between(1500, 5000)
    save(
        EXAMPLES,
        pd.concat(
            [
                test[usual & flagged & (test["label"] == 1)].nlargest(1, "score"),
                test[usual & ~flagged & (test["label"] == 0)].nsmallest(1, "score"),
                test[usual & ~flagged & (test["label"] == 1)].nsmallest(1, "score"),
            ]
        ),
    )


def score(text: str) -> None:
    path = Path(text) if len(text) < 200 else None
    source = path.read_text() if path and path.exists() else text
    code = bytes.fromhex(source.strip().removeprefix("0x"))
    if len(code) < MIN_CODE:
        raise SystemExit("too short to judge")
    model = Integer.load(MODEL)
    value = model.score_code(code)
    verdict = "SUSPICIOUS" if value > model.threshold else "clear"
    print(f"{verdict}  score {value / 2**32:+.2f}, flagged above {model.threshold / 2**32:+.2f}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="forewarn", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("train", help="train the network and save model/model.json")
    commands.add_parser("evaluate", help="measure it and save model/metrics.json")
    commands.add_parser("samples", help="save test contracts for the Solidity and web tests")
    commands.add_parser("score", help="judge one contract").add_argument(
        "bytecode", help="runtime bytecode in hex, or a file that holds it"
    )
    args = parser.parse_args()
    if args.command == "score":
        score(args.bytecode)
    else:
        {"train": train, "evaluate": evaluate, "samples": samples}[args.command]()


if __name__ == "__main__":
    main()
