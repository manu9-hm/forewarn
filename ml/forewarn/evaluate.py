"""Every number quoted in the README and the report comes from here."""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

from .features import pair_counts, quantized
from .network import Integer, frequencies, pad

FALSE_ALARMS = 0.05


def pick_threshold(score: np.ndarray, label: np.ndarray) -> int:
    """The lowest score that flags at most 5% of legitimate validation contracts."""
    return int(np.quantile(score[label == 0], 1 - FALSE_ALARMS, method="higher"))


def rates(score: np.ndarray, label: np.ndarray, threshold: float) -> dict:
    flagged = score > threshold
    return {
        "contracts": int(len(label)),
        "phishing": int(label.sum()),
        "auc": float(roc_auc_score(label, score)),
        "caught": float(flagged[label == 1].mean()),
        "false_alarms": float(flagged[label == 0].mean()),
        "precision": float(label[flagged].mean()) if flagged.any() else None,
        "accuracy": float((flagged == label).mean()),
    }


def auc_interval(score: np.ndarray, label: np.ndarray, draws: int = 2000) -> list[float]:
    rng = np.random.default_rng(0)
    values = []
    for _ in range(draws):
        pick = rng.integers(0, len(label), len(label))
        if 0 < label[pick].sum() < len(label):
            values.append(roc_auc_score(label[pick], score[pick]))
    return [float(v) for v in np.quantile(values, [0.025, 0.975])]


def forest(seed: int = 0) -> RandomForestClassifier:
    return RandomForestClassifier(400, n_jobs=-1, random_state=seed)


def clone_effect(raw: pd.DataFrame, distinct: pd.DataFrame) -> dict:
    """The same random forest, scored the usual way and then without clones or time travel."""
    rows = raw[raw["ops"].map(len) > 1]
    x, y = frequencies(list(rows["ops"])), rows["label"].to_numpy()
    order = np.random.default_rng(0).permutation(len(y))
    cut = int(0.9 * len(y))
    usual = forest().fit(x[order[:cut]], y[order[:cut]])
    seen = set(rows["ops"].iloc[order[:cut]])
    held = rows["ops"].iloc[order[cut:]]

    train = distinct[distinct["part"] != "test"]
    test = distinct[distinct["part"] == "test"]
    strict = forest().fit(frequencies(list(train["ops"])), train["label"])
    return {
        "random_split_accuracy": float(usual.score(x[order[cut:]], y[order[cut:]])),
        "random_split_already_seen": float(held.isin(seen).mean()),
        "unseen_later_accuracy": float(strict.score(frequencies(list(test["ops"])), test["label"])),
    }


def by_similarity(
    train: pd.DataFrame, test: pd.DataFrame, score: np.ndarray, threshold: int
) -> list[dict]:
    """Is the model only recognising near-copies? Group tests by their closest training contract."""
    near = (frequencies(list(test["ops"])) @ frequencies(list(train["ops"])).T).max(axis=1)
    label = test["label"].to_numpy()
    groups = []
    for low, high in [(0.95, 1.01), (0.85, 0.95), (0.0, 0.85)]:
        inside = (near >= low) & (near < high)
        groups.append(
            {"from": low, "to": min(high, 1.0), **rates(score[inside], label[inside], threshold)}
        )
    return groups


def padding_attack(model: Integer, train: pd.DataFrame, test: pd.DataFrame) -> list[dict]:
    """Hide each phishing contract behind legitimate code and count how many still get caught."""
    donors = list(train.loc[train["label"] == 0, "ops"])
    phishing = list(test.loc[test["label"] == 1, "ops"])
    results = []
    for ratio in (0.0, 0.5, 1.0, 2.0):
        rng = np.random.default_rng(1)
        hidden = [pad(o, donors[rng.integers(len(donors))], ratio, rng) for o in phishing]
        x = np.stack([quantized(pair_counts(o)) for o in hidden])
        results.append(
            {"padding": ratio, "caught": float((model.score(x) > model.threshold).mean())}
        )
    return results
