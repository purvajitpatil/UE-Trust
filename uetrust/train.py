"""Train and evaluate. Splits are by UE, never by window: neighbouring windows
of one UE are nearly identical, and mixing them across splits inflates scores.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, \
    precision_recall_fscore_support
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from . import events, features, trust
from .model import Bundle
from .schema import CLASSES, NORMAL, UNSEEN, WINDOW_S
from .topology import Topology


def split_ues(df, seed):
    """60/20/20 by UE, stratified by the attack each UE suffers."""
    rng = np.random.default_rng(seed)
    kind = df.groupby("ue")["label"].agg(lambda s: next((x for x in s if x != NORMAL), NORMAL))
    split = {}
    for k in sorted(kind.unique()):
        ids = rng.permutation(kind.index[kind == k].to_numpy())
        if k in UNSEEN:
            split.update({u: "unseen" for u in ids})
            continue
        a, b = round(len(ids) * 0.6), round(len(ids) * 0.8)
        for i, u in enumerate(ids):
            split[u] = "train" if i < a else "val" if i < b else "test"
    return df["ue"].map(split)


def weights(y):
    """Softened class weights: full balancing costs too many false alarms."""
    counts = np.bincount(y, minlength=len(CLASSES)).clip(1)
    w = np.sqrt(counts.max() / counts)
    return w[y]


def rule_baseline(X):
    """What one hand-written threshold per attack achieves, as a yardstick."""
    out = np.zeros(len(X), int)
    for name, hit in (                # later rules win
            ("spoofing", X["cell_jumps_30s"] >= 4),
            ("impossible_travel", (X["max_speed_30s"] > 50) & (X["handover_count_30s"] == 0)
             & (X["unique_cells_30s"] >= 3)),
            ("ping_pong", X["handover_count_30s"] >= 4),
            ("reg_flood", X["accept_count_30s"] >= 4),
            ("brute_force", X["auth_fail_count_30s"] >= 4)):
        out[hit.to_numpy()] = CLASSES.index(name)
    return out


def linear_baseline(X, y):
    """Logistic regression on the same features and weights: is a tree model needed at all?"""
    model = make_pipeline(SimpleImputer(strategy="median", add_indicator=True), StandardScaler(),
                          LogisticRegression(max_iter=2000))
    return model.fit(X, y, logisticregression__sample_weight=weights(y))


def operating_points(df, scores, thresholds=(50, 60, 70, 80, 85)):
    """What each re-authentication limit costs normal UEs and gains against attacks.

    A false alarm is one fall below the limit by a normal UE: it costs one needless
    re-authentication. A normal UE below `trust.MALICIOUS` would be denied service.
    """
    benign = (df.label == NORMAL).to_numpy() & ~df["after_attack"].to_numpy(bool)
    warm = benign & (df.groupby("ue").cumcount().to_numpy() >= 6)
    hours = warm.sum() * WINDOW_S / 3600
    previous = pd.Series(scores).groupby(df["ue"].to_numpy()).shift().to_numpy()
    out = []
    for limit in thresholds:
        delays, total = [], 0
        for _, g in df[df.label != NORMAL].groupby(["ue", "label"]):
            total += 1
            hit = np.flatnonzero(scores[g.index.to_numpy()] < limit)
            if len(hit):
                delays.append((hit[0] + 1) * WINDOW_S)
        falls = warm & (scores < limit) & (previous >= limit)
        out.append({"limit": limit, "attacks": total, "flagged": len(delays),
                    "median_seconds_to_flag": float(np.median(delays)) if delays else None,
                    "false_alarms_per_ue_hour": float(falls.sum() / hours),
                    "normal_ues_ever_flagged": int(df.ue[falls].nunique()),
                    "normal_ues_ever_denied": int(df.ue[warm & (scores < trust.MALICIOUS)].nunique()),
                    "normal_ues": int(df.ue[warm].nunique())})
    return out


def report(y, pred, ues, seed=0, rounds=200):
    p, r, f, n = precision_recall_fscore_support(
        y, pred, labels=range(len(CLASSES)), average=None, zero_division=0)
    # Resample whole UEs: windows of one UE are not independent.
    rng = np.random.default_rng(seed)
    codes, names = pd.factorize(ues)
    k = len(CLASSES)
    cm = np.zeros((len(names), k, k))
    np.add.at(cm, (codes, y, pred), 1)
    boots = []
    for _ in range(rounds):
        m = cm[rng.integers(0, len(names), len(names))].sum(0)
        tp = np.diag(m)
        boots.append(np.mean(2 * tp / (m.sum(0) + m.sum(1)).clip(min=1)))
    return {
        "macro_f1": float(f1_score(y, pred, average="macro", labels=range(k), zero_division=0)),
        "macro_f1_ci95": [float(v) for v in np.percentile(boots, [2.5, 97.5])],
        "per_class": {c: {"precision": float(p[i]), "recall": float(r[i]),
                          "f1": float(f[i]), "windows": int(n[i])}
                      for i, c in enumerate(CLASSES)},
        "confusion": confusion_matrix(y, pred, labels=range(k)).tolist(),
    }


def replay_trust(df, risk):
    """The trust score each UE would have had, window by window."""
    out = np.empty(len(df))
    for _, idx in df.groupby("ue", sort=False).indices.items():
        t = None
        for i in idx:
            t = trust.update(t, risk[i])
            out[i] = t
    return out


def episodes(df, scores):
    """Per-attack detection: did trust leave the trusted band, and how fast?"""
    res = {}
    for label in [c for c in df.label.unique() if c != NORMAL]:
        delays, total, malicious = [], 0, 0
        for _, g in df[df.label == label].groupby("ue"):
            s = scores[g.index.to_numpy()]
            total += 1
            hit = np.flatnonzero(s < trust.TRUSTED)
            if len(hit):
                delays.append((hit[0] + 1) * WINDOW_S)
            malicious += bool((s < trust.MALICIOUS).any())
        res[label] = {"episodes": total, "flagged": len(delays),
                      "reached_malicious": int(malicious),
                      "median_seconds_to_flag": float(np.median(delays)) if delays else None}
    benign = (df.label == NORMAL).to_numpy()
    clean = benign & ~df["after_attack"].to_numpy(bool)   # not the cool-down after an attack
    warm = df.groupby("ue").cumcount().to_numpy() >= 6
    res["benign"] = {
        "share_windows_below_trusted": float((scores[clean & warm] < trust.TRUSTED).mean()),
        "share_windows_malicious": float((scores[clean & warm] < trust.MALICIOUS).mean()),
        "by_profile_below_trusted": {
            p: float((scores[m] < trust.TRUSTED).mean())
            for p in sorted(df["profile"].dropna().unique())
            for m in [clean & warm & (df["profile"] == p).to_numpy()] if m.any()} if "profile" in df else {},
    }
    return res


def train(raw: pd.DataFrame, seed=7, trees=200):
    """`raw` holds labelled events."""
    unknown = set(raw["label"].dropna().unique()) - set(CLASSES) - set(UNSEEN)
    if raw["label"].isna().any() or unknown:
        raise ValueError(f"every row needs a label from {CLASSES}; found {unknown or 'blanks'}")
    topo = Topology.load()
    df, X = features.windows(raw, topo)
    cols = list(X.columns)
    where = split_ues(df, seed).to_numpy()
    y = df.label.map({c: i for i, c in enumerate(CLASSES)}).fillna(-1).astype(int).to_numpy()
    tr, va, te = (where == s for s in ("train", "val", "test"))
    for name, m in (("train", tr), ("val", va), ("test", te)):
        absent = set(range(len(CLASSES))) - set(y[m])
        if absent:
            raise ValueError(f"the {name} split has no {[CLASSES[i] for i in absent]} UEs: "
                             "at least 3 UEs per class are needed, and preferably far more")

    # Depth is capped because SHAP's cost grows with its square, and every live
    # verdict is explained.
    rf = RandomForestClassifier(n_estimators=trees, max_depth=12, min_samples_leaf=8,
                                max_features="sqrt", n_jobs=-1, random_state=seed)
    rf.fit(X[tr], y[tr], sample_weight=weights(y[tr]))
    rf.n_jobs = 1                     # single-row scoring is faster without a pool
    xgb = XGBClassifier(n_estimators=600, learning_rate=0.06, max_depth=5, subsample=0.8,
                        colsample_bytree=0.7, min_child_weight=5, reg_lambda=2.0,
                        early_stopping_rounds=40, eval_metric="mlogloss",
                        random_state=seed, n_jobs=4)
    xgb.fit(X[tr], y[tr], sample_weight=weights(y[tr]),
            eval_set=[(X[va], y[va])], verbose=False)
    models = {"random_forest": rf, "xgboost": xgb}

    # One forest per kind of procedure. In a single forest, a change in a few
    # features drowns among the many that stay ordinary.
    benign, benign_val = X[tr & (y == 0)], X[va & (y == 0)]
    views = {
        "registration": ("reg_", "accept_", "dereg_", "duplicate_", "pdu_"),
        "authentication": ("auth_",),
        "connectivity": ("connectivity_",),
        "mobility": ("handover_", "location_", "cell_", "unique_", "tac_", "max_", "min_change_"),
        "timing": ("event_count_", "mean_event_", "std_event_"),
    }
    detectors = {}
    for view, prefixes in views.items():
        vc = [c for c in cols if c.startswith(prefixes)]
        iso = IsolationForest(n_estimators=100, max_samples=4096, random_state=seed, n_jobs=-1)
        iso.fit(benign[vc])
        iso.n_jobs = 1
        raw = -iso.score_samples(benign_val[vc])
        detectors[view] = (iso, vc, float(np.quantile(raw, 0.995)), float(raw.max()))

    val_f1 = {k: report(y[va], m.predict_proba(X[va]).argmax(1), df.ue[va], rounds=2)["macro_f1"]
              for k, m in models.items()}
    primary = max(val_f1, key=val_f1.get)
    source = "+".join(sorted(df["source"].unique())) if "source" in df else "unspecified"
    meta = {"data_source": source, "trained_at": datetime.now(timezone.utc).isoformat(),
            "seed": seed, "window_s": WINDOW_S}
    b = Bundle(models, primary, detectors, cols, meta, topo)

    # ---- the test split and the unseen attacks are first touched here ----
    Xt, yt, dt = X[te], y[te], df[te].reset_index(drop=True)
    results = {}
    for k in models:
        pr = b.proba(Xt, k)
        results[k] = report(yt, pr.argmax(1), dt.ue)
        results[k]["pr_auc"] = {c: float(average_precision_score(yt == i, pr[:, i]))
                                for i, c in enumerate(CLASSES)}
    linear = linear_baseline(X[tr], y[tr])
    results["logistic_regression"] = report(yt, linear.predict(Xt), dt.ue)
    results["threshold_rules"] = report(yt, rule_baseline(Xt), dt.ue)

    proba, anomaly = b.proba(Xt), b.anomaly(Xt)
    pred = proba.argmax(1)
    cooldown = dt["after_attack"].to_numpy(bool)
    false = (yt == 0) & (pred != 0)
    metrics = {
        "data_source": source,
        "warning": "SYNTHETIC DATA: these numbers describe the generator, not a 5G network."
                   if "synthetic" in source else None,
        "trained_at": meta["trained_at"], "seed": seed, "window_seconds": WINDOW_S,
        "ues": {s: int(df.ue[where == s].nunique()) for s in ("train", "val", "test", "unseen")},
        "windows": {s: int((where == s).sum()) for s in ("train", "val", "test", "unseen")},
        "classes": CLASSES, "primary_model": primary, "validation_macro_f1": val_f1,
        "test": results,
        "false_alarms_in_cooldown": float(cooldown[false].mean()) if false.any() else 0.0,
        "trust_test": episodes(dt, replay_trust(dt, b.risk(proba, anomaly))),
        "operating_points": operating_points(dt, replay_trust(dt, b.risk(proba, anomaly))),
    }
    if "view" in dt and dt["view"].nunique() > 1:
        # The same test UEs, split by where their telemetry came from.
        metrics["by_view"] = {
            v: {"test": report(yt[m], pred[m], dt.ue[m]),
                "trust": episodes(dt[m].reset_index(drop=True),
                                  replay_trust(dt[m].reset_index(drop=True), b.risk(proba[m], anomaly[m])))}
            for v in sorted(dt["view"].unique()) for m in [(dt["view"] == v).to_numpy()]}
    un = where == "unseen"
    if un.any():
        Xu, du = X[un], df[un].reset_index(drop=True)
        pu, au = b.proba(Xu), b.anomaly(Xu)
        with_if = episodes(du, replay_trust(du, b.risk(pu, au)))
        without = episodes(du, replay_trust(du, b.risk(pu, np.zeros(len(au)))))
        metrics["unseen_attacks"] = {
            k: {**with_if[k], "flagged_without_isolation_forest": without[k]["flagged"]}
            for k in with_if if k != "benign"}

    sample = Xt.sample(min(300, len(Xt)), random_state=seed)
    if (yt > 0).any():                # attacks are rare; make sure they are represented
        sample = pd.concat([sample, Xt[yt > 0].sample(min(300, int((yt > 0).sum())), random_state=seed)])
    import shap
    values = np.asarray(shap.TreeExplainer(models[primary]).shap_values(sample))
    if values.shape[0] != len(sample):
        values = np.moveaxis(values, 0, -1)
    metrics["shap_importance"] = {
        c: [{"feature": cols[i], "text": features.describe(cols[i]), "mean_abs_shap": float(v[i])}
            for i in np.argsort(-v)[:12]]
        for j, c in enumerate(CLASSES) for v in [np.abs(values[:, :, j]).mean(0)]}
    return b, metrics


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", nargs="+", default=["data/synthetic.csv"],
                   help="labelled event CSVs: the testbed's telemetry files or this project's own")
    p.add_argument("--out", default="artifacts")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--trees", type=int, default=200)
    a = p.parse_args()
    parts = [events.read(f) for f in a.data]
    for f, d in zip(a.data, parts):
        if "label" not in d:
            raise SystemExit(f"{f} has no labels")
        for note in events.check(d, Topology.load()):
            print(f"note, {f}: {note}")
    b, m = train(pd.concat(parts, ignore_index=True), a.seed, a.trees)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    b.save(out / "bundle.joblib")
    (out / "metrics.json").write_text(json.dumps(m, indent=2))

    if m["warning"]:
        print(m["warning"])
    print(f"primary model: {m['primary_model']} (chosen on validation)")
    for k, r in m["test"].items():
        lo, hi = r["macro_f1_ci95"]
        print(f"{k:16s} macro F1 {r['macro_f1']:.3f} (95% CI {lo:.3f}-{hi:.3f})  " + "  ".join(
            f"{c} P{v['precision']:.2f}/R{v['recall']:.2f}" for c, v in r["per_class"].items()))
    rows = {**m["trust_test"], **m.get("unseen_attacks", {})}
    benign = rows.pop("benign")
    for k, r in rows.items():
        print(f"{k:18s} {r['flagged']}/{r['episodes']} flagged, {r['reached_malicious']} reached "
              f"malicious, median {r['median_seconds_to_flag']} s"
              + (f" (never trained on; {r['flagged_without_isolation_forest']} without Isolation Forest)"
                 if k in UNSEEN else ""))
    print("normal windows below trusted:", json.dumps(benign))


if __name__ == "__main__":
    main()
