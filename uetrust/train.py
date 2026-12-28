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
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, \
    precision_recall_fscore_support
from xgboost import XGBClassifier

from . import features, trust
from .model import Bundle
from .schema import BRUTE_FORCE, CLASSES, NORMAL, SPOOFING, UNSEEN, WINDOW_S


def split_ues(df, seed):
    """60/20/20 by UE, stratified by the attack each UE suffers."""
    rng = np.random.default_rng(seed)
    kind = df.groupby("supi")["label"].agg(lambda s: next((x for x in s if x != NORMAL), NORMAL))
    split = {}
    for k in sorted(kind.unique()):
        ids = rng.permutation(kind.index[kind == k].to_numpy())
        if k in UNSEEN:
            split.update({u: "unseen" for u in ids})
            continue
        a, b = round(len(ids) * 0.6), round(len(ids) * 0.8)
        for i, u in enumerate(ids):
            split[u] = "train" if i < a else "val" if i < b else "test"
    return df["supi"].map(split)


def weights(y):
    """Softened class weights: full balancing costs too many false alarms."""
    counts = np.bincount(y, minlength=len(CLASSES)).clip(1)
    w = np.sqrt(counts.max() / counts)
    return w[y]


def rule_baseline(X):
    """What two hand-written thresholds achieve, as a yardstick."""
    fails = X["auth_sync_failures_1m"] + X["auth_mac_failures_1m"] + X["auth_res_failures_1m"]
    out = np.zeros(len(X), int)
    out[(X["implicit_deregs_1m"] >= 2).to_numpy()] = CLASSES.index(SPOOFING)
    out[(fails >= 3).to_numpy()] = CLASSES.index(BRUTE_FORCE)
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
    for _, idx in df.groupby("supi", sort=False).indices.items():
        t = None
        for i in idx:
            t = trust.update(t, risk[i])
            out[i] = t
    return out


def episodes(df, scores):
    """Per-attack detection: did trust leave the trusted band, and how fast?"""
    res = {}
    for label in [c for c in df.label.unique() if c != NORMAL]:
        delays, total, untrusted = [], 0, 0
        for _, g in df[df.label == label].groupby("supi"):
            s = scores[g.index.to_numpy()]
            total += 1
            hit = np.flatnonzero(s < trust.TRUSTED)
            if len(hit):
                delays.append((hit[0] + 1) * WINDOW_S)
            untrusted += bool((s < trust.UNTRUSTED).any())
        res[label] = {"episodes": total, "flagged": len(delays),
                      "reached_untrusted": int(untrusted),
                      "median_seconds_to_flag": float(np.median(delays)) if delays else None}
    benign = (df.label == NORMAL).to_numpy()
    after = df.groupby("supi")["episode"].cummax().to_numpy() > 0
    clean = benign & ~after           # not the cool-down that follows an attack
    warm = df.groupby("supi").cumcount().to_numpy() >= 6
    res["benign"] = {
        "share_windows_below_trusted": float((scores[clean & warm] < trust.TRUSTED).mean()),
        "share_windows_untrusted": float((scores[clean & warm] < trust.UNTRUSTED).mean()),
        "by_profile_below_trusted": {
            p: float((scores[clean & warm & (df["profile"] == p).to_numpy()] < trust.TRUSTED).mean())
            for p in sorted(df["profile"].dropna().unique())} if "profile" in df else {},
    }
    return res


def train(df: pd.DataFrame, seed=7, trees=200):
    df = df.sort_values(["supi", "ts"]).reset_index(drop=True)
    unknown = set(df.label.dropna().unique()) - set(CLASSES) - set(UNSEEN)
    if df.label.isna().any() or unknown:
        raise ValueError(f"every row needs a label from {CLASSES}; found {unknown or 'blanks'}")
    X = features.compute(df)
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

    # One forest per view. In a single forest the many signalling features
    # drown out the few traffic ones, and a pure data flood goes unnoticed.
    benign, benign_val = X[tr & (y == 0)], X[va & (y == 0)]
    traffic = [c for c in cols if c.startswith(("ul_", "dl_"))]
    detectors = {}
    for view, vc in (("signalling", [c for c in cols if c not in traffic]), ("traffic", traffic)):
        iso = IsolationForest(n_estimators=100, max_samples=4096, random_state=seed, n_jobs=-1)
        iso.fit(benign[vc])
        iso.n_jobs = 1
        raw = -iso.score_samples(benign_val[vc])
        detectors[view] = (iso, vc, float(np.quantile(raw, 0.995)), float(raw.max()))

    val_f1 = {k: report(y[va], m.predict_proba(X[va]).argmax(1), df.supi[va], rounds=2)["macro_f1"]
              for k, m in models.items()}
    primary = max(val_f1, key=val_f1.get)
    source = "+".join(sorted(df["source"].unique())) if "source" in df else "unspecified"
    meta = {"data_source": source, "trained_at": datetime.now(timezone.utc).isoformat(),
            "seed": seed, "window_s": WINDOW_S}
    b = Bundle(models, primary, detectors, cols, meta)

    # ---- the test split and the unseen attacks are first touched here ----
    Xt, yt, dt = X[te], y[te], df[te].reset_index(drop=True)
    results = {}
    for k in models:
        pr = b.proba(Xt, k)
        results[k] = report(yt, pr.argmax(1), dt.supi)
        results[k]["pr_auc"] = {c: float(average_precision_score(yt == i, pr[:, i]))
                                for i, c in enumerate(CLASSES)}
    results["threshold_rules"] = report(yt, rule_baseline(Xt), dt.supi)

    proba, anomaly = b.proba(Xt), b.anomaly(Xt)
    pred = proba.argmax(1)
    cooldown = dt.groupby("supi")["episode"].cummax().to_numpy() > 0
    false = (yt == 0) & (pred != 0)
    metrics = {
        "data_source": source,
        "warning": "SYNTHETIC DATA: these numbers describe the generator, not a 5G network."
                   if "synthetic" in source else None,
        "trained_at": meta["trained_at"], "seed": seed, "window_seconds": WINDOW_S,
        "ues": {s: int(df.supi[where == s].nunique()) for s in ("train", "val", "test", "unseen")},
        "windows": {s: int((where == s).sum()) for s in ("train", "val", "test", "unseen")},
        "classes": CLASSES, "primary_model": primary, "validation_macro_f1": val_f1,
        "test": results,
        "false_alarms_in_cooldown": float(cooldown[false].mean()) if false.any() else 0.0,
        "trust_test": episodes(dt, replay_trust(dt, b.risk(proba, anomaly))),
    }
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
                   help="one or more labelled telemetry CSVs")
    p.add_argument("--out", default="artifacts")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--trees", type=int, default=200)
    a = p.parse_args()
    df = pd.concat([pd.read_csv(f) for f in a.data], ignore_index=True)
    b, m = train(df, a.seed, a.trees)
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
    print("trust, test UEs:", json.dumps(m["trust_test"], indent=1))
    print("attacks never seen in training:", json.dumps(m.get("unseen_attacks"), indent=1))


if __name__ == "__main__":
    main()
