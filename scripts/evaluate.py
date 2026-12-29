"""Generate two fleets, train on each, and write docs/evaluation.md.

    make evaluation      # about two minutes; needs nothing but the Python environment
"""

from __future__ import annotations

import argparse
from pathlib import Path

from uetrust import synth, train
from uetrust.trust import MALICIOUS, TRUSTED

NAMES = {"xgboost": "XGBoost", "random_forest": "Random Forest", "logistic_regression": "Logistic regression",
         "threshold_rules": "Hand-written rules"}
ORDER = list(NAMES)


def table(head, rows):
    line = lambda cells: "| " + " | ".join(str(c) for c in cells) + " |"
    return "\n".join([line(head), "|" + "---|" * len(head), *map(line, rows)])


def section(seed, m):
    test, classes = m["test"], m["classes"]
    best = m["primary_model"]
    models = [[NAMES[k] + (" (in use)" if k == best else ""), f"{r['macro_f1']:.3f}",
               "{:.3f} to {:.3f}".format(*r["macro_f1_ci95"]),
               *(f"{r['per_class'][c]['f1']:.2f}" for c in classes)]
              for k in ORDER for r in [test[k]]]
    per_class = [[c, f"{v['precision']:.3f}", f"{v['recall']:.3f}", f"{v['f1']:.3f}",
                  f"{test[best]['pr_auc'][c]:.3f}", v["windows"]] for c, v in test[best]["per_class"].items()]
    confusion = [[f"**{c}**", *row] for c, row in zip(classes, test[best]["confusion"])]
    points = [[f"{o['limit']}" + (" (in use)" if o["limit"] == TRUSTED else ""), f"{o['flagged']} of {o['attacks']}",
               f"{o['median_seconds_to_flag']:.0f} s", f"{o['false_alarms_per_ue_hour']:.2f}",
               f"{o['normal_ues_ever_flagged']} of {o['normal_ues']}"] for o in m["operating_points"]]
    o = m["operating_points"][0]
    u = m["ues"]
    return f"""## Fleet with seed {seed}

{u['train']} UEs for training, {u['val']} for validation, {u['test']} for the test, {u['unseen']} with an attack that is never trained on.

### Models

Macro F1 for each 5-second window of the test UEs, then F1 for each class.

{table(["Model", "Macro F1", "95 % interval", *classes], models)}

### {NAMES[best]}, class by class

{table(["Class", "Precision", "Recall", "F1", "Average precision", "Windows"], per_class)}

### Confusion matrix

Rows are the truth, columns what {NAMES[best]} said.

{table(["", *classes], confusion)}

### What a false alarm costs

A UE that falls below the re-authentication limit has to authenticate again. A normal UE pays for that with nothing in return.

{table(["Limit", "Attacks flagged", "Median time", "Needless re-authentications for each normal UE and hour", "Normal UEs hit in 30 minutes"], points)}

{o['normal_ues_ever_denied']} of {o['normal_ues']} normal UEs fell below {MALICIOUS:.0f} at least once, where the recommended action is to deny service.
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seeds", type=int, nargs="+", default=[7, 8])
    p.add_argument("--ues", type=int, default=500)
    p.add_argument("--minutes", type=int, default=30)
    p.add_argument("--trees", type=int, default=200)
    p.add_argument("--out", default="docs/evaluation.md")
    a = p.parse_args()
    parts = ["""# Evaluation on synthetic data

Written by `make evaluation`. **These numbers describe the generator, not a 5G network.** The attacks are drawn from the
same rules as the training data, so they say that the pipeline works and how the models compare, and nothing more.

- UEs are split, never windows. The test UEs are used once, after the model was chosen on the validation UEs.
- Intervals come from resampling whole UEs, because the windows of one UE are alike.
- The limits below were not tuned: the limit in use was fixed before, and the others only show the trade-off.
"""]
    for seed in a.seeds:
        _, metrics = train.train(synth.generate(n_ues=a.ues, minutes=a.minutes, seed=seed), trees=a.trees)
        parts.append(section(seed, metrics))
        print(f"seed {seed}: " + ", ".join(f"{k} {metrics['test'][k]['macro_f1']:.3f}" for k in ORDER))
    Path(a.out).write_text("\n".join(parts))


if __name__ == "__main__":
    main()
