import numpy as np
import pandas as pd
import pytest

from uetrust import features, synth, train, trust
from uetrust.schema import CLASSES, HORIZON_S, SUBSCRIPTION_EVENTS
from uetrust.topology import Topology

TOPO = Topology.load()


@pytest.fixture(scope="module")
def fleet():
    return synth.generate(n_ues=200, minutes=12, seed=5)


@pytest.fixture(scope="module")
def trained(fleet):
    return train.train(fleet, trees=20)


def ue(*events):
    """Features at t=100 of hand-written (ts, event, cell) events."""
    rows = [{"ts": t, "event": e, "cell": c} for t, e, c in events]
    return features.latest(rows, 100, TOPO).iloc[0]


A, B, FAR = "000000010", "000000020", "000000040"


def test_generator_is_reproducible_and_labelled_synthetic(fleet):
    pd.testing.assert_frame_equal(fleet, synth.generate(n_ues=200, minutes=12, seed=5))
    assert set(fleet.source) == {"synthetic"}
    seen = set(fleet[fleet["view"] == "subscription"].event)
    assert seen <= SUBSCRIPTION_EVENTS and "AUTH_FAIL" not in seen


def test_live_features_equal_training_features(fleet):
    for label in CLASSES[1:]:
        one = fleet[fleet.supi == fleet[fleet.label == label].supi.iloc[0]]
        meta, batch = features.windows(one, TOPO)
        for i in np.linspace(0, len(meta) - 1, 12).astype(int):
            end = meta["ts"][i]
            near = one[(one.ts > end - HORIZON_S) & (one.ts <= end)]
            live = features.latest(near[["ts", "event", "cell"]].to_dict("records"), end, TOPO)
            pd.testing.assert_series_equal(live.iloc[0], batch.iloc[i], check_names=False)


def test_features_do_not_mix_ues(fleet):
    m1, x1 = features.windows(fleet, TOPO)
    m2, x2 = features.windows(fleet.sample(frac=1, random_state=0), TOPO)
    pd.testing.assert_frame_equal(m1[["ue", "ts", "label"]], m2[["ue", "ts", "label"]])
    # Events of one UE at the very same moment may swap places when shuffled.
    assert (np.isclose(x1, x2).mean()) > 0.999


def test_movement_features():
    f = ue((80, "LOC_UPDATE", A), (90, "LOC_UPDATE", B), (91, "LOC_UPDATE", A))
    assert f["location_changes_30s"] == 2 and f["cell_returns_30s"] == 1
    assert f["cell_jumps_30s"] == 2 and f["max_speed_30s"] == 165
    assert f["unique_cells_30s"] == 2 and f["tac_count_30s"] == 1 and f["min_change_gap_30s"] == 1
    assert ue((99, "LOC_UPDATE", A), (99.1, "LOC_UPDATE", FAR))["max_cell_distance_30s"] == pytest.approx(233.3, abs=.1)


def test_handover_is_not_a_jump_but_a_second_registration_is():
    f = ue((90, "LOC_UPDATE", A), (92, "HO_INIT", B), (93, "HO_COMP", B))
    assert f["cell_jumps_30s"] == 0 and f["location_changes_30s"] == 1 and f["handover_count_30s"] == 1
    assert ue((90, "LOC_UPDATE", A), (92, "REG_REQ", B))["duplicate_supi_30s"] == 1


def test_authentication_and_unknown_cells():
    f = ue((90, "AUTH_FAIL", A), (91, "AUTH_FAIL", A), (92, "AUTH_FAIL", A), (93, "AUTH_SUCC", A))
    assert f["auth_success_rate_30s"] == 0.25
    assert ue((90, "LOC_UPDATE", A), (91, "LOC_UPDATE", "000000099"))["location_changes_30s"] == 0
    with pytest.raises(ValueError, match="unknown events"):
        ue((90, "OTHER", A))


def test_no_ue_is_in_two_splits(fleet):
    meta, _ = features.windows(fleet, TOPO)
    assert train.split_ues(meta, 1).groupby(meta["ue"]).nunique().max() == 1


def test_trust_falls_fast_and_recovers_slowly():
    t = trust.update(None, 1.0)
    assert trust.level(t) == "uncertain"
    assert trust.level(trust.update(t, 1.0)) == "malicious"
    assert 80 - trust.update(80, 1.0) > 5 * (trust.update(20, 0.0) - 20)


@pytest.mark.parametrize("attack", CLASSES[1:])
def test_attack_lowers_trust_and_is_explained(trained, attack):
    bundle, metrics = trained
    df = synth.simulate_ue(3, "imsi-208930000000001", "stationary", 240, attack, 0, 120, 60)
    rows, t, seen = df[["ts", "event", "cell"]].to_dict("records"), None, []
    for end in range(90, 185, 5):
        if any(r["ts"] <= end for r in rows):
            out = bundle.score([r for r in rows if r["ts"] <= end], end, t)
            t = out["trust"]
            seen.append((end, out["level"]))
    assert "malicious" not in [lvl for end, lvl in seen if end <= 120]
    assert "malicious" in [lvl for end, lvl in seen if end > 120]
    assert len(out["reasons"]) == 5 and out["trained_on"] == "synthetic"
    assert "SYNTHETIC" in metrics["warning"]


def test_unlabelled_rows_are_refused(fleet):
    bad = fleet.copy()
    bad.loc[0, "label"] = None
    with pytest.raises(ValueError, match="label"):
        train.train(bad)


def test_attack_on_an_offline_subscriber_is_not_normal(trained):
    """Regression: with no earlier events this was once taken for a broken SIM."""
    rows = [{"ts": 80 + i, "event": e, "cell": A} for i in range(20) for e in ("REG_REQ", "AUTH_INIT", "AUTH_FAIL")]
    assert trained[0].score(rows, 100)["verdict"] == "brute_force"


def test_model_selection(trained):
    bundle, _ = trained
    other = next(m for m in bundle.classifiers if m != bundle.primary)
    before = bundle.primary
    bundle.select(other)
    assert bundle.score([{"ts": 99, "event": "LOC_UPDATE", "cell": A}], 100)["model"] == other
    bundle.select(before)
    with pytest.raises(KeyError):
        bundle.select("missing")


def test_every_model_is_compared_on_the_same_windows(trained):
    _, metrics = trained
    assert set(metrics["test"]) == {"xgboost", "random_forest", "logistic_regression", "threshold_rules"}
    totals = {k: np.sum(r["confusion"], axis=1).tolist() for k, r in metrics["test"].items()}
    assert len({tuple(t) for t in totals.values()}) == 1
    assert sum(totals["xgboost"]) == metrics["windows"]["test"]


def test_operating_points_count_false_alarms():
    n = 20
    df = pd.DataFrame({"ue": ["good"] * n + ["bad"] * n, "label": ["normal"] * n + ["reg_flood"] * n, "after_attack": False})
    good = np.full(n, 90.0)
    good[[10, 11, 15]] = [65, 65, 30]              # two falls below 70, one of them below 40
    bad = np.full(n, 90.0)
    bad[3:] = 20
    [o] = train.operating_points(df, np.concatenate([good, bad]), thresholds=(70,))
    assert (o["flagged"], o["attacks"], o["median_seconds_to_flag"]) == (1, 1, 20.0)
    assert o["false_alarms_per_ue_hour"] == pytest.approx(2 / (14 * 5 / 3600))
    assert (o["normal_ues_ever_flagged"], o["normal_ues_ever_denied"], o["normal_ues"]) == (1, 1, 1)
