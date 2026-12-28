import pandas as pd
import pytest

from uetrust import features, synth, train, trust


@pytest.fixture(scope="module")
def fleet():
    return synth.generate(n_ues=60, windows=120, seed=5)


@pytest.fixture(scope="module")
def trained(fleet):
    return train.train(fleet, trees=20)


def test_generator_is_reproducible_and_labelled_synthetic(fleet):
    pd.testing.assert_frame_equal(fleet, synth.generate(n_ues=60, windows=120, seed=5))
    assert set(fleet.source) == {"synthetic"}
    assert (fleet.reg_accepts <= fleet.reg_requests).all()


def test_live_features_equal_training_features(fleet):
    ue = fleet[fleet.label == "spoofing"].supi.iloc[0]
    one = fleet[fleet.supi == ue].reset_index(drop=True)
    batch = features.compute(one)
    for i in (0, 7, 40, len(one) - 1):
        live = features.latest(one.iloc[max(0, i - features.HISTORY + 1):i + 1].to_dict("records"))
        pd.testing.assert_series_equal(live.iloc[0], batch.iloc[i], check_names=False)


def test_features_do_not_mix_ues(fleet):
    shuffled = fleet.sample(frac=1, random_state=0)
    pd.testing.assert_frame_equal(features.compute(shuffled).sort_index(), features.compute(fleet))


def test_no_ue_is_in_two_splits(fleet):
    where = train.split_ues(fleet, 1)
    assert where.groupby(fleet.supi).nunique().max() == 1


def test_trust_falls_fast_and_recovers_slowly():
    t = trust.update(None, 1.0)
    assert t < trust.TRUSTED
    assert trust.level(trust.update(t, 1.0)) == "untrusted"
    down = 80 - trust.update(80, 1.0)
    up = trust.update(20, 0.0) - 20
    assert down > 5 * up


def test_attack_lowers_trust_and_is_explained(trained):
    bundle, metrics = trained
    df = synth.simulate_ue(3, "imsi-208930000000001", "phone", 70, "brute_force", onset=40, length=30)
    rows, t, out = df.to_dict("records"), None, None
    levels = []
    for i in range(len(rows)):
        out = bundle.score(rows[max(0, i - features.HISTORY + 1):i + 1], t)
        t = out["trust"]
        levels.append(out["level"])
    assert levels[39] == "trusted" and "untrusted" in levels[40:]
    assert len(out["reasons"]) == 5 and out["trained_on"] == "synthetic"
    assert "SYNTHETIC" in metrics["warning"]


def test_unlabelled_rows_are_refused(fleet):
    bad = fleet.copy()
    bad.loc[0, "label"] = None
    with pytest.raises(ValueError, match="label"):
        train.train(bad)


def test_attack_on_an_offline_subscriber_is_not_normal(trained):
    """Regression: with no earlier traffic this was once taken for a broken SIM."""
    row = {"reg_requests": 8, "auth_requests": 8, "auth_sync_failures": 8,
           "auth_resync_rejects": 8, "contexts_opened": 8, "gnb_count": 1}
    windows = [{"ts": 10 * i, **row} for i in range(1, 4)]
    assert trained[0].score(windows)["verdict"] == "brute_force"
