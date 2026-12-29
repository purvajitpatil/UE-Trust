"""The scoring service over HTTP, and the report on a finished capture."""
import pytest
from fastapi.testclient import TestClient

from uetrust import report, service, synth, train

A = "000000010"


@pytest.fixture(scope="module")
def fleet():
    return synth.generate(n_ues=200, minutes=12, seed=5)


@pytest.fixture(scope="module")
def bundle(fleet):
    return train.train(fleet, trees=20)[0]


@pytest.fixture
def client(bundle, tmp_path, monkeypatch):
    bundle.save(tmp_path / "bundle.joblib")
    monkeypatch.setenv("UETRUST_BUNDLE", str(tmp_path / "bundle.joblib"))
    with TestClient(service.app) as c:
        yield c


def ask(client, events, **more):
    return client.post("/score", json={"supi": "imsi-1", "end": 100, "events": events, **more})


def test_an_attack_is_scored_over_http(client):
    flood = [{"ts": 80 + i, "event": e, "cell": A} for i in range(20) for e in ("REG_REQ", "REG_ACCEPT", "DEREG_REQ")]
    r = ask(client, flood, prev_trust=80).json()
    assert (r["supi"], r["verdict"]) == ("imsi-1", "reg_flood")
    assert r["trust"] < 80
    assert "uetrust_ml_scored_total" in client.get("/metrics").text


@pytest.mark.parametrize("change", [{"prev_trust": 101}, {"events": [{"ts": 1, "event": "REBOOT"}]}, {"events": "x"}, {"end": None}])
def test_bad_requests_are_refused(client, change):
    assert client.post("/score", json={"supi": "imsi-1", "end": 100, "events": [], **change}).status_code == 422


def test_the_deciding_model_can_be_chosen(client):
    m = client.get("/models").json()
    other = next(x for x in m["available"] if x != m["active"])
    assert client.put("/models/active", json={"name": other}).json() == {"active": other}
    assert client.get("/models").json()["active"] == other
    assert client.put("/models/active", json={"name": "missing"}).status_code == 404


def test_report_lists_the_least_trusted_first(fleet, bundle):
    out = report.report(fleet, bundle)
    assert out["lowest trust"].is_monotonic_increasing
    attacked = out[out["label in file"].isin(train.CLASSES[1:])]
    assert (attacked["detected"] == attacked["label in file"]).mean() > 0.8
    assert len(out) == fleet["supi"].nunique()
