"""Telemetry CSV rows are copied from the project's slides. Log lines are built
from the format strings in free5GC v3.4.3 source."""

import re
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from uetrust import events
from uetrust.collector import CsvReader, LogReader, Output, reader_for, split_line, supi_from_suci
from uetrust.schema import EVENTS, HORIZON_S, LONG_S, WINDOW_S
from uetrust.topology import Topology

ROOT = Path(__file__).resolve().parent.parent
SUPI, SUCI = "imsi-208930000000003", "suci-0-208-93-0000-0-0-0000000003"
TAIL = "Success,REGISTERED,CM-CONNECTED,12.9716,77.5946,gNB-1,20893"
SLIDE = f"""\
2026-07-21T21:48:08.758,imsi-208930000000012,AMF,LOC_UPDATE,000000010,000001,-68.4,-10,23.1,,000000010,,000001,{TAIL},none,1,0.0,0.0,normal
2026-07-21T21:48:08.787,imsi-208930000000020,AMF,SEAMLESS_HO_INIT,000000010,000001,-60,-8,28.0,000000020,000000010,,000001,{TAIL},none,1,0.0,0.0,ping_pong
2026-07-21T21:48:08.873,imsi-208930000000019,AUSF,AUTH_INIT,000000010,000001,-70,-10,20.0,,000000010,,000001,{TAIL},none,1,0.0,0.0,brute_force
2026-07-21T21:48:10.875,imsi-208930000000019,AUSF,AUTH_FAIL,000000010,000001,-70,-10,20.0,,000000010,,000001,{TAIL},MAC_FAILURE,1,0.0,0.0,brute_force
2026-07-21 21:48:11,imsi-208930000000018,AMF,REG_REQ,000000010,000001
2026-07-21T21:48:11.500,imsi-208930000000018,AMF,AUTH_CONFIRM,000000010,000001,-70,-10,20.0,,000000010,,000001,{TAIL},none,1,0.0,0.0,reg_flood
2026-07-21T21:48:12.000,imsi-208930000000018,AMF,SOMETHING_NEW,000000010,000001,-70,-10,20.0,,000000010,,000001,{TAIL},none,1,0.0,0.0,reg_flood
"""


def ngap(sec, au, msg, gnb="127.0.0.1"):
    return (f"\x1b[36m2026-01-01T00:00:{sec:02d}.123456789Z [INFO][AMF][Ngap]"
            f"[amf_ue_ngap_id:RU:{au},AU:{au}(3GPP)][ran_addr:{gnb}:38412] \x1b[0m{msg}\n")


def gmm(sec, au, msg, supi=""):
    return (f"2026-01-01T00:00:{sec:02d}.123456789Z [INFO][AMF][Gmm]"
            f"[amf_ue_ngap_id:RU:{au},AU:{au}(3GPP)][supi:SUPI:{supi}] {msg}\n")


def attach(sec, au, gnb="127.0.0.1"):
    return [ngap(sec, au, f"New RanUe [RanUeNgapID:{au}][AmfUeNgapID:{au}]", gnb),
            gmm(sec, au, f"MobileIdentity5GS: SUCI[{SUCI}]"),
            gmm(sec, au, "Send Authentication Request")]


def read_log(lines):
    r = LogReader(Topology.load())
    return [(e["supi"][-1], e["event"], e["cell"][-2:]) for line in lines for e in r.feed(line)]


def test_testbed_csv(tmp_path):
    f = tmp_path / "sim_raw_telemetry.csv"
    f.write_text(SLIDE)
    df = events.read(f)                      # the short row has no label, so it is left out
    assert list(df["event"]) == ["LOC_UPDATE", "HO_INIT", "AUTH_INIT", "AUTH_FAIL"]
    assert list(df["label"]) == ["normal", "ping_pong", "brute_force", "brute_force"]
    assert df["cause"].iloc[-1] == "MAC_FAILURE" and set(df["source"]) == {"testbed"}
    assert df["ts"].iloc[-1] - df["ts"].iloc[0] == pytest.approx(2.117)
    notes = " ".join(events.check(df, Topology.load()))
    assert "SOMETHING_NEW" in notes and "without a label" in notes and "training needs" in notes
    assert "REG_REQ" in set(events.read(f, default_label="normal")["event"])
    reader = reader_for(f, Topology.load())
    assert isinstance(reader, CsvReader)
    assert len([e for line in SLIDE.splitlines() for e in reader.feed(line)]) == 5 and reader.bad == 1


def test_own_csv_round_trip(tmp_path):
    f = tmp_path / "own.csv"
    row = {"ts": 5.0, "supi": SUPI, "event": "REG_REQ", "cell": "000000010", "cause": "", "source": "testbed"}
    Output(f, None, [(SUPI, 4, 6, "spoofing")]).write([dict(row), {**row, "ts": 9.0}])
    df = events.read(f)
    assert list(df["label"]) == ["spoofing", "normal"] and df["cell"][0] == "000000010"
    f.write_text("a,b\n1,2\n")
    with pytest.raises(ValueError, match="neither"):
        events.read(f)


def test_wrong_key_in_log():
    assert read_log([*attach(1, 1), gmm(2, 1, "Authentication Failure 5GMM Cause: Synch Failure"),
                     gmm(2, 1, "Nausf_UEAU Authenticate Request Error[Problem Detail: &{Status:403}]")]) == [
        ("3", "REG_REQ", "10"), ("3", "AUTH_INIT", "10"), ("3", "AUTH_FAIL", "10")]


def test_clone_appears_in_another_cell():
    got = read_log([*attach(1, 1), gmm(2, 1, "Send Security Mode Command"),
                    gmm(2, 1, "Send Registration Accept", SUPI), *attach(4, 2, "127.0.0.3")])
    assert got[2:] == [("3", "AUTH_SUCC", "10"), ("3", "REG_ACCEPT", "10"),
                       ("3", "REG_REQ", "30"), ("3", "AUTH_INIT", "30")]


def test_reused_context_id_belongs_to_the_new_ue():
    other = "suci-0-208-93-0000-0-0-0000000007"
    got = read_log([*attach(1, 1), ngap(3, 1, "New RanUe [RanUeNgapID:1][AmfUeNgapID:1]"),
                    gmm(3, 1, f"MobileIdentity5GS: SUCI[{other}]")])
    assert [g[:2] for g in got] == [("3", "REG_REQ"), ("3", "AUTH_INIT"), ("7", "REG_REQ")]


def test_event_waits_until_the_identity_is_known():
    r = LogReader(Topology.load())
    r.feed(ngap(1, 1, "New RanUe [RanUeNgapID:1][AmfUeNgapID:1]"))
    assert r.feed(gmm(1, 1, "MobileIdentity5GS: GUTI[20893cafe0000000001]")) == []
    late = r.feed(gmm(2, 1, "Send Registration Accept", SUPI))
    assert [e["event"] for e in late] == ["REG_REQ", "REG_ACCEPT"]
    assert late[1]["ts"] - late[0]["ts"] == 1


def test_file_format_and_smf_line():
    line = ('time="2026-01-01T00:00:01.123456789Z" level="info" msg="CHF Selection for SMContext '
            f'SUPI[{SUPI}] PDUSessionID[1]\\n" CAT="PduSess" NF="SMF"\n')
    assert read_log([line]) == [("3", "PDU_EST", "")]


def test_junk_and_concealed_identity():
    assert split_line("not a log line") is None and split_line("") is None
    concealed = "suci-0-208-93-0000-1-1-abcdef"
    assert supi_from_suci(concealed) == concealed


@pytest.mark.skipif(not (ROOT / "exporter/build/ue_exporter").exists(), reason="exporter not built")
def test_exporter_to_collector(tmp_path):
    log, dev = tmp_path / "ue.log", tmp_path / "dev"
    log.write_text("[2026-01-01 00:00:01.000] [app] [info] Connection setup for PDU session[1] is "
                   "successful, TUN interface[uesimtun0, 10.60.0.1] is up.\n"
                   "[2026-01-01 00:00:01.000] [208930000000004|app] [info] Connection setup for PDU "
                   "session[1] is successful, TUN interface[uesimtun1, 10.60.0.2] is up.\n")

    def counters(rx, tx):
        dev.write_text("Inter-|   Receive  |  Transmit\n face |bytes packets\n" + "".join(
            f"{n}: {rx} 5 0 0 0 0 0 0 {tx} 7 0 0 0 0 0 0\n" for n in ("  eth0", "uesimtun0", "uesimtun1")))
    counters(1000, 2000)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    p = subprocess.Popen([ROOT / "exporter/build/ue_exporter", "--listen", f"127.0.0.1:{port}",
                          "--netdev", dev, "--ue-log", f"{SUPI}={log}"])
    try:
        url = f"http://127.0.0.1:{port}/metrics"
        for _ in range(50):
            try:
                httpx.get(url)
                break
            except httpx.HTTPError:
                time.sleep(0.05)
        def value(direction, unit):
            for line in httpx.get(url).text.splitlines():
                if line.startswith(f"uetrust_ue_{unit}_total{{") and SUPI in line and f'"{direction}"' in line:
                    return float(line.split()[-1])
        assert value("uplink", "bytes") == 2000 and value("downlink", "bytes") == 1000
        counters(1500, 2600)
        assert value("uplink", "bytes") == 2600 and value("uplink", "packets") == 7
        assert "imsi-208930000000004" in httpx.get(url).text
    finally:
        p.terminate()
        assert p.wait(5) == 0


def test_go_and_python_agree():
    src = (ROOT / "nwdaf/internal/trust/types.go").read_text()
    block = src[src.index("var Events"):src.index("var (")]
    assert block.split('"')[1::2] == EVENTS
    for name, value in (("Window", WINDOW_S), ("LookBack", LONG_S), ("History", HORIZON_S)):
        assert int(re.search(rf"{name}Seconds\s+= (\d+)", src)[1]) == value
