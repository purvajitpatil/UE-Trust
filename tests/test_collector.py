"""Log lines are built from the format strings in free5GC v3.4.3 source."""

import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from uetrust.collector import Traffic, Windower, split_line, supi_from_suci

ROOT = Path(__file__).resolve().parent.parent
SUPI, SUCI = "imsi-208930000000003", "suci-0-208-93-0000-0-0-0000000003"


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


def windows(lines, until=10):
    w = Windower()
    rows = [r for line in lines for r in w.feed(line)]
    return rows + w.advance(w.end + until - 10)


def test_wrong_key():
    row, = windows([*attach(1, 1), gmm(2, 1, "Authentication Failure 5GMM Cause: Synch Failure"),
                    gmm(2, 1, "Nausf_UEAU Authenticate Request Error[Problem Detail: &{Status:403}]")])
    assert row["supi"] == SUPI and row["source"] == "testbed"
    got = {k: v for k, v in row.items() if v and k not in ("ts", "supi", "source")}
    assert got == {"contexts_opened": 1, "reg_requests": 1, "auth_requests": 1,
                   "auth_sync_failures": 1, "auth_resync_rejects": 1, "gnb_count": 1}


def test_clone_displaces_owner_from_another_gnb():
    row, = windows([*attach(1, 1), gmm(2, 1, "Send Registration Accept", SUPI),
                    *attach(4, 2, "10.0.0.2"),
                    ngap(4, 1, "Implicit Deregistration - RanUeNgapID[1]"),
                    gmm(5, 2, "Send Registration Accept", SUPI)])
    assert row["implicit_deregs"] == 1 and row["gnb_count"] == 2 and row["reg_accepts"] == 2


def test_reused_context_id_belongs_to_the_new_ue():
    other = "suci-0-208-93-0000-0-0-0000000007"
    rows = windows([*attach(1, 1), gmm(2, 1, "Send Registration Accept", SUPI),
                    ngap(3, 1, "New RanUe [RanUeNgapID:1][AmfUeNgapID:1]"),
                    gmm(3, 1, f"MobileIdentity5GS: SUCI[{other}]")])
    assert [(r["supi"][-1], r["reg_requests"], r["reg_accepts"]) for r in rows] == [("3", 1, 1), ("7", 1, 0)]


def test_quiet_ue_keeps_reporting_for_a_while():
    rows = windows(attach(1, 1), until=1000)
    assert len(rows) == 31 and rows[-1]["reg_requests"] == 0


def test_file_format_and_smf_line():
    line = ('time="2026-01-01T00:00:01.123456789Z" level="info" msg="CHF Selection for SMContext '
            f'SUPI[{SUPI}] PDUSessionID[1]\\n" CAT="PduSess" NF="SMF"\n')
    row, = windows([line])
    assert row["pdu_requests"] == 1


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
        t = Traffic(url)
        assert t.poll()[SUPI]["ul_bytes"] == 0           # no rate from a single reading
        counters(1500, 2600)
        got = t.poll()
        assert set(got) == {SUPI, "imsi-208930000000004"}
        assert got[SUPI] == {"ul_bytes": 600, "dl_bytes": 500, "ul_packets": 0, "dl_packets": 0}
        counters(10, 20)                                 # interface recreated
        assert t.poll()[SUPI]["ul_bytes"] == 20
    finally:
        p.terminate()
        assert p.wait(5) == 0


def test_go_and_python_agree_on_counters():
    from uetrust.schema import COUNTERS
    src = (ROOT / "nwdaf/internal/trust/types.go").read_text()
    block = src[src.index("var Counters"):src.index("var known")]
    assert [s for s in block.split('"')[1::2]] == COUNTERS
