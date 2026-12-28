# UE trust classification

Gives every 5G subscriber a trust score from 0 to 100, based on how its device
behaves towards the core network. It recognises identity spoofing and
authentication brute force, flags unfamiliar behaviour, and explains each score.

> **All results so far come from synthetic data.** Nothing here has been run
> against a live free5GC core yet. The scores below show that the pipeline
> works, not how well it would do on a real network.

## How it works

```
free5GC log (AMF, SMF) ─┐
                        ├─ collector ── NWDAF (Go, Gin) ── scoring (Python)
UE tunnels ─ exporter ──┘  (Python)     │  │  │            Random Forest, XGBoost,
             (C++)                      │  │  │            Isolation Forest, SHAP
                    Streamlit dashboard ┘  │  └ Prometheus
                                  MongoDB, TimescaleDB (optional)
```

Every 10 seconds the collector counts 18 things per UE, such as failed
authentications and displaced sessions. The scoring service looks at the last 5
minutes. Trust falls within seconds and takes minutes to recover:

| Trust | Level | Recommended action |
|---|---|---|
| 70 to 100 | trusted | allow |
| 40 to 70 | suspicious | re-authenticate and monitor |
| below 40 | untrusted | restrict and alert |

The NWDAF recommends actions. It does not carry them out in the core.

## Quick start (no 5G testbed needed)

Needs Python 3.12+, Go 1.26, CMake, a C++17 compiler, and Docker.

```sh
make setup data train build infra
make run          # leave running; dashboard at http://localhost:8501
make demo         # in a second terminal: one normal UE, two attacked ones
```

`make test` runs all tests.

## Use it with your testbed

**Check versions first.** free5GC's UPF refuses to start with the wrong gtp5g:

| free5GC | gtp5g it accepts |
|---|---|
| v3.4.0 | 0.8.1 up to 0.9.0 |
| **v3.4.1 to v3.4.3** | 0.8.6 up to 0.9.0, **so 0.8.7 works** |
| v3.4.4 | from 0.9.3 |
| v3.4.5 | from 0.9.5 |

1. Start free5GC, a UERANSIM gNB and the UEs, saving each nr-ue's output to a file.
2. Start the exporter, one `--ue-log` per nr-ue process:
   ```sh
   exporter/build/ue_exporter --ue-log imsi-208930000000003=/path/to/ue.log
   ```
3. Start the collector on free5GC's log file:
   ```sh
   .venv/bin/python -m uetrust.collector /path/to/free5gc.log --follow \
     --exporter http://127.0.0.1:9464/metrics --nwdaf http://127.0.0.1:8090 \
     --csv data/capture.csv
   ```
4. Run attacks against your own core. A second gNB
   (`deploy/testbed/gnb2.yaml`) makes the spoofed UE appear elsewhere:
   ```sh
   .venv/bin/python scripts/sim_brute_force.py --mode testbed --nr-ue /path/to/nr-ue --ue-config ue.yaml
   .venv/bin/python scripts/sim_spoofing.py    --mode testbed --nr-ue /path/to/nr-ue --ue-config ue.yaml --gnb 127.0.0.2
   ```
   Each attack's time is logged in `data/labels.csv`. The scripts only accept
   private gNB addresses.

**Retrain on real captures.** Add labels, then train:

```sh
.venv/bin/python - <<'PY'
import pandas as pd
from uetrust.collector import read_labels
d = pd.read_csv("data/capture.csv"); d["label"] = "normal"
for supi, a, b, label in read_labels("data/labels.csv"):
    d.loc[(d.supi == supi) & (d.ts > a) & (d.ts - 10 < b), "label"] = label
d.to_csv("data/labelled.csv", index=False)
PY
.venv/bin/python -m uetrust.train --data data/labelled.csv
```

Training splits by UE, so attack many different UEs: at least 3 per attack to
run at all, and dozens for scores that mean something.

**Existing NWDAF.** To add these routes to another Gin-based NWDAF, copy
`nwdaf/internal` into it and call `api.Server.Register` on its router.

## Results on synthetic data

600 UEs for an hour, split by UE. The second column repeats everything on a
separately generated fleet.

| | First fleet | Second fleet |
|---|---|---|
| Macro F1 per window, XGBoost (in use) | 0.89 (0.86 to 0.91) | 0.88 (0.85 to 0.91) |
| Macro F1 per window, Random Forest | 0.89 (0.87 to 0.92) | 0.87 (0.83 to 0.90) |
| Macro F1 per window, Rules | 0.72 (0.65 to 0.77) | 0.66 (0.59 to 0.72) |
| Spoofing, precision / recall | 0.87 / 0.78 | 0.76 / 0.87 |
| Brute force, precision / recall | 0.83 / 0.88 | 0.77 / 0.93 |
| Spoofing attacks flagged | 23 of 24, median 20 s | 24 of 24, median 20 s |
| Brute force attacks flagged | 24 of 24, median 10 s | 24 of 24, median 10 s |
| Never trained on: signalling storm | 29 of 30 (3 without Isolation Forest) | 30 of 30 (10 without Isolation Forest) |
| Never trained on: data flood | 30 of 30 (1 without Isolation Forest) | 30 of 30 (2 without Isolation Forest) |
| Normal windows wrongly below trusted | 0.9% | 2.0% |

A window is one UE for 10 seconds. "Rules" are two hand-written thresholds. The
Isolation Forest was split into a signalling part and a traffic part after the
first version missed every data flood in the first fleet, so the second column
is the fairer check of that.

## Design notes

- **A wrong key looks like a sequence error.** UERANSIM checks the sequence
  number before the MAC, so brute force appears in free5GC's log as "Synch
  Failure" followed by a refused resynchronisation, rarely as "Mac Failure".
- **Hard cases are included.** Some normal UEs have a broken SIM or poor
  coverage, which looks much like an attack. They cause most false alarms.
- **Trust belongs to the subscription.** When a SIM is cloned, its rightful owner
  loses trust too, because the network sees one identity.
- **SUPIs are not Prometheus labels**, since they identify people.
- **3GPP interface.** `/nnwdaf-analyticsinfo/v1/analytics` serves
  `ABNORMAL_BEHAVIOUR` in the shape of TS 29.520. The standard has no exception
  for spoofing or brute force, so they use `UNEXPECTED_UE_LOCATION` and
  `TOO_FREQUENT_SERVICE_ACCESS`. The NWDAF does not register with the NRF.

## API

| Route | Purpose |
|---|---|
| `POST /telemetry/v1/windows` | send telemetry |
| `GET /trust/v1/ues` | newest assessment of every UE |
| `GET /trust/v1/ues/{supi}?limit=180` | history of one UE |
| `GET /nnwdaf-analyticsinfo/v1/analytics` | 3GPP-style abnormal behaviour |
| `GET /metrics`, `GET /healthz` | operations |

Settings are in `nwdaf/nwdafcfg.yaml`. Everything listens on loopback; set
`UETRUST_TOKEN` for the NWDAF, collector and dashboard before opening it up. For
long-term SQL history, start TimescaleDB with
`docker compose -f deploy/docker-compose.yml --profile history up -d` and set
`UETRUST_TIMESCALE_URL=postgres://postgres:uetrust-local@127.0.0.1:5433/uetrust`.
MongoDB uses port 27018 so that it does not clash with free5GC's.

## Not verified yet

- The collector's log patterns come from free5GC v3.4.3's source and are tested
  on lines built from it, not on a real log.
- The testbed attack modes have not been run with a real nr-ue.
- It was built with GCC 13.3, not the 11.5 on the testbed.
