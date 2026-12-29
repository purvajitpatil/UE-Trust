# Trust behavioural classification from UE telemetry

[![CI](https://github.com/purvajitpatil/UE-Trust/actions/workflows/ci.yml/badge.svg)](https://github.com/purvajitpatil/UE-Trust/actions/workflows/ci.yml)

Gives every 5G subscriber a trust score from 0 to 100, based on how its device
behaves towards the core network, and rates it **Trusted**, **Uncertain** or
**Malicious**. It recognises registration floods, brute-force authentication,
impossible travel, ping-pong handovers and SIM spoofing, flags unfamiliar
behaviour, and explains each score.

> **The models are trained on synthetic data.** Nothing here has run against a live
> 5G core or its captures yet. The scores below show that the pipeline works, not
> how well it would do on a real network.

![Overview page of the dashboard, showing synthetic UEs](docs/overview.png)

**Contents:** [How it works](#how-it-works) · [Attacks](#attacks) · [Quick start](#quick-start-no-5g-testbed-needed) ·
[Use with a testbed](#use-it-with-a-testbed) · [Results](#results-on-synthetic-data) ·
[Dashboard](#dashboard) · [API](#api) · [Project layout](#project-layout) · [Limits](#not-verified-yet)

## How it works

```mermaid
flowchart LR
    core["AMF and SMF<br/>(free5GC)"] -- event notifications --> nwdaf
    files["Telemetry CSV or<br/>free5GC log"] --> collector["Collector<br/>(Python)"] --> nwdaf
    nwdaf["NWDAF<br/>(Go, Gin)"] <-- "events, trust score" --> ml["Scoring service<br/>(Python: XGBoost, Random Forest,<br/>Isolation Forest, SHAP)"]
    nwdaf --> dash["5G Trust Monitor<br/>(Streamlit)"]
    nwdaf -.-> db[("MongoDB,<br/>TimescaleDB<br/>(optional)")]
    nwdaf --> prom["Prometheus"]
    exporter["Traffic exporter<br/>(C++)"] --> prom
```

Every 5 seconds each UE's recent events (up to 5 minutes) become features such as
registration count, cell changes, implied speed and authentication success rate.
Trust falls within seconds and takes minutes to recover:

| Trust | Level | Recommended action |
|---|---|---|
| 70 to 100 | Trusted | no re-authentication |
| 40 to 70 | Uncertain | re-authenticate |
| below 40 | Malicious | deny |

The NWDAF recommends actions; it does not carry them out.

## Attacks

| Attack | What it looks like in the signalling |
|---|---|
| Registration flood | one UE registers and deregisters over and over |
| Brute-force authentication | authentication keeps failing for one subscriber |
| Impossible travel | a UE turns up in distant cells faster than anyone could move |
| Ping-pong | constant handovers back and forth between two cells |
| SIM spoofing / cloning | one identity is active in two places at once |
| Anything else unusual | flagged by the Isolation Forest, tested with IMSI catching |

## Built with

| Part | Technology |
|---|---|
| 5G testbed | free5GC v3.4.x, gtp5g 0.8.7, UERANSIM v3.2.6, Ubuntu 24.04 |
| NWDAF | Go 1.26, Gin |
| Machine learning | Python 3.12, scikit-learn, XGBoost, SHAP, FastAPI |
| Traffic exporter | C++17, prometheus-cpp 1.3.0, CMake |
| Storage and monitoring | MongoDB 7.0.37, TimescaleDB, Prometheus 2.41.0 |
| Dashboard | Streamlit, Plotly |

## Quick start (no 5G testbed needed)

Needs Python 3.12+, Go 1.26, CMake, a C++17 compiler, and Docker.

```sh
git clone https://github.com/purvajitpatil/UE-Trust.git && cd UE-Trust
make setup data train build infra
UETRUST_CORE=off make run   # leave running; dashboard at http://localhost:8501
make demo                   # in a second terminal: five attacks, ten normal UEs
```

`make test` runs all tests; CI does the same and fails when less than 80% of the Python code is covered. Wait two minutes before repeating the demo, because
each run also sends two minutes of history for the same UEs. One attack at a
time: `.venv/bin/python scripts/simulate.py ping_pong`.

## Use it with a testbed

### Existing captures

```sh
.venv/bin/python -m uetrust.report path/to/sim_spoofing_raw_telemetry.csv      # score and compare with its labels
.venv/bin/python -m uetrust.train --data path/to/*_raw_telemetry.csv           # retrain on them
```

This reads the testbed's 25-column telemetry file, whose columns are listed as `RAW`
in `uetrust/events.py`. Training splits by UE and needs at
least 3 UEs per attack, and dozens for scores that mean something.

### Live

`make run` registers with the NRF and subscribes to the AMF and SMF, using the
addresses in `nwdaf/nwdafcfg.yaml`. It can run beside the testbed's own NWDAF at
127.0.0.71:8001.
Then add the events that subscriptions leave out:

```sh
.venv/bin/python -m uetrust.collector path/to/raw_telemetry.csv --follow --nwdaf http://127.0.0.1:8090
```

If that file also contains registrations and location updates, leave the
subscriptions off (`UETRUST_CORE=off make run`), or those are counted twice.

| Seen through | Registration, location, sessions | Handovers | Failed authentications |
|---|---|---|---|
| AMF and SMF subscription | yes | only as a new location | **no** |
| Telemetry CSV | yes | yes | yes |
| free5GC log | yes, without location reports | no | yes |

So subscriptions replace the free5GC log for everything except **brute force**,
and the telemetry CSV covers that. Two things to know:

- Subscriptions need the patched AMF and SMF of
  [5g-testbed-conference](https://github.com/HenokDanielbfg/5g-testbed-conference).
  Stock free5GC v3.4.3 accepts an AMF subscription but never notifies, and its
  SMF refuses one.
- That AMF reports "registered" when a data session is set up, so a flood that
  never sets one up shows only as location reports and deregistrations.

`scripts/sim_brute_force.py` and `scripts/sim_spoofing.py` can also drive a real
`nr-ue` with `--mode testbed`. They log when each attack ran in `data/labels.csv`
and only accept private gNB addresses.

**Check** `deploy/topology.json`: the gNB positions in it are approximate, and
distance and speed depend on them. **gtp5g 0.8.7** works with
free5GC v3.4.0 to v3.4.3; v3.4.4 and later need 0.9.3 or newer.

### Before training on the captures

The testbed's raw rows have properties that would mislead a model:

- Attack rows use fixed signal values (-60, -70, 28.0) while normal rows vary, so
  a model given RSRP, RSRQ or SINR would learn the script instead of the attack.
  They are not used here. Time of day and weekday are left out for the same
  reason.
- `result` says `Success` even for `AUTH_FAIL`, so it is ignored.
- Latitude, longitude and gNB name are the same in every row, even in cell
  000000020 and for impossible travel, so distances come from the cell id.

## Results on synthetic data

About 500 UEs for 30 minutes, split by UE, on two separately generated fleets. `make evaluation` repeats all of it and
writes [docs/evaluation.md](docs/evaluation.md), with confusion matrices and every class for both fleets.

| Macro F1 per window (95% interval) | First fleet | Second fleet |
|---|---|---|
| XGBoost (in use) | 0.95 (0.91 to 0.97) | 0.96 (0.94 to 0.97) |
| Random Forest | 0.93 (0.89 to 0.96) | 0.95 (0.92 to 0.96) |
| Logistic regression | 0.87 (0.81 to 0.90) | 0.91 (0.88 to 0.94) |
| Hand-written rules | 0.76 (0.69 to 0.81) | 0.78 (0.71 to 0.83) |

The trees beat logistic regression mostly on impossible travel (F1 0.90 against 0.75) and ping-pong. XGBoost and Random
Forest are too close to call: their intervals overlap.

What XGBoost said about the test windows of the first fleet (rows are the truth):

| | normal | flood | brute force | travel | ping-pong | spoofing |
|---|---|---|---|---|---|---|
| **Normal** | 26909 | 20 | 15 | 64 | 21 | 27 |
| **Registration flood** | 10 | 390 | 0 | 0 | 0 | 0 |
| **Brute force** | 3 | 0 | 466 | 0 | 0 | 0 |
| **Impossible travel** | 17 | 0 | 0 | 413 | 0 | 0 |
| **Ping-pong** | 30 | 0 | 0 | 6 | 374 | 21 |
| **SIM spoofing** | 6 | 1 | 0 | 0 | 0 | 360 |

| Attacks and false alarms | First fleet | Second fleet |
|---|---|---|
| Attacks that reached Malicious | 55 of 55 | 55 of 55 |
| IMSI catching, never trained on | 25 of 25 (1 without Isolation Forest) | 25 of 25 (3 without Isolation Forest) |
| Normal windows wrongly below Trusted | 4.0% | 2.7% |
| Needless re-authentications, per normal UE and hour | 1.2 | 1.1 |
| Normal UEs that would be denied at least once in 30 minutes | 6 of 86 | 3 of 86 |

Attacks were flagged in a median of 5 to 20 seconds. **The false alarms are too many for a real network:** at one per UE
and hour, a million UEs would cause about 300 needless re-authentications a second. Asking for re-authentication below 60
instead of 70 would still have caught all 110 trained-on attacks and saved about a quarter of them, but that has to be decided on
real data. Most false alarms are normal UEs with poor coverage (21% and 16% of their windows). The Isolation Forest was
split by kind of procedure after a first version missed 24 of 25 IMSI catching runs, so that row is not an independent test.

**One check on data from elsewhere.** The testbed this project extends publishes
several weeks of its own UEs' registrations and movements, all normal. Of 361,625
windows from 4 UEs, 0.14% fell below Trusted and none reached Malicious. That data is sparse and has no
attacks or authentications, so it says nothing about detection. To repeat it:
`.venv/bin/python scripts/check_public_mobility.py path/to/5g-testbed-conference`.

## Dashboard

Three pages. All UEs shown are synthetic.

| Attack Scenarios | UE Inspector |
|---|---|
| ![Attacks in progress and model quality](docs/scenarios.png) | ![Trust history and SHAP evidence of one UE](docs/inspector.png) |

In the 3D view on the Overview page, height is the trust score.

## Scope

Scoring uses control-plane events only. Slicing, UPF and RAN telemetry, and
closed-loop mitigation are future work. The C++ exporter shows UE traffic in
Prometheus but does not affect the score. Other network functions can query the
NWDAF for trust results but not subscribe to them.

## Design notes

- **Ping-pong seen only through subscriptions looks like cloning**, since the
  handover itself is not reported: recall drops from 0.94 to 0.57. Trust still fell
  to Malicious in all 3 such test attacks.
- **A wrong key looks like a sequence error.** UERANSIM checks the sequence number
  before the MAC, so in free5GC's log brute force shows as "Synch Failure".
- **Trust belongs to the subscription.** When a SIM is cloned, its rightful owner
  loses trust too, because the network sees one identity.
- **SUPIs are not Prometheus labels**, since they identify people.
- The 3GPP exception list has no value for brute force or spoofing, so they are
  reported as `TOO_FREQUENT_SERVICE_ACCESS` and `UNEXPECTED_UE_LOCATION`.

## API

| Route | Purpose |
|---|---|
| `POST /nnwdaf-amfEvents`, `/nnwdaf-smfEvents` | notifications from the core |
| `POST /nwdaf/command` | `{"action":"subscribe","target":"amf"}`, also `unsubscribe` and `smf` |
| `POST /telemetry/v1/events` | events from the collector |
| `GET /trust/v1/ues`, `/trust/v1/ues/{supi}` | newest assessments, history of one UE |
| `GET /nnwdaf-analyticsinfo/v1/analytics` | 3GPP-style `ABNORMAL_BEHAVIOUR` |
| `GET /status`, `/metrics`, `/healthz` | operations |
| scoring service: `GET /models`, `PUT /models/active` | list the models, choose the one that decides |

Everything listens on loopback; set `UETRUST_TOKEN` for the NWDAF, collector and
dashboard before opening it up. For long-term SQL history, start TimescaleDB with
`docker compose -f deploy/docker-compose.yml --profile history up -d` and set
`UETRUST_TIMESCALE_URL=postgres://postgres:uetrust-local@127.0.0.1:5433/uetrust`.
MongoDB uses port 27018 so that it does not clash with free5GC's.

## Project layout

| Path | Contents |
|---|---|
| `nwdaf/` | the NWDAF: core subscriptions, scoring pipeline, storage, API |
| `uetrust/` | events, features, synthetic generator, training, scoring service, collector |
| `dashboard/` | 5G Trust Monitor |
| `exporter/` | C++ exporter of UE traffic |
| `scripts/` | attack simulators, the evaluation and the check on public data |
| `deploy/` | Docker Compose, Prometheus rules, cell positions, gNB configuration |
| `tests/` | Python tests; the Go tests are in `nwdaf/internal/api` |

## Not verified yet

- Subscriptions were tested against a stand-in core that sends what the patched
  source builds, not against the running testbed.
- The CSV reader was tested on a few rows in the testbed's format, and the log reader on
  lines built from free5GC v3.4.3's source. The testbed attack modes have not been
  run with a real nr-ue.
- It was built with GCC 13.3, not the 11.5 on the testbed.

## Acknowledgements

The testbed builds on [5g-testbed-conference](https://github.com/HenokDanielbfg/5g-testbed-conference)
([paper](https://arxiv.org/abs/2601.01838)), [free5GC](https://github.com/free5gc/free5gc)
and [UERANSIM](https://github.com/aligungr/UERANSIM).
