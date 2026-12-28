PY := .venv/bin/python
.PHONY: setup data train build test infra run stop demo

setup:            ## Python environment
	python3 -m venv .venv
	.venv/bin/pip install -q -e '.[dashboard,dev]'

data:             ## synthetic telemetry
	$(PY) -m uetrust.synth

train:            ## models and artifacts/metrics.json
	$(PY) -m uetrust.train

build:            ## NWDAF (Go) and traffic exporter (C++)
	cd nwdaf && go build -o nwdaf .
	cmake -S exporter -B exporter/build && cmake --build exporter/build -j

test: build
	$(PY) -m pytest -q
	cd nwdaf && go vet ./... && go test ./...

infra:            ## MongoDB and Prometheus
	docker compose -f deploy/docker-compose.yml up -d --wait

run:              ## scoring service, NWDAF and dashboard; Ctrl-C stops all three
	./scripts/run.sh

demo:             ## one normal UE and two attacked ones, sent to a running NWDAF
	$(PY) scripts/sim_brute_force.py --supi imsi-208930000009001
	$(PY) scripts/sim_spoofing.py --supi imsi-208930000009002 --seed 3
	$(PY) scripts/sim_spoofing.py --supi imsi-208930000009003 --windows 0
