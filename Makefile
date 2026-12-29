PY := .venv/bin/python
.PHONY: setup data train evaluation build test infra run stop demo

setup:            ## Python environment
	python3 -m venv .venv
	.venv/bin/pip install -q -e '.[dashboard,dev]'

data:             ## synthetic events
	$(PY) -m uetrust.synth

train:            ## models and artifacts/metrics.json
	$(PY) -m uetrust.train

evaluation:       ## docs/evaluation.md: two fleets, four models, confusion matrices
	$(PY) scripts/evaluate.py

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

demo:             ## a minute of all five attacks at once, plus ten normal UEs
	$(PY) scripts/simulate.py normal --normal 10 --supi imsi-208930000008001 & \
	n=9001; for x in reg_flood brute_force impossible_travel ping_pong spoofing; do \
	  $(PY) scripts/simulate.py $$x --supi imsi-20893000000$$n --seed $$n & n=$$((n + 10)); \
	done; wait
