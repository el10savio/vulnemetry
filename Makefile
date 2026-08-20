.PHONY: images up down clean docker-wait fleet-wait \
        provision load e2e lint tidy \
        test test-race test-naming test-integration

COMPOSE      := docker compose -f demo/docker-compose.yml
COMPOSE_LOAD := $(COMPOSE) --profile load

# Every module in the repo. Each has its own go.mod, so per-module tooling
# (go test, golangci-lint, go mod tidy) has to be run from inside each one.
MODULES := . vulncollector e2e e2e/naming e2e/fixtures

SERVICE_IMAGES := checkout cart reporting
FLEET_SERVICES := checkout cart reporting

DURATION      ?= 10m
CHECKOUT_RPS  ?= 1000
CART_RPS      ?= 240
REPORTING_RPS ?= 1/90s
LOAD_ENV       = CHECKOUT_RPS=$(CHECKOUT_RPS) CART_RPS=$(CART_RPS) REPORTING_RPS=$(REPORTING_RPS)

E2E_DURATION ?= 2m
E2E_SETTLE   ?= 20s

images:
	docker build -f vulncollector/Dockerfile -t vulnemetry-collector:local .
	docker build -t vulnemetry-loadgen:local demo/loadgen
	@for s in $(SERVICE_IMAGES); do \
	  docker build -f e2e/fixtures/Dockerfile --build-arg SERVICE=$$s -t vulnemetry-$$s:local . || exit 1; \
	done

up: images
	$(COMPOSE) up -d
	$(MAKE) docker-wait
	$(MAKE) fleet-wait

down:
	$(COMPOSE_LOAD) down

clean:
	$(COMPOSE_LOAD) down -v

docker-wait:
	@echo "Waiting for the shared vulnerability database..."
	@n=0; until docker exec vulndb pg_isready -U vulnemetry -d vulndb >/dev/null 2>&1; do \
	  n=$$((n+1)); [ $$n -ge 90 ] && { echo "vulndb not ready in 90s."; exit 1; }; \
	  sleep 1; \
	done
	@echo "Waiting for the collector and its vulnerability index..."
	@n=0; until [ "`curl -sf --data-urlencode 'query=max(up{job=\"vulnemetry-collector\"})' \
	    http://localhost:9090/api/v1/query 2>/dev/null | grep -o '\"1\"' | head -1`" = '"1"' ]; do \
	  n=$$((n+1)); [ $$n -ge 600 ] && { echo "No healthy collector in 10m; check: $(COMPOSE) logs collector"; exit 1; }; \
	  sleep 1; \
	done
	@echo "Infra ready."

fleet-wait:
	@echo "Waiting for the reader to deliver its first export..."
	@n=0; until [ "`curl -sf --data-urlencode 'query=max(vulnexec_producers_reporting) > 0' \
	    http://localhost:9090/api/v1/query 2>/dev/null | grep -c '\"value\"'`" != "0" ]; do \
	  n=$$((n+1)); [ $$n -ge 180 ] && { echo "No producer exported in 3m; check: $(COMPOSE) logs otelcol"; exit 1; }; \
	  sleep 1; \
	done
	@echo "The reader is delivering."

provision: up
	@echo "Driving the fleet for $(DURATION) — checkout $(CHECKOUT_RPS)/s, cart $(CART_RPS)/s, reporting $(REPORTING_RPS)"
	DURATION=$(DURATION) $(LOAD_ENV) $(COMPOSE_LOAD) up -d loadgen
	@echo ""
	@echo "Provisioning complete. Driving for $(DURATION), then stopping."
	@echo "  Grafana:    http://localhost:3000  (admin/admin)"
	@echo "  Prometheus: http://localhost:9090"
	@open http://localhost:3000 >/dev/null 2>&1 || true

load: up
	-@$(COMPOSE_LOAD) rm -sf loadgen >/dev/null 2>&1
	@echo "Driving the fleet for $(DURATION) — checkout $(CHECKOUT_RPS)/s, cart $(CART_RPS)/s, reporting $(REPORTING_RPS)"
	DURATION=$(DURATION) $(LOAD_ENV) $(COMPOSE_LOAD) run --rm loadgen

e2e: images
	$(COMPOSE_LOAD) down -v --remove-orphans
	$(COMPOSE) up -d vulndb prometheus grafana
	$(MAKE) docker-wait
	$(COMPOSE) up -d
	$(MAKE) fleet-wait
	@echo "==> driving the fleet for $(E2E_DURATION)"
	DURATION=$(E2E_DURATION) $(LOAD_ENV) $(COMPOSE_LOAD) up -d loadgen
	@( $(COMPOSE_LOAD) wait loadgen >/dev/null 2>&1; \
	   $(COMPOSE) stop $(FLEET_SERVICES) >/dev/null 2>&1 ) &
	@echo "==> fleet check"
	@(cd e2e && go run ./fleet -run-for $(E2E_DURATION) -settle $(E2E_SETTLE)); \
	  status=$$?; \
	  echo ""; \
	  echo "==> load runner"; \
	  $(COMPOSE_LOAD) logs --no-log-prefix loadgen | tail -n 12; \
	  lid=`$(COMPOSE_LOAD) ps -aq loadgen`; \
	  code=`docker inspect -f '{{.State.ExitCode}}' $$lid 2>/dev/null || echo 1`; \
	  if [ "$$code" != "0" ]; then \
	    echo "FAIL — the load runner exited $$code"; \
	    status=1; \
	  fi; \
	  echo ""; \
	  echo "==> tearing down"; \
	  $(COMPOSE_LOAD) down -v --remove-orphans || true; \
	  exit $$status

lint:
	@for m in $(MODULES); do \
	  echo "==> lint $$m"; \
	  (cd $$m && golangci-lint run ./...) || exit 1; \
	done

tidy:
	@for m in $(MODULES); do \
	  echo "==> tidy $$m"; \
	  (cd $$m && go mod tidy) || exit 1; \
	done

test:
	@for m in $(MODULES); do \
	  echo "==> test $$m"; \
	  (cd $$m && go test ./...) || exit 1; \
	done

test-race:
	@for m in $(MODULES); do \
	  echo "==> test -race $$m"; \
	  (cd $$m && go test -race ./...) || exit 1; \
	done

# Runs govulncheck as an oracle: needs the network, and is slower than a unit test.
test-naming:
	cd e2e/naming && go test -count=1 -tags naming ./...

test-integration: up
	go test -count=1 -tags integration ./vulnmatch/...
