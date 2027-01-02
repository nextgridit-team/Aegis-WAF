.PHONY: build dashboard test integration container-test unraid-test browser-test browser-suites rehearsal ha-rehearsal new-user-path production-test fmt lint management-api-check resource-test flood-test traffic-benchmark traffic-benchmark-long memory-check docs-check doc-screenshots demo-clip
build: dashboard
	mkdir -p bin
	go build -trimpath -o bin/aegis-waf ./cmd/aegis-waf
dashboard:
	cd web && npm ci --no-audit --no-fund && npm run build
test: dashboard
	go test -race ./...
	python3 tests/release-integrity.py
integration: dashboard
	@test -n "$(TEST_DATABASE_URL)" || (echo 'TEST_DATABASE_URL is required' && exit 1)
	go test -race -count=1 ./...
container-test:
	docker build -t aegis-waf:verification .
	python3 tests/container-smoke.py
unraid-test:
	docker build -t aegis-waf:unraid-test .
	python3 tests/unraid-template.py aegis-waf:unraid-test
production-test:
	docker build -t aegis-waf:verification .
	python3 tests/production-deploy.py --image aegis-waf:verification
memory-check:
	@test -n "$(TEST_DATABASE_URL)" || (echo 'TEST_DATABASE_URL is required' && exit 1)
	AEGIS_MEMORY_CHECK=1 go test ./internal/app -run '^TestPolicyChangeMemoryGrowth$$' -count=1 -v -timeout 20m
resource-test:
	docker build -t aegis-waf:exhaustion .
	python3 tests/resource-exhaustion.py --short --no-build --out /tmp/aegis-resource-exhaustion
flood-test:
	docker build -t aegis-waf:flood-test .
	python3 tests/flood-test.py --short --no-build --image aegis-waf:flood-test --out /tmp/aegis-flood-test
traffic-benchmark:
	docker build -t aegis-waf:traffic-benchmark .
	python3 tests/traffic-benchmark.py --short --no-build --image aegis-waf:traffic-benchmark --out /tmp/aegis-traffic-benchmark
traffic-benchmark-long:
	docker build -t aegis-waf:traffic-benchmark .
	python3 tests/traffic-benchmark.py --no-build --image aegis-waf:traffic-benchmark --out /tmp/aegis-traffic-benchmark-long
browser-test:
	docker build -t aegis-waf:ui-verification .
	python3 tests/acme-browser.py
browser-suites: dashboard
	npm --prefix tests run test:suites
rehearsal:
	@test -n "$(AEGIS_IMAGE)" || (echo 'AEGIS_IMAGE=<registry reference pinned by digest> is required' && exit 1)
	python3 tests/release-rehearsal.py --image "$(AEGIS_IMAGE)" $(REHEARSAL_ARGS)
ha-rehearsal:
	python3 tests/ha-rehearsal.py $(HA_REHEARSAL_ARGS)
new-user-path:
	python3 tests/new_user_path.py $(NEW_USER_PATH_ARGS)
fmt:
	gofmt -w cmd internal
	cd web && npx --no-install prettier --write src index.html package.json tsconfig.json ../compose.yaml ../compose.ha.yaml ../compose.production.yaml $$(find ../docs -maxdepth 1 -name '*.md' | sort) ../README.md
lint:
	@base="$$(git merge-base HEAD origin/main)"; \
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run --new-from-rev="$$base" ./...; \
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
management-api-check:
	go test -count=1 -run TestAgentManagementContractMatchesAreaFiles ./internal/app/
docs-check:
	python3 scripts/check-docs.py --root .
	python3 tests/check_docs_test.py
doc-screenshots: dashboard
	npm --prefix tests run screenshots
demo-clip:
	python3 tests/demo_clip.py record
