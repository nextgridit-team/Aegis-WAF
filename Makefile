.PHONY: build dashboard test integration container-test browser-test rehearsal production-test fmt lint management-api management-api-check
build: dashboard
	mkdir -p bin
	go build -trimpath -o bin/aegis-waf ./cmd/aegis-waf
dashboard:
	cd web && npm ci && npm run build
test:
	go test -race ./...
integration:
	@test -n "$(TEST_DATABASE_URL)" || (echo 'TEST_DATABASE_URL is required' && exit 1)
	go test -race -count=1 ./...
container-test:
	docker build -t aegis-waf:verification .
	python3 tests/container-smoke.py
production-test:
	docker build -t aegis-waf:verification .
	python3 tests/production-deploy.py --image aegis-waf:verification
browser-test:
	docker build -t aegis-waf:ui-verification .
	python3 tests/acme-browser.py
rehearsal:
	@test -n "$(AEGIS_IMAGE)" || (echo 'AEGIS_IMAGE=<registry reference pinned by digest> is required' && exit 1)
	python3 tests/release-rehearsal.py --image "$(AEGIS_IMAGE)" $(REHEARSAL_ARGS)
fmt:
	gofmt -w cmd internal
	cd web && npx --no-install prettier --write src index.html package.json tsconfig.json ../compose.yaml ../compose.production.yaml $$(find ../docs -maxdepth 1 -name '*.md' ! -name 'management-api.md' | sort) ../README.md
lint:
	@base="$$(git merge-base HEAD origin/main)"; \
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run --new-from-rev="$$base" ./...; \
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
management-api:
	python3 scripts/generate-management-contract.py --write
management-api-check:
	python3 scripts/generate-management-contract.py --check
