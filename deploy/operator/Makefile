# Build, test and regenerate the Aegis WAF Operator. The operator-sdk and
# controller-gen versions are pinned so the generated CRD and OLM bundle are
# reproducible.
OPERATOR_SDK_VERSION ?= v1.42.3
CONTROLLER_TOOLS_VERSION ?= v0.23.0
IMAGE ?= ghcr.io/nextgridit-team/aegis-waf-operator:dev
# The build context is the repository root: the image copies the chart from
# deploy/helm/aegis-waf.
REPO_ROOT := $(abspath ../..)

.PHONY: build test vet fmt manifests bundle validate image

build: ## Build the Operator binary for the local platform.
	go build -o bin/aegis-waf-operator .

test: ## Run the Operator unit tests.
	go test -count=1 ./...

vet: ## Run go vet over the Operator module.
	go vet ./...

fmt: ## Check that the Operator Go files are formatted.
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

manifests: ## Regenerate the deepcopy code and the CRD from the API types.
	go run sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION) \
		object paths=./api/...
	go run sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION) \
		crd paths=./api/... output:crd:artifacts:config=config/crd/bases

bundle: ## Regenerate the OLM bundle from config/manifests.
	go install github.com/operator-framework/operator-sdk/cmd/operator-sdk@$(OPERATOR_SDK_VERSION)
	kustomize build config/manifests | \
		operator-sdk generate bundle \
			--kustomize-dir config/manifests \
			--package aegis-waf-operator \
			--version 0.1.0 \
			--channels stable \
			--default-channel stable \
			--output-dir bundle \
			--overwrite

validate: ## Validate the OLM bundle with the operator-sdk validators.
	operator-sdk bundle validate ./bundle

image: ## Build the Operator image from the repository root.
	docker build -f deploy/operator/Dockerfile -t $(IMAGE) $(REPO_ROOT)
