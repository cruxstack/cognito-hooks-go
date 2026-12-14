SHELL := /bin/bash
.DEFAULT_GOAL := help

# lambda build settings; provided.al2023 runs on arm64 or x86_64
GOARCH  ?= arm64
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
DIST    := dist
LDFLAGS := -s -w -X main.version=$(VERSION)

# tool versions, run with "go run" so they are built with this module's go
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
GOVULNCHECK   := go run golang.org/x/vuln/cmd/govulncheck@v1.9.0

# the built-in disposable email domain list, vendored by update-disposable-domains
DISPOSABLE_DOMAINS_REPO := https://github.com/disposable-email-domains/disposable-email-domains
DISPOSABLE_DOMAINS_FILE := disposable_email_blocklist.conf
DISPOSABLE_DOMAINS_LIST := internal/disposable/$(DISPOSABLE_DOMAINS_FILE)

# the race detector on macos needs this linker flag with some xcode versions
TEST_ENV   := $(if $(filter Darwin,$(shell uname -s)),CGO_LDFLAGS=-w,)
TEST_FLAGS := -race -count=1

.PHONY: help
help: ## show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-26s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

##@ build

.PHONY: build
build: ## build the lambda binary (dist/bootstrap); GOARCH=arm64 by default
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 go build -trimpath -tags lambda.norpc -ldflags "$(LDFLAGS)" -o $(DIST)/bootstrap .

.PHONY: package
package: build ## zip the binary with PRESIGNUP_POLICY, POSTCONFIRMATION_POLICY, and/or PREAUTHENTICATION_POLICY, and DISPOSABLE_EMAIL_DOMAINS, into dist/lambda.zip
	@test -n "$(PRESIGNUP_POLICY)$(POSTCONFIRMATION_POLICY)$(PREAUTHENTICATION_POLICY)" || (echo "usage: make package [PRESIGNUP_POLICY=path.rego] [POSTCONFIRMATION_POLICY=path.rego] [PREAUTHENTICATION_POLICY=path.rego] [DISPOSABLE_EMAIL_DOMAINS=path.txt]"; exit 1)
	$(if $(PRESIGNUP_POLICY),cp $(PRESIGNUP_POLICY) $(DIST)/presignup.rego)
	$(if $(POSTCONFIRMATION_POLICY),cp $(POSTCONFIRMATION_POLICY) $(DIST)/postconfirmation.rego)
	$(if $(PREAUTHENTICATION_POLICY),cp $(PREAUTHENTICATION_POLICY) $(DIST)/preauthentication.rego)
	$(if $(DISPOSABLE_EMAIL_DOMAINS),cp $(DISPOSABLE_EMAIL_DOMAINS) $(DIST)/disposable-email-domains.txt)
	cd $(DIST) && rm -f lambda.zip && zip -q lambda.zip bootstrap $(if $(PRESIGNUP_POLICY),presignup.rego) $(if $(POSTCONFIRMATION_POLICY),postconfirmation.rego) $(if $(PREAUTHENTICATION_POLICY),preauthentication.rego) $(if $(DISPOSABLE_EMAIL_DOMAINS),disposable-email-domains.txt)
	@echo "$(DIST)/lambda.zip"

.PHONY: clean
clean: ## remove build output
	rm -rf $(DIST) coverage.out

##@ test

.PHONY: test
test: ## run all tests with the race detector
	$(TEST_ENV) go test $(TEST_FLAGS) ./...

.PHONY: test-unit
test-unit: ## run unit tests
	$(TEST_ENV) go test $(TEST_FLAGS) ./internal/...

.PHONY: test-e2e
test-e2e: ## run end-to-end tests (offline)
	$(TEST_ENV) go test $(TEST_FLAGS) ./e2e

.PHONY: test-policies
test-policies: ## test the example policies, including their rego unit tests
	go test -count=1 ./examples

.PHONY: cover
cover: ## run tests with coverage and print a summary
	go test -count=1 -coverprofile=coverage.out -coverpkg=./internal/... ./...
	go tool cover -func=coverage.out | tail -1

##@ quality

.PHONY: lint
lint: ## run golangci-lint
	$(GOLANGCI_LINT) run ./...

.PHONY: fmt
fmt: ## format code
	$(GOLANGCI_LINT) fmt ./...

.PHONY: vuln
vuln: ## check for known vulnerabilities
	$(GOVULNCHECK) ./...

.PHONY: tidy
tidy: ## tidy go.mod and go.sum
	go mod tidy

.PHONY: check
check: lint test vuln ## run lint, tests, and the vulnerability check, as CI does

##@ dependencies

# the header names the last upstream commit that changed the list, so the
# file only changes when the list does
.PHONY: update-disposable-domains
update-disposable-domains: ## vendor the latest disposable email domain list
	@set -euo pipefail; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	git clone -q --filter=blob:none --no-checkout $(DISPOSABLE_DOMAINS_REPO).git "$$tmp/repo"; \
	commit=$$(git -C "$$tmp/repo" log -1 --format=%H -- $(DISPOSABLE_DOMAINS_FILE)); \
	test -n "$$commit"; \
	date=$$(git -C "$$tmp/repo" log -1 --format=%cs "$$commit"); \
	{ \
		echo "# Disposable email domains from $(DISPOSABLE_DOMAINS_REPO)"; \
		echo "# commit $$commit ($$date), CC0 1.0: https://creativecommons.org/publicdomain/zero/1.0/"; \
		echo "# Updated by \"make update-disposable-domains\"; don't edit."; \
		git -C "$$tmp/repo" show "$$commit:$(DISPOSABLE_DOMAINS_FILE)"; \
	} > "$$tmp/list"; \
	mv "$$tmp/list" $(DISPOSABLE_DOMAINS_LIST); \
	echo "$(DISPOSABLE_DOMAINS_LIST): $$(grep -vc '^#' $(DISPOSABLE_DOMAINS_LIST)) domains, commit $$commit ($$date)"

##@ local runs

.PHONY: eval
eval: ## evaluate the example policies against the example events
	go run ./cmd/devtool eval -presignup-policy examples/policies/presignup/domains.rego -events examples/events/presignup.json
	go run ./cmd/devtool eval -postconfirmation-policy examples/policies/postconfirmation/skip-clients.rego -events examples/events/postconfirmation.json
	go run ./cmd/devtool eval -preauthentication-policy examples/policies/preauthentication/skip-users.rego -events examples/events/preauthentication.json

.PHONY: run
run: ## run the example events through the whole function (dry run, uses .env)
	go run ./cmd/devtool run -events examples/events/presignup.json
	go run ./cmd/devtool run -events examples/events/postconfirmation.json
	go run ./cmd/devtool run -events examples/events/preauthentication.json
