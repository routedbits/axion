SHELL := /bin/sh
# Images are pinned by digest, "make update" moves them.
GO_IMAGE = golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
LINT_IMAGE = golangci/golangci-lint:v2.12-alpine@sha256:91b27804074a0bacea298707f016911e60cf0cdbc6c7bf5ccacb5f0606d18d60
TOOL = docker run --rm -v $(CURDIR):/src -w /src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod -e GOFLAGS=-buildvcs=false $(GO_IMAGE)
ALPINE = v3.25
RUN = docker run --rm --cap-add NET_ADMIN -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-test

.PHONY: test test-image
test-image:
	$(TOOL) go run ./cmd/axtool fetch test
	docker build -q -t axion-test -f build/test/Dockerfile . >/dev/null

test: test-image ## unit and integration tests, with the real bird, nft and kernel
	$(RUN) go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	$(RUN) go tool cover -func=coverage.out | tail -1

.PHONY: coverage
coverage: ## fail if the last "make test" covered less than 85 %
	$(RUN) go tool cover -func=coverage.out | awk '/^total:/ { print; exit $$3 + 0 < 85 }'

FUZZTIME ?= 30s
.PHONY: fuzz
fuzz: test-image ## feed random input to everything that parses what strangers send
	$(RUN) sh -c 'grep -rl "^func Fuzz" internal | while read -r f; do \
		for t in $$(sed -n "s/^func \(Fuzz[A-Za-z]*\).*/\1/p" "$$f"); do \
			go test -run "^$$" -fuzz "^$$t\$$" -fuzztime $(FUZZTIME) "./$$(dirname "$$f")" || exit 1; done; done'

.PHONY: docs
docs: ## write docs/reference from the code
	go test ./test/docs -run Reference -update

.PHONY: lint
lint: ## static analysis
	docker run --rm -v $(CURDIR):/src -w /src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod $(LINT_IMAGE) golangci-lint run ./...

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo development)

.PHONY: image
KERNEL ?= virt
image: ## system image, ISO and disk image in out/; KERNEL=lts for real hardware, in out/lts/
	$(TOOL) go run ./cmd/axtool fetch build boot image kernel-$(KERNEL)
	docker build -q -t axion-build -f build/image/Dockerfile . >/dev/null
	docker run --rm -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-build build/image/build.sh $(VERSION) $(KERNEL)

.PHONY: e2e
KVM = $(if $(wildcard /dev/kvm),--device /dev/kvm)
e2e: ## test the images from "make image" in virtual machines
	$(TOOL) go run ./cmd/axtool fetch e2e
	docker build -q -t axion-e2e -f build/e2e/Dockerfile . >/dev/null
	docker run --rm $(KVM) -e AXION_MEMORY -e AXION_FEEDS -e AXION_OUT $(if $(OLD),-e AXION_OLD=/old -v $(abspath $(OLD)):/old:ro) -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-e2e go test -tags e2e -count 1 -v -timeout 40m $(E2E) ./test/e2e

.PHONY: container
container: ## container image axion:latest, for labs
	$(TOOL) go run ./cmd/axtool fetch container
	docker build -q -t axion:latest --build-arg VERSION=$(VERSION) -f build/container/Dockerfile .

.PHONY: container-test
container-test: ## test the container image with Docker
	go test -tags container -count 1 -v ./test/container

.PHONY: packages
packages: ## download all locked packages to cache/apk; keep that directory to build old versions again
	$(TOOL) go run ./cmd/axtool fetch

.PHONY: audit
audit: ## known vulnerabilities and available updates of everything that ships
	$(TOOL) go run ./cmd/axtool audit
	$(TOOL) go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

.PHONY: update
update: ## move all locked versions to the newest ones; test and commit the result
	build/update.sh
	$(TOOL) sh -c 'go get $$(go list -m -f "{{if not (or .Indirect .Main)}}{{.Path}}@latest{{end}}" all) && go mod tidy'
	$(TOOL) go run ./cmd/axtool lock $(ALPINE)
	git --no-pager diff --stat
