SHELL := /bin/sh
RUN = docker run --rm --cap-add NET_ADMIN -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-test

.PHONY: test test-image
test-image:
	docker build -q -t axion-test build/test >/dev/null

test: test-image ## unit and integration tests, with the real bird, nft and kernel
	$(RUN) go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	$(RUN) go tool cover -func=coverage.out | tail -1

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo development)

.PHONY: image
image: ## system image, ISO and disk image in out/
	docker build -q -t axion-build build/image >/dev/null
	docker run --rm -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-build build/image/build.sh $(VERSION)

.PHONY: e2e
KVM = $(if $(wildcard /dev/kvm),--device /dev/kvm)
e2e: ## test the images from "make image" in virtual machines
	docker build -q -t axion-e2e build/e2e >/dev/null
	docker run --rm $(KVM) -e AXION_MEMORY -e AXION_FEEDS -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-e2e go test -tags e2e -count 1 -v -timeout 40m $(E2E) ./test/e2e

.PHONY: container
container: ## container image axion:latest, for labs
	docker build -q -t axion:latest --build-arg VERSION=$(VERSION) -f build/container/Dockerfile .

.PHONY: container-test
container-test: ## test the container image with Docker
	go test -tags container -count 1 -v ./test/container
