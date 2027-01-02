SHELL := /bin/sh
# Images are pinned by digest, "make update" moves them.
GO_IMAGE = golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
PROMETHEUS_IMAGE = prom/prometheus:v3.5.0@sha256:63805ebb8d2b3920190daf1cb14a60871b16fd38bed42b857a3182bc621f4996
LINT_IMAGE = golangci/golangci-lint:v2.12-alpine@sha256:91b27804074a0bacea298707f016911e60cf0cdbc6c7bf5ccacb5f0606d18d60
TOOL = docker run --rm -v $(CURDIR):/src -w /src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod -e GOFLAGS=-buildvcs=false $(GO_IMAGE)
ALPINE = v3.25
RUN = docker run --rm --cap-add NET_ADMIN --cap-add BPF --sysctl net.ipv4.udp_l3mdev_accept=1 -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-test

.PHONY: bird
bird: ## compile BIRD with the patches in build/bird, for the images and tests
	$(TOOL) go run ./cmd/axtool fetch bird
	$(TOOL) build/bird/fetch.sh
	docker build -q -t axion-bird -f build/bird/Dockerfile . >/dev/null
	docker run --rm --network none -v $(CURDIR)/cache:/cache axion-bird install -D -m 755 /bird /cache/bin/bird

.PHONY: nat64
nat64: ## compile the programs of NAT64, after a change of internal/nat64/bpf
	$(TOOL) go run ./cmd/axtool fetch nat64
	docker build -q -t axion-nat64 -f build/nat64/Dockerfile . >/dev/null
	docker run --rm -v $(CURDIR):/src -w /src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod -e GOFLAGS=-buildvcs=false axion-nat64 build/nat64/build.sh internal/nat64/bpf

.PHONY: test test-image
test-image: bird
	$(TOOL) go run ./cmd/axtool fetch test
	docker build -q -t axion-test -f build/test/Dockerfile . >/dev/null

test: test-image ## unit and integration tests, with the real bird, nft and kernel
	$(RUN) go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	$(RUN) go tool cover -func=coverage.out | tail -1

.PHONY: alerts-test
alerts-test: ## test the alert rules in examples/grafana, and the queries of the dashboards
	docker run --rm --network none -v $(CURDIR):/src:ro --entrypoint /src/test/alerts/run.sh $(PROMETHEUS_IMAGE)

.PHONY: docs-test
docs-test: test-image ## only the tests that read the documentation
	$(RUN) go test ./test/docs ./internal/api ./internal/cli

.PHONY: coverage
coverage: ## fail if the last "make test" covered less than 85 %
	$(RUN) go tool cover -func=coverage.out | awk '/^total:/ { print; exit $$3 + 0 < 85 }'

FUZZTIME ?= 30s
.PHONY: fuzz
# What it has learned stays in cache/fuzz. With FUZZREPORTS=<directory>, failures are only
# described there.
fuzz: test-image ## feed random input to everything that parses what strangers send
	$(subst axion-test,-v $(CURDIR)/cache/fuzz:/root/.cache/go-build/fuzz axion-test,$(RUN)) build/fuzz.sh $(FUZZTIME) $(FUZZREPORTS)

.PHONY: docs
docs: ## write docs/reference from the code
	go test ./test/docs -run Reference -update

.PHONY: site
site: ## the manual as a website, in out/site
	docker build -q -t axion-site build/site
	docker run --rm --network none -v $(CURDIR):/src -w /src axion-site build/site/build.sh

.PHONY: lint
lint: ## static analysis
	docker run --rm -v $(CURDIR):/src -w /src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod $(LINT_IMAGE) golangci-lint run ./...

# 1.2.3 for a release, 1.2.3-4-gabcdef0 for the fourth commit after it.
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null | sed 's/^v//' | grep . || echo development)

.PHONY: image image-vm
image: KERNEL = lts
image: ## system image, ISO and disk image for virtual and real machines: out/axion-<version>.iso and so on
image-vm: KERNEL = virt
image-vm: VARIANT = vm
image-vm: ## the same without drivers for real hardware, a bit smaller: out/axion-<version>-vm.iso and so on
image image-vm: bird
	$(TOOL) go run ./cmd/axtool fetch build boot image kernel-$(KERNEL)
	docker build -q -t axion-build -f build/image/Dockerfile . >/dev/null
	docker run --rm -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-build build/image/build.sh $(VERSION) $(VARIANT)

.PHONY: e2e
# Docker may run elsewhere, so only it can tell.
KVM ?= $(shell docker run --rm --device /dev/kvm $(GO_IMAGE) true 2>/dev/null && echo --device /dev/kvm)
e2e: ## test the images from "make image" in virtual machines
	$(TOOL) go run ./cmd/axtool fetch e2e
	docker build -q -t axion-e2e -f build/e2e/Dockerfile . >/dev/null
	docker run --rm $(KVM) -e AXION_MEMORY -e AXION_FEEDS -e AXION_OUT $(if $(OLD),-e AXION_OLD=/old.qcow2 -v $(abspath $(OLD)):/old.qcow2:ro) -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-e2e go test -tags e2e -count 1 -v -timeout 40m $(E2E) ./test/e2e

.PHONY: container
container: bird ## container image axion:latest, for labs; also as a file in out/
	$(TOOL) go run ./cmd/axtool fetch container
	docker build -q -t axion:latest -t axion:$(VERSION) --build-arg VERSION=$(VERSION) -f build/container/Dockerfile .
	mkdir -p out
	docker save axion:latest axion:$(VERSION) | gzip >out/axion-$(VERSION)-container.tar.gz
	ln -sfn axion-$(VERSION)-container.tar.gz out/axion-container.tar.gz
	build/checksums.sh $(VERSION)

# What the container image is based on. Here it writes to the cache, as root like all builds.
BASE = docker run --rm -i -v $(CURDIR)/cache:/cache $$(sed -n 's/^FROM \(alpine:.*\) AS base$$/\1/p' build/container/Dockerfile)
.PHONY: fetch-sources
fetch-sources: ## download what "make sources" packs, and compare it with build/licenses/notices
	$(TOOL) build/bird/fetch.sh
	$(BASE) cp /lib/apk/db/installed /cache/base-packages
	$(TOOL) go run ./cmd/axtool sources cache/sources cache/base-packages

.PHONY: notices
notices: ## collect copyright notices from the source of packages, for build/licenses/notices
	$(TOOL) go run ./cmd/axtool notices cache/sources

.PHONY: sources
sources: fetch-sources ## the source of axion and of the software in its images: out/axion-<version>-sources.tar
	# With changes that are not committed, such as the notes of a release.
	tree=$$(git -c user.name=axion -c user.email=axion stash create) && \
		git archive --format=tar.gz --prefix=axion-$(VERSION)/ "$${tree:-HEAD}" | $(BASE) sh -c 'cat >/cache/axion.tar.gz'
	# Go from the images that compile axion, which move apart from the one here.
	mkdir -p cache/go && versions= && \
	for image in $$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' build/image/Dockerfile build/container/Dockerfile | sort -u); do \
		go=$$(docker run --rm $$image go env GOVERSION) && versions="$$versions $$go" && \
		docker run --rm $$image tar cz -C /usr/local/go LICENSE src >cache/go/$$go-src.tar.gz || exit 1; done && \
	$(TOOL) build/sources.sh $(VERSION) $$versions
	build/checksums.sh $(VERSION)

.PHONY: container-test
container-test: ## test the container image with Docker
	go test -tags container -count 1 -v ./test/container

.PHONY: topology-test
topology-test: ## test networks of several routers, with the image from "make container"
	go test -tags topology -count 1 -v -timeout 25m ./test/topology

.PHONY: lab-test
lab-test: ## run the commands of docs/containerlab.md with containerlab, and the image from "make container"
	go test -tags lab -count 1 -v -timeout 10m ./test/lab

.PHONY: release
release: ## test and build VERSION=1.2.3 completely, as GitHub does for a release; NOTES=<file> goes into the manual, OLD=<disk image> also tests the upgrade from it
	OLD="$(OLD)" NOTES="$(NOTES)" build/release.sh "$(if $(filter command line,$(origin VERSION)),$(VERSION))"

.PHONY: key
key: ## create a signing key, keys/<NAME>.key, to replace the current one with later
	@test -n "$(NAME)" || { echo "usage: make key NAME=standby-2027" >&2; exit 1; }
	@test ! -e "keys/$(NAME).key" || { echo "keys/$(NAME).key exists" >&2; exit 1; }
	@$(TOOL) sh -c 'go run ./cmd/axtool keygen "keys/$(NAME).key" "keys/$(NAME).pub" && chown "$$(stat -c %u:%g Makefile)" keys "keys/$(NAME).key" "keys/$(NAME).pub"'
	@echo "Move keys/$(NAME).key to a safe place that is offline. For build/image/trusted-keys:"
	@cat "keys/$(NAME).pub"

.PHONY: packages
packages: ## download all locked packages and the source of BIRD to cache; keep that directory to build old versions again
	$(TOOL) go run ./cmd/axtool fetch
	$(TOOL) build/bird/fetch.sh

.PHONY: audit
audit: ## known vulnerabilities and available updates of everything that ships
	$(TOOL) go run ./cmd/axtool audit
	$(TOOL) go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

.PHONY: update
update: ## move all locked versions to the newest ones; test and commit the result
	build/update.sh
	$(TOOL) sh -c 'go get $$(go list -m -f "{{if not (or .Indirect .Main)}}{{.Path}}@latest{{end}}" all) && go mod tidy'
	$(TOOL) go run ./cmd/axtool lock $(ALPINE)
	$(MAKE) notices
	git --no-pager diff --stat

.PHONY: update-packages
update-packages: ## move only what Dependabot does not know: Alpine packages, and the images in the Makefile
	build/update.sh Makefile
	$(TOOL) go run ./cmd/axtool lock $(ALPINE)
