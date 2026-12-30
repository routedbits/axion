SHELL := /bin/sh
RUN = docker run --rm --cap-add NET_ADMIN -v $(CURDIR):/src -v axion-gocache:/root/.cache -v axion-gomod:/go/pkg/mod axion-test

.PHONY: test test-image
test-image:
	docker build -q -t axion-test build/test >/dev/null

test: test-image ## unit and integration tests, with the real bird, nft and kernel
	$(RUN) go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	$(RUN) go tool cover -func=coverage.out | tail -1
