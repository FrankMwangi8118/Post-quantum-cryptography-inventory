VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
PKG       := ./cmd/pqc-inventory
PLATFORMS := linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64 windows-arm64
CROSS     := $(addprefix cross-,$(PLATFORMS))

.PHONY: build test lint check cross $(CROSS)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/pqc-inventory $(PKG)

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run

# Independent targets, so `make -j3 check` runs them side by side.
cross: $(CROSS)

$(CROSS): cross-%:
	CGO_ENABLED=0 GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$*/ $(PKG)

check: lint test cross
