VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
PKG       := ./cmd/pqc-inventory
PLATFORMS := linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64 windows-arm64
CROSS     := $(addprefix cross-,$(PLATFORMS))

ARCHIVES  := $(addprefix archive-,$(PLATFORMS))
DIST      := dist/$(VERSION)

.PHONY: build test lint check cross examples release committed $(CROSS) $(ARCHIVES)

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

# Run from testdata so that the sample's own files don't count as test code.
examples:
	cd testdata && go run -ldflags '-X main.version=sample' ../cmd/pqc-inventory scan --open=false \
		--code repo --files certs --context ../examples/context.yaml --out ../examples

release: $(ARCHIVES)
	cd $(DIST) && shasum -a 256 pqc-inventory_* > checksums.txt
	@cat $(DIST)/checksums.txt

committed:
	@test -z "$$(git status --porcelain)" || { echo "commit your changes first"; exit 1; }
	mkdir -p $(DIST)

$(ARCHIVES): archive-%: committed cross-%
	$(if $(findstring windows,$*),\
		zip -qj $(DIST)/pqc-inventory_$(VERSION)_$*.zip bin/$*/pqc-inventory.exe README.md,\
		tar -czf $(DIST)/pqc-inventory_$(VERSION)_$*.tar.gz -C bin/$* pqc-inventory -C ../.. README.md)
