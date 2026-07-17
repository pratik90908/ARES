.PHONY: build install install-tools test check portable-build release
build:
	go build ./cmd/ares
install:
	./scripts/install.sh
install-tools:
	./scripts/install.sh --with-tools
test:
	go test ./...
check:
	go test ./...
	go vet ./...
portable-build: release
release:
	go run ./scripts/package_release.go
