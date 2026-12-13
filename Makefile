.PHONY: build test e2e
build:
	go build -o bin/zt-verify ./cmd/zt-verify
test:
	go vet ./... && go test ./...
e2e:
	./scripts/e2e.sh
