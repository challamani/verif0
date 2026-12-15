.PHONY: build test e2e dogfood
build:
	go build -o bin/zt-verify ./cmd/zt-verify
test:
	go vet ./... && go test ./...
e2e:
	./scripts/e2e.sh
dogfood:
	go run ./cmd/zt-verify scan --kev --fail-on high ./cmd ./pkg
