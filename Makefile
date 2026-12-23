.PHONY: build test e2e dogfood
build:
	go build -o bin/verifo ./cmd/verifo
test:
	go vet ./... && go test ./...
e2e:
	./scripts/e2e.sh
dogfood:
	go run ./cmd/verifo scan --kev --fail-on high ./cmd ./pkg

.PHONY: demo
demo: build
	docker compose -f examples/quickstart-demo/docker-compose.yml up -d
	@sleep 4
	./bin/verifo scan examples/quickstart-demo || true
	./bin/verifo score --target http://localhost:8080 --protected /admin || true
	./bin/verifo probe --target http://localhost:8080 --path '/orders/{id}' --resource-b 102 \
		--token-a "Bearer token-tenant-a" --token-b "Bearer token-tenant-b" || true
	docker compose -f examples/quickstart-demo/docker-compose.yml down
