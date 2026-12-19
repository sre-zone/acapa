.PHONY: build test vet run web web-install dev clean

build: web
	mkdir -p bin
	go build -o bin/acapa .
	cp config.yaml bin/config.yaml

test: web-install
	go test ./...
	cd web && pnpm test

vet:
	go vet ./...

web-install:
	cd web && pnpm install --frozen-lockfile

web: web-install
	cd web && pnpm build

run:
	go run . serve

dev:
	@go run . serve & \
	server=$$!; \
	cd web && pnpm dev; \
	status=$$?; \
	kill $$server 2>/dev/null; \
	exit $$status

clean:
	rm -rf bin
