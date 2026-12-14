.PHONY: build test vet run dev clean

build:
	go build -o bin/acapa .

test:
	go test ./...

vet:
	go vet ./...

run:
	go run . serve

dev: run

clean:
	rm -rf bin
