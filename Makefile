.PHONY: build run dev test clean

BINARY := vims-server
GOFLAGS := -trimpath -ldflags="-s -w"

build:
	go build $(GOFLAGS) -o bin/$(BINARY) ./cmd/vims-server

run: build
	./bin/$(BINARY) --config configs/vims.yaml

dev: build
	./bin/$(BINARY) --dev

test:
	go test -v -race ./...

clean:
	rm -rf bin/
