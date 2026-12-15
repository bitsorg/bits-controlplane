# SPDX-License-Identifier: Apache-2.0
.PHONY: build test lint clean

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null)
LDFLAGS := -X main.version=$(VERSION)

build:
	@mkdir -p bin
	go build -v -ldflags "$(LDFLAGS)" -o bin/bits-messenger ./cmd/bits-messenger

test:
	go test -race -cover ./...

lint:
	go vet ./...
	gofmt -l .

clean:
	rm -rf bin
