PREFIX ?= /usr/local

.PHONY: all build-web build-go build-c build-win install test verify-c check clean

all: build-go build-c

build-web:
	node ./web/build.mjs

build-go:
	mkdir -p bin
	CGO_ENABLED=0 go build -o bin/bole ./cmd/bole
	CGO_ENABLED=0 go build -o bin/boled ./cmd/boled
	CGO_ENABLED=0 go build -o bin/bole-ring ./cmd/bole-ring
	CGO_ENABLED=0 go build -o bin/bole-shim ./cmd/bole-shim

build-c:
	mkdir -p bin
	$(CC) -std=c99 -Os -s -Wall -Wextra -Werror -Wformat=2 -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now -o bin/bole-ring-nano ./guest/ring-nano/main.c -lcrypto
	$(CC) -O2 -s -Wall -Wextra -Werror -Wformat=2 -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now -o bin/guest-vsockd ./guest/vsockd/main.c

build-win:
	mkdir -p bin
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o bin/bole.exe ./cmd/bole
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o bin/bole-ring.exe ./cmd/bole-ring

install: all
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 bin/bole "$(DESTDIR)$(PREFIX)/bin/bole"
	install -m 0755 bin/boled "$(DESTDIR)$(PREFIX)/bin/boled"
	install -m 0755 bin/bole-ring "$(DESTDIR)$(PREFIX)/bin/bole-ring"
	install -m 0755 bin/bole-shim "$(DESTDIR)$(PREFIX)/bin/bole-shim"
	install -m 0755 bin/bole-ring-nano "$(DESTDIR)$(PREFIX)/bin/bole-ring-nano"

test:
	go test -race -count=1 ./internal/... ./cmd/...

verify-c: build-c
	./bin/bole-ring-nano selftest

check: test verify-c

clean:
	rm -rf bin
