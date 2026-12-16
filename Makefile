# make usb DEST=/Volumes/MYDRIVE -> installs cross-platform binaries & recovery guide onto a USB drive
DIST    := dist
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
TARGETS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 linux/arm windows/amd64 windows/arm64

build:
	go build -trimpath -ldflags="$(LDFLAGS)" -o lockbox .

dist:
	@mkdir -p $(DIST)
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		ext=""; if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		echo "building $(DIST)/lockbox-$$os-$$arch$$ext"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS)" -o "$(DIST)/lockbox-$$os-$$arch$$ext" . || exit 1; \
	done

checksums: dist
	@cd $(DIST) && shasum -a 256 lockbox-* > SHA256SUMS

usb: dist
	@test -n "$(DEST)" || (echo "usage: make usb DEST=/Volumes/DRIVE" && exit 1)
	mkdir -p "$(DEST)/lockbox/bin" "$(DEST)/vaults"
	cp $(DIST)/lockbox-* "$(DEST)/lockbox/bin/"
	@printf '%s\n' \
		'#!/usr/bin/env sh' \
		'set -e' \
		'DIR=$$(CDPATH= cd -- "$$(dirname -- "$$0")" && pwd)' \
		'OS=$$(uname -s | tr "[:upper:]" "[:lower:]")' \
		'ARCH=$$(uname -m)' \
		'case "$$ARCH" in' \
		'  x86_64|amd64) ARCH=amd64 ;;' \
		'  arm64|aarch64) ARCH=arm64 ;;' \
		'  armv7*|armhf) ARCH=arm ;;' \
		'esac' \
		'exec "$$DIR/bin/lockbox-$$OS-$$ARCH" "$$@"' \
		> "$(DEST)/lockbox/lockbox.sh"
	chmod +x "$(DEST)/lockbox/lockbox.sh"
	@printf '%s\n' \
		'LOCKBOX USB KIT' \
		'===============' \
		'' \
		'Binaries for macOS, Linux, and Windows are in ./bin/' \
		'' \
		'Quick usage (macOS / Linux):' \
		'  ./lockbox.sh info   ../vaults/secrets.lbx' \
		'  ./lockbox.sh ls     ../vaults/secrets.lbx' \
		'  ./lockbox.sh cat    ../vaults/secrets.lbx path/to/file.txt' \
		'  ./lockbox.sh unlock ../vaults/secrets.lbx -o /tmp/restored' \
		'  ./lockbox.sh lock   /path/to/folder -o ../vaults/archive.lbx --gen' \
		'' \
		'Quick usage (Windows PowerShell):' \
		'  .\bin\lockbox-windows-amd64.exe ls ..\vaults\secrets.lbx' \
		'  .\bin\lockbox-windows-amd64.exe unlock ..\vaults\secrets.lbx -o C:\temp\restored' \
		'' \
		'Emergency recovery without lockbox (standard age CLI):' \
		'  age -d vaults/secrets.lbx | tar xz' \
		> "$(DEST)/lockbox/README.txt"
	@echo "USB lockbox kit installed to $(DEST)/lockbox (vaults dir: $(DEST)/vaults)"

test:
	go test -v ./...

vet:
	go vet ./...

clean:
	rm -rf lockbox $(DIST)

.PHONY: build dist checksums usb test vet clean
