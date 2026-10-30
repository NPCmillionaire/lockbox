# make usb DEST=/Volumes/MYDRIVE  -> copies binaries for every machine onto the drive
DIST := dist
TARGETS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 linux/arm

build:
	go build -o lockbox .

dist:
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="-s -w" -o $(DIST)/lockbox-$$os-$$arch . || exit 1; \
	done

usb: dist
	@test -n "$(DEST)" || (echo "usage: make usb DEST=/Volumes/DRIVE" && exit 1)
	mkdir -p "$(DEST)/lockbox" && cp $(DIST)/* "$(DEST)/lockbox/"

test:
	go test ./...

.PHONY: build dist usb test
