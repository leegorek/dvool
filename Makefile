BINARY := dvool
DIST   := dist

# No cgo: without this, Go links the system C library for networking on the
# build machine's own platform, and the binary needs that library at run time.
export CGO_ENABLED := 0
GOBUILD := go build -trimpath

.PHONY: run build cross clean

run:
	go run .

build:
	$(GOBUILD) -o $(BINARY) .

# Static, dependency-free binaries for the platforms this is meant to be
# carried between. No cgo is involved, so these cross-compile from anywhere.
cross:
	mkdir -p $(DIST)
	GOOS=linux  GOARCH=amd64 $(GOBUILD) -o $(DIST)/$(BINARY)-linux-amd64  .
	GOOS=linux  GOARCH=arm64 $(GOBUILD) -o $(DIST)/$(BINARY)-linux-arm64  .
	GOOS=darwin GOARCH=amd64 $(GOBUILD) -o $(DIST)/$(BINARY)-darwin-amd64 .
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -o $(DIST)/$(BINARY)-darwin-arm64 .

clean:
	rm -rf $(BINARY) $(DIST)
