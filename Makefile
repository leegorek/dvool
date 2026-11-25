BINARY := dvool
DIST   := dist

.PHONY: run build cross clean

run:
	go run .

build:
	go build -o $(BINARY) .

# Static, dependency-free binaries for the platforms this is meant to be
# carried between. No cgo is involved, so these cross-compile from anywhere.
cross:
	mkdir -p $(DIST)
	GOOS=linux  GOARCH=amd64 go build -o $(DIST)/$(BINARY)-linux-amd64  .
# 	GOOS=linux  GOARCH=arm64 go build -o $(DIST)/$(BINARY)-linux-arm64  .
# 	GOOS=darwin GOARCH=amd64 go build -o $(DIST)/$(BINARY)-darwin-amd64 .
# 	GOOS=darwin GOARCH=arm64 go build -o $(DIST)/$(BINARY)-darwin-arm64 .

clean:
	rm -rf $(BINARY) $(DIST)
