BINARY  := bin/magi
MAIN    := ./cmd/magi
GOFLAGS := -v

.PHONY: build run test clean

#compile the binary to ./bin/magi
build:
	@mkdir -p bin
	go build $(GOFLAGS) -o $(BINARY) $(MAIN)
	@echo "[OK] Binary written to $(BINARY)"

#build and launch the interactive CLI
run: build
	./$(BINARY)

#run all test units
test:
	go test ./...

#remove build artefacts
clean:
	rm -rf bin/