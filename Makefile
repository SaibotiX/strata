# Build commands. `make check` runs the checks.
.PHONY: build run check plugins clean

build:
	go build -o bin/strata ./cmd/strata

run: build
	./bin/strata

check:
	go vet ./...
	GOOS=wasip1 GOARCH=wasm go vet ./sdk/ ./plugins/... ./examples/...

# Builds every plugin that has a wasm/ folder as a WebAssembly file anyone can install.
# A plugin's SHA-256 is its identity: -trimpath and -buildvcs=false keep the builder's
# folders and the commit out of the file, so the same source gives the same file.
plugins:
	@for dir in plugins/*/wasm examples/*/wasm; do \
		[ -d "$$dir" ] || continue; \
		name=$$(basename $$(dirname "$$dir")); \
		echo "bin/plugins/$$name.wasm"; \
		GOOS=wasip1 GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-s -w" \
			-o "bin/plugins/$$name.wasm" "./$$dir" || exit 1; \
	done

clean:
	rm -rf bin
