NATIVE := python/src/intentscope/_native
UNAME  := $(shell uname -s)
ifeq ($(UNAME),Darwin)
LIB := libintentscope.dylib
else ifneq (,$(findstring MINGW,$(UNAME)))
LIB := intentscope.dll
else
LIB := libintentscope.so
endif

.PHONY: test lib python-test wheel clean fuzz bench lint

test:
	go vet ./...
	go test -race ./...

# FUZZTIME bounds each target; run longer (FUZZTIME=10m) before a release or after touching decode/normalize/evasion.
FUZZTIME ?= 30s
fuzz:
	@for f in FuzzScan FuzzNormalize FuzzFindEncoded FuzzEvasionVariants FuzzPrefilter; do \
		echo "== $$f"; go test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) . || exit 1; \
	done

bench:
	go test -run '^$$' -bench . -benchmem .

# Lints every built-in pack (see LintRules); the same check runs in `go test`.
lint:
	go test -run 'Lint|DoNotCollide' .

lib:
	mkdir -p $(NATIVE)
	go build -buildmode=c-shared -o $(NATIVE)/$(LIB) ./capi

python-test: lib
	cd python && python3 -m pytest -q

wheel: lib
	cd python && python3 -m pip wheel . --no-deps -w dist

clean:
	rm -rf $(NATIVE) python/dist python/build python/src/*.egg-info
