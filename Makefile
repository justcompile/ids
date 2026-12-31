# Common tasks for the ids workspace. Run `make help` for a list.

CARGO   ?= cargo
BIN     := target/release/ids
IFACE   ?= en0
LISTEN  ?= 127.0.0.1:8080
DEMO    ?= demo.pcap
PREFIX  ?= /usr/local
TARGET  ?= tls
FUZZ_SECS ?= 60
CONTAINER ?= $(shell command -v podman || command -v docker)
IMAGE   ?= localhost/ids:dev
CNI     ?= kindnet
DISTROS ?= docker.io/rockylinux/rockylinux:9 docker.io/rockylinux/rockylinux:10 \
           docker.io/library/amazonlinux:2023 docker.io/library/debian:12 docker.io/library/debian:13
FUZZ_TARGETS := capture decode dns http tls tls_assembler stream quic engine intel
# Always this machine's own target: a prebuilt cargo-fuzz (CI's is a static
# musl binary) otherwise builds for the platform it was compiled for.
FUZZ_TRIPLE  ?= $(shell rustc +nightly -vV 2>/dev/null | sed -n 's/^host: //p')
FUZZ_CARGO   := cargo +nightly fuzz
NPM     ?= npm

.DEFAULT_GOAL := help
.PHONY: help build release build-nopcap test test-e2e soak bench fmt fmt-check clippy lint check \
        rules-check fuzz fuzz-build fuzz-all fuzz-check fuzz-list demo demo-pcap serve-demo serve sensor agent interfaces install install-systemd ebpf \
        uninstall clean linux linux-test image kind-test docs docs-serve

help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make <target> [IFACE=en0] [LISTEN=127.0.0.1:8080]\n\n"} \
		/^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

# ------------------------------------------------------------------ build

build: ## Debug build
	$(CARGO) build --workspace

release: ## Optimised build (target/release/ids)
	$(CARGO) build --release

build-nopcap: ## Build without libpcap (offline analysis only)
	$(CARGO) build --release --no-default-features

linux: ## Build for any Linux with glibc 2.28+, in a container (target/linux/ids)
	$(CONTAINER) run --rm --security-opt label=disable -v "$(CURDIR)":/src docker.io/library/almalinux:8 \
		/src/packaging/build-linux.sh

ebpf: ## Rebuild the committed eBPF object from ebpf/, in a container
	$(CONTAINER) run --rm --security-opt label=disable -v "$(CURDIR)":/src docker.io/library/debian:12 bash -c \
		'apt-get update -qq && apt-get install -qq -y --no-install-recommends curl ca-certificates zstd gcc libc6-dev >/dev/null \
		&& /src/packaging/build-ebpf.sh'

linux-test: ## Run target/linux/ids on each supported distribution
	@set -e; for image in $(DISTROS); do \
		$(CONTAINER) run --rm --security-opt label=disable --cap-add NET_RAW -v "$(CURDIR)":/src:ro $$image \
			bash /src/packaging/smoke-test.sh /src/target/linux/ids /src/rules; \
	done

image: linux ## Build the container image $(IMAGE) from target/linux/ids
	$(CONTAINER) build -f packaging/Containerfile -t $(IMAGE) .

kind-test: ## Deploy $(IMAGE) to a kind cluster and check its alerts (CNI=calico; KEEP=1 keeps the cluster)
	CONTAINER="$(CONTAINER)" IMAGE="$(IMAGE)" CNI="$(CNI)" deploy/kind/test.sh

$(BIN): $(shell find crates -name '*.rs' -o -name '*.toml' -o -name '*.html') Cargo.toml
	$(CARGO) build --release
	@touch $(BIN)

# ---------------------------------------------------------------- quality

test: ## Run all tests (unit, end-to-end, CLI)
	$(CARGO) test --workspace

test-e2e: ## Run only the detection end-to-end test
	$(CARGO) test -p ids-detect --test end_to_end

soak: ## Check memory stays bounded over a day of traffic and in floods
	$(CARGO) test --release -p ids-detect --test soak -- --include-ignored --nocapture

bench: ## Measure throughput and compare with the previous run (BENCH=filter)
	$(CARGO) bench -p ids-detect --bench engine -- $(BENCH)

fmt: ## Format the code
	$(CARGO) fmt --all
	cd fuzz && $(CARGO) fmt

fmt-check: ## Check formatting
	$(CARGO) fmt --all -- --check
	cd fuzz && $(CARGO) fmt -- --check

clippy: ## Lint with and without the live-capture feature
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy --workspace --all-targets --no-default-features -- -D warnings

lint: fmt-check clippy ## Formatting check + clippy

rules-check: $(BIN) ## Validate the shipped rules
	$(BIN) --rules rules rules check

check: lint test rules-check ## Everything CI should run

# ---------------------------------------------------------------- fuzzing
# Needs a nightly toolchain and cargo-fuzz (`cargo install cargo-fuzz`).
# Crashing inputs are saved to fuzz/artifacts/<target>/.

fuzz: ## Fuzz one parser: make fuzz TARGET=tls [FUZZ_SECS=60]
	@mkdir -p fuzz/corpus/$(TARGET)
	cd fuzz && $(FUZZ_CARGO) run --target $(FUZZ_TRIPLE) $(TARGET) corpus/$(TARGET) seeds/$(TARGET) -- \
		-max_total_time=$(FUZZ_SECS) -max_len=16384

fuzz-build: ## Build every fuzz target
	cd fuzz && $(FUZZ_CARGO) build --target $(FUZZ_TRIPLE)

fuzz-all: ## Fuzz every target for FUZZ_SECS seconds each
	@for t in $(FUZZ_TARGETS); do $(MAKE) --no-print-directory fuzz TARGET=$$t || exit 1; done

fuzz-check: ## Run every target over its seeds once, without new inputs (seconds)
	@for t in $(FUZZ_TARGETS); do \
		echo "== $$t"; \
		(cd fuzz && $(FUZZ_CARGO) run --target $(FUZZ_TRIPLE) $$t seeds/$$t -- -runs=0 -max_len=16384) || exit 1; \
	done

fuzz-list: ## List the fuzz targets
	@echo $(FUZZ_TARGETS)

# ------------------------------------------------------------------- run

$(DEMO): | $(BIN)
	$(BIN) synth $(DEMO)

demo: demo-pcap ## Generate the demo capture and analyse it offline

demo-pcap: $(BIN) $(DEMO)
	$(BIN) --no-alert-log pcap $(DEMO)

serve-demo: $(BIN) $(DEMO) ## Dashboard with the demo capture replayed
	$(BIN) serve --listen $(LISTEN) --replay $(DEMO)

serve: $(BIN) ## Dashboard + live sensor on IFACE + host agent (sudo)
	sudo $(BIN) serve --listen $(LISTEN) --sensor $(IFACE) --agent

sensor: $(BIN) ## Live network sensor on IFACE (sudo)
	sudo $(BIN) sensor --interface $(IFACE)

agent: $(BIN) ## Host agent (sudo)
	sudo $(BIN) agent

interfaces: $(BIN) ## List capture interfaces
	$(BIN) interfaces

# ---------------------------------------------------------------- install

install: $(BIN) ## Install the binary (PREFIX=/usr/local)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/ids

# ------------------------------------------------------------------- docs

docs: docs/node_modules ## Build the documentation site into docs/.vitepress/dist, and check its links
	$(NPM) --prefix docs run build
	python3 -I .github/scripts/check-links.py docs/.vitepress/dist .

docs-serve: docs/node_modules ## Serve the documentation site on localhost:5173, updated as you edit
	$(NPM) --prefix docs run dev -- --open

docs/node_modules: docs/package-lock.json
	$(NPM) --prefix docs ci --no-audit --no-fund
	@touch $@

install-systemd: $(BIN) ## Install binary, rules, config and systemd units (Linux, as root)
	packaging/install-systemd.sh $(BIN) $(PREFIX)

uninstall: ## Remove the installed binary
	rm -f $(DESTDIR)$(PREFIX)/bin/ids

clean: ## Remove build output and generated demo files
	$(CARGO) clean
	rm -rf fuzz/target
	rm -f $(DEMO) alerts.jsonl fim-baseline.json anomaly-baseline.json
