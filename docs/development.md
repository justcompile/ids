# Development

```sh
make help          # list targets
make check         # fmt check + clippy (with and without libpcap) + tests + rules check
make demo          # build, generate demo.pcap, analyse it
make serve-demo    # dashboard with the demo replayed
make sensor IFACE=en0   # live capture (sudo)
make soak          # memory: a day of traffic, and floods
make bench         # throughput, compared with the previous run
make linux         # build for any Linux distribution, in a container
make linux-test    # run that build on each supported distribution
```

Requires Rust 1.95 or newer (`rust-version` in `Cargo.toml`); on Linux, live capture also needs `libpcap-dev` (`libpcap-devel` on Red Hat-style distributions).

## Linux builds

`make linux` builds `target/linux/ids` with Podman or Docker. It runs on any distribution with glibc 2.28 or newer and needs nothing installed: it is built on AlmaLinux 8, with libpcap linked in, because Debian and Red Hat give the shared library different names. Releases are built the same way. `make linux-test` then checks detection, live capture and a clean stop on Rocky Linux 9 and 10, Amazon Linux 2023, and Debian 12 and 13.

The included libpcap does not get the distribution's security updates; its version is set in `packaging/build-linux.sh`.

## eBPF

The kernel side of the process and connection monitors is in `ebpf/`, a separate crate built for the BPF target. Its compiled objects, `crates/ids-host/bpf/process.o` and `connect.o` (4 and 8 KB), are committed, so building ids needs only stable Rust. After changing `ebpf/`, run `make ebpf`, which builds it in a Debian container with a pinned nightly Rust and bpf-linker, and commit the objects with the change. CI rebuilds them and fails if they differ, then loads them into the runner's kernel as root.

The same objects serve x86_64 and arm64 and every kernel since 5.8. Where the kernel keeps the few fields they read (in `task_struct`, `mm_struct`, `sock` and others) differs between kernels, so ids looks them up in the kernel's BTF (`/sys/kernel/btf/vmlinux`) when loading them. The kernel only lets GPL-compatible programs read its memory, so `ebpf/` is licensed MIT or GPL-2.0, and the objects declare `Dual MIT/GPL`.

## Continuous integration

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | pushes to `main`, pull requests | `make lint`, `make test` on Ubuntu and macOS, a build on the minimum Rust version, a build plus smoke test without libpcap, the eBPF object rebuilt, compared with the committed one and loaded, and the Linux release build run on every supported distribution (x86_64 and arm64) |
| `fuzz.yml` | changes to `crates/`, `fuzz/` or `rules/`; nightly | On changes, builds every fuzz target and runs it over its seeds (`make fuzz-check`). Nightly, fuzzes every target for 10 minutes in parallel, continuing from the inputs earlier nights found (kept in the Actions cache). Crashing inputs are uploaded as an artifact |
| `security.yml` | dependency changes, Mondays | `cargo audit` against the RustSec advisory database |
| `docs.yml` | changes to `docs/` or the example config | Builds this site with VitePress and checks its links (`make docs`); on `main`, publishes it on GitHub Pages |
| `release.yml` | `v*` tags | Checks the tag matches the crate version, builds Linux x86_64, Linux arm64 and macOS arm64 archives with checksums, publishes a GitHub release |

Dependabot opens weekly grouped PRs for Cargo dependencies, GitHub Actions and the documentation site's npm packages. To cut a release, bump `version` in `Cargo.toml`, then `git tag v0.2.0 && git push --tags`.

## Benchmarks

`make bench` measures decoding, rule matching by kind of packet, and the whole engine with [Criterion](https://github.com/criterion-rs/criterion.rs) in under a minute. Each run is compared with the previous one on the same machine, and changes over 5% are reported; `make bench BENCH=engine` runs a subset. To check a change, run it on `main` first, then on your branch. CI only checks that the benchmarks compile, because shared runners are too noisy to compare.

One core of an Apple M4 Pro, December 2026, with ordinary synthetic traffic:

| Whole engine, already decoded packets | Packets/s | Per packet |
|---|---|---|
| no rules | 2.46 million | 0.41 µs |
| 40 network rules (32 ship) | 1.32 million | 0.76 µs |
| 400 network rules | 231,000 | 4.3 µs |
| 40 rules, bulk transfer in plaintext | 405,000 | 2.5 µs |

Every rule is tried on every packet, so cost grows with the number of rules. Unencrypted streams cost more because rules also search across the joins between segments; TLS connections are skipped.

## Fuzzing

Everything that reads bytes from the network or a capture file has a [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) target in `fuzz/`: `capture` (pcap and pcapng files), `decode` (single frames of each link type, including ones cut by snaplen), `dns`, `http` (also cut into segments), `tls`, `tls_assembler` (ClientHellos split over segments), `stream` (TCP segments in any order), `quic` (Initial packets, raw and properly encrypted), `engine` (frames and log lines through every detector with the shipped rules), and `intel` (threat-intel lists, which come from downloads). Seeds from the synthetic capture are in `fuzz/seeds/`.

```sh
rustup toolchain install nightly && cargo install cargo-fuzz
make fuzz TARGET=tls FUZZ_SECS=300   # one target
make fuzz-all                        # every target, 60 s each
make fuzz-check                      # every target over its seeds once, as CI does on PRs
```

A crash leaves the input in `fuzz/artifacts/<target>/`. Reproduce it with `cd fuzz && cargo +nightly fuzz run --target $(rustc -vV | sed -n 's/^host: //p') <target> <file>`, then add it as a unit test next to the parser before fixing.

## Documentation

This site is built from `docs/` with [VitePress](https://vitepress.dev/), which needs Node.js 20 or newer. `make docs` installs it in `docs/node_modules` the first time, builds the site into `docs/.vitepress/dist`, and checks every link between pages, the anchor it points to, and every link to a file in the repository. `make docs-serve` serves it on <http://localhost:5173>, updated as you edit.

- **Pages** are the Markdown files in `docs/`, which also read on GitHub. A new page needs an entry in the sidebar, in `docs/.vitepress/config.mts`.
- **The landing page** is `docs/index.md`; its cards are in its front matter.
- **The configuration reference** includes `config/ids.example.toml` as it is, so documenting a key there documents it here.
- **VitePress pins Vite 5**, whose development server has security advisories, so `docs/package.json` overrides it with a fixed Vite 6.

Planned work is tracked in [TODO.md](https://github.com/justcompile/ids/blob/main/TODO.md).

The end-to-end test (`crates/ids-detect/tests/end_to_end.rs`) checks two things:

- every synthetic attack scenario is detected by the shipped rules and detectors
- 90 minutes of benign traffic raises nothing

If you change a rule or a threshold, run it.
