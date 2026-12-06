`fuzz/` is a separately locked cargo-fuzz crate with one libFuzzer target,
`policy_parsers`, which calls `release_policy::fuzz::check_input` on `fuzz/corpus/`.
It checks canonical round trips, duplicate rejection and path containment for
release-tag identity, required-check selectors and relative-path parsing.
Expected parser rejections are allowed; unexpected panics and failed
invariants fail the run.

On Linux, with the `nightly-2026-10-15` toolchain and cargo-fuzz 0.13.2 that CI
pins, run from the repository root:

```sh
cargo +nightly-2026-10-15 fuzz run --target x86_64-unknown-linux-gnu policy_parsers fuzz/corpus -- -max_total_time=60 -max_len=4096 -timeout=2 -rss_limit_mb=1024
```

The cargo-fuzz release binary is built for musl and defaults to that target,
where the address sanitiser cannot build, so the command names the glibc
target. CI runs it after main pushes, on the existing weekly schedule and on
demand, with read-only repository access and a 20-minute timeout.

The fuzzer calls pure parsers; it does not inspect consumer files, call GitHub or
publish releases. This target does not cover filesystem validation, network
responses or the publication process. A successful run is bounded evidence,
not proof that every input is safe.

The checked-in corpus covers valid root and component tags, required checks,
duplicate selectors, traversal, invalid UTF-8 and empty input.
`tests/rust/fuzz_harness.rs` replays it for the Rust CLI on Linux and Windows,
verifying that unexpected parser panics and injected invariant failures reach
the caller.
