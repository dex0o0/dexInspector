# Snapshot import fuzz target

This target exercises the untrusted JSON import boundary for serialized
snapshots. It feeds arbitrary bytes through Serde, validates any successfully
decoded snapshot, and checks detailed findings against the same snapshot.

## Run

Install the nightly toolchain, the Rust source component, and the pinned
cargo-fuzz release:

```sh
rustup toolchain install nightly --profile minimal --component rust-src
cargo install --locked --version 0.12.0 cargo-fuzz
```

Run a bounded smoke test locally:

```sh
cargo +nightly fuzz run snapshot_import -- -max_total_time=30 -max_len=262144 -print_final_stats=1
```

For a longer campaign, increase the time limit. The checked-in seed corpus
includes the version-1 snapshot that predates the optional `scope` field.
GitHub Actions builds this target and runs a 30-second smoke campaign on
pushes and pull requests. This verifies that the target compiles and executes;
it is not a sustained fuzzing campaign.

When a crash is found, minimize it with cargo-fuzz and add the minimized input
under `tests/fixtures/snapshots/` as a deterministic regression test before
fixing the underlying issue. CI uploads `fuzz/artifacts/` when the fuzz job
fails so the input can be reproduced.
