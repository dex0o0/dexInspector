# Snapshot import fuzz target

This target exercises the untrusted JSON import boundary for serialized
snapshots. It feeds arbitrary bytes through Serde, validates any successfully
decoded snapshot, and checks detailed findings against the same snapshot.

## Run

```sh
rustup toolchain install nightly --component rust-src
cargo install cargo-fuzz --locked
cargo +nightly fuzz run snapshot_import -- -max_len=262144
```

The checked-in seed corpus includes the version-1 snapshot that predates the
optional `scope` field. Fuzzing is manual and is not part of the default CI
workflow. When a crash is found, minimize it with cargo-fuzz and add the
minimized input under `tests/fixtures/snapshots/` as a deterministic test
before fixing the underlying issue.
