#![no_main]

use dex_inspector::{diagnose_snapshot_detailed, Snapshot};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(snapshot) = serde_json::from_slice::<Snapshot>(input) else {
        return;
    };

    if snapshot.validate().is_err() {
        return;
    }

    if let Ok(findings) = diagnose_snapshot_detailed(&snapshot) {
        for finding in findings {
            let _ = finding.validate_against(&snapshot);
        }
    }
});
