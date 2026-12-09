#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::process::Command;

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_listener_out_of_descriptors_says_so_and_accepts_once_they_are_free() {
    let end = Command::new("/bin/sh")
        .args([
            "-c",
            "ulimit -n 64 && exec \"$0\" accept-out-of-descriptors",
            env!("CARGO_BIN_EXE_listener-gate-probe"),
        ])
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&end.stderr).into_owned();
    assert!(end.status.success(), "{report}");
    assert!(report.contains("out of resources"), "{report}");
    assert!(
        report.contains("accepted once descriptors were free"),
        "{report}"
    );
}
