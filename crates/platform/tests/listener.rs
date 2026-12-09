#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;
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

#[test]
#[cfg_attr(miri, ignore = "Miri cannot start a process")]
fn a_socket_names_lock_can_be_opened_again_whatever_the_file_creation_mask() {
    let directory = std::env::temp_dir().join(format!("debar-lock-mode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("socket");
    for attempt in ["first", "again"] {
        let end = Command::new("/bin/sh")
            .args([
                "-c",
                "umask 0222 && exec \"$0\" listen-on \"$1\"",
                env!("CARGO_BIN_EXE_listener-gate-probe"),
                socket.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            end.status.success(),
            "{attempt}: {}",
            String::from_utf8_lossy(&end.stderr)
        );
        let lock = std::fs::metadata(directory.join("socket.lock")).unwrap();
        assert_eq!(lock.permissions().mode() & 0o777, 0o600, "{attempt}");
    }
    std::fs::remove_dir_all(&directory).unwrap();
}
