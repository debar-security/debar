#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

use acceptance::{Outcome, release_binaries, scratch_directory, write_file};

const DATABASE: &str = "Test.Body:0:*:42434445\n";

#[test]
fn a_compile_whose_system_call_filter_is_refused_stops_instead_of_running_unconfined() -> Outcome<()>
{
    let directory = scratch_directory("compile-filter-refused")?;
    let databases = directory.join("databases");
    fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    let binaries = release_binaries()?;

    let compiled = Command::new(&binaries.process_gate_probe)
        .env_clear()
        .arg("with-the-system-call-filter-refused")
        .arg(&binaries.compiler)
        .arg("--databases")
        .arg(&databases)
        .arg("--image")
        .arg(directory.join("image"))
        .arg("--account")
        .arg(directory.join("account"))
        .arg("--confine")
        .output()?;

    assert_eq!(compiled.status.code(), Some(1), "{compiled:?}");
    assert!(
        String::from_utf8_lossy(&compiled.stderr).contains("install the system call filter"),
        "{compiled:?}"
    );
    assert!(!directory.join("image").exists(), "{compiled:?}");
    Ok(())
}
