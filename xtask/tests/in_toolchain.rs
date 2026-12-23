#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const FAKE_DOCKER: &str = "#!/bin/sh\nprintf '%s\\n' \"$@\"\n";
const CERTIFICATES_IN_THE_CONTAINER: &str = "/etc/debar/host-certificates.pem";

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("in-toolchain")
}

fn new_directory(name: &str) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("in-toolchain")
        .join(name);
    if directory.exists() {
        fs::remove_dir_all(&directory).unwrap();
    }
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn docker_arguments(directory: &Path, certificates: Option<&Path>) -> Vec<String> {
    let docker = directory.join("docker");
    fs::write(&docker, FAKE_DOCKER).unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    let mut command = Command::new(script());
    command
        .arg("true")
        .env("PATH", format!("{}:{path}", directory.display()))
        .env("DEBAR_TOOLCHAIN_IMAGE", "an-image")
        .env_remove("SSL_CERT_FILE");
    if let Some(certificates) = certificates {
        command.env("SSL_CERT_FILE", certificates);
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_container_trusts_the_certificates_the_machine_names() {
    let directory = new_directory("named, with a space");
    let certificates = directory.join("bundle.pem");
    fs::write(&certificates, "certificates").unwrap();

    let arguments = docker_arguments(&directory, Some(&certificates));

    for expected in [
        format!(
            "{}:{CERTIFICATES_IN_THE_CONTAINER}:ro",
            certificates.display()
        ),
        format!("SSL_CERT_FILE={CERTIFICATES_IN_THE_CONTAINER}"),
        format!("GIT_SSL_CAINFO={CERTIFICATES_IN_THE_CONTAINER}"),
    ] {
        assert!(arguments.contains(&expected), "{expected}: {arguments:?}");
    }
}

#[test]
fn a_machine_that_names_no_certificates_leaves_the_images_own() {
    let directory = new_directory("unnamed");

    for certificates in [
        None,
        Some(directory.join("absent.pem")),
        Some(PathBuf::from("in-toolchain")),
    ] {
        let arguments = docker_arguments(&directory, certificates.as_deref());

        assert!(
            !arguments
                .iter()
                .any(|argument| argument.contains("SSL_CERT_FILE")
                    || argument.contains(CERTIFICATES_IN_THE_CONTAINER)),
            "{arguments:?}"
        );
    }
}
