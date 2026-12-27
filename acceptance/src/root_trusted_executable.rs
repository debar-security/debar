use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha1::{Digest as _, Sha1};

use crate::authenticode_signing::{
    CODE_SIGNING, DIGITAL_SIGNATURE, INTERMEDIATE_KEY, KEY_CERTIFICATE_SIGNING, LEAF_KEY, ROOT_KEY,
    Signing, basic_constraints, extended_key_usage, key_usage, signed_certificate,
};
use crate::result_schema::result_line;
use crate::signed_executable::{
    Certificate, SHA1_WITH_RSA, SignedData, executable_signed_by, name_contents,
    unsigned_executable,
};
use crate::{
    Failure, Outcome, comparison_report_objects, compile, lowercase_hex, release_binaries,
    write_file,
};

pub const MARKER: &str = "Test.Marker.UNOFFICIAL";

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const MARKER_SIGNATURE: &str = "Test.Marker:0:*:50450000\n";
const WHILE_VALID: &str = "2026-06-01T00:00:00Z";
const ROOT: &str = "Debar Test Root CA";
const INTERMEDIATE: &str = "Debar Test Intermediate";

pub struct RootTrustedExecutable {
    image: PathBuf,
    executable: PathBuf,
}

impl RootTrustedExecutable {
    pub fn written_into(directory: &Path) -> Outcome<Self> {
        Self::signing(unsigned_executable(), directory)
    }

    pub fn signing(unsigned: Vec<u8>, directory: &Path) -> Outcome<Self> {
        let authority = || vec![basic_constraints(true), key_usage(KEY_CERTIFICATE_SIGNING)];
        let root = signed_certificate(ROOT, ROOT, ROOT_KEY, ROOT_KEY, authority());
        let mut intermediate =
            signed_certificate(INTERMEDIATE, ROOT, INTERMEDIATE_KEY, ROOT_KEY, authority());
        intermediate.inner_algorithm = SHA1_WITH_RSA;
        intermediate.outer_algorithm = SHA1_WITH_RSA;
        let leaf = signed_certificate(
            "Debar Test Signer",
            INTERMEDIATE,
            LEAF_KEY,
            INTERMEDIATE_KEY,
            vec![
                basic_constraints(false),
                key_usage(DIGITAL_SIGNATURE),
                extended_key_usage(&[CODE_SIGNING]),
            ],
        );
        let databases = directory.join("databases");
        std::fs::create_dir_all(&databases)?;
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes())?;
        write_file(&databases.join("local.ndb"), MARKER_SIGNATURE.as_bytes())?;
        write_file(
            &databases.join("local.crb"),
            trusting_line(&root).as_bytes(),
        )?;
        let compiled = compile(&databases, directory, "root-trusted")?;
        let executable = directory.join("root-trusted-executable");
        write_file(
            &executable,
            &executable_signed_by(
                SignedData::embedding(&[&leaf, &intermediate]),
                &Signing::by(&leaf, LEAF_KEY),
                unsigned,
            ),
        )?;
        Ok(Self {
            image: compiled.image,
            executable,
        })
    }

    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn objects_scanned(&self, input: &Path, into: &Path) -> Outcome<Vec<Value>> {
        let options = ["--certificate-validity-time", WHILE_VALID, "--every-match"];
        comparison_report_objects(&self.image, &options, input, into)
    }

    pub fn scanned_holding(&self, produced_bytes: &str) -> Outcome<Value> {
        let output = Command::new(&release_binaries()?.debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(&self.image)
            .arg(format!(
                "--matching.certificate-validity-time={WHILE_VALID}"
            ))
            .arg(format!("--memory.produced-bytes={produced_bytes}"))
            .arg(&self.executable)
            .output()?;
        if !matches!(output.status.code(), Some(0..=2)) {
            return Err(Failure(format!("debar scan: {output:?}")));
        }
        let first_line = output
            .stdout
            .split(|byte| *byte == b'\n')
            .next()
            .unwrap_or_default();
        result_line(first_line)
    }
}

fn trusting_line(root: &Certificate) -> String {
    format!(
        "Test.Trust.Root;1;{};{};{};010001;1;1;1;;\n",
        lowercase_hex(&Sha1::digest(name_contents(&root.subject))),
        lowercase_hex(&Sha1::digest(&root.serial)),
        root.modulus_hex()
    )
}
