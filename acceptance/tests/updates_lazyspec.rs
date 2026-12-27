#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, File, Permissions};
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use acceptance::database_container::unsigned_container;
use acceptance::{
    instruction_counter, peak_heap_of, pinned_databases, release_binaries, run, scratch_directory,
    scratch_directory_on_a_linux_filesystem,
};
use costly_detached_signatures::{CostlySignature, costly_detached_signatures};
use loopback_certificates::loopback_certificates;
use loopback_mirror::{LoopbackMirror, Served, Tls};

#[path = "builders/costly_detached_signatures.rs"]
mod costly_detached_signatures;

#[path = "builders/loopback_mirror.rs"]
mod loopback_mirror;
#[path = "builders/signature_program_text.rs"]
#[allow(dead_code)]
mod signature_program_text;

#[path = "../../crates/platform/tests/network/loopback_certificates.rs"]
mod loopback_certificates;
use md5::{Digest as _, Md5};
use sha2::Sha256;
use signature_program_text::{
    A_CALL_NO_DEBAR_KNOWS, METADATA_HOOK, START_UP, TRIGGERED, that_names,
    that_turns_every_program_off, using_a_call_no_debar_knows,
};

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const OWN_OBJECT: &[u8] = b"an object only the operator's own signature names\n";
const OWN_SIGNATURE_NAME: &str = "Debar.Own.Test";
const EVERY_PINNED_FILE: [&str; 6] = [
    "bytecode.cvd",
    "bytecode-339.cvd.sign",
    "daily.cvd",
    "daily-28165.cvd.sign",
    "main.cvd",
    "main-63.cvd.sign",
];
const SMALLEST_SIGNED_SET: [&str; 2] = ["bytecode.cvd", "bytecode-339.cvd.sign"];
const EVERY_DATABASE_IS_OPTIONAL: &str = "--update.optional-databases=bytecode,daily,main";
const REFUSED: i32 = 1;
const BASE64_DIGITS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const DATA_CONTENT_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const SIGNED_DATA_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const SHA256_WITH_RSA_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const RSA_ENCRYPTION_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA256_ARCS: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const CONTENT_TYPE_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const DETECTED: i32 = 1;

struct Deployment {
    root: acceptance::ScratchDirectory,
    source: PathBuf,
    image_path: PathBuf,
    directory: PathBuf,
    debar: PathBuf,
    given_part_of_the_set: bool,
}

impl Deployment {
    fn new(test: &str, files: &[&str]) -> Self {
        Self::remembering_compiles(Self::compiling_for_real(test, files))
    }

    fn on_a_linux_filesystem(test: &str, files: &[&str]) -> Self {
        Self::remembering_compiles(Self::rooted_in(
            scratch_directory_on_a_linux_filesystem(&format!("updates-{test}")).unwrap(),
            files,
        ))
    }

    fn remembering_compiles(mut deployment: Self) -> Self {
        let binaries = release_binaries().unwrap();
        let programs = deployment.root.join("remembering-compile");
        fs::create_dir(&programs).unwrap();
        let debar = programs.join("debar");
        copy_program(&binaries.debar, &debar);
        let compiler = programs.join("debar-compiler");
        let remembered = acceptance::target_directory()
            .join("acceptance")
            .join("remembered-compiles");
        fs::create_dir_all(&remembered).unwrap();
        write_program(
            &compiler,
            &compiler_that_remembers(&binaries.compiler, &remembered),
        );
        deployment.debar = debar;
        deployment
    }

    fn compiling_for_real(test: &str, files: &[&str]) -> Self {
        Self::rooted_in(
            scratch_directory(&format!("updates-{test}")).unwrap(),
            files,
        )
    }

    fn rooted_in(root: acceptance::ScratchDirectory, files: &[&str]) -> Self {
        let source = root.join("source");
        let published = root.join("published");
        let directory = root.join("updates");
        for folder in [&source, &published, &directory] {
            fs::create_dir(folder).unwrap();
            fs::set_permissions(folder, Permissions::from_mode(0o755)).unwrap();
        }
        let pinned = pinned_databases().unwrap();
        for file in files {
            fs::copy(pinned.join(file), source.join(file)).unwrap();
        }
        Self {
            root,
            source,
            image_path: published.join("image"),
            directory,
            debar: release_binaries().unwrap().debar.clone(),
            given_part_of_the_set: !EVERY_PINNED_FILE.iter().all(|file| files.contains(file)),
        }
    }

    fn command(&self, settings: &[&str]) -> Command {
        self.command_of(&self.debar, settings)
    }

    fn command_of(&self, debar: &Path, settings: &[&str]) -> Command {
        let mut command = Command::new(debar);
        without_deployment_settings(&mut command)
            .arg("update")
            .arg("--from")
            .arg(&self.source)
            .arg(format!("--image.path={}", self.image_path.display()))
            .arg(format!("--update.directory={}", self.directory.display()))
            .arg("--update.max-age=unbounded")
            .args(
                self.given_part_of_the_set
                    .then_some(EVERY_DATABASE_IS_OPTIONAL),
            )
            .args(settings);
        command
    }

    fn update(&self, settings: &[&str]) -> Output {
        self.command(settings).output().unwrap()
    }

    fn published(&self) -> Option<(u64, u64)> {
        fs::metadata(&self.image_path)
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()))
    }

    fn generation_of_the_published_image(&self) -> Option<PathBuf> {
        let published = self.published()?;
        fs::read_dir(self.directory.join("generations"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|generation| {
                fs::metadata(generation.join("compiled").join("image"))
                    .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == published)
            })
    }

    fn scan_through_image_path(&self, object: &[u8]) -> Output {
        let input = self.root.join("object");
        fs::write(&input, object).unwrap();
        Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg(format!("--image.path={}", self.image_path.display()))
            .arg(&input)
            .output()
            .unwrap()
    }

    fn scan(&self, object: &[u8]) -> Output {
        self.scan_naming(&self.image_path, None, object)
    }

    fn scan_naming(&self, image: &Path, image_path: Option<&Path>, object: &[u8]) -> Output {
        let input = self.root.join("object");
        fs::write(&input, object).unwrap();
        let mut command = Command::new(&release_binaries().unwrap().debar);
        without_deployment_settings(&mut command)
            .arg("scan")
            .arg("--image")
            .arg(image);
        if let Some(image_path) = image_path {
            command.arg(format!("--image.path={}", image_path.display()));
        }
        command.arg(&input).output().unwrap()
    }
}

fn copy_program(from: &Path, to: &Path) {
    let copied_where_no_test_forks = Command::new("cp").arg(from).arg(to).status().unwrap();
    assert!(copied_where_no_test_forks.success());
}

fn write_program(program: &Path, script: &str) {
    let written = program.with_extension("written");
    fs::write(&written, script).unwrap();
    fs::set_permissions(&written, Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_file(program);
    copy_program(&written, program);
}

fn without_deployment_settings(command: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("DEBAR_") {
            command.env_remove(name);
        }
    }
    command
}

fn compiler_that_cannot_confine(compiler: &Path) -> String {
    format!(
        "#!/bin/sh\n\
         echo 'debar-compiler: confinement: unconfined, missing landlock' >&2\n\
         for argument in \"$@\"; do [ \"$argument\" = --confinement-required ] && exit 3; done\n\
         for argument in \"$@\"; do shift; [ \"$argument\" = --confine ] || set -- \"$@\" \"$argument\"; done\n\
         exec '{}' \"$@\"\n",
        compiler.display()
    )
}

fn compiler_that_remembers(compiler: &Path, remembered: &Path) -> String {
    format!(
        "#!/bin/sh\n\
         set -u\n\
         real='{compiler}'\n\
         remembered='{remembered}'\n\
         folders=''\n\
         image=''\n\
         account=''\n\
         settings=''\n\
         previous=''\n\
         for argument in \"$@\"; do\n\
         case \"$previous\" in\n\
         --databases) folders=\"$folders $argument\" ;;\n\
         --image) image=$argument ;;\n\
         --account) account=$argument ;;\n\
         --most-memory|--most-file-bytes|--program-proof-*) settings=\"$settings $previous=$argument\" ;;\n\
         esac\n\
         case \"$argument\" in --confinement-required|--skip-unsupported-signatures|--allow-expired-database-certificates) settings=\"$settings $argument\" ;; esac\n\
         previous=$argument\n\
         done\n\
         key=$({{\n\
         sha256sum \"$real\"\n\
         echo \"$settings\"\n\
         for folder in $folders; do (cd \"$folder\" && find . -type f -exec sha256sum {{}} + | LC_ALL=C sort); done\n\
         }} | sha256sum | cut -d' ' -f1)\n\
         found=\"$remembered/$key\"\n\
         if [ -f \"$found/done\" ]; then\n\
         cp \"$found/image\" \"$image\" && cp \"$found/account.json\" \"$account\" && cat \"$found/stderr\" >&2\n\
         exit $?\n\
         fi\n\
         errors=$(mktemp)\n\
         \"$real\" \"$@\" 2>\"$errors\"\n\
         status=$?\n\
         cat \"$errors\" >&2\n\
         if [ \"$status\" -eq 0 ]; then\n\
         staging=$(mktemp -d \"$remembered/staging.XXXXXX\")\n\
         cp \"$image\" \"$staging/image\" && cp \"$account\" \"$staging/account.json\" && cp \"$errors\" \"$staging/stderr\" && : > \"$staging/done\" && mv \"$staging\" \"$found\" 2>/dev/null || rm -rf \"$staging\"\n\
         fi\n\
         rm -f \"$errors\"\n\
         exit $status\n\
",
        compiler = compiler.display(),
        remembered = remembered.display()
    )
}

fn compiler_that_pauses(compiler: &Path, milestones: &Path, milestone: &str) -> String {
    let compile_first = if milestone == "compiled" {
        format!("'{}' \"$@\" || exit $?\n", compiler.display())
    } else {
        String::new()
    };
    let reached = milestones.join(milestone);
    format!(
        "#!/bin/sh\n\
         PATH=/usr/bin:/bin\n\
         {compile_first}\
         echo reached > '{reached}.writing' && mv '{reached}.writing' '{reached}'\n\
         while [ ! -e '{reached}.stop' ]; do sleep 0.05; done\n\
         exit 1\n",
        reached = reached.display()
    )
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_refused_and_unchanged(
    deployment: &Deployment,
    output: &Output,
    before: Option<(u64, u64)>,
    requirement: &str,
) {
    assert_eq!(
        output.status.code(),
        Some(REFUSED),
        "{requirement}: {output:?}"
    );
    assert!(
        text(&output.stderr).contains("is unchanged"),
        "{requirement}: {output:?}"
    );
    assert_eq!(deployment.published(), before, "{requirement}");
}

fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    let length = contents.len();
    let mut encoded = vec![tag];
    if length < 0x80 {
        encoded.push(u8::try_from(length).unwrap());
    } else if length <= 0xff {
        encoded.extend_from_slice(&[0x81, u8::try_from(length).unwrap()]);
    } else {
        encoded.push(0x82);
        encoded.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
    }
    encoded.extend_from_slice(contents);
    encoded
}

fn object_identifier(arcs: &[u8]) -> Vec<u8> {
    tagged(0x06, arcs)
}

fn base64(bytes: &[u8]) -> String {
    let mut digits = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let joined = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for position in 0..4 {
            if position <= chunk.len() {
                let digit = (joined >> (18 - 6 * position)) & 0x3f;
                digits.push(char::from(BASE64_DIGITS[usize::try_from(digit).unwrap()]));
            } else {
                digits.push('=');
            }
        }
    }
    digits
}

fn detached_signature_carrying(certificates: u8) -> Vec<u8> {
    let carried: Vec<u8> = (1..=certificates)
        .flat_map(|number| {
            let arcs = object_identifier(&[0x2a, 0x03, number]);
            let format = tagged(0x30, &[arcs, tagged(0x05, &[])].concat());
            tagged(0xa3, &format)
        })
        .collect();
    let signed_data = [
        tagged(0x02, &[0x01]),
        tagged(0x31, &[]),
        tagged(0x30, &object_identifier(&DATA_CONTENT_ARCS)),
        tagged(0xa0, &carried),
        tagged(0x31, &[]),
    ]
    .concat();
    clamsign(&signed_data)
}

fn detached_signature_by_a_key(modulus: &[u8], exponent: &[u8], container: &[u8]) -> Vec<u8> {
    let name = tagged(0x30, &[]);
    let serial = positive_integer(&[0x01]);
    let numbers = [positive_integer(modulus), positive_integer(exponent)].concat();
    let key = tagged(0x30, &numbers);
    let key_information = [algorithm(&RSA_ENCRYPTION_ARCS), bit_string(&key)].concat();
    let not_before = tagged(0x17, b"250101000000Z");
    let not_after = tagged(0x17, b"350101000000Z");
    let validity = tagged(0x30, &[not_before, not_after].concat());
    let to_be_signed = [
        tagged(0xa0, &positive_integer(&[0x02])),
        serial.clone(),
        algorithm(&SHA256_WITH_RSA_ARCS),
        name.clone(),
        validity,
        name.clone(),
        tagged(0x30, &key_information),
    ]
    .concat();
    let certificate = [
        tagged(0x30, &to_be_signed),
        algorithm(&SHA256_WITH_RSA_ARCS),
        bit_string(&[0x00; 16]),
    ]
    .concat();
    signed_by(
        &[name, serial].concat(),
        &tagged(0x30, &certificate),
        container,
        |_| vec![0x00; 16],
    )
}

fn signed_by(
    signer: &[u8],
    certificates: &[u8],
    container: &[u8],
    signature_of: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let digest = <sha2::Sha256 as sha2::Digest>::digest(container);
    let content_type = attribute(&CONTENT_TYPE_ARCS, &object_identifier(&DATA_CONTENT_ARCS));
    let message_digest = attribute(&MESSAGE_DIGEST_ARCS, &tagged(0x04, digest.as_slice()));
    let attributes = [content_type, message_digest].concat();
    let signature = signature_of(&tagged(0x31, &attributes));
    let signer = [
        positive_integer(&[0x01]),
        tagged(0x30, signer),
        algorithm(&SHA256_ARCS),
        tagged(0xa0, &attributes),
        algorithm(&RSA_ENCRYPTION_ARCS),
        tagged(0x04, &signature),
    ]
    .concat();
    let signed_data = [
        positive_integer(&[0x01]),
        tagged(0x31, &algorithm(&SHA256_ARCS)),
        tagged(0x30, &object_identifier(&DATA_CONTENT_ARCS)),
        tagged(0xa0, certificates),
        tagged(0x31, &tagged(0x30, &signer)),
    ]
    .concat();
    clamsign(&signed_data)
}

fn algorithm(arcs: &[u8]) -> Vec<u8> {
    tagged(0x30, &[object_identifier(arcs), tagged(0x05, &[])].concat())
}

fn attribute(arcs: &[u8], value: &[u8]) -> Vec<u8> {
    tagged(
        0x30,
        &[object_identifier(arcs), tagged(0x31, value)].concat(),
    )
}

fn positive_integer(magnitude: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    if magnitude.first().is_some_and(|byte| byte & 0x80 != 0) {
        encoded.push(0);
    }
    encoded.extend_from_slice(magnitude);
    tagged(0x02, &encoded)
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tagged(0x03, &[&[0x00][..], bytes].concat())
}

fn clamsign(signed_data: &[u8]) -> Vec<u8> {
    let content = tagged(0xa0, &tagged(0x30, signed_data));
    let content_type = object_identifier(&SIGNED_DATA_ARCS);
    let content_info = tagged(0x30, &[content_type, content].concat());
    let signature = base64(&content_info);
    format!("#clamsign-1.0\n230::pkcs7-pem:{signature}\n").into_bytes()
}

fn with_header_field_replaced(contents: &[u8], from: &str, to: &str) -> Vec<u8> {
    let header = text(&contents[..512]);
    let changed = header.replacen(from, to, 1);
    assert_eq!(changed.len(), 512);
    let mut relabelled = changed.into_bytes();
    relabelled.extend_from_slice(&contents[512..]);
    relabelled
}

#[test]
fn debar_update_publishes_a_folder_s_signed_databases_as_one_generation_at_image_path() {
    const REQUIREMENT: &str =
        "debar update Publishes A Folder's Signed Databases As One Generation At image.path";
    let deployment = Deployment::compiling_for_real("publishes", &EVERY_PINNED_FILE);
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let printed = text(&output.stdout);
    for version in ["main 63", "daily 28165", "bytecode 339"] {
        assert!(printed.contains(version), "{REQUIREMENT}: {printed}");
    }
    assert!(printed.contains("published generation"), "{REQUIREMENT}");
    let generation = deployment
        .generation_of_the_published_image()
        .expect(REQUIREMENT);
    for database in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
        assert!(
            generation.join("databases").join(database).is_file(),
            "{REQUIREMENT}"
        );
    }
    assert_eq!(
        deployment.scan(EICAR).status.code(),
        Some(DETECTED),
        "{REQUIREMENT}"
    );
    let mode = fs::metadata(&deployment.image_path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o444, "{REQUIREMENT}: mode {mode:o}");

    let published = deployment.published();
    let again = deployment.update(&[]);
    assert_eq!(again.status.code(), Some(0), "{REQUIREMENT}: {again:?}");
    assert!(
        text(&again.stdout).contains("nothing new"),
        "{REQUIREMENT}: {again:?}"
    );
    assert_eq!(deployment.published(), published, "{REQUIREMENT}");

    let longest = Deployment::new("longest-name", &SMALLEST_SIGNED_SET);
    let longest_image_path = longest.root.join("published").join("i".repeat(255));
    let named_longest = format!("--image.path={}", longest_image_path.display());
    let output = longest.update(&[&named_longest]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(longest_image_path.is_file(), "{REQUIREMENT}");

    let refusing = Deployment::new("publisher-names", &[]);
    let in_its_names = refusing
        .root
        .join("published")
        .join(".debar-publishing-image");
    let named_in_its_names = format!("--image.path={}", in_its_names.display());
    let refused = refusing.update(&[&named_in_its_names]);
    assert_eq!(
        refused.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(
        text(&refused.stderr).contains("named like the files the updater keeps"),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(!in_its_names.exists(), "{REQUIREMENT}");
}

#[test]
fn an_update_takes_only_whole_databases_their_publisher_signed() {
    const REQUIREMENT: &str = "An Update Takes Only Whole Databases Their Publisher Signed";
    for keep_the_detached_signature in [true, false] {
        let files: &[&str] = if keep_the_detached_signature {
            &SMALLEST_SIGNED_SET
        } else {
            &["bytecode.cvd"]
        };
        let deployment = Deployment::new("tampered", files);
        let database = deployment.source.join("bytecode.cvd");
        let mut contents = fs::read(&database).unwrap();
        let last = contents.len() - 1;
        contents[last] ^= 1;
        fs::write(&database, contents).unwrap();
        let output = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    }
    for (name, from) in [
        ("main.cld", "bytecode.cvd"),
        ("local.cud", "bytecode.cvd"),
        ("local.hdb", "bytecode-339.cvd.sign"),
    ] {
        let deployment = Deployment::new("not-whole-and-signed", &["bytecode.cvd"]);
        fs::copy(
            pinned_databases().unwrap().join(from),
            deployment.source.join(name),
        )
        .unwrap();
        let output = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
        assert!(text(&output.stderr).contains(name), "{REQUIREMENT}");
    }

    let deployment = Deployment::new("symbolic-link", &[]);
    std::os::unix::fs::symlink(
        pinned_databases().unwrap().join("bytecode.cvd"),
        deployment.source.join("bytecode.cvd"),
    )
    .unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("is not a regular file or a pipe, so it is not opened"),
        "{REQUIREMENT}: {output:?}"
    );

    let deployment = Deployment::new("socket", &[]);
    let _listening =
        std::os::unix::net::UnixListener::bind(deployment.source.join("bytecode.cvd")).unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("is not a regular file or a pipe, so it is not opened"),
        "{REQUIREMENT}: {output:?}"
    );

    let deployment = Deployment::new("control-characters", &["bytecode.cvd"]);
    fs::write(
        deployment.source.join("local\u{1b}[2J\nforged.hdb"),
        b"forged",
    )
    .unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    let printed = text(&output.stderr);
    assert!(
        printed.contains("local\\u{1b}[2J\\u{a}forged.hdb") && !printed.contains('\u{1b}'),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn a_detached_signature_carrying_more_than_16_certificates_is_refused_before_any_key_is_used() {
    const REQUIREMENT: &str =
        "A Detached Signature Carrying More Than 16 Certificates Is Refused Before Any Key Is Used";
    let deployment = Deployment::new("many-certificates", &SMALLEST_SIGNED_SET);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    fs::write(
        deployment.source.join("bytecode-339.cvd.sign"),
        detached_signature_carrying(17),
    )
    .unwrap();
    let refused = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains("MoreMembersOfASetThan { most: 16 }"),
        "{REQUIREMENT}: {refused:?}"
    );
}

#[test]
fn a_signing_key_beyond_8192_bits_or_an_exponent_outside_3_to_32_bits_is_refused_before_use() {
    const REQUIREMENT: &str =
        "A Signing Key Beyond 8192 Bits Or An Exponent Outside 3 To 32 Bits Is Refused Before Use";
    let deployment = Deployment::new("key-limits", &SMALLEST_SIGNED_SET);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    let database = fs::read(deployment.source.join("bytecode.cvd")).unwrap();
    let largest = [0xffu8; 1024];
    let mut oversized = vec![0x01u8];
    oversized.extend_from_slice(&largest);
    for (modulus, exponent) in [
        (oversized.as_slice(), [0x01u8, 0x00, 0x01].as_slice()),
        (largest.as_slice(), [0x01u8].as_slice()),
        (
            largest.as_slice(),
            [0x01u8, 0x00, 0x00, 0x00, 0x01].as_slice(),
        ),
    ] {
        fs::write(
            deployment.source.join("bytecode-339.cvd.sign"),
            detached_signature_by_a_key(modulus, exponent, &database),
        )
        .unwrap();
        let refused = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
        let message = text(&refused.stderr);
        for named in ["KeyBeyondTheLimits", "largest_modulus_bits: 8192"] {
            assert!(message.contains(named), "{REQUIREMENT}: {refused:?}");
        }
    }
}

#[test]
fn a_database_s_name_and_version_are_read_only_from_what_its_signature_covers() {
    const REQUIREMENT: &str =
        "A Database's Name And Version Are Read Only From What Its Signature Covers";
    for with_its_signature_renamed in [true, false] {
        let deployment = Deployment::new("relabelled", &SMALLEST_SIGNED_SET);
        let database = deployment.source.join("bytecode.cvd");
        let relabelled =
            with_header_field_replaced(&fs::read(&database).unwrap(), ":339:", ":340:");
        fs::write(&database, relabelled).unwrap();
        let signature = deployment.source.join("bytecode-339.cvd.sign");
        if with_its_signature_renamed {
            fs::rename(&signature, deployment.source.join("bytecode-340.cvd.sign")).unwrap();
        } else {
            fs::remove_file(&signature).unwrap();
        }
        let output = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    }

    let deployment = Deployment::new("renamed", &SMALLEST_SIGNED_SET);
    fs::rename(
        deployment.source.join("bytecode.cvd"),
        deployment.source.join("main.cvd"),
    )
    .unwrap();
    fs::rename(
        deployment.source.join("bytecode-339.cvd.sign"),
        deployment.source.join("main-339.cvd.sign"),
    )
    .unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("(bytecode)"),
        "{REQUIREMENT}: {output:?}"
    );

    let deployment = Deployment::new("header-signed", &["bytecode.cvd"]);
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(
        text(&output.stdout).contains("bytecode 339 (signed at "),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn an_update_refuses_a_database_below_its_floor() {
    const REQUIREMENT: &str = "An Update Refuses A Database Below Its Floor";
    let deployment = Deployment::new("floor", &SMALLEST_SIGNED_SET);
    let output = deployment.update(&["--update.minimum-versions=bytecode:340"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("below its floor 340"),
        "{REQUIREMENT}: {output:?}"
    );

    let deployment = Deployment::new("kept-below-a-raised-floor", &SMALLEST_SIGNED_SET);
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let published = deployment.published();
    for file in SMALLEST_SIGNED_SET {
        fs::remove_file(deployment.source.join(file)).unwrap();
    }
    let output = deployment.update(&["--update.minimum-versions=bytecode:340"]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("bytecode version 339 is below its floor 340"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn an_update_refuses_a_set_without_one_of_the_publisher_s_databases_unless_the_setting_names_it() {
    const REQUIREMENT: &str = "An Update Refuses A Set Without One Of The Publisher's Databases Unless update.optional-databases Names It";
    let deployment = Deployment::new("part-of-the-set", &EVERY_PINNED_FILE);
    for file in [
        "daily.cvd",
        "daily-28165.cvd.sign",
        "main.cvd",
        "main-63.cvd.sign",
    ] {
        fs::remove_file(deployment.source.join(file)).unwrap();
    }
    let served = || {
        SMALLEST_SIGNED_SET
            .iter()
            .map(|file| (*file, Served::File(pinned(file))))
            .collect::<Vec<_>>()
    };
    let part = mirror_serving(served());
    let refused_naming = |output: &Output, before, missing: &str| {
        assert_refused_and_unchanged(&deployment, output, before, REQUIREMENT);
        let said = text(&output.stderr);
        assert!(
            said.contains(&format!("without {missing}, "))
                && said.contains("update.optional-databases"),
            "{REQUIREMENT}: {output:?}"
        );
    };
    let from_the_mirror = deployment.update_from_mirrors(&[&part.address], &[]);
    refused_naming(&from_the_mirror, None, "daily, main");
    assert!(
        text(&from_the_mirror.stderr).contains(&part.address),
        "{REQUIREMENT}: {from_the_mirror:?}"
    );
    refused_naming(&deployment.update(&[]), None, "daily, main");
    refused_naming(
        &deployment.update(&["--update.optional-databases=daily"]),
        None,
        "main",
    );

    let doing_without = EVERY_DATABASE_IS_OPTIONAL;
    let published = deployment.update(&[doing_without]);
    assert!(
        published.status.success() && text(&published.stdout).contains("bytecode 339"),
        "{REQUIREMENT}: a database the setting names is taken where it is offered: {published:?}"
    );
    let held = deployment.published();
    refused_naming(&deployment.update(&[]), held, "daily, main");
    refused_naming(
        &deployment.update_from_mirrors(&[&part.address], &[]),
        held,
        "daily, main",
    );
    let nothing_new = deployment.update_from_mirrors(&[&part.address], &[doing_without]);
    assert!(
        nothing_new.status.success() && text(&nothing_new.stdout).contains("nothing new"),
        "{REQUIREMENT}: {nothing_new:?}"
    );

    let whole = mirror_serving(
        EVERY_PINNED_FILE
            .iter()
            .map(|file| (*file, Served::File(pinned(file))))
            .collect(),
    );
    let passed_over = deployment.update_from_mirrors(&[&part.address, &whole.address], &[]);
    assert_eq!(
        passed_over.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{REQUIREMENT}: {passed_over:?}"
    );
    assert!(
        text(&passed_over.stderr).lines().any(|line| {
            line.starts_with("debar: warning:")
                && line.contains(&part.address)
                && line.contains("without daily, main, ")
        }),
        "{REQUIREMENT}: {passed_over:?}"
    );
    let every_database_held = deployment.update(&[]);
    assert!(
        every_database_held.status.success()
            && text(&every_database_held.stdout).contains("nothing new")
            && text(&every_database_held.stdout).contains("main 63"),
        "{REQUIREMENT}: a database the current generation holds is not missing: {every_database_held:?}"
    );

    a_folder_lacking_one_database_alone_is_refused(REQUIREMENT);
    a_mirror_lacking_a_held_database_is_judged_by_the_setting(REQUIREMENT);
}

fn a_folder_lacking_one_database_alone_is_refused(requirement: &str) {
    for missing in ["bytecode", "daily", "main"] {
        let others: Vec<&str> = EVERY_PINNED_FILE
            .into_iter()
            .filter(|file| !file.starts_with(missing))
            .collect();
        let mut deployment = Deployment::new(&format!("lacking-{missing}"), &others);
        deployment.given_part_of_the_set = false;
        let output = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &output, None, requirement);
        assert!(
            text(&output.stderr).contains(&format!("without {missing}, ")),
            "{requirement}: {output:?}"
        );
    }
}

fn a_mirror_lacking_a_held_database_is_judged_by_the_setting(requirement: &str) {
    let (mut deployment, held) = deployment_holding_main("held-and-not-served");
    deployment.given_part_of_the_set = false;
    let bytecode = || {
        SMALLEST_SIGNED_SET
            .iter()
            .map(|file| (*file, Served::File(pinned(file))))
            .collect::<Vec<_>>()
    };
    let without_main = mirror_serving(bytecode());

    let not_named = deployment.update_from_mirrors(
        &[&without_main.address],
        &["--update.optional-databases=daily"],
    );
    assert_refused_and_unchanged(&deployment, &not_named, held, requirement);
    let said = text(&not_named.stderr);
    assert!(
        said.contains("main.cvd was not found") && said.contains("update.optional-databases"),
        "{requirement}: {not_named:?}"
    );

    let mut failing = bytecode();
    failing.push(("main.cvd", Served::Forbidden));
    let failing = mirror_serving(failing);
    let failed = deployment.update_from_mirrors(
        &[&failing.address],
        &[EVERY_DATABASE_IS_OPTIONAL, "--update.attempts=1"],
    );
    assert_refused_and_unchanged(&deployment, &failed, held, requirement);
    assert!(
        text(&failed.stderr).contains("main.cvd refuses Debar (status 403)"),
        "{requirement}: {failed:?}"
    );

    let named =
        deployment.update_from_mirrors(&[&without_main.address], &[EVERY_DATABASE_IS_OPTIONAL]);
    let published = text(&named.stdout);
    assert!(
        named.status.success()
            && published.contains("published generation")
            && published.contains("bytecode 339")
            && published.contains("main 63"),
        "{requirement}: a held database the setting names is kept: {named:?}"
    );
}

#[test]
fn an_update_refuses_a_set_whose_newest_signature_is_older_than_update_max_age() {
    const REQUIREMENT: &str =
        "An Update Refuses A Set Whose Newest Signature Is Older Than update.max-age";
    let deployment = Deployment::new("max-age", &SMALLEST_SIGNED_SET);
    let output = deployment.update(&["--update.max-age=1s"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("update.max-age"),
        "{REQUIREMENT}: {output:?}"
    );

    let no_pinned_database_is_fresher_than_daily = acceptance::tests_of_the_updater()
        .args([
            "--exact",
            "database_set::tests::a_stale_daily_beside_a_fresh_database_is_refused",
        ])
        .output()
        .unwrap();
    assert!(
        no_pinned_database_is_fresher_than_daily.status.success()
            && text(&no_pinned_database_is_fresher_than_daily.stdout).contains("1 passed"),
        "{REQUIREMENT}: a stale daily beside a fresh database: {no_pinned_database_is_fresher_than_daily:?}"
    );

    let unchanged = Deployment::new("max-age-nothing-new", &SMALLEST_SIGNED_SET);
    let first = unchanged.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let published = unchanged.published();
    let again = unchanged.update(&[]);
    assert!(
        again.status.success() && text(&again.stdout).contains("nothing new"),
        "{REQUIREMENT}: while fresh: {again:?}"
    );
    assert_eq!(unchanged.published(), published, "{REQUIREMENT}");
    let stale = unchanged.update(&["--update.max-age=1s"]);
    assert_refused_and_unchanged(&unchanged, &stale, published, REQUIREMENT);
    assert!(
        text(&stale.stderr).contains("update.max-age"),
        "{REQUIREMENT}: {stale:?}"
    );
}

#[test]
fn debar_scan_maps_the_image_at_image_path_unless_image_names_another() {
    const REQUIREMENT: &str =
        "debar scan Maps The Image At image.path Unless --image Names Another";
    let deployment = Deployment::new("scan-image-path", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    fs::write(
        own.join("own.hdb"),
        "44d88612fea8a8f36de82e1278abb02f:68:Debar.Own.Eicar\n",
    )
    .unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let none_yet = deployment.scan_through_image_path(EICAR);
    assert_eq!(
        none_yet.status.code(),
        Some(4),
        "{REQUIREMENT}: {none_yet:?}"
    );
    let refusal = text(&none_yet.stderr);
    assert!(
        refusal.contains("image.path") && refusal.contains("debar update --from FOLDER"),
        "{REQUIREMENT}: {refusal}"
    );
    let named = deployment.scan(EICAR);
    assert_eq!(named.status.code(), Some(4), "{REQUIREMENT}: {named:?}");
    let refusal = text(&named.stderr);
    assert!(
        refusal.contains("--image names") && !refusal.contains("debar update"),
        "{REQUIREMENT}: {refusal}"
    );

    let output = deployment.update(&[&own_setting]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert_eq!(
        deployment.scan_through_image_path(EICAR).status.code(),
        Some(DETECTED),
        "{REQUIREMENT}"
    );

    let no_image = deployment.root.join("no-image-here");
    let image_named = deployment.scan_naming(&deployment.image_path, Some(&no_image), EICAR);
    assert_eq!(
        image_named.status.code(),
        Some(DETECTED),
        "{REQUIREMENT}: --image wins over image.path: {image_named:?}"
    );
    let missing_named = deployment.scan_naming(&no_image, Some(&deployment.image_path), EICAR);
    assert_eq!(
        missing_named.status.code(),
        Some(4),
        "{REQUIREMENT}: {missing_named:?}"
    );
    assert!(
        text(&missing_named.stderr).contains("--image names"),
        "{REQUIREMENT}: {missing_named:?}"
    );
}

#[test]
fn the_compile_runs_in_its_own_process_within_update_compile_memory_and_update_compile_time() {
    const REQUIREMENT: &str =
        "The Compile Runs In Its Own Process Within update.compile-memory And update.compile-time";
    let deployment = Deployment::compiling_for_real("compile-bounds", &EVERY_PINNED_FILE);
    let output = deployment.update(&["--update.compile-memory=1GiB"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    let refusal = text(&output.stderr);
    assert!(
        refusal.contains("the compiler") && !refusal.contains("verifying"),
        "{REQUIREMENT}: the compile, not the verification, reaches the bound: {refusal}"
    );

    let output = deployment.update(&["--update.compile-time=1ms"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("update.compile-time"),
        "{REQUIREMENT}: {output:?}"
    );

    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(
        text(&output.stdout).contains("compiled confined"),
        "{REQUIREMENT}: this system must confine the compile: {output:?}"
    );
}

#[test]
fn an_update_compiles_only_confined_unless_confinement_required_is_off() {
    const REQUIREMENT: &str = "An Update Compiles Only Confined Unless confinement.required Is Off";
    let settings = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    assert_eq!(
        settings.status.code(),
        Some(0),
        "{REQUIREMENT}: {settings:?}"
    );
    let listed = text(&settings.stdout);
    let required = listed
        .lines()
        .find(|line| line.starts_with("confinement.required = "))
        .unwrap_or_else(|| panic!("{REQUIREMENT}: {listed}"));
    assert!(
        required.starts_with("confinement.required = true") && required.contains("default"),
        "{REQUIREMENT}: {required}"
    );

    let deployment = Deployment::compiling_for_real("confined-by-default", &SMALLEST_SIGNED_SET);
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(
        text(&output.stdout).contains("compiled confined"),
        "{REQUIREMENT}: {output:?}"
    );

    let unconfinable = Deployment::new("unconfinable", &SMALLEST_SIGNED_SET);
    let binaries = release_binaries().unwrap();
    let programs = unconfinable.root.join("programs");
    fs::create_dir(&programs).unwrap();
    let debar = programs.join("debar");
    copy_program(&binaries.debar, &debar);
    let compiler = programs.join("debar-compiler");
    write_program(&compiler, &compiler_that_cannot_confine(&binaries.compiler));
    let refused = unconfinable.command_of(&debar, &[]).output().unwrap();
    assert_refused_and_unchanged(&unconfinable, &refused, None, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains("could not be confined"),
        "{REQUIREMENT}: {refused:?}"
    );
    let unconfined = unconfinable
        .command_of(&debar, &["--confinement.required=false"])
        .output()
        .unwrap();
    assert_eq!(
        unconfined.status.code(),
        Some(0),
        "{REQUIREMENT}: {unconfined:?}"
    );
    assert!(
        text(&unconfined.stdout).contains("compiled unconfined, missing landlock"),
        "{REQUIREMENT}: {unconfined:?}"
    );
}

#[test]
fn an_update_refuses_an_image_larger_than_update_image_size() {
    const REQUIREMENT: &str = "An Update Refuses An Image Larger Than update.image-size";
    let deployment = Deployment::compiling_for_real("image-size", &SMALLEST_SIGNED_SET);
    let output = deployment.update(&["--update.image-size=100KiB"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("update.image-size"),
        "{REQUIREMENT}: {output:?}"
    );
    let unfinished: Vec<String> = fs::read_dir(deployment.directory.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert_eq!(unfinished, Vec::<String>::new(), "{REQUIREMENT}");

    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
}

const IMAGE_HEADER_LENGTH: usize = 32;
const SECTION_COUNT_FIELD: std::ops::Range<usize> = 24..28;
const DIRECTORY_ENTRY_LENGTH: usize = 64;
const SECTION_OF_SIGNATURES_LEFT_OUT: u32 = 20;
const LINE_COUNT_LENGTH: usize = 8;

fn as_if_its_publisher_had_signed_the_program_left_out(image: &[u8]) -> Vec<u8> {
    let mut image = image.to_vec();
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
    let long =
        |bytes: &[u8]| usize::try_from(u64::from_le_bytes(bytes.try_into().unwrap())).unwrap();
    let sections = usize::try_from(word(&image[SECTION_COUNT_FIELD])).unwrap();
    let directory_end = IMAGE_HEADER_LENGTH + sections * DIRECTORY_ENTRY_LENGTH;
    let entry_at = (IMAGE_HEADER_LENGTH..directory_end)
        .step_by(DIRECTORY_ENTRY_LENGTH)
        .find(|at| word(&image[*at..at + 4]) == SECTION_OF_SIGNATURES_LEFT_OUT)
        .unwrap();
    let start = long(&image[entry_at + 8..entry_at + 16]);
    let section = start..start + long(&image[entry_at + 16..entry_at + 24]);
    let place_of = |image: &[u8], text: &[u8]| {
        section.start
            + image[section.clone()]
                .windows(text.len())
                .position(|bytes| bytes == text)
                .unwrap()
    };
    let holds = b"signature programs";
    let signed_at = place_of(&image, holds) + holds.len() + LINE_COUNT_LENGTH;
    assert_eq!(image[signed_at], 0);
    image[signed_at] = 1;
    let section_checksum = Sha256::digest(&image[section]);
    image[entry_at + 32..entry_at + 64].copy_from_slice(&section_checksum);
    let header_checksum = Sha256::digest(&image[..directory_end]);
    image[directory_end..directory_end + header_checksum.len()].copy_from_slice(&header_checksum);
    image
}

fn compiler_that_gives(real: &Path, image: &Path, account: &Path) -> String {
    format!(
        "#!/bin/sh\n\
         PATH=/usr/bin:/bin\n\
         '{}' \"$@\" || exit $?\n\
         previous=''\n\
         for argument in \"$@\"; do\n\
         case \"$previous\" in\n\
         --image) cp --remove-destination '{}' \"$argument\" || exit 1 ;;\n\
         --account) cp --remove-destination '{}' \"$argument\" || exit 1 ;;\n\
         esac\n\
         previous=$argument\n\
         done\n",
        real.display(),
        image.display(),
        account.display()
    )
}

#[test]
fn an_update_whose_publisher_signed_a_program_debar_cannot_run_yet_warns_names_it_and_exits_2() {
    const REQUIREMENT: &str = "An Update Whose Publisher Signed A Program Debar Cannot Run Yet Warns, Names It And Exits 2";
    const TRIGGER: &str = "New.Program;Engine:51-255,Target:0;0;50524f4752414d";
    let mut deployment = Deployment::compiling_for_real("publishers-program", &SMALLEST_SIGNED_SET);
    let given = deployment.root.join("given");
    let databases = given.join("databases");
    fs::create_dir_all(&databases).unwrap();
    fs::write(
        databases.join("own.hdb"),
        "44d88612fea8a8f36de82e1278abb02f:68:Other\n",
    )
    .unwrap();
    let program = using_a_call_no_debar_knows(TRIGGER);
    let container = unsigned_container("new", 1, &[("new.cbc", program.as_bytes())], 0);
    fs::write(databases.join("new.cud"), container).unwrap();
    let (image, account) = (given.join("image"), given.join("account.json"));
    let compiled = Command::new(&release_binaries().unwrap().compiler)
        .arg("--skip-unsupported-signatures")
        .arg("--databases")
        .arg(&databases)
        .arg("--image")
        .arg(&image)
        .arg("--account")
        .arg(&account)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{REQUIREMENT}: {compiled:?}");
    let signed = given.join("signed-image");
    fs::write(
        &signed,
        as_if_its_publisher_had_signed_the_program_left_out(&fs::read(&image).unwrap()),
    )
    .unwrap();
    fs::set_permissions(&signed, Permissions::from_mode(0o444)).unwrap();
    let programs = deployment.root.join("given-compile");
    fs::create_dir(&programs).unwrap();
    deployment.debar = programs.join("debar");
    fs::copy(&release_binaries().unwrap().debar, &deployment.debar).unwrap();
    let stand_in = programs.join("debar-compiler");
    fs::write(
        &stand_in,
        compiler_that_gives(&release_binaries().unwrap().compiler, &signed, &account),
    )
    .unwrap();
    fs::set_permissions(&stand_in, Permissions::from_mode(0o755)).unwrap();
    let named = format!(
        "new.cbc in new.cud (signature programs, 8 lines, not built yet: {})",
        A_CALL_NO_DEBAR_KNOWS.needs
    );

    let published = deployment.update(&[]);
    let image = deployment.published();
    assert!(image.is_some(), "{REQUIREMENT}: {published:?}");
    let nothing_new = deployment.update(&[]);
    let skipping = deployment.update(&["--update.skip-unsupported-signatures=true"]);

    assert!(
        text(&nothing_new.stdout).contains("nothing new"),
        "{REQUIREMENT}: {nothing_new:?}"
    );
    assert_eq!(deployment.published(), image, "{REQUIREMENT}");
    for warned in [published, nothing_new, skipping] {
        assert_eq!(warned.status.code(), Some(2), "{REQUIREMENT}: {warned:?}");
        assert!(
            text(&warned.stderr).contains(&named),
            "{REQUIREMENT}: {warned:?}"
        );
    }
    let scanned = deployment.scan(b"nothing in it\n");
    assert!(
        text(&scanned.stdout).contains(
            r#""first":[{"cause":"not-supported","file":"new.cud:new.cbc","holds":"signature programs","lines":8}]"#
        ),
        "{REQUIREMENT}: {scanned:?}"
    );
}

#[test]
fn an_update_warns_of_each_start_up_program_it_does_not_obey_and_exits_0() {
    const REQUIREMENT: &str =
        "An Update Warns Of Each Start-Up Program It Does Not Obey And Exits 0";
    const TEST_OBJECT: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let (deployment, own, own_setting) =
        deployment_with_own_databases("start-up-programs", Deployment::new, &SMALLEST_SIGNED_SET);
    let start_up = that_turns_every_program_off(START_UP, "");
    let on_metadata = that_turns_every_program_off(METADATA_HOOK, "");
    fs::write(own.join("first.cbc"), &start_up).unwrap();
    fs::write(
        own.join("own.cud"),
        unsigned_container(
            "own",
            1,
            &[
                ("second.cbc", start_up.as_bytes()),
                ("metadata.cbc", on_metadata.as_bytes()),
            ],
            0,
        ),
    )
    .unwrap();
    fs::write(own.join("gone.ndb"), "Own.Marker:0:*:41424344\n").unwrap();

    let published = deployment.update(&[&own_setting]);

    assert_eq!(
        published.status.code(),
        Some(0),
        "{REQUIREMENT}: {published:?}"
    );
    let warned = text(&published.stderr);
    assert_eq!(
        warned
            .matches("debar: warning: not obeyed: first.cbc, second.cbc in own.cud;")
            .count(),
        1,
        "{REQUIREMENT}: {warned}"
    );
    assert!(!warned.contains("metadata.cbc"), "{REQUIREMENT}: {warned}");
    let scanned = text(&deployment.scan(TEST_OBJECT).stdout);
    assert!(
        scanned.contains("Eicar-Signature") && !scanned.contains("signatures_left_out"),
        "{REQUIREMENT}: the publisher's program still names what it finds: {scanned}"
    );

    let kept = deployment.published();
    let again = deployment.update(&[&own_setting]);
    assert_eq!(again.status.code(), Some(0), "{REQUIREMENT}: {again:?}");
    assert!(
        text(&again.stdout).contains("nothing new"),
        "{REQUIREMENT}: {again:?}"
    );
    assert_eq!(deployment.published(), kept, "{REQUIREMENT}");

    fs::remove_file(own.join("gone.ndb")).unwrap();
    let with_another_warning = deployment.update(&[&own_setting]);
    assert_published_without(&with_another_warning, "gone.ndb", REQUIREMENT);
    let warned = text(&with_another_warning.stderr);
    assert!(
        warned.contains("debar: warning: not obeyed: first.cbc, second.cbc in own.cud;"),
        "{REQUIREMENT}: {warned}"
    );
}

#[test]
fn an_update_takes_an_own_signature_program_whether_it_may_run_or_not() {
    const REQUIREMENT: &str = "An Update Takes An Own Signature Program Whether It May Run Or Not";
    const TRIGGER: &str = "Own.Program;Engine:51-255,Target:0;0;50524f4752414d";
    let program = that_names(TRIGGERED, TRIGGER, "Own.Named");
    let contained = unsigned_container("own", 1, &[("own.cbc", program.as_bytes())], 0);
    for (form, file, contents) in [
        ("file", "own.cbc", program.as_bytes()),
        ("container", "own.cud", contained.as_slice()),
    ] {
        let (deployment, own, own_setting) = deployment_with_own_databases(
            &format!("own-program-as-a-{form}"),
            Deployment::new,
            &SMALLEST_SIGNED_SET,
        );
        fs::write(own.join(file), contents).unwrap();
        for allowed in [false, true] {
            let setting = format!("--matching.unsigned-programs={allowed}");
            let updated = deployment.update(&[&own_setting, &setting]);
            assert_eq!(
                updated.status.code(),
                Some(0),
                "{REQUIREMENT}: {form}: {allowed}: {updated:?}"
            );
            assert_eq!(
                text(&updated.stdout).contains("nothing new"),
                allowed,
                "{REQUIREMENT}: {form}: the setting changes no image: {updated:?}"
            );
        }
        let input = deployment.root.join("asked-for");
        fs::write(&input, b"a PROGRAM is asked for\n").unwrap();
        for (allowed, code, said) in [
            (
                false,
                2,
                r#""program":"own.cbc","setting":"matching.unsigned-programs""#,
            ),
            (true, DETECTED, "Own.Named"),
        ] {
            let scanned = Command::new(&release_binaries().unwrap().debar)
                .env_clear()
                .arg("scan")
                .arg("--image")
                .arg(&deployment.image_path)
                .arg(format!("--matching.unsigned-programs={allowed}"))
                .arg(&input)
                .output()
                .unwrap();
            assert_eq!(
                scanned.status.code(),
                Some(code),
                "{REQUIREMENT}: {form}: {allowed}: {scanned:?}"
            );
            assert!(
                text(&scanned.stdout).contains(said),
                "{REQUIREMENT}: {form}: {allowed}: {scanned:?}"
            );
        }
    }
}

#[test]
fn an_own_program_debar_cannot_run_refuses_the_update_unless_the_setting_is_on() {
    const REQUIREMENT: &str = "An Own Signature Debar Does Not Support Refuses The Update Unless update.skip-unsupported-signatures Is On";
    const TRIGGER: &str = "Own.Program;Engine:51-255,Target:0;0;50524f4752414d";
    let named = format!(
        "own.cbc (signature programs, 8 lines, not built yet: {})",
        A_CALL_NO_DEBAR_KNOWS.needs
    );
    let deployment = Deployment::new("unsupported-own-program", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    fs::write(own.join("own.cbc"), using_a_call_no_debar_knows(TRIGGER)).unwrap();

    let refused = deployment.update(&[&own_setting]);

    assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains(&named)
            && text(&refused.stderr).contains("update.skip-unsupported-signatures"),
        "{REQUIREMENT}: {refused:?}"
    );

    let accepted = deployment.update(&[&own_setting, "--update.skip-unsupported-signatures=true"]);
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "{REQUIREMENT}: {accepted:?}"
    );
    assert_ne!(deployment.published(), before, "{REQUIREMENT}");
    let scanned = deployment.scan(b"nothing in it\n");
    assert!(
        text(&scanned.stdout).contains(
            r#""first":[{"cause":"not-supported","file":"own.cbc","holds":"signature programs","lines":8}]"#
        ),
        "{REQUIREMENT}: {scanned:?}"
    );

    let kept = deployment.published();
    let turned_off = deployment.update(&[&own_setting]);
    assert_refused_and_unchanged(&deployment, &turned_off, kept, REQUIREMENT);
    assert!(
        text(&turned_off.stderr).contains(&named),
        "{REQUIREMENT}: {turned_off:?}"
    );
}

#[test]
fn an_own_signature_debar_does_not_support_refuses_the_update_unless_the_setting_is_on() {
    const REQUIREMENT: &str = "An Own Signature Debar Does Not Support Refuses The Update Unless update.skip-unsupported-signatures Is On";
    let deployment = Deployment::new("unsupported-own-signature", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let digest = acceptance::lowercase_hex(&Md5::digest(OWN_OBJECT));
    fs::write(
        own.join("own.hdb"),
        format!("{digest}:{}:{OWN_SIGNATURE_NAME}\n", OWN_OBJECT.len()),
    )
    .unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    fs::write(
        own.join("own.yara"),
        "rule Own { strings: $a = \"OWN\" condition: $a }\n",
    )
    .unwrap();

    let refused = deployment.update(&[&own_setting]);

    assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains("own.yara (YARA rules, 1 line)")
            && text(&refused.stderr).contains("update.skip-unsupported-signatures"),
        "{REQUIREMENT}: {refused:?}"
    );

    let accepted = deployment.update(&[&own_setting, "--update.skip-unsupported-signatures=true"]);
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "{REQUIREMENT}: {accepted:?}"
    );
    assert_ne!(deployment.published(), before, "{REQUIREMENT}");
    for (object, code) in [(OWN_OBJECT, DETECTED), (&b"nothing in it\n"[..], 0)] {
        let scanned = deployment.scan(object);
        assert_eq!(
            scanned.status.code(),
            Some(code),
            "{REQUIREMENT}: {scanned:?}"
        );
        assert!(
            text(&scanned.stdout)
                .contains(r#""first":[{"cause":"not-supported","file":"own.yara","holds":"YARA rules","lines":1}]"#),
            "{REQUIREMENT}: {scanned:?}"
        );
    }

    let kept = deployment.published();
    let again = deployment.update(&[&own_setting, "--update.skip-unsupported-signatures=true"]);
    assert!(
        text(&again.stdout).contains("nothing new"),
        "{REQUIREMENT}: {again:?}"
    );
    let turned_off = deployment.update(&[&own_setting]);
    assert_refused_and_unchanged(&deployment, &turned_off, kept, REQUIREMENT);
    let said = text(&turned_off.stderr);
    assert!(
        said.contains("own.yara (YARA rules, 1 line)")
            && !said.contains("unfinished")
            && !said.contains("\\u{")
            && said.lines().count() == 1,
        "{REQUIREMENT}: {said}"
    );

    rewrite_in_place(&deployment.image_path, with_an_older_layout_version);
    let old = deployment.published();
    let refused = deployment.update(&[&own_setting]);
    assert_refused_and_unchanged(&deployment, &refused, old, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains("own.yara (YARA rules, 1 line)"),
        "{REQUIREMENT}: {refused:?}"
    );
}

const EXPIRED: &str = "4102444800";
const NOT_VALID_YET: &str = "1750000000";
const WHILE_VALID: &str = "1800000000";
const ALLOW_EXPIRED: &str = "--update.allow-expired-database-certificates=true";

fn update_at(deployment: &Deployment, moment: &str, settings: &[&str]) -> Output {
    let program = deployment
        .debar
        .parent()
        .unwrap()
        .join("update-at-a-stated-moment");
    if !program.exists() {
        copy_program(
            &release_binaries().unwrap().update_at_a_stated_moment,
            &program,
        );
    }
    Command::new(program)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg(moment)
        .arg(&deployment.source)
        .arg(format!("--image.path={}", deployment.image_path.display()))
        .arg(format!(
            "--update.directory={}",
            deployment.directory.display()
        ))
        .arg("--update.max-age=unbounded")
        .args(
            deployment
                .given_part_of_the_set
                .then_some(EVERY_DATABASE_IS_OPTIONAL),
        )
        .args(settings)
        .output()
        .unwrap()
}

fn assert_refused_for_its_certificate(
    output: &Output,
    file: &str,
    because: &str,
    requirement: &str,
) {
    assert!(!output.status.success(), "{requirement}: {output:?}");
    let message = text(&output.stderr);
    for named in [
        file,
        because,
        "valid from 2025-07-24T16:12:00Z until 2099-01-24T18:45:23Z",
        "this machine's clock says",
        "update.allow-expired-database-certificates",
    ] {
        assert!(message.contains(named), "{requirement}: {message}");
    }
}

#[test]
fn an_update_refuses_a_database_signed_with_an_expired_certificate_unless_the_setting_is_on() {
    const REQUIREMENT: &str = "An Update Refuses A Database Signed With An Expired Certificate Unless update.allow-expired-database-certificates Is On";
    const EXPIRED_NAMED: &str = "bytecode.cvd is used all the same, though it is signed with a certificate that has expired";
    let deployment = Deployment::new("expired-certificate", &SMALLEST_SIGNED_SET);

    for (moment, because) in [
        (EXPIRED, "has expired"),
        (NOT_VALID_YET, "is not valid yet"),
    ] {
        let refused = update_at(&deployment, moment, &[]);
        assert_refused_for_its_certificate(&refused, "bytecode.cvd", because, REQUIREMENT);
        assert_eq!(deployment.published(), None, "{REQUIREMENT}");
    }

    let published = update_at(&deployment, EXPIRED, &[ALLOW_EXPIRED]);
    let said = text(&published.stdout);
    assert!(
        published.status.success()
            && said.starts_with("Published(")
            && said.contains(EXPIRED_NAMED),
        "{REQUIREMENT}: {published:?}"
    );
    let image = deployment.published();
    assert!(image.is_some(), "{REQUIREMENT}");

    let again = update_at(&deployment, EXPIRED, &[ALLOW_EXPIRED]);
    let said = text(&again.stdout);
    assert!(
        again.status.success() && said.starts_with("NothingNew") && said.contains(EXPIRED_NAMED),
        "{REQUIREMENT}: {again:?}"
    );

    let while_valid = update_at(&deployment, WHILE_VALID, &[ALLOW_EXPIRED]);
    let said = text(&while_valid.stdout);
    assert!(
        while_valid.status.success()
            && said.starts_with("NothingNew")
            && !said.contains("bytecode.cvd is used all the same"),
        "{REQUIREMENT}: {while_valid:?}"
    );

    let refused = update_at(&deployment, EXPIRED, &[]);
    assert_refused_for_its_certificate(&refused, "bytecode.cvd", "has expired", REQUIREMENT);
    for file in SMALLEST_SIGNED_SET {
        fs::remove_file(deployment.source.join(file)).unwrap();
    }
    let refused = update_at(&deployment, EXPIRED, &[]);
    assert_refused_for_its_certificate(&refused, "bytecode.cvd", "has expired", REQUIREMENT);
    assert_eq!(deployment.published(), image, "{REQUIREMENT}");
}

#[test]
fn an_update_judges_the_certificates_of_the_operator_s_own_databases_as_the_publisher_s() {
    const REQUIREMENT: &str = "An Update Refuses A Database Signed With An Expired Certificate Unless update.allow-expired-database-certificates Is On";
    let deployment = Deployment::new("own-expired-certificate", &["bytecode.cvd"]);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    fs::copy(
        pinned_databases().unwrap().join("bytecode-339.cvd.sign"),
        own.join("bytecode-339.cvd.sign"),
    )
    .unwrap();
    fs::write(own.join("own.ndb"), "Own.Marker:0:*:41424344\n").unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());

    let published = update_at(&deployment, WHILE_VALID, &[&own_setting]);
    assert!(published.status.success(), "{REQUIREMENT}: {published:?}");
    let image = deployment.published();

    let refused = update_at(&deployment, EXPIRED, &[&own_setting]);
    assert_refused_for_its_certificate(&refused, "bytecode.cvd", "has expired", REQUIREMENT);
    assert_eq!(deployment.published(), image, "{REQUIREMENT}");
}

const THE_CLOCK_SAYS_2100: &str = r"#define _GNU_SOURCE
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int clock_gettime(clockid_t clock, struct timespec *moment) {
    int ended = syscall(SYS_clock_gettime, clock, moment);
    if (ended == 0 && clock == CLOCK_REALTIME) moment->tv_sec = 4102444800;
    return ended;
}
";

#[test]
fn debar_update_and_debar_compiler_judge_certificates_by_the_clock_and_say_which_they_allow() {
    const REQUIREMENT: &str = "An Update Refuses A Database Signed With An Expired Certificate Unless update.allow-expired-database-certificates Is On";
    let deployment = Deployment::new("clock-of-2100", &SMALLEST_SIGNED_SET);
    let source = deployment.root.join("clock.c");
    fs::write(&source, THE_CLOCK_SAYS_2100).unwrap();
    let clock = deployment.root.join("clock.so");
    let built = Command::new("g++")
        .args(["-x", "c", "-shared", "-fPIC", "-o"])
        .args([&clock, &source])
        .output()
        .unwrap();
    assert!(built.status.success(), "{REQUIREMENT}: {built:?}");
    let in_2100 = |mut command: Command| command.env("LD_PRELOAD", &clock).output().unwrap();
    let says_which = |stream: &[u8]| {
        text(stream).lines().any(|line| {
            line.contains("bytecode.cvd is used all the same")
                && line.ends_with("clock says 2100-01-01T00:00:00Z")
        })
    };
    let mirror = mirror_serving(
        SMALLEST_SIGNED_SET
            .iter()
            .map(|file| (*file, Served::File(pinned(file))))
            .collect(),
    );
    let mirrors = [mirror.address.as_str()];
    let compile = |settings: &[&str]| {
        let mut command = Command::new(&release_binaries().unwrap().compiler);
        command
            .args(settings)
            .arg("--databases")
            .arg(&deployment.source)
            .arg("--image")
            .arg(deployment.root.join("compiled.image"))
            .arg("--account")
            .arg(deployment.root.join("compiled.json"));
        in_2100(command)
    };

    for refused in [
        in_2100(deployment.command(&[])),
        in_2100(deployment.command_from_mirrors(&mirrors, &["--update.attempts=1"])),
        compile(&[]),
    ] {
        assert_refused_for_its_certificate(&refused, "bytecode.cvd", "has expired", REQUIREMENT);
        assert!(
            text(&refused.stderr).contains("clock says 2100-01-01T00:00:00Z"),
            "{REQUIREMENT}: {refused:?}"
        );
    }
    assert_eq!(deployment.published(), None, "{REQUIREMENT}");

    let compiled = compile(&["--allow-expired-database-certificates"]);
    assert!(
        compiled.status.success() && says_which(&compiled.stderr),
        "{REQUIREMENT}: {compiled:?}"
    );
    for (finds, allowed) in [
        ("published", in_2100(deployment.command(&[ALLOW_EXPIRED]))),
        ("nothing new", in_2100(deployment.command(&[ALLOW_EXPIRED]))),
        (
            "nothing new",
            in_2100(deployment.command_from_mirrors(&mirrors, &[ALLOW_EXPIRED])),
        ),
    ] {
        assert!(
            allowed.status.success()
                && text(&allowed.stdout).contains(finds)
                && says_which(&allowed.stdout),
            "{REQUIREMENT}: {allowed:?}"
        );
    }
}

#[test]
fn a_detached_signature_longer_than_64_kib_or_that_cannot_be_read_is_refused() {
    const REQUIREMENT: &str =
        "A Detached Signature Longer Than 64 KiB, Or That Cannot Be Read, Is Refused";
    let deployment = Deployment::new("signature-length", &SMALLEST_SIGNED_SET);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    let genuine = String::from_utf8(pinned("bytecode-339.cvd.sign")).unwrap();
    let too_long = format!("{genuine}#{}\n", "a".repeat(65_536));
    let cut_short = genuine.trim_end().get(..5_000).unwrap().to_owned();
    for (signature, named) in [
        (
            too_long,
            [
                "bytecode-339.cvd.sign",
                "is larger than the 65536 bytes it may hold",
            ],
        ),
        (
            cut_short,
            ["bytecode.cvd", "SignatureOrCertificateDateUnreadable"],
        ),
    ] {
        fs::write(deployment.source.join("bytecode-339.cvd.sign"), &signature).unwrap();
        let refused = deployment.update(&[ALLOW_EXPIRED]);
        assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
        let compiled = Command::new(&release_binaries().unwrap().compiler)
            .arg("--databases")
            .arg(&deployment.source)
            .arg("--image")
            .arg(deployment.root.join("compiled.image"))
            .arg("--account")
            .arg(deployment.root.join("compiled.json"))
            .output()
            .unwrap();
        assert!(!compiled.status.success(), "{REQUIREMENT}: {compiled:?}");
        for output in [refused, compiled] {
            let message = text(&output.stderr);
            assert!(
                named.iter().all(|named| message.contains(named)),
                "{REQUIREMENT}: {message}"
            );
        }
    }
    let signature = deployment.source.join("bytecode-339.cvd.sign");
    fs::remove_file(&signature).unwrap();
    fs::File::create(&signature)
        .unwrap()
        .set_len(LONGER_THAN_ANY_MACHINE_READS)
        .unwrap();
    let compiled = Command::new(&release_binaries().unwrap().compiler)
        .arg("--databases")
        .arg(&deployment.source)
        .arg("--image")
        .arg(deployment.root.join("compiled-image"))
        .arg("--account")
        .arg(deployment.root.join("compiled-account"))
        .output()
        .unwrap();
    fs::remove_file(&signature).unwrap();
    run(Command::new("mkfifo").arg(&signature)).unwrap();
    let mut without_end = Command::new("cp")
        .arg("/dev/zero")
        .arg(&signature)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let refused = deployment.update(&[]);
    assert!(
        !without_end.wait().unwrap().success(),
        "{REQUIREMENT}: the pipe was read to an end it does not have"
    );
    assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
    for output in [compiled, refused] {
        let message = text(&output.stderr);
        assert!(
            !output.status.success()
                && message.contains("bytecode-339.cvd.sign")
                && message.contains("is larger than the 65536 bytes it may hold"),
            "{REQUIREMENT}: {message}"
        );
    }
    fs::remove_file(&signature).unwrap();
    fs::write(&signature, pinned("bytecode-339.cvd.sign")).unwrap();
    let next = deployment.update(&[]);
    assert_eq!(next.status.code(), Some(0), "{REQUIREMENT}: {next:?}");
}

const LONGER_THAN_ANY_MACHINE_READS: u64 = 1 << 40;

fn in_the_generation_in_use(deployment: &Deployment, file: &str) -> PathBuf {
    let generation = deployment.generation_of_the_published_image().unwrap();
    let databases = generation.join("databases");
    for folder in [&generation, &databases] {
        fs::set_permissions(folder, Permissions::from_mode(0o755)).unwrap();
    }
    generation.join(file)
}

fn spoil_the_held_signature(deployment: &Deployment, longer_than_64_kib: bool) {
    let held = in_the_generation_in_use(deployment, "databases/bytecode-339.cvd.sign");
    fs::remove_file(&held).unwrap();
    if longer_than_64_kib {
        fs::File::create(&held)
            .unwrap()
            .set_len(LONGER_THAN_ANY_MACHINE_READS)
            .unwrap();
    } else {
        fs::write(&held, detached_signature_carrying(17)).unwrap();
    }
}

#[test]
fn a_held_detached_signature_that_is_now_refused_is_replaced_by_the_publisher_s_and_never_by_an_older_database()
 {
    const REQUIREMENT: &str = "A Held Detached Signature That Is Now Refused Is Replaced By The Publisher's, And Never By An Older Database";
    let deployment = Deployment::new("held-signature-refused", &SMALLEST_SIGNED_SET);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let empty = deployment.root.join("empty");
    fs::create_dir(&empty).unwrap();
    let mirror = mirror_serving(
        SMALLEST_SIGNED_SET
            .map(|file| (file, Served::File(pinned(file))))
            .into(),
    );
    let from_the_folder = || deployment.update(&[]);
    let from_the_mirror = || deployment.update_from_mirrors(&[&mirror.address], &[]);
    let sources: [&dyn Fn() -> Output; 2] = [&from_the_folder, &from_the_mirror];

    for update in sources {
        for longer_than_64_kib in [false, true] {
            spoil_the_held_signature(&deployment, longer_than_64_kib);
            let before = deployment.published();
            for file in SMALLEST_SIGNED_SET {
                fs::rename(deployment.source.join(file), empty.join(file)).unwrap();
            }
            let not_offered = deployment.update(&[]);
            for file in SMALLEST_SIGNED_SET {
                fs::rename(empty.join(file), deployment.source.join(file)).unwrap();
            }
            assert_refused_and_unchanged(&deployment, &not_offered, before, REQUIREMENT);
            assert!(
                text(&not_offered.stderr).contains("bytecode"),
                "{REQUIREMENT}: {not_offered:?}"
            );

            let replaced = update();
            assert_eq!(
                replaced.status.code(),
                Some(0),
                "{REQUIREMENT}: {replaced:?}"
            );
            assert_ne!(deployment.published(), before, "{REQUIREMENT}");
            let held = in_the_generation_in_use(&deployment, "databases/bytecode-339.cvd.sign");
            assert_eq!(
                fs::read(held).unwrap(),
                pinned("bytecode-339.cvd.sign"),
                "{REQUIREMENT}"
            );
            let after = deployment.published();
            let again = update();
            assert_eq!(again.status.code(), Some(0), "{REQUIREMENT}: {again:?}");
            assert_eq!(deployment.published(), after, "{REQUIREMENT}");
        }
    }

    spoil_the_held_signature(&deployment, false);
    let record = in_the_generation_in_use(&deployment, "databases.list");
    let of_a_newer_version =
        fs::read_to_string(&record)
            .unwrap()
            .replacen("bytecode 339 ", "bytecode 340 ", 1);
    fs::remove_file(&record).unwrap();
    fs::write(&record, of_a_newer_version).unwrap();
    let before = deployment.published();
    for (update, named) in sources.into_iter().zip([
        "bytecode version 339 is below its floor 340",
        "offers version 339, below the version the current generation holds, 340",
    ]) {
        let older = update();
        assert_refused_and_unchanged(&deployment, &older, before, REQUIREMENT);
        assert!(
            text(&older.stderr).contains(named),
            "{REQUIREMENT}: {older:?}"
        );
    }
}

#[test]
fn a_mirror_without_a_held_database_whose_signature_is_refused_is_passed_over_for_the_next() {
    const REQUIREMENT: &str =
        "A Mirror Without A Held Database Whose Signature Is Refused Is Passed Over For The Next";
    let mut deployment = Deployment::new("held-signature-not-offered", &SMALLEST_SIGNED_SET);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    deployment.given_part_of_the_set = false;
    spoil_the_held_signature(&deployment, false);
    let spoiled = in_the_generation_in_use(&deployment, "databases/bytecode-339.cvd.sign");
    let serving = |files: &[&'static str]| {
        mirror_serving(
            files
                .iter()
                .map(|file| (*file, Served::File(pinned(file))))
                .collect(),
        )
    };
    let without_bytecode = serving(&["daily.cvd", "daily-28165.cvd.sign"]);
    let with_every_one = serving(&[
        "daily.cvd",
        "daily-28165.cvd.sign",
        "bytecode.cvd",
        "bytecode-339.cvd.sign",
    ]);
    let named_optional = ["--update.optional-databases=bytecode,main"];
    let names_what_to_do = |output: &Output| {
        let said = text(&output.stderr);
        said.contains(spoiled.to_str().unwrap())
            && said.contains("take the update from a source that holds bytecode")
    };

    let before = deployment.published();
    for optional in [named_optional, ["--update.optional-databases=main"]] {
        let no_other = deployment.update_from_mirrors(&[&without_bytecode.address], &optional);
        assert_refused_and_unchanged(&deployment, &no_other, before, REQUIREMENT);
        assert!(
            names_what_to_do(&no_other) && !text(&no_other.stderr).contains("does not name it"),
            "{REQUIREMENT}: {no_other:?}"
        );
    }

    let mirrors = [
        without_bytecode.address.as_str(),
        with_every_one.address.as_str(),
    ];
    let mended = deployment.update_from_mirrors(&mirrors, &named_optional);
    assert_eq!(
        mended.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{REQUIREMENT}: {mended:?}"
    );
    assert!(names_what_to_do(&mended), "{REQUIREMENT}: {mended:?}");
    assert_eq!(
        fs::read(in_the_generation_in_use(
            &deployment,
            "databases/bytecode-339.cvd.sign"
        ))
        .unwrap(),
        pinned("bytecode-339.cvd.sign"),
        "{REQUIREMENT}"
    );
    let published = deployment.published();
    let next = deployment.update_from_mirrors(&mirrors, &named_optional);
    assert_eq!(next.status.code(), Some(0), "{REQUIREMENT}: {next:?}");
    assert_eq!(deployment.published(), published, "{REQUIREMENT}");
}

const LONGEST_DETACHED_SIGNATURE: usize = 65_536;
const MOST_INSTRUCTIONS_TO_REFUSE_A_SIGNATURE: u64 = 10_000_000_000;
const MOST_HEAP_BYTES_TO_REFUSE_A_SIGNATURE: u64 = 1_048_576;

fn instructions_and_heap_to_refuse(
    folder: &Path,
    container: &[u8],
    signature: &CostlySignature,
    requirement: &str,
) -> (u64, u64) {
    let databases = folder.join("databases");
    let _ = fs::remove_dir_all(&databases);
    fs::create_dir(&databases).unwrap();
    fs::write(databases.join("bytecode.cvd"), container).unwrap();
    fs::write(databases.join("bytecode-339.cvd.sign"), &signature.file).unwrap();
    let refused_under = |mut counter: Command| {
        let refused = counter
            .arg(&release_binaries().unwrap().compiler)
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(folder.join("image"))
            .arg("--account")
            .arg(folder.join("account"))
            .output()
            .unwrap();
        assert!(
            !refused.status.success() && text(&refused.stderr).contains(signature.refused_for),
            "{requirement}: {refused:?}"
        );
    };
    let profile = folder.join("callgrind.out");
    let mut callgrind = instruction_counter("callgrind");
    callgrind.arg(format!("--callgrind-out-file={}", profile.display()));
    refused_under(callgrind);
    let instructions = fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let profile = folder.join("massif.out");
    let mut massif = instruction_counter("massif");
    massif.arg(format!("--massif-out-file={}", profile.display()));
    refused_under(massif);
    (instructions, peak_heap_of(&profile).unwrap())
}

#[test]
fn refusing_a_detached_signature_of_at_most_64_kib_takes_at_most_a_fixed_amount_of_work_and_memory()
{
    const REQUIREMENT: &str = "Refusing A Detached Signature Of At Most 64 KiB Takes At Most A Fixed Amount Of Work And Memory";
    let folder = scratch_directory("updates-signature-cost").unwrap();
    let container = pinned("bytecode.cvd")[..1_024].to_vec();
    for signature in costly_detached_signatures(&container) {
        let CostlySignature { shape, file, .. } = &signature;
        assert!(
            file.len() <= LONGEST_DETACHED_SIGNATURE,
            "{REQUIREMENT}: {shape}"
        );
        let (instructions, heap) =
            instructions_and_heap_to_refuse(&folder, &container, &signature, REQUIREMENT);
        println!(
            "{shape}: {} bytes, {instructions} instructions, {heap} bytes",
            file.len()
        );
        assert!(
            instructions <= MOST_INSTRUCTIONS_TO_REFUSE_A_SIGNATURE,
            "{REQUIREMENT}: {shape}: {instructions} instructions"
        );
        assert!(
            heap <= MOST_HEAP_BYTES_TO_REFUSE_A_SIGNATURE,
            "{REQUIREMENT}: {shape}: {heap} bytes"
        );
    }
}

#[test]
fn a_mirror_s_detached_signature_longer_than_64_kib_is_ended_there_and_the_next_mirror_is_tried() {
    const REQUIREMENT: &str = "A Mirror's Detached Signature Longer Than 64 KiB Is Ended There, And The Next Mirror Is Tried";
    let (deployment, published) = deployment_holding_main("mirror-signature-length");
    let daily = || ("daily.cvd", Served::File(pinned("daily.cvd")));
    let main = || ("main.cvd", Served::File(pinned("main.cvd")));
    let endless = Served::Endless {
        version_answer: Vec::new(),
    };
    let stated = Served::File(vec![b'#'; 65_537]);
    let refused = [endless, stated].map(|signature| {
        mirror_serving(vec![daily(), ("daily-28165.cvd.sign", signature), main()])
    });
    let good = mirror_serving(vec![
        daily(),
        (
            "daily-28165.cvd.sign",
            Served::File(pinned("daily-28165.cvd.sign")),
        ),
        main(),
    ]);
    let addresses = [&refused[0].address, &refused[1].address].map(String::as_str);

    let alone = deployment.update_from_mirrors(&addresses, &[]);
    assert_refused_and_unchanged(&deployment, &alone, published, REQUIREMENT);
    let with_another =
        deployment.update_from_mirrors(&[addresses[0], addresses[1], &good.address], &[]);
    assert_eq!(
        with_another.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{REQUIREMENT}: {with_another:?}"
    );
    assert_ne!(deployment.published(), published, "{REQUIREMENT}");

    for output in [alone, with_another] {
        let message = text(&output.stderr);
        for address in addresses {
            let named = format!(
                "{address}/daily-28165.cvd.sign: the file is larger than the 65536 bytes it may hold"
            );
            assert!(message.contains(&named), "{REQUIREMENT}: {message}");
        }
    }
    for mirror in refused {
        let asked = mirror
            .requests()
            .iter()
            .filter(|request| request.contains(".cvd.sign"))
            .count();
        assert_eq!(asked, 2, "{REQUIREMENT}: once in each update");
    }
}

#[test]
fn an_expired_certificate_is_allowed_only_on_a_database_that_verifies() {
    const REQUIREMENT: &str = "An Update Refuses A Database Signed With An Expired Certificate Unless update.allow-expired-database-certificates Is On";
    let deployment = Deployment::new("expired-and-changed", &SMALLEST_SIGNED_SET);
    let database = deployment.source.join("bytecode.cvd");
    let mut contents = fs::read(&database).unwrap();
    *contents.last_mut().unwrap() ^= 1;
    fs::remove_file(&database).unwrap();
    fs::write(&database, contents).unwrap();

    let refused = update_at(&deployment, EXPIRED, &[ALLOW_EXPIRED]);

    assert!(!refused.status.success(), "{REQUIREMENT}: {refused:?}");
    assert_eq!(deployment.published(), None, "{REQUIREMENT}");
}

#[test]
fn an_own_file_named_almost_like_a_database_refuses_the_update_and_any_other_left_unread_is_named()
{
    const REQUIREMENT: &str = "An Own File Named Almost Like A Database Refuses The Update, And Any Other Left Unread Is Named";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "own-databases-misnamed",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    let signature = "Own.Marker:0:*:41424344\n";
    fs::write(own.join("own.ndb"), signature).unwrap();
    fs::write(own.join("README.txt"), "notes\n").unwrap();
    let published = deployment.update(&[&own_setting]);
    assert_eq!(
        published.status.code(),
        Some(0),
        "{REQUIREMENT}: {published:?}"
    );
    assert!(
        text(&published.stdout).contains(
            "not read from update.own-databases, since their names are no database's: README.txt\n"
        ),
        "{REQUIREMENT}: {published:?}"
    );
    let before = deployment.published();

    for name in ["other.ndb.txt", "other.ndb "] {
        let misnamed = own.join(name);
        fs::write(&misnamed, signature).unwrap();
        let refused = deployment.update(&[&own_setting]);
        fs::remove_file(&misnamed).unwrap();
        assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
        assert!(
            text(&refused.stderr).contains(name),
            "{REQUIREMENT}: {refused:?}"
        );
    }
}

const NO_OWN_DATABASE: &str = "holds no signature database";
const ABOUT_TO_PUBLISH_WITHOUT: &str =
    "the image about to be published is without own databases the generation before it held:";
const PUBLISHED_WITHOUT: &str =
    "the image was published all the same: see the warning above about own databases";

fn own_hash_signature(object: &[u8], name: &str) -> String {
    let digest = acceptance::lowercase_hex(&Md5::digest(object));
    format!("{digest}:{}:{name}\n", object.len())
}

fn assert_published_without(warned: &Output, names: &str, requirement: &str) {
    assert_eq!(
        warned.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{requirement}: {warned:?}"
    );
    let said = text(&warned.stderr);
    assert!(
        text(&warned.stdout).contains("published generation")
            && said.contains(&format!("warning: {ABOUT_TO_PUBLISH_WITHOUT} {names};"))
            && said.contains(&format!("warning: {PUBLISHED_WITHOUT}")),
        "{requirement}: {warned:?}"
    );
}

#[test]
fn an_update_whose_own_databases_folder_holds_no_database_is_refused() {
    const REQUIREMENT: &str =
        "An Update Whose update.own-databases Folder Holds No Database Is Refused";
    let (deployment, own, own_setting) =
        deployment_with_own_databases("own-databases-none", Deployment::new, &SMALLEST_SIGNED_SET);
    let assert_refused_for_the_folder = |refused: &Output, before| {
        assert_refused_and_unchanged(&deployment, refused, before, REQUIREMENT);
        let said = text(&refused.stderr);
        assert!(
            said.contains(NO_OWN_DATABASE)
                && said.contains(&format!("update.own-databases, {},", own.display()))
                && said.contains("leave the setting out"),
            "{REQUIREMENT}: {said}"
        );
    };
    let first = deployment.update(&[&own_setting]);
    assert_refused_for_the_folder(&first, None);

    let database = own.join("own.hdb");
    let signature = own_hash_signature(OWN_OBJECT, OWN_SIGNATURE_NAME);
    fs::write(&database, &signature).unwrap();
    let published = deployment.update(&[&own_setting]);
    assert_eq!(
        published.status.code(),
        Some(0),
        "{REQUIREMENT}: {published:?}"
    );
    let before = deployment.published();

    fs::remove_file(&database).unwrap();
    assert_refused_for_the_folder(&deployment.update(&[&own_setting]), before);
    for name in ["README.txt", "own-1.cvd.sign"] {
        fs::write(own.join(name), "no database\n").unwrap();
        assert_refused_for_the_folder(&deployment.update(&[&own_setting]), before);
    }
    assert_eq!(
        deployment.scan(OWN_OBJECT).status.code(),
        Some(DETECTED),
        "{REQUIREMENT}"
    );

    let misnamed = own.join("own.hdb.old");
    fs::write(&misnamed, &signature).unwrap();
    let refused = deployment.update(&[&own_setting]);
    assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains("own.hdb.old")
            && !text(&refused.stderr).contains(NO_OWN_DATABASE),
        "{REQUIREMENT}: {refused:?}"
    );
    fs::remove_file(&misnamed).unwrap();

    let mirror = mirror_serving(Vec::new());
    let from_a_mirror = deployment.update_from_mirrors(&[&mirror.address], &[&own_setting]);
    assert_refused_for_the_folder(&from_a_mirror, before);
    assert_eq!(mirror.requests().len(), 0, "{REQUIREMENT}");

    fs::write(&database, &signature).unwrap();
    let back = deployment.update(&[&own_setting]);
    assert_eq!(back.status.code(), Some(0), "{REQUIREMENT}: {back:?}");
}

#[test]
fn an_update_that_publishes_without_an_own_database_the_generation_in_use_held_warns_once() {
    const REQUIREMENT: &str =
        "An Update That Publishes Without An Own Database The Generation In Use Held Warns Once";
    let (deployment, own, own_setting) =
        deployment_with_own_databases("own-databases-lost", Deployment::new, &SMALLEST_SIGNED_SET);
    let assert_silent = |updated: &Output, outcome: &str| {
        assert_eq!(updated.status.code(), Some(0), "{REQUIREMENT}: {updated:?}");
        assert!(
            text(&updated.stdout).contains(outcome)
                && !text(&updated.stderr).contains("own databases"),
            "{REQUIREMENT}: {updated:?}"
        );
    };
    let assert_warned_once = |settings: &[&str], names: &str| {
        assert_published_without(&deployment.update(settings), names, REQUIREMENT);
        assert_silent(&deployment.update(settings), "nothing new");
    };
    let hash = own.join("own.hdb");
    fs::write(&hash, own_hash_signature(OWN_OBJECT, OWN_SIGNATURE_NAME)).unwrap();
    fs::write(own.join("own.ndb"), "Own.Marker:0:*:41424344\n").unwrap();
    fs::write(own.join("README.txt"), "notes\n").unwrap();
    assert_silent(&deployment.update(&[&own_setting]), "published generation");

    fs::write(own.join("own.ndb"), "Own.Marker:0:*:45464748\n").unwrap();
    fs::remove_file(own.join("README.txt")).unwrap();
    assert_silent(&deployment.update(&[&own_setting]), "published generation");

    let elsewhere = deployment.root.join("elsewhere");
    fs::rename(&own, &elsewhere).unwrap();
    let moved = format!("--update.own-databases={}", elsewhere.display());
    assert_silent(&deployment.update(&[&moved]), "nothing new");
    fs::rename(&elsewhere, &own).unwrap();

    rewrite_in_place(&deployment.image_path, with_an_older_layout_version);
    fs::remove_file(&hash).unwrap();
    assert_warned_once(&[&own_setting], "own.hdb");
    assert_eq!(
        deployment.scan(OWN_OBJECT).status.code(),
        Some(0),
        "{REQUIREMENT}"
    );

    fs::rename(own.join("own.ndb"), own.join("renamed.ndb")).unwrap();
    assert_warned_once(&[&own_setting], "own.ndb");

    fs::write(&hash, own_hash_signature(OWN_OBJECT, OWN_SIGNATURE_NAME)).unwrap();
    assert_silent(&deployment.update(&[&own_setting]), "published generation");
    assert_warned_once(&[], "own.hdb, renamed.ndb");
}

#[test]
fn an_update_does_not_warn_of_an_own_file_that_held_only_programs_that_never_run() {
    const REQUIREMENT: &str =
        "An Update That Publishes Without An Own Database The Generation In Use Held Warns Once";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "own-databases-that-never-detect",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    let start_up = that_turns_every_program_off(START_UP, "");
    let on_metadata = that_turns_every_program_off(METADATA_HOOK, "");
    let marker = "Own.Marker:0:*:41424344\n";
    let container = |members: &[(&str, &[u8])]| unsigned_container("own", 1, members, 0);
    fs::write(own.join("stays.ndb"), marker).unwrap();
    fs::write(own.join("start-up.cbc"), &start_up).unwrap();
    fs::write(own.join("metadata.cbc"), &on_metadata).unwrap();
    fs::write(
        own.join("never.cud"),
        container(&[
            ("first.cbc", start_up.as_bytes()),
            ("second.cbc", on_metadata.as_bytes()),
        ]),
    )
    .unwrap();
    fs::write(
        own.join("mixed.cud"),
        container(&[
            ("third.cbc", start_up.as_bytes()),
            ("third.ndb", marker.as_bytes()),
        ]),
    )
    .unwrap();
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");

    for name in ["start-up.cbc", "metadata.cbc", "never.cud"] {
        fs::remove_file(own.join(name)).unwrap();
    }
    let without_the_programs = deployment.update(&[&own_setting]);

    assert_eq!(
        without_the_programs.status.code(),
        Some(0),
        "{REQUIREMENT}: {without_the_programs:?}"
    );
    assert!(
        text(&without_the_programs.stdout).contains("published generation")
            && !text(&without_the_programs.stderr).contains("own databases"),
        "{REQUIREMENT}: {without_the_programs:?}"
    );

    fs::write(own.join("start-up.cbc"), &start_up).unwrap();
    let again = deployment.update(&[&own_setting]);
    assert_eq!(again.status.code(), Some(0), "{REQUIREMENT}: {again:?}");
    fs::remove_file(own.join("start-up.cbc")).unwrap();
    fs::remove_file(own.join("mixed.cud")).unwrap();
    let without_a_detecting_one = deployment.update(&[&own_setting]);
    assert_published_without(&without_a_detecting_one, "mixed.cud", REQUIREMENT);
}

#[test]
fn an_update_names_every_own_database_that_is_gone_before_the_new_image_is_in_place() {
    const REQUIREMENT: &str =
        "An Update Names Every Own Database That Is Gone Before The New Image Is In Place";
    const MORE_NAMES_THAN_A_PIPE_HOLDS: usize = 400;
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "own-databases-named-before",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    fs::write(own.join("held.ndb"), "Own.Held:0:*:45464748\n").unwrap();
    let names: Vec<String> = (0..MORE_NAMES_THAN_A_PIPE_HOLDS)
        .map(|number| format!("{number:0200}.hdb"))
        .collect();
    for name in &names {
        fs::write(
            own.join(name),
            own_hash_signature(OWN_OBJECT, OWN_SIGNATURE_NAME),
        )
        .unwrap();
    }
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    for name in &names {
        fs::remove_file(own.join(name)).unwrap();
    }

    let mut update = deployment
        .command(&[&own_setting])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said_first = [0; 256];
    let mut errors = update.stderr.take().unwrap();
    errors.read_exact(&mut said_first).unwrap();
    let in_place_while_it_warns = deployment.published();
    update.kill().unwrap();
    update.wait().unwrap();
    assert!(
        text(&said_first).contains(ABOUT_TO_PUBLISH_WITHOUT),
        "{REQUIREMENT}: {}",
        text(&said_first)
    );
    assert_eq!(in_place_while_it_warns, before, "{REQUIREMENT}");
    assert_eq!(deployment.published(), before, "{REQUIREMENT}");

    let next = deployment.update(&[&own_setting]);
    assert_published_without(&next, &names.join(", "), REQUIREMENT);
}

#[test]
fn an_update_with_no_image_in_use_compares_own_databases_with_the_newest_published_generation() {
    const REQUIREMENT: &str = "An Update With No Image In Use Compares Own Databases With The Newest Published Generation";
    const REPLACE: &str = "--replace-unaccounted-image";
    let (mut deployment, own, own_setting) = deployment_with_own_databases(
        "own-databases-no-image",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    let assert_silent = |updated: &Output| {
        assert_eq!(updated.status.code(), Some(0), "{REQUIREMENT}: {updated:?}");
        assert!(
            text(&updated.stdout).contains("published generation")
                && !text(&updated.stderr).contains("own databases"),
            "{REQUIREMENT}: {updated:?}"
        );
    };
    let hash = own.join("own.hdb");
    let signature = own_hash_signature(OWN_OBJECT, OWN_SIGNATURE_NAME);
    fs::write(&hash, &signature).unwrap();
    fs::write(own.join("held.ndb"), "Own.Held:0:*:45464748\n").unwrap();
    assert_silent(&deployment.update(&[&own_setting]));

    fs::remove_file(&hash).unwrap();
    fs::remove_file(&deployment.image_path).unwrap();
    let removed = deployment.update(&[&own_setting]);
    assert_published_without(&removed, "own.hdb", REQUIREMENT);

    fs::remove_file(&deployment.image_path).unwrap();
    assert_silent(&deployment.update(&[&own_setting]));

    fs::write(&hash, &signature).unwrap();
    assert_silent(&deployment.update(&[&own_setting]));
    fs::remove_file(&hash).unwrap();
    fs::remove_file(&deployment.image_path).unwrap();
    fs::write(&deployment.image_path, "another file").unwrap();
    let replaced = deployment.update(&[&own_setting, REPLACE]);
    assert_published_without(&replaced, "own.hdb", REQUIREMENT);

    let never_put_in_place = deployment.generation_of_the_published_image().unwrap();
    fs::remove_file(never_put_in_place.with_extension("published")).unwrap();
    fs::remove_file(&deployment.image_path).unwrap();
    let after_one_never_put_in_place = deployment.update(&[&own_setting]);
    assert_published_without(&after_one_never_put_in_place, "own.hdb", REQUIREMENT);

    let held = deployment
        .generation_of_the_published_image()
        .unwrap()
        .join("own-databases");
    fs::rename(&held, deployment.root.join("own-databases-lost")).unwrap();
    fs::remove_file(&deployment.image_path).unwrap();
    let nothing_to_compare_with = deployment.update(&[&own_setting]);
    assert_eq!(
        nothing_to_compare_with.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{REQUIREMENT}: {nothing_to_compare_with:?}"
    );
    let said = text(&nothing_to_compare_with.stderr);
    assert!(
        said.contains("could not be compared")
            && said.contains(held.to_str().unwrap())
            && said.contains(PUBLISHED_WITHOUT),
        "{REQUIREMENT}: {nothing_to_compare_with:?}"
    );
    let next = deployment.update(&[&own_setting]);
    assert_eq!(next.status.code(), Some(0), "{REQUIREMENT}: {next:?}");

    deployment.directory = deployment.root.join("started-anew");
    fs::create_dir(&deployment.directory).unwrap();
    fs::set_permissions(&deployment.directory, Permissions::from_mode(0o755)).unwrap();
    assert_silent(&deployment.update(&[REPLACE]));
}

#[test]
fn an_update_names_what_it_did_not_read_of_an_own_ioc_file() {
    const REQUIREMENT: &str = "An Update Names What It Did Not Read Of An Own .ioc File";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "own-indicators-not-read",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    let hash = "44d88612fea8a8f36de82e1278abb02f";
    let start = format!(
        "<ioc><Indicator><IndicatorItem><Content type=\"md5\">{hash}</Content></IndicatorItem>"
    );
    fs::write(own.join("cut.ioc"), format!("{start}\n")).unwrap();
    fs::write(
        own.join("whole.ioc"),
        format!("{start}</Indicator></ioc>\n"),
    )
    .unwrap();
    fs::write(own.join("without.ioc"), "<ioc/>\n").unwrap();

    let published = deployment.update(&[&own_setting]);
    assert_eq!(
        published.status.code(),
        Some(0),
        "{REQUIREMENT}: {published:?}"
    );
    let said = text(&published.stdout);
    for line in [
        "debar: cut.ioc line 2: the document ends within an element; what follows is not read\n",
        "debar: no hash of a file is read from without.ioc, so nothing there detects\n",
    ] {
        assert_eq!(said.matches(line).count(), 1, "{REQUIREMENT}: {said}");
    }
    assert!(!said.contains("whole.ioc"), "{REQUIREMENT}: {said}");
}

#[test]
fn an_update_whose_own_databases_turn_switches_off_says_which() {
    const REQUIREMENT: &str = "An Update Whose Own Databases Turn Switches Off Says Which";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "own-databases-switching-off",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    fs::write(
        own.join("own.ldb"),
        "Own.Expression;Engine:81-255,Target:0;0&1;41424344;0/word/\n",
    )
    .unwrap();
    fs::write(own.join("own.cfg"), "ARCHIVE:0x3ffffffe\nPCRE:0x6\n").unwrap();

    let published = deployment.update(&[&own_setting]);
    assert_eq!(
        published.status.code(),
        Some(0),
        "{REQUIREMENT}: {published:?}"
    );
    let said = text(&published.stdout);
    for line in [
        "debar: own.cfg line 1 turns off archive-rar, so Debar scans less\n",
        "debar: own.cfg line 2 turns off regular-expression-support, so Debar scans less\n",
    ] {
        assert_eq!(said.matches(line).count(), 1, "{REQUIREMENT}: {said}");
    }

    let kept = deployment.published();
    let again = deployment.update(&[&own_setting]);
    assert_eq!(again.status.code(), Some(0), "{REQUIREMENT}: {again:?}");
    assert!(
        text(&again.stdout).contains("nothing new"),
        "{REQUIREMENT}: {again:?}"
    );
    assert_eq!(deployment.published(), kept, "{REQUIREMENT}");
}

#[test]
fn a_link_or_a_folder_in_update_own_databases_refuses_the_update() {
    const REQUIREMENT: &str = "A Link Or A Folder In update.own-databases Refuses The Update";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "own-databases-linked",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    fs::write(own.join("held.ndb"), "Own.Held:0:*:45464748\n").unwrap();
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    let elsewhere = deployment.root.join("elsewhere.ndb");
    fs::write(&elsewhere, "Own.Marker:0:*:41424344\n").unwrap();
    let entry = own.join("own.ndb");

    std::os::unix::fs::symlink(&elsewhere, &entry).unwrap();
    let linked = deployment.update(&[&own_setting]);
    fs::remove_file(&entry).unwrap();
    fs::create_dir(&entry).unwrap();
    let nested = deployment.update(&[&own_setting]);

    for refused in [linked, nested] {
        assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
        assert!(
            text(&refused.stderr).contains("own.ndb is not a regular file or a pipe"),
            "{REQUIREMENT}: {refused:?}"
        );
    }
}

#[test]
fn a_change_to_update_own_databases_alone_publishes_a_new_generation() {
    const REQUIREMENT: &str = "A Change To update.own-databases Alone Publishes A New Generation";
    let deployment = Deployment::new("own-databases", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    fs::write(own.join("held.ndb"), "Own.Held:0:*:45464748\n").unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();

    let digest = acceptance::lowercase_hex(&Md5::digest(OWN_OBJECT));
    fs::write(
        own.join("own.hdb"),
        format!("{digest}:{}:{OWN_SIGNATURE_NAME}\n", OWN_OBJECT.len()),
    )
    .unwrap();
    let second = deployment.update(&[&own_setting]);
    assert_eq!(second.status.code(), Some(0), "{REQUIREMENT}: {second:?}");
    assert!(
        text(&second.stdout).contains("published generation"),
        "{REQUIREMENT}"
    );
    assert_ne!(deployment.published(), before, "{REQUIREMENT}");
    let scanned = deployment.scan(OWN_OBJECT);
    assert_eq!(scanned.status.code(), Some(DETECTED), "{REQUIREMENT}");
    assert!(
        text(&scanned.stdout).contains(OWN_SIGNATURE_NAME),
        "{REQUIREMENT}"
    );
}

#[test]
fn an_update_rebuilds_an_image_this_scanner_cannot_read_from_the_databases_it_holds() {
    const REQUIREMENT: &str =
        "An Update Rebuilds An Image This Scanner Cannot Read From The Databases It Holds";
    let deployment = Deployment::new("unreadable-image", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    fs::write(
        own.join("own.hdb"),
        "44d88612fea8a8f36de82e1278abb02f:68:Debar.Own.Eicar\n",
    )
    .unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");

    let current = deployment.update(&[&own_setting]);
    assert_eq!(current.status.code(), Some(0), "{REQUIREMENT}: {current:?}");
    assert!(
        text(&current.stdout).contains("nothing new"),
        "{REQUIREMENT}: {current:?}"
    );

    let rewrites: [(&str, ImageRewrite, &str); 2] = [
        (
            "older layout",
            with_an_older_layout_version,
            "this build reads version",
        ),
        ("damaged", without_its_last_byte, "bytes long"),
    ];
    for (case, rewrite, reason) in rewrites {
        let before = deployment.published();
        rewrite_in_place(&deployment.image_path, rewrite);
        let refused = deployment.scan(EICAR);
        assert_ne!(
            refused.status.code(),
            Some(DETECTED),
            "{REQUIREMENT}: {case}: {refused:?}"
        );
        if case == "older layout" {
            assert!(
                text(&refused.stderr).contains("run `debar update`"),
                "{REQUIREMENT}: {refused:?}"
            );
        }

        let rebuilt = deployment.update(&[&own_setting]);
        assert_eq!(
            rebuilt.status.code(),
            Some(0),
            "{REQUIREMENT}: {case}: {rebuilt:?}"
        );
        let said = text(&rebuilt.stdout);
        assert!(
            said.contains("published generation")
                && said.contains("replacing an image this scanner cannot read")
                && said.contains(reason),
            "{REQUIREMENT}: {case}: {rebuilt:?}"
        );
        assert_ne!(deployment.published(), before, "{REQUIREMENT}: {case}");
        let scanned = deployment.scan_through_image_path(EICAR);
        assert_eq!(
            scanned.status.code(),
            Some(DETECTED),
            "{REQUIREMENT}: {case}: {scanned:?}"
        );
    }
}

const LAYOUT_VERSION_FIELD: std::ops::Range<usize> = 8..12;

type ImageRewrite = fn(&[u8]) -> Vec<u8>;

fn with_an_older_layout_version(image: &[u8]) -> Vec<u8> {
    let mut rewritten = image.to_vec();
    let found = u32::from_le_bytes(image[LAYOUT_VERSION_FIELD].try_into().unwrap());
    rewritten[LAYOUT_VERSION_FIELD].copy_from_slice(&(found - 1).to_le_bytes());
    rewritten
}

fn without_its_last_byte(image: &[u8]) -> Vec<u8> {
    image[..image.len() - 1].to_vec()
}

fn rewrite_in_place(image_path: &Path, rewrite: ImageRewrite) {
    let image = rewrite(&fs::read(image_path).unwrap());
    let mode = fs::metadata(image_path).unwrap().permissions().mode();
    fs::set_permissions(image_path, Permissions::from_mode(0o600)).unwrap();
    fs::write(image_path, image).unwrap();
    fs::set_permissions(image_path, Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_folder_read_that_does_not_return_fails_the_update_within_update_download_time() {
    const REQUIREMENT: &str =
        "A Folder Read That Does Not Return Fails The Update Within update.download-time";
    let deployment = Deployment::new("stalled-read", &[]);
    let never_written = deployment.source.join("daily.cvd");
    run(Command::new("mkfifo").arg(&never_written)).unwrap();
    let started = Instant::now();
    let output = deployment.update(&["--update.download-time=1s"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(started.elapsed() < Duration::from_secs(30), "{REQUIREMENT}");
    assert!(
        text(&output.stderr).contains("did not finish within 1 s"),
        "{REQUIREMENT}: {output:?}"
    );

    fs::remove_file(&never_written).unwrap();
    let next = deployment.update(&[]);
    assert!(
        !text(&next.stderr).contains("holds the lock"),
        "{REQUIREMENT}: {next:?}"
    );

    let deployment = Deployment::new("several-slow", &[]);
    let pinned = pinned_databases().unwrap();
    let mut writers = Vec::new();
    for database in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
        let pipe = deployment.source.join(database);
        run(Command::new("mkfifo").arg(&pipe)).unwrap();
        let writing_a_header_two_seconds_after_it_is_opened = format!(
            "exec 3> '{}'; sleep 2; head -c 512 '{}' >&3",
            pipe.display(),
            pinned.join(database).display()
        );
        writers.push(
            Command::new("sh")
                .arg("-c")
                .arg(writing_a_header_two_seconds_after_it_is_opened)
                .spawn()
                .unwrap(),
        );
    }
    let output = deployment.update(&["--update.download-time=3s"]);
    for mut writer in writers {
        let _ = writer.kill();
        let _ = writer.wait();
    }
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("did not finish within 3 s"),
        "{REQUIREMENT}: each read finishes within update.download-time, but not all of them: {output:?}"
    );

    let deployment = Deployment::new("unread-files", &SMALLEST_SIGNED_SET);
    for never_read in ["notes.txt", "daily-1.cdiff", "other-1.cvd.sign"] {
        run(Command::new("mkfifo").arg(deployment.source.join(never_read))).unwrap();
    }
    let output = deployment.update(&["--update.download-time=60s"]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
}

#[test]
fn an_update_refuses_folders_other_users_could_write_and_runs_only_once_at_a_time() {
    const REQUIREMENT: &str =
        "An Update Refuses Folders Other Users Could Write, And Runs Only Once At A Time";
    let deployment = Deployment::new("folders-and-locks", &SMALLEST_SIGNED_SET);
    fs::set_permissions(&deployment.directory, Permissions::from_mode(0o777)).unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains(&deployment.directory.display().to_string()),
        "{REQUIREMENT}: {output:?}"
    );

    fs::set_permissions(&deployment.directory, Permissions::from_mode(0o755)).unwrap();
    let lock_file = deployment.directory.join("lock");
    let held = File::create(&lock_file).unwrap();
    held.lock().unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("holds the lock"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn an_update_keeps_the_current_generation_and_the_newest_update_keep_previous_before_it() {
    const REQUIREMENT: &str =
        "An Update Keeps The Current Generation And The Newest update.keep-previous Before It";
    let deployment = Deployment::new("keep-previous", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let generations_folder = deployment.directory.join("generations");
    let generations = || {
        let mut names: Vec<String> = fs::read_dir(&generations_folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.len() == 20)
            .collect();
        names.sort();
        names
    };
    let mut round = 0_u32;
    let mut update = || {
        round += 1;
        fs::write(
            own.join("own.hdb"),
            format!("{}:{round}:{OWN_SIGNATURE_NAME}.{round}\n", "0".repeat(32)),
        )
        .unwrap();
        let output = deployment.update(&[&own_setting]);
        assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
        let current = deployment
            .generation_of_the_published_image()
            .expect(REQUIREMENT);
        current.file_name().unwrap().to_str().unwrap().to_owned()
    };

    let first = update();
    let left_by_a_crash = "00000000000000000009";
    fs::create_dir(generations_folder.join(left_by_a_crash)).unwrap();
    let second = update();
    assert_eq!(
        generations(),
        [first.clone(), second.clone()],
        "{REQUIREMENT}: the generation served at the start stays, the newer leftover goes"
    );

    let third = update();
    assert_eq!(
        generations(),
        [second.clone(), third.clone()],
        "{REQUIREMENT}"
    );

    let put_back = generations_folder
        .join(&second)
        .join("compiled")
        .join("image");
    let link = deployment.root.join("put-back-link");
    fs::hard_link(&put_back, &link).unwrap();
    fs::rename(&link, &deployment.image_path).unwrap();
    assert_eq!(
        deployment.generation_of_the_published_image(),
        Some(generations_folder.join(&second)),
        "{REQUIREMENT}: a kept generation's image linked back at image.path makes it current"
    );
    let fourth = update();
    assert_eq!(
        generations(),
        [second, fourth],
        "{REQUIREMENT}: the generation the operator's infrastructure put back stays, the newer {third} goes"
    );
}

#[test]
fn in_a_shared_folder_an_update_removes_no_generation_until_update_keep_replaced_images_for_has_passed_since_its_image_was_replaced()
 {
    const REQUIREMENT: &str = "In A Shared Folder, An Update Removes No Generation Until update.keep-replaced-images-for Has Passed Since Its Image Was Replaced";
    const SHARED: &str = "--image.shared-folder-written-only-by-updater=true";
    const NONE_BY_COUNT: &str = "--update.keep-previous=0";
    const AN_HOUR: &str = "--update.keep-replaced-images-for=60min";
    let deployment = Deployment::new("keep-replaced", &["main.cvd", "main-63.cvd.sign"]);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let generations_folder = deployment.directory.join("generations");
    let generations = || {
        let mut names: Vec<String> = fs::read_dir(&generations_folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.len() == 20)
            .collect();
        names.sort();
        names
    };
    let mut round = 0_u32;
    let mut update = |settings: &[&str]| {
        round += 1;
        fs::write(
            own.join("own.hdb"),
            format!("{}:{round}:{OWN_SIGNATURE_NAME}.{round}\n", "0".repeat(32)),
        )
        .unwrap();
        let mut all = vec![own_setting.as_str(), NONE_BY_COUNT];
        all.extend_from_slice(settings);
        let output = deployment.update(&all);
        assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
        let current = deployment
            .generation_of_the_published_image()
            .expect(REQUIREMENT);
        current.file_name().unwrap().to_str().unwrap().to_owned()
    };

    let first = update(&[SHARED, AN_HOUR]);
    let second = update(&[SHARED, AN_HOUR]);
    let never_published = "00000000000000000009";
    fs::create_dir(generations_folder.join(never_published)).unwrap();
    let third = update(&[SHARED, AN_HOUR]);
    assert_eq!(
        generations(),
        [first.clone(), second.clone(), third.clone()],
        "{REQUIREMENT}: replaced images within the time are kept, and the one never published goes"
    );

    let two_hours_ago = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * 60 * 60;
    for long_replaced in [&first, &second] {
        let replaced_at = generations_folder.join(format!("{long_replaced}.replaced"));
        fs::remove_file(&replaced_at).unwrap();
        fs::write(&replaced_at, two_hours_ago.to_string()).unwrap();
    }
    let fourth = update(&[SHARED, AN_HOUR]);
    assert_eq!(
        generations(),
        [third.clone(), fourth.clone()],
        "{REQUIREMENT}: once the time has passed, update.keep-previous alone decides; {third}, replaced just now, stays"
    );

    let fifth = update(&[AN_HOUR]);
    assert_eq!(
        generations(),
        [fifth],
        "{REQUIREMENT}: with the shared folder undeclared, {third} and {fourth} are not kept by time"
    );
    let times_replaced_left: Vec<String> = fs::read_dir(&generations_folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".replaced"))
        .collect();
    assert_eq!(
        times_replaced_left,
        Vec::<String>::new(),
        "{REQUIREMENT}: nothing is recorded for the generations removed, or while the folder is undeclared"
    );
}

#[test]
fn an_update_ended_at_any_moment_leaves_image_path_naming_one_whole_generation_s_image() {
    const REQUIREMENT: &str =
        "An Update Ended At Any Moment Leaves image.path Naming One Whole Generation's Image";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "ended-at-any-moment",
        Deployment::compiling_for_real,
        &SMALLEST_SIGNED_SET,
    );
    for (round, delay) in [5u64, 15, 30, 60, 120, 250].into_iter().enumerate() {
        fs::write(
            own.join("own.hdb"),
            format!("{round:032x}:1:Debar.Round.{round}\n"),
        )
        .unwrap();
        end_an_update_after(&deployment, &own_setting, delay);
        assert!(
            names_one_whole_generation(&deployment),
            "{REQUIREMENT}: after {delay} ms"
        );
    }
    let finished = deployment.update(&[&own_setting]);
    assert_eq!(
        finished.status.code(),
        Some(0),
        "{REQUIREMENT}: {finished:?}"
    );
    assert!(names_one_whole_generation(&deployment), "{REQUIREMENT}");

    for (round, delay) in [15u64, 30, 60, 120].into_iter().enumerate() {
        fs::write(
            own.join("own.hdb"),
            format!("{round:032x}:2:Debar.Replacing.{round}\n"),
        )
        .unwrap();
        let baseline = deployment.generation_of_the_published_image().unwrap();
        end_an_update_after(&deployment, &own_setting, delay);
        let left = deployment.generation_of_the_published_image();
        assert!(
            left.is_some_and(|left| left >= baseline) && names_one_whole_generation(&deployment),
            "{REQUIREMENT}: replacing a published generation, after {delay} ms"
        );
    }
}

#[test]
fn an_update_ended_at_a_compile_milestone_leaves_the_published_image() {
    const REQUIREMENT: &str =
        "An Update Ended At Any Moment Leaves image.path Naming One Whole Generation's Image";
    let (deployment, own, own_setting) = deployment_with_own_databases(
        "ended-at-a-milestone",
        Deployment::new,
        &SMALLEST_SIGNED_SET,
    );
    fs::write(own.join("own.ndb"), "Own.Marker:0:*:41424344\n").unwrap();
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");

    let binaries = release_binaries().unwrap();
    let programs = deployment.root.join("programs");
    let milestones = deployment.root.join("milestones");
    for folder in [&programs, &milestones] {
        fs::create_dir(folder).unwrap();
    }
    let debar = programs.join("debar");
    copy_program(&binaries.debar, &debar);
    let compiler = programs.join("debar-compiler");
    for (round, milestone) in ["compiling", "compiled"].into_iter().enumerate() {
        fs::write(
            own.join("own.hdb"),
            format!("{round:032x}:3:Debar.Milestone.{round}\n"),
        )
        .unwrap();
        write_program(
            &compiler,
            &compiler_that_pauses(&binaries.compiler, &milestones, milestone),
        );
        let baseline = deployment.published();
        let mut child = deployment
            .command_of(&debar, &[&own_setting])
            .spawn()
            .unwrap();
        let reached = milestones.join(milestone);
        while !reached.exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "{REQUIREMENT}: the update ended before {milestone}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert_no_compile_is_left(&deployment);
        fs::write(milestones.join(format!("{milestone}.stop")), b"").unwrap();
        assert_eq!(
            deployment.published(),
            baseline,
            "{REQUIREMENT}: killed at {milestone}"
        );
        assert!(
            names_one_whole_generation(&deployment),
            "{REQUIREMENT}: killed at {milestone}"
        );
    }
}

fn deployment_with_own_databases(
    test: &str,
    deployment_of: fn(&str, &[&str]) -> Deployment,
    files: &[&str],
) -> (Deployment, PathBuf, String) {
    let deployment = deployment_of(test, files);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    (deployment, own, own_setting)
}

fn names_one_whole_generation(deployment: &Deployment) -> bool {
    match deployment.published() {
        None => true,
        Some(_) => deployment
            .generation_of_the_published_image()
            .is_some_and(|generation| {
                generation.join("databases").join("bytecode.cvd").is_file()
                    && generation.join("databases.list").is_file()
            }),
    }
}

fn end_an_update_after(deployment: &Deployment, own_setting: &str, delay: u64) {
    let mut child = deployment.command(&[own_setting]).spawn().unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(delay) {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = child.kill();
    child.wait().unwrap();
    assert_no_compile_is_left(deployment);
}

const NO_SUCH_PROCESS: i32 = 3;

fn is_a_process(entry: &Path) -> bool {
    entry
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.parse::<u32>().is_ok())
}

fn command_line(process: &Path) -> Vec<u8> {
    match fs::read(process.join("cmdline")) {
        Ok(command) => command,
        Err(error) => {
            assert!(
                error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(NO_SUCH_PROCESS),
                "cannot tell whether {} is a compile: {error}",
                process.display()
            );
            Vec::new()
        }
    }
}

fn assert_no_compile_is_left(deployment: &Deployment) {
    let root = deployment.root.as_os_str().as_encoded_bytes();
    let left_running = || {
        fs::read_dir("/proc")
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|entry| is_a_process(entry))
            .any(|process| {
                command_line(&process)
                    .windows(root.len())
                    .any(|bytes| bytes == root)
            })
    };
    let killed = Instant::now();
    while left_running() {
        assert!(
            killed.elapsed() < Duration::from_secs(10),
            "a compile outlived the update that started it"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_update_refuses_to_publish_over_an_image_no_generation_in_update_directory_accounts_for() {
    const REQUIREMENT: &str =
        "An Update Refuses To Publish Over An Image No Generation In update.directory Accounts For";
    let first = Deployment::new("first-store", &SMALLEST_SIGNED_SET);
    let output = first.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let published = first.published();

    let second = Deployment::new("second-store", &SMALLEST_SIGNED_SET);
    let shared_image_path = format!("--image.path={}", first.image_path.display());
    let refused = second.update(&[&shared_image_path]);
    assert_eq!(
        refused.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(
        text(&refused.stderr).contains("--replace-unaccounted-image"),
        "{REQUIREMENT}: {refused:?}"
    );
    assert_eq!(first.published(), published, "{REQUIREMENT}");

    let replaced = second.update(&[&shared_image_path, "--replace-unaccounted-image"]);
    assert_eq!(
        replaced.status.code(),
        Some(0),
        "{REQUIREMENT}: {replaced:?}"
    );
    assert_ne!(first.published(), published, "{REQUIREMENT}");

    let onto_a_fifo = Deployment::new("fifo-in-the-way", &SMALLEST_SIGNED_SET);
    let made = Command::new("mkfifo")
        .arg(&onto_a_fifo.image_path)
        .status()
        .unwrap();
    assert!(made.success());
    let before = onto_a_fifo.published();
    let refused = onto_a_fifo.update(&["--replace-unaccounted-image"]);
    assert_eq!(
        refused.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: {refused:?}"
    );
    assert_eq!(onto_a_fifo.published(), before, "{REQUIREMENT}");

    let onto_a_link = Deployment::new("link-in-the-way", &SMALLEST_SIGNED_SET);
    let pointed_to = onto_a_link.root.join("pointed-to");
    for leads_to_a_file in [false, true] {
        if leads_to_a_file {
            fs::write(&pointed_to, b"kept").unwrap();
        } else {
            std::os::unix::fs::symlink(&pointed_to, &onto_a_link.image_path).unwrap();
        }
        let refused = onto_a_link.update(&["--replace-unaccounted-image"]);
        assert_eq!(
            refused.status.code(),
            Some(REFUSED),
            "{REQUIREMENT}: {refused:?}"
        );
        assert!(
            text(&refused.stderr).contains("name the file itself"),
            "{REQUIREMENT}: {refused:?}"
        );
        assert_eq!(
            fs::read_link(&onto_a_link.image_path).unwrap(),
            pointed_to,
            "{REQUIREMENT}"
        );
        assert_eq!(
            fs::read(&pointed_to).ok(),
            leads_to_a_file.then(|| b"kept".to_vec()),
            "{REQUIREMENT}"
        );
        assert_eq!(
            fs::read_dir(&onto_a_link.directory).unwrap().count(),
            0,
            "{REQUIREMENT}"
        );
    }
}

#[test]
fn an_update_whose_report_cannot_be_written_exits_5_and_its_work_stands() {
    const REQUIREMENT: &str =
        "An Update Whose Report Cannot Be Written Exits 5, And Its Work Stands";
    const RESULTS_UNWRITABLE: i32 = 5;
    fn closed_pipe() -> std::io::PipeWriter {
        std::io::pipe().unwrap().1
    }
    let deployment = Deployment::new("report-unwritable", &SMALLEST_SIGNED_SET);

    let published = deployment
        .command(&[])
        .stdout(closed_pipe())
        .output()
        .unwrap();
    assert_eq!(
        published.status.code(),
        Some(RESULTS_UNWRITABLE),
        "{REQUIREMENT}: {published:?}"
    );
    assert!(
        text(&published.stderr).contains("cannot write the results"),
        "{REQUIREMENT}: {published:?}"
    );
    let image = deployment.published();
    assert!(
        deployment.generation_of_the_published_image().is_some(),
        "{REQUIREMENT}"
    );

    let nothing_new = deployment
        .command(&[])
        .stdout(closed_pipe())
        .stderr(closed_pipe())
        .status()
        .unwrap();
    assert_eq!(
        nothing_new.code(),
        Some(RESULTS_UNWRITABLE),
        "{REQUIREMENT}"
    );
    let warned = deployment
        .command(&["--spill.space=17MiB"])
        .stderr(closed_pipe())
        .output()
        .unwrap();
    assert_eq!(warned.status.code(), Some(0), "{REQUIREMENT}: {warned:?}");
    assert!(
        text(&warned.stdout).contains("nothing new"),
        "{REQUIREMENT}: {warned:?}"
    );
    assert_eq!(deployment.published(), image, "{REQUIREMENT}");
}

#[test]
fn an_update_directory_serves_one_image_path() {
    const REQUIREMENT: &str = "An update.directory Serves One image.path";
    let deployment = Deployment::new("one-image-path", &[]);
    let alias = deployment.root.join("alias-of-the-store");
    std::os::unix::fs::symlink(&deployment.directory, &alias).unwrap();
    for inside in [
        deployment.directory.join("image-path"),
        deployment.directory.join("lock"),
        deployment.directory.join("image"),
        alias.join("image"),
    ] {
        let refused_inside = deployment.update(&[&format!("--image.path={}", inside.display())]);
        assert_eq!(
            refused_inside.status.code(),
            Some(REFUSED),
            "{REQUIREMENT}: {refused_inside:?}"
        );
        assert!(
            text(&refused_inside.stderr).contains("inside update.directory"),
            "{REQUIREMENT}: {refused_inside:?}"
        );
        assert!(!inside.exists(), "{REQUIREMENT}");
    }
    let mistyped_image_path = deployment.root.join("published").join("mistyped");
    let refused_first =
        deployment.update(&[&format!("--image.path={}", mistyped_image_path.display())]);
    assert_eq!(
        refused_first.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: {refused_first:?}"
    );
    let pinned = pinned_databases().unwrap();
    for file in SMALLEST_SIGNED_SET {
        fs::copy(pinned.join(file), deployment.source.join(file)).unwrap();
    }
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let published = deployment.published();

    let record = deployment.directory.join("image-path");
    fs::remove_file(&record).unwrap();
    let recovered = deployment.update(&[]);
    assert_eq!(
        recovered.status.code(),
        Some(0),
        "{REQUIREMENT}: {recovered:?}"
    );
    assert!(record.exists(), "{REQUIREMENT}: the binding is recovered");

    let other_image_path = deployment.root.join("published").join("other-image");
    let refused = deployment.update(&[&format!("--image.path={}", other_image_path.display())]);
    assert_eq!(
        refused.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: {refused:?}"
    );
    let message = text(&refused.stderr);
    for named in [&deployment.image_path, &other_image_path] {
        assert!(
            message.contains(&named.display().to_string()),
            "{REQUIREMENT}: {refused:?}"
        );
    }
    assert_eq!(deployment.published(), published, "{REQUIREMENT}");
    assert!(!other_image_path.exists(), "{REQUIREMENT}");

    let recorded = fs::read(&record).unwrap();
    let pending = deployment.directory.join("image-path.pending");
    fs::remove_file(&record).unwrap();
    fs::write(&pending, &recorded).unwrap();
    let named_other = format!("--image.path={}", other_image_path.display());
    let refused_while_pending = deployment.update(&[&named_other]);
    assert_eq!(
        refused_while_pending.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: ended between publishing and recording: {refused_while_pending:?}"
    );
    assert!(!other_image_path.exists(), "{REQUIREMENT}");
    assert_eq!(fs::read(&record).unwrap(), recorded, "{REQUIREMENT}");

    let never_published = Deployment::new("pending-unpublished", &SMALLEST_SIGNED_SET);
    let elsewhere = never_published.root.join("published").join("elsewhere");
    let left_pending = never_published.directory.join("image-path.pending");
    fs::write(&left_pending, elsewhere.to_str().unwrap()).unwrap();
    let output = never_published.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(!left_pending.exists(), "{REQUIREMENT}");
}

#[test]
fn a_generation_serving_without_its_published_record_stays_an_earlier_image_kept() {
    let deployment = Deployment::new("serving-unrecorded", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let settings = [
        format!("--update.own-databases={}", own.display()),
        "--update.keep-previous=2".to_owned(),
    ];
    let generations_folder = deployment.directory.join("generations");
    let mut round = 0_u32;
    let mut update = || {
        round += 1;
        fs::write(
            own.join("own.hdb"),
            format!("{}:{round}:{OWN_SIGNATURE_NAME}.{round}\n", "0".repeat(32)),
        )
        .unwrap();
        let output = deployment.update(&[&settings[0], &settings[1]]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let current = deployment.generation_of_the_published_image().unwrap();
        current.file_name().unwrap().to_str().unwrap().to_owned()
    };

    let _first = update();
    let second = update();
    fs::remove_file(generations_folder.join(format!("{second}.published"))).unwrap();
    let third = update();
    let fourth = update();

    let mut kept: Vec<String> = fs::read_dir(&generations_folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.len() == 20)
        .collect();
    kept.sort();
    assert_eq!(kept, [second, third, fourth]);
}

#[test]
fn own_databases_held_beyond_a_lowered_update_download_size_do_not_refuse_the_next_update() {
    const REQUIREMENT: &str = "A Change To update.own-databases Alone Publishes A New Generation";
    const EICAR_HASH: &str = "44d88612fea8a8f36de82e1278abb02f:68:Debar.Own.Eicar";
    let deployment = Deployment::new("own-beyond-download-size", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let mut held = format!("{EICAR_HASH}\n");
    for line in 1..=20_000 {
        writeln!(held, "{line:032x}:{line}:{OWN_SIGNATURE_NAME}.{line}").unwrap();
    }
    fs::write(own.join("own.hdb"), held).unwrap();
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let held_bytes = fs::metadata(own.join("own.hdb")).unwrap().len();

    fs::write(own.join("own.hdb"), format!("{EICAR_HASH}\n")).unwrap();
    let lowered = format!("--update.download-size={}B", held_bytes / 2);
    let second = deployment.update(&[&own_setting, &lowered]);
    assert_eq!(second.status.code(), Some(0), "{REQUIREMENT}: {second:?}");
}

#[test]
fn a_held_own_database_whose_name_is_not_text_refuses_the_update() {
    use std::os::unix::ffi::OsStrExt as _;

    let deployment = Deployment::on_a_linux_filesystem("own-name-not-text", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    fs::write(
        own.join("own.hdb"),
        format!("{}:1:{OWN_SIGNATURE_NAME}\n", "0".repeat(32)),
    )
    .unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let first = deployment.update(&[&own_setting]);
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    let before = deployment.published();

    let held = deployment
        .generation_of_the_published_image()
        .unwrap()
        .join("own-databases");
    fs::set_permissions(&held, Permissions::from_mode(0o755)).unwrap();
    fs::write(held.join(std::ffi::OsStr::from_bytes(b"own-\xff.hdb")), b"").unwrap();
    fs::set_permissions(&held, Permissions::from_mode(0o555)).unwrap();

    let refused = deployment.update(&[&own_setting]);
    assert_refused_and_unchanged(&deployment, &refused, before, "a held own name not text");
    assert!(text(&refused.stderr).contains("not UTF-8"), "{refused:?}");
}

#[test]
fn an_image_folder_too_long_for_the_partial_link_is_refused_and_the_next_update_proceeds() {
    const REQUIREMENT: &str =
        "debar update Publishes A Folder's Signed Databases As One Generation At image.path";
    const LONGEST_FOLDER_WITH_ROOM: usize = 4_060;
    let deployment = Deployment::on_a_linux_filesystem("long-image-folder", &SMALLEST_SIGNED_SET);
    let root = fs::canonicalize(&deployment.root).unwrap();
    let too_long = folder_of_length(&root, 'a', LONGEST_FOLDER_WITH_ROOM + 1).join("image");
    let refused = deployment.update(&[&format!("--image.path={}", too_long.display())]);
    assert_eq!(
        refused.status.code(),
        Some(REFUSED),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(
        text(&refused.stderr).contains("too long"),
        "{REQUIREMENT}: {refused:?}"
    );
    assert!(!too_long.exists(), "{REQUIREMENT}");

    let longest = folder_of_length(&root, 'b', LONGEST_FOLDER_WITH_ROOM).join("image");
    let output = deployment.update(&[&format!("--image.path={}", longest.display())]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(longest.is_file(), "{REQUIREMENT}");
}

fn folder_of_length(root: &Path, letter: char, length: usize) -> PathBuf {
    const LONGEST_NAME: usize = 200;
    let mut folder = root.to_path_buf();
    loop {
        let remaining = length - folder.as_os_str().len();
        assert_ne!(remaining, 1, "no name fits in one byte after a separator");
        let name = match remaining {
            0 => return folder,
            1..=201 => remaining - 1,
            202 => LONGEST_NAME / 2,
            _ => LONGEST_NAME,
        };
        folder.push(letter.to_string().repeat(name));
        fs::create_dir(&folder).unwrap();
    }
}

#[test]
fn a_publication_refused_before_its_rename_leaves_no_unpublished_generation() {
    let deployment = Deployment::new("publication-refused", &SMALLEST_SIGNED_SET);
    let database = deployment.source.join("bytecode.cvd");
    fs::remove_file(&database).unwrap();
    run(Command::new("mkfifo").arg(&database)).unwrap();
    let once_the_update_reads_it = r#"exec 3> "$1"; mkdir "$2"; cat "$3" >&3"#;
    let mut writer = Command::new("sh")
        .args(["-c", once_the_update_reads_it, "sh"])
        .args([&database, &deployment.image_path])
        .arg(pinned_databases().unwrap().join("bytecode.cvd"))
        .spawn()
        .unwrap();
    let output = deployment.update(&[]);
    let _ = writer.kill();
    let _ = writer.wait();
    assert!(deployment.image_path.is_dir(), "{output:?}");
    let in_the_way = deployment.published();
    assert_refused_and_unchanged(&deployment, &output, in_the_way, "publication refused");
    assert!(
        text(&output.stderr).contains("move into place"),
        "the refusal comes from the publishing rename: {output:?}"
    );
    let generations: Vec<String> = fs::read_dir(deployment.directory.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.len() == 20)
        .collect();
    assert!(
        generations.is_empty(),
        "no unpublished generation is kept: {generations:?}"
    );
    let left_links: Vec<String> = fs::read_dir(deployment.image_path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(".debar-publishing-"))
        .collect();
    assert!(
        left_links.is_empty(),
        "the link made for the rename is removed: {left_links:?}"
    );
}

#[test]
fn a_publication_whose_partial_link_cannot_be_removed_keeps_its_generation_until_the_link_is_removed()
 {
    const REQUIREMENT: &str = "A Publication Whose Partial Link Cannot Be Removed Keeps Its Generation Until The Link Is Removed";
    let deployment = Deployment::new("partial-link-left", &SMALLEST_SIGNED_SET);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let elsewhere = deployment.root.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::set_permissions(&elsewhere, Permissions::from_mode(0o755)).unwrap();
    let not_recorded = elsewhere.join(".debar-publishing-fedcba9876543210");
    fs::write(&not_recorded, b"not this store's link").unwrap();
    let generations_folder = deployment.directory.join("generations");
    let mut round = 0_u32;
    let mut update = |change_own_databases: bool| {
        if change_own_databases {
            round += 1;
            fs::write(
                own.join("own.hdb"),
                format!("{}:{round}:{OWN_SIGNATURE_NAME}.{round}\n", "0".repeat(32)),
            )
            .unwrap();
        }
        let output = deployment.update(&[&own_setting]);
        assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
        deployment.generation_of_the_published_image().unwrap()
    };
    let leave_a_partial_link_to = |generation: &Path, folder: &Path| {
        let name = generation.file_name().unwrap().to_str().unwrap();
        fs::remove_file(generations_folder.join(format!("{name}.published"))).unwrap();
        let link = folder.join(".debar-publishing-0123456789abcdef");
        fs::hard_link(generation.join("compiled").join("image"), &link).unwrap();
        fs::write(
            generations_folder.join(format!("{name}.publishing")),
            link.as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        link
    };

    update(true);
    let kept = update(true);
    let current = update(true);
    let link = leave_a_partial_link_to(&kept, &elsewhere);
    assert!(kept.is_dir(), "{REQUIREMENT}");
    assert_eq!(update(false), current, "{REQUIREMENT}: nothing new");
    assert!(!link.exists(), "{REQUIREMENT}: nothing new, the link goes");
    assert!(
        !kept.exists(),
        "{REQUIREMENT}: nothing new, then the generation"
    );

    let kept = update(true);
    update(true);
    let link = leave_a_partial_link_to(&kept, &elsewhere);
    let published = update(true);
    assert_ne!(published, kept, "{REQUIREMENT}");
    assert!(!link.exists(), "{REQUIREMENT}: publishing, the link goes");
    assert!(
        !kept.exists(),
        "{REQUIREMENT}: publishing, then the generation"
    );
    assert_eq!(
        fs::read(&not_recorded).unwrap(),
        b"not this store's link",
        "{REQUIREMENT}"
    );

    let kept = update(true);
    update(true);
    let through = deployment.root.join("through");
    std::os::unix::fs::symlink(&elsewhere, &through).unwrap();
    let recorded_link = leave_a_partial_link_to(&kept, &through);
    let link = elsewhere.join(recorded_link.file_name().unwrap());
    fs::remove_file(&through).unwrap();
    std::os::unix::fs::symlink(&through, &through).unwrap();
    let before = deployment.published();
    let failed = deployment.update(&[&own_setting]);
    assert_ne!(failed.status.code(), Some(0), "{REQUIREMENT}: {failed:?}");
    assert_eq!(deployment.published(), before, "{REQUIREMENT}");
    assert!(
        link.exists(),
        "{REQUIREMENT}: the link stays while it cannot be removed"
    );
    assert!(kept.is_dir(), "{REQUIREMENT}: so does its generation");
    fs::remove_file(&through).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &through).unwrap();
    update(false);
    assert!(!link.exists(), "{REQUIREMENT}: once it can, the link goes");
    assert!(!kept.exists(), "{REQUIREMENT}: then the generation");
}

const FINISHED_WITH_WARNINGS: i32 = 2;
const WAITING_FOR_MIRRORS: i32 = 3;
const SETTINGS_REFUSED: i32 = 4;

impl Deployment {
    fn update_from_mirrors(&self, mirrors: &[&str], settings: &[&str]) -> Output {
        self.command_from_mirrors(mirrors, settings)
            .output()
            .unwrap()
    }

    fn command_from_mirrors(&self, mirrors: &[&str], settings: &[&str]) -> Command {
        let mut command = Command::new(&release_binaries().unwrap().debar);
        without_deployment_settings(&mut command)
            .arg("update")
            .arg(format!("--image.path={}", self.image_path.display()))
            .arg(format!("--update.directory={}", self.directory.display()))
            .arg("--update.max-age=unbounded")
            .arg(format!("--update.mirrors={}", mirrors.join(",")))
            .args(
                self.given_part_of_the_set
                    .then_some(EVERY_DATABASE_IS_OPTIONAL),
            )
            .args(settings);
        command
    }
}

fn pinned(file: &str) -> Vec<u8> {
    fs::read(pinned_databases().unwrap().join(file)).unwrap()
}

fn mirror_serving(files: Vec<(&str, Served)>) -> LoopbackMirror {
    LoopbackMirror::serve(
        files
            .into_iter()
            .map(|(file, served)| (format!("/{file}"), served))
            .collect::<HashMap<_, _>>(),
        None,
    )
}

fn deployment_holding_main(test: &str) -> (Deployment, Option<(u64, u64)>) {
    let deployment = Deployment::new(test, &["main.cvd", "main-63.cvd.sign"]);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{test}: {first:?}");
    let published = deployment.published();
    assert!(published.is_some(), "{test}");
    (deployment, published)
}

fn without_its_header_signature(contents: &[u8]) -> Vec<u8> {
    let header = text(&contents[..512]);
    let mut fields: Vec<&str> = header.trim_end().split(':').collect();
    fields[6] = "";
    let mut unsigned = fields.join(":").into_bytes();
    unsigned.resize(512, b' ');
    unsigned.extend_from_slice(&contents[512..]);
    unsigned
}

#[test]
fn debar_update_publishes_the_signed_databases_a_mirror_serves() {
    const REQUIREMENT: &str = "debar update Publishes The Signed Databases A Mirror Serves";
    let deployment = Deployment::new("mirror-publishes", &[]);
    let mirror = mirror_serving(vec![
        ("main.cvd", Served::File(pinned("main.cvd"))),
        ("main-63.cvd.sign", Served::File(pinned("main-63.cvd.sign"))),
    ]);
    let unreachable = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())
    };
    let output =
        deployment.update_from_mirrors(&[&unreachable, &mirror.address], &["--update.attempts=2"]);
    assert_eq!(
        output.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{REQUIREMENT}: {output:?}"
    );
    assert!(
        text(&output.stderr).contains(&format!(
            "debar: warning: a mirror failed and was passed over for the next: {unreachable}"
        )),
        "{REQUIREMENT}: {output:?}"
    );
    assert!(
        text(&output.stdout).contains("published generation")
            && text(&output.stdout).contains("main 63"),
        "{REQUIREMENT}: {output:?}"
    );
    assert!(
        deployment
            .generation_of_the_published_image()
            .expect(REQUIREMENT)
            .join("databases")
            .join("main-63.cvd.sign")
            .is_file(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        deployment.scan(EICAR).status.code(),
        Some(DETECTED),
        "{REQUIREMENT}"
    );
    assert_eq!(
        mirror.requests(),
        [
            "GET /bytecode.cvd HTTP/1.1 range",
            "GET /daily.cvd HTTP/1.1 range",
            "GET /main.cvd HTTP/1.1 range",
            "GET /main.cvd HTTP/1.1",
            "GET /main-63.cvd.sign HTTP/1.1",
        ],
        "{REQUIREMENT}"
    );

    let published = deployment.published();
    let again = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert!(
        again.status.success() && text(&again.stdout).contains("nothing new"),
        "{REQUIREMENT}: {again:?}"
    );
    assert_eq!(deployment.published(), published, "{REQUIREMENT}");
    assert!(
        mirror.requests()[5..]
            .iter()
            .all(|request| request.ends_with(" range")),
        "{REQUIREMENT}: {:?}",
        mirror.requests()
    );

    a_mirror_serving_no_listed_database_is_passed_over(REQUIREMENT);

    let refused = deployment.update_from_mirrors(&["none"], &[]);
    assert_eq!(
        refused.status.code(),
        Some(SETTINGS_REFUSED),
        "{REQUIREMENT}: {refused:?}"
    );
    let said = text(&refused.stderr);
    assert!(
        said.contains("update.mirrors") && said.contains("--from FOLDER"),
        "{REQUIREMENT}: {refused:?}"
    );
}

fn a_mirror_serving_no_listed_database_is_passed_over(requirement: &str) {
    let (holding, held) = deployment_holding_main("mirror-fails-over");
    let empty = mirror_serving(Vec::new());
    let daily = mirror_serving(vec![
        ("daily.cvd", Served::File(pinned("daily.cvd"))),
        (
            "daily-28165.cvd.sign",
            Served::File(pinned("daily-28165.cvd.sign")),
        ),
        ("main.cvd", Served::File(pinned("main.cvd"))),
    ]);
    let output =
        holding.update_from_mirrors(&[&empty.address, &daily.address], &["--update.attempts=1"]);
    assert_eq!(
        output.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{requirement}: {output:?}"
    );
    assert!(
        text(&output.stdout).contains("published generation")
            && text(&output.stdout).contains("daily 28165"),
        "{requirement}: {output:?}"
    );
    assert_ne!(holding.published(), held, "{requirement}");
    assert_eq!(
        empty.requests().len(),
        3,
        "{requirement}: {:?}",
        empty.requests()
    );
}

#[test]
fn a_mirror_s_database_below_its_floor_is_refused_and_the_current_generation_stays() {
    const REQUIREMENT: &str =
        "A Mirror's Database Below Its Floor Is Refused And The Current Generation Stays";
    let (deployment, published) = deployment_holding_main("mirror-floor");
    let mirror = mirror_serving(vec![
        ("daily.cvd", Served::File(pinned("daily.cvd"))),
        (
            "daily-28165.cvd.sign",
            Served::File(pinned("daily-28165.cvd.sign")),
        ),
        ("main.cvd", Served::File(pinned("main.cvd"))),
    ]);
    let output = deployment.update_from_mirrors(
        &[&mirror.address],
        &["--update.minimum-versions=daily:99999"],
    );
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("below its floor 99999"),
        "{REQUIREMENT}: {output:?}"
    );

    let generation = deployment.generation_of_the_published_image().unwrap();
    let record = generation.join("databases.list");
    run(Command::new("chmod")
        .arg("u+w")
        .arg(&generation)
        .arg(&record))
    .unwrap();
    let held_newer = fs::read_to_string(&record)
        .unwrap()
        .replacen("main 63 ", "main 64 ", 1);
    fs::write(&record, held_newer).unwrap();
    let older = mirror_serving(vec![
        ("main.cvd", Served::File(pinned("main.cvd"))),
        ("main-63.cvd.sign", Served::File(pinned("main-63.cvd.sign"))),
    ]);
    let output = deployment.update_from_mirrors(&[&older.address], &[]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("the version the current generation holds"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn a_mirror_whose_files_are_refused_is_passed_over_with_a_warning_naming_it() {
    const REQUIREMENT: &str =
        "A Mirror Whose Files Are Refused Is Passed Over, With A Warning Naming It";
    const DOING_WITHOUT_BYTECODE: &str = "--update.optional-databases=bytecode";
    let (mut deployment, published) = deployment_holding_main("mirror-passed-over");
    deployment.given_part_of_the_set = false;
    let mut tampered_daily = pinned("daily.cvd");
    let last = tampered_daily.len() - 1;
    tampered_daily[last] ^= 1;
    let tampered = mirror_serving(vec![
        ("daily.cvd", Served::File(tampered_daily)),
        (
            "daily-28165.cvd.sign",
            Served::File(pinned("daily-28165.cvd.sign")),
        ),
        ("main.cvd", Served::File(pinned("main.cvd"))),
    ]);
    let older = mirror_serving(vec![(
        "main.cvd",
        Served::File(with_header_field_replaced(
            &pinned("main.cvd"),
            ":63:",
            ":62:",
        )),
    )]);
    let without_main = mirror_serving(vec![
        ("daily.cvd", Served::File(pinned("daily.cvd"))),
        (
            "daily-28165.cvd.sign",
            Served::File(pinned("daily-28165.cvd.sign")),
        ),
    ]);
    let refused = [&tampered, &older, &without_main];
    let addresses: Vec<&str> = refused
        .iter()
        .map(|mirror| mirror.address.as_str())
        .collect();

    let output = deployment.update_from_mirrors(&addresses, &[DOING_WITHOUT_BYTECODE]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    for address in &addresses {
        assert!(
            text(&output.stderr).contains(address),
            "{REQUIREMENT}: every failure is named: {output:?}"
        );
    }

    let good = mirror_serving(vec![
        ("daily.cvd", Served::File(pinned("daily.cvd"))),
        (
            "daily-28165.cvd.sign",
            Served::File(pinned("daily-28165.cvd.sign")),
        ),
        ("main.cvd", Served::File(pinned("main.cvd"))),
    ]);
    let mut in_order = addresses.clone();
    in_order.push(&good.address);
    let output = deployment.update_from_mirrors(&in_order, &[DOING_WITHOUT_BYTECODE]);
    assert_eq!(
        output.status.code(),
        Some(FINISHED_WITH_WARNINGS),
        "{REQUIREMENT}: {output:?}"
    );
    assert_ne!(deployment.published(), published, "{REQUIREMENT}");
    let stderr = text(&output.stderr);
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("debar: warning:"))
        .collect();
    for address in &addresses {
        assert!(
            warnings.iter().any(|warning| warning.contains(address)),
            "{REQUIREMENT}: {address} is named in a warning: {output:?}"
        );
    }
    for mirror in refused {
        let daily_asked = mirror
            .requests()
            .iter()
            .filter(|request| request.as_str() == "GET /daily.cvd HTTP/1.1")
            .count();
        assert!(
            daily_asked <= 2,
            "{REQUIREMENT}: a refused mirror is not attempted again: {:?}",
            mirror.requests()
        );
    }
}

#[test]
fn a_mirror_s_tampered_or_unsigned_database_is_refused_and_the_current_generation_stays() {
    const REQUIREMENT: &str =
        "A Mirror's Tampered Or Unsigned Database Is Refused And The Current Generation Stays";
    let (deployment, published) = deployment_holding_main("mirror-tampered");
    let mut tampered = pinned("daily.cvd");
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    for with_its_signature in [true, false] {
        let mut files = vec![
            ("daily.cvd", Served::File(tampered.clone())),
            ("main.cvd", Served::File(pinned("main.cvd"))),
        ];
        if with_its_signature {
            files.push((
                "daily-28165.cvd.sign",
                Served::File(pinned("daily-28165.cvd.sign")),
            ));
        }
        let mirror = mirror_serving(files);
        let output = deployment.update_from_mirrors(&[&mirror.address], &[]);
        assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    }
    let mirror = mirror_serving(vec![
        (
            "daily.cvd",
            Served::File(without_its_header_signature(&pinned("daily.cvd"))),
        ),
        ("main.cvd", Served::File(pinned("main.cvd"))),
    ]);
    let output = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("not signed"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn a_mirror_s_set_older_than_update_max_age_is_refused_even_with_no_generation_yet() {
    const REQUIREMENT: &str =
        "A Mirror's Set Older Than update.max-age Is Refused, Even With No Generation Yet";
    let deployment = Deployment::new("mirror-max-age", &[]);
    let mirror = mirror_serving(vec![
        ("main.cvd", Served::File(pinned("main.cvd"))),
        ("main-63.cvd.sign", Served::File(pinned("main-63.cvd.sign"))),
    ]);
    let output = deployment.update_from_mirrors(&[&mirror.address], &["--update.max-age=1s"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("update.max-age"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn a_mirror_s_old_database_under_a_relabelled_header_and_version_answer_is_refused() {
    const REQUIREMENT: &str =
        "A Mirror's Old Database Under A Relabelled Header And Version Answer Is Refused";
    let (deployment, published) = deployment_holding_main("mirror-relabelled");
    let relabelled = with_header_field_replaced(&pinned("main.cvd"), ":63:", ":64:");
    for with_its_signature_renamed in [true, false] {
        let mut files = vec![("main.cvd", Served::File(relabelled.clone()))];
        if with_its_signature_renamed {
            files.push(("main-64.cvd.sign", Served::File(pinned("main-63.cvd.sign"))));
        }
        let mirror = mirror_serving(files);
        let output = deployment.update_from_mirrors(&[&mirror.address], &[]);
        assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
        assert!(
            mirror
                .requests()
                .contains(&"GET /main.cvd HTTP/1.1".to_owned()),
            "{REQUIREMENT}: the newer version answered is taken to be verified: {:?}",
            mirror.requests()
        );
    }
}

#[test]
fn a_mirror_s_body_without_end_is_ended_at_update_download_size_and_the_current_generation_stays() {
    const REQUIREMENT: &str = "A Mirror's Body Without End Is Ended At update.download-size And The Current Generation Stays";
    let (deployment, published) = deployment_holding_main("mirror-endless");
    let mirror = mirror_serving(vec![(
        "daily.cvd",
        Served::Endless {
            version_answer: pinned("daily.cvd")[..512].to_vec(),
        },
    )]);
    let output =
        deployment.update_from_mirrors(&[&mirror.address], &["--update.download-size=1MiB"]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("larger than the 1048576 bytes allowed"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn a_mirror_that_stalls_is_ended_at_update_receive_timeout_and_the_current_generation_stays() {
    const REQUIREMENT: &str =
        "A Mirror That Stalls Is Ended At update.receive-timeout And The Current Generation Stays";
    let (deployment, published) = deployment_holding_main("mirror-stall");
    let mirror = mirror_serving(vec![("daily.cvd", Served::Stall)]);
    let started = Instant::now();
    let output = deployment.update_from_mirrors(
        &[&mirror.address],
        &["--update.receive-timeout=1s", "--update.attempts=1"],
    );
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("less than one byte a second for 1 s"),
        "{REQUIREMENT}: {output:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(60), "{REQUIREMENT}");
}

#[test]
fn a_mirror_s_response_head_larger_than_16_kib_is_refused_and_the_current_generation_stays() {
    const REQUIREMENT: &str =
        "A Mirror's Response Head Larger Than 16 KiB Is Refused And The Current Generation Stays";
    let (deployment, published) = deployment_holding_main("mirror-head");
    let mirror = mirror_serving(vec![("daily.cvd", Served::HeadOf { bytes: 17 * 1024 })]);
    let output = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("larger than 16384 bytes"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn a_redirect_from_https_to_http_is_never_followed_and_the_current_generation_stays() {
    const REQUIREMENT: &str =
        "A Redirect From HTTPS To HTTP Is Never Followed And The Current Generation Stays";
    let (deployment, published) = deployment_holding_main("mirror-downgrade");
    let plain = mirror_serving(vec![("daily.cvd", Served::File(pinned("daily.cvd")))]);
    let certificates = loopback_certificates("debar acceptance authority", &["localhost"], true);
    let authorities = deployment.root.join("authorities.pem");
    fs::write(&authorities, &certificates.authority_pem).unwrap();
    let secure = LoopbackMirror::serve(
        HashMap::from([(
            "/daily.cvd".to_owned(),
            Served::Redirect {
                to: format!("{}/daily.cvd", plain.address),
            },
        )]),
        Some(Tls {
            certificate: certificates.server_certificate,
            key: certificates.server_key,
        }),
    );
    let output = deployment
        .command_from_mirrors(&[&secure.address], &["--update.attempts=1"])
        .env("SSL_CERT_FILE", &authorities)
        .output()
        .unwrap();
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("from HTTPS to plain HTTP"),
        "{REQUIREMENT}: {output:?}"
    );
    assert_eq!(
        secure.requests().len(),
        2,
        "{REQUIREMENT}: {:?}",
        secure.requests()
    );
    assert!(plain.requests().is_empty(), "{REQUIREMENT}");
}

#[test]
fn a_folder_with_patches_signatures_and_a_text_file_beside_its_databases_is_published_from_its_databases_alone()
 {
    const REQUIREMENT: &str = "A Folder With Patches, Signatures And A Text File Beside Its Databases Is Published From Its Databases Alone";
    let deployment = Deployment::compiling_for_real("mirror-folder-layout", &EVERY_PINNED_FILE);
    for (name, contents) in [
        ("daily-28164.cdiff", &b"stand-in patch"[..]),
        ("daily-28165.cdiff", b"stand-in patch"),
        ("main-62.cdiff", b"stand-in patch"),
        ("dns.txt", b"stand-in dns record\n"),
    ] {
        fs::write(deployment.source.join(name), contents).unwrap();
    }
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let printed = text(&output.stdout);
    for version in ["main 63", "daily 28165", "bytecode 339"] {
        assert!(printed.contains(version), "{REQUIREMENT}: {printed}");
    }
    assert_eq!(
        deployment.scan_through_image_path(EICAR).status.code(),
        Some(DETECTED),
        "{REQUIREMENT}"
    );

    fs::write(deployment.source.join("local.cld"), b"locally patched").unwrap();
    let refused = deployment.update(&[]);
    assert_eq!(refused.status.code(), Some(1), "{REQUIREMENT}: {refused:?}");
}

#[test]
fn a_source_that_refuses_debar_or_is_not_configured_is_named_with_what_the_operator_provides() {
    const REQUIREMENT: &str =
        "A Source That Refuses Debar Or Is Not Configured Is Named With What The Operator Provides";
    let (deployment, published) = deployment_holding_main("mirror-setup-named");

    let none = deployment.update_from_mirrors(&["none"], &[]);
    assert_eq!(
        none.status.code(),
        Some(SETTINGS_REFUSED),
        "{REQUIREMENT}: {none:?}"
    );
    let said = text(&none.stderr);
    assert!(
        said.contains("no default source")
            && said.contains("--from FOLDER")
            && said.contains("update.mirrors"),
        "{REQUIREMENT}: {none:?}"
    );

    let forbidding = mirror_serving(vec![("daily.cvd", Served::Forbidden)]);
    let refused = deployment.update_from_mirrors(&[&forbidding.address], &[]);
    assert_refused_and_unchanged(&deployment, &refused, published, REQUIREMENT);
    let said = text(&refused.stderr);
    assert!(
        said.contains(&forbidding.address)
            && said.contains("refuses Debar")
            && said.contains("403")
            && said.contains("--from FOLDER"),
        "{REQUIREMENT}: {refused:?}"
    );
}

#[test]
fn a_mirror_asking_to_retry_later_is_left_alone_until_then_and_the_wait_is_reported() {
    const REQUIREMENT: &str =
        "A Mirror Asking To Retry Later Is Left Alone Until Then, And The Wait Is Reported";
    let (deployment, published) = deployment_holding_main("mirror-retry-later");
    let mirror = mirror_serving(vec![("daily.cvd", Served::RetryLater { seconds: 3600 })]);
    let output = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert_eq!(
        output.status.code(),
        Some(WAITING_FOR_MIRRORS),
        "{REQUIREMENT}: {output:?}"
    );
    let said = text(&output.stdout);
    assert!(
        said.contains("retried later")
            && said.contains(&mirror.address)
            && said.contains(" s ago")
            && said.contains("main 63"),
        "{REQUIREMENT}: {output:?}"
    );
    assert_eq!(deployment.published(), published, "{REQUIREMENT}");
    let asked = mirror.requests().len();

    let again = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert_eq!(
        again.status.code(),
        Some(WAITING_FOR_MIRRORS),
        "{REQUIREMENT}: {again:?}"
    );
    assert_eq!(mirror.requests().len(), asked, "{REQUIREMENT}");
    assert_eq!(deployment.published(), published, "{REQUIREMENT}");

    let kept = deployment.directory.join("retry-later");
    let ten_years_ahead = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10 * 365 * 24 * 60 * 60;
    fs::write(&kept, format!("{ten_years_ahead} {}\n", mirror.address)).unwrap();
    let after_the_clock_was_set_back = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert_eq!(
        after_the_clock_was_set_back.status.code(),
        Some(WAITING_FOR_MIRRORS),
        "{REQUIREMENT}: {after_the_clock_was_set_back:?}"
    );
    let asked_again = mirror.requests().len();
    assert!(asked_again > asked, "{REQUIREMENT}");

    let within_the_new_wait = deployment.update_from_mirrors(&[&mirror.address], &[]);
    assert_eq!(
        within_the_new_wait.status.code(),
        Some(WAITING_FOR_MIRRORS),
        "{REQUIREMENT}: {within_the_new_wait:?}"
    );
    assert_eq!(mirror.requests().len(), asked_again, "{REQUIREMENT}");
}

#[test]
fn a_proxy_given_credentials_over_plain_http_to_another_host_is_refused_at_start() {
    const REQUIREMENT: &str =
        "A Proxy Given Credentials Over Plain HTTP To Another Host Is Refused At Start";
    let deployment = Deployment::new("proxy-credentials", &[]);
    let mirror = mirror_serving(vec![("main.cvd", Served::File(pinned("main.cvd")))]);
    let credentials = deployment.directory.join("proxy-credentials");
    fs::write(&credentials, "user:secret\n").unwrap();
    fs::set_permissions(&credentials, Permissions::from_mode(0o600)).unwrap();
    let output = deployment.update_from_mirrors(
        &[&mirror.address],
        &["--update.proxy=http://proxy.example:3128"],
    );
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    let said = text(&output.stderr);
    assert!(
        said.contains("update.proxy") && !said.contains("secret"),
        "{REQUIREMENT}: {output:?}"
    );
    assert!(mirror.requests().is_empty(), "{REQUIREMENT}");

    let elsewhere = deployment.root.join("other-credentials");
    fs::write(&elsewhere, "user:secret\n").unwrap();
    fs::set_permissions(&elsewhere, Permissions::from_mode(0o600)).unwrap();
    let output = deployment.update_from_mirrors(
        &[&mirror.address],
        &[
            "--update.proxy=http://127.0.0.1:3128",
            &format!("--update.proxy-credentials-file={}", elsewhere.display()),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(SETTINGS_REFUSED),
        "{REQUIREMENT}: {output:?}"
    );
    assert!(mirror.requests().is_empty(), "{REQUIREMENT}");

    fs::set_permissions(&credentials, Permissions::from_mode(0o644)).unwrap();
    let output = deployment.update_from_mirrors(
        &[&mirror.address],
        &["--update.proxy=http://127.0.0.1:3128"],
    );
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("proxy-credentials in update.directory"),
        "{REQUIREMENT}: {output:?}"
    );
}
