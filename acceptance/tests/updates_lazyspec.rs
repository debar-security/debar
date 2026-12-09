#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use acceptance::{pinned_databases, release_binaries, run, scratch_directory};
use md5::{Digest as _, Md5};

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
const REFUSED: i32 = 1;
const BASE64_DIGITS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const DATA_CONTENT_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const SIGNED_DATA_ARCS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const DETECTED: i32 = 1;

struct Deployment {
    root: PathBuf,
    source: PathBuf,
    image_path: PathBuf,
    directory: PathBuf,
}

impl Deployment {
    fn new(test: &str, files: &[&str]) -> Self {
        let name = format!("updates-{test}");
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+w")
            .arg(
                acceptance::target_directory()
                    .join("acceptance")
                    .join(&name),
            )
            .output();
        let root = scratch_directory(&name).unwrap();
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
        }
    }

    fn command(&self, settings: &[&str]) -> Command {
        let mut command = Command::new(&release_binaries().unwrap().debar);
        command
            .arg("update")
            .arg("--from")
            .arg(&self.source)
            .arg(format!("--image.path={}", self.image_path.display()))
            .arg(format!("--update.directory={}", self.directory.display()))
            .arg("--update.max-age=unbounded");
        command.args(settings);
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
        let input = self.root.join("object");
        fs::write(&input, object).unwrap();
        Command::new(&release_binaries().unwrap().debar)
            .arg("scan")
            .arg("--image")
            .arg(&self.image_path)
            .arg(&input)
            .output()
            .unwrap()
    }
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
    let content = tagged(0xa0, &tagged(0x30, &signed_data));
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
    let deployment = Deployment::new("publishes", &EVERY_PINNED_FILE);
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
}

#[test]
fn an_update_takes_only_whole_databases_their_publisher_signed() {
    const REQUIREMENT: &str = "An Update Takes Only Whole Databases Their Publisher Signed";
    for keep_the_detached_signature in [true, false] {
        let files: &[&str] = if keep_the_detached_signature {
            &["main.cvd", "main-63.cvd.sign"]
        } else {
            &["main.cvd"]
        };
        let deployment = Deployment::new("tampered", files);
        let database = deployment.source.join("main.cvd");
        let mut contents = fs::read(&database).unwrap();
        let last = contents.len() - 1;
        contents[last] ^= 1;
        fs::write(&database, contents).unwrap();
        let output = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    }
    for (name, from) in [
        ("main.cld", "main.cvd"),
        ("local.cud", "main.cvd"),
        ("local.hdb", "main-63.cvd.sign"),
    ] {
        let deployment = Deployment::new("not-whole-and-signed", &["daily.cvd"]);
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
        pinned_databases().unwrap().join("daily.cvd"),
        deployment.source.join("daily.cvd"),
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
        std::os::unix::net::UnixListener::bind(deployment.source.join("daily.cvd")).unwrap();
    let output = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("is not a regular file or a pipe, so it is not opened"),
        "{REQUIREMENT}: {output:?}"
    );

    let deployment = Deployment::new("control-characters", &["daily.cvd"]);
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
    let deployment = Deployment::new("many-certificates", &["main.cvd", "main-63.cvd.sign"]);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{REQUIREMENT}: {first:?}");
    let before = deployment.published();
    fs::write(
        deployment.source.join("main-63.cvd.sign"),
        detached_signature_carrying(17),
    )
    .unwrap();
    let refused = deployment.update(&[]);
    assert_refused_and_unchanged(&deployment, &refused, before, REQUIREMENT);
    assert!(
        text(&refused.stderr).contains("MoreCertificatesThan { most: 16 }"),
        "{REQUIREMENT}: {refused:?}"
    );
}

#[test]
fn a_database_s_name_and_version_are_read_only_from_what_its_signature_covers() {
    const REQUIREMENT: &str =
        "A Database's Name And Version Are Read Only From What Its Signature Covers";
    for with_its_signature_renamed in [true, false] {
        let deployment = Deployment::new("relabelled", &["main.cvd", "main-63.cvd.sign"]);
        let database = deployment.source.join("main.cvd");
        let relabelled = with_header_field_replaced(&fs::read(&database).unwrap(), ":63:", ":64:");
        fs::write(&database, relabelled).unwrap();
        let signature = deployment.source.join("main-63.cvd.sign");
        if with_its_signature_renamed {
            fs::rename(&signature, deployment.source.join("main-64.cvd.sign")).unwrap();
        } else {
            fs::remove_file(&signature).unwrap();
        }
        let output = deployment.update(&[]);
        assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    }

    let deployment = Deployment::new("renamed", &["bytecode.cvd", "bytecode-339.cvd.sign"]);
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

    let deployment = Deployment::new(
        "header-signed",
        &[
            "main.cvd",
            "daily.cvd",
            "daily-28165.cvd.sign",
            "bytecode.cvd",
            "bytecode-339.cvd.sign",
        ],
    );
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(
        text(&output.stdout).contains("main 63 (signed at "),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn an_update_refuses_a_database_below_its_floor() {
    const REQUIREMENT: &str = "An Update Refuses A Database Below Its Floor";
    let deployment = Deployment::new("floor", &["main.cvd", "main-63.cvd.sign"]);
    let output = deployment.update(&["--update.minimum-versions=main:64"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("below its floor 64"),
        "{REQUIREMENT}: {output:?}"
    );

    let deployment = Deployment::new("kept-below-a-raised-floor", EVERY_PINNED_FILE.as_slice());
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let published = deployment.published();
    for file in ["main.cvd", "main-63.cvd.sign"] {
        fs::remove_file(deployment.source.join(file)).unwrap();
    }
    let output = deployment.update(&["--update.minimum-versions=main:64"]);
    assert_refused_and_unchanged(&deployment, &output, published, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("main version 63 is below its floor 64"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn an_update_refuses_a_set_whose_newest_signature_is_older_than_update_max_age() {
    const REQUIREMENT: &str =
        "An Update Refuses A Set Whose Newest Signature Is Older Than update.max-age";
    let deployment = Deployment::new("max-age", &["main.cvd", "main-63.cvd.sign"]);
    let output = deployment.update(&["--update.max-age=1s"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("update.max-age"),
        "{REQUIREMENT}: {output:?}"
    );

    let no_pinned_database_is_fresher_than_daily =
        Command::new(option_env!("CARGO").unwrap_or("cargo"))
            .args([
                "test",
                "--locked",
                "--package",
                "debar-updater",
                "--lib",
                "--",
                "--exact",
                "database_set::tests::a_stale_daily_beside_a_fresh_database_is_refused",
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
    assert!(
        no_pinned_database_is_fresher_than_daily.status.success()
            && text(&no_pinned_database_is_fresher_than_daily.stdout).contains("1 passed"),
        "{REQUIREMENT}: a stale daily beside a fresh database: {no_pinned_database_is_fresher_than_daily:?}"
    );

    let unchanged = Deployment::new("max-age-nothing-new", &["main.cvd", "main-63.cvd.sign"]);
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
    let deployment = Deployment::new("scan-image-path", &EVERY_PINNED_FILE);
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

    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert_eq!(
        deployment.scan_through_image_path(EICAR).status.code(),
        Some(DETECTED),
        "{REQUIREMENT}"
    );
}

#[test]
fn the_compile_runs_in_its_own_process_within_update_compile_memory_and_update_compile_time() {
    const REQUIREMENT: &str =
        "The Compile Runs In Its Own Process Within update.compile-memory And update.compile-time";
    let deployment = Deployment::new("compile-bounds", &EVERY_PINNED_FILE);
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

    let deployment = Deployment::new("confined-by-default", &EVERY_PINNED_FILE);
    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    assert!(
        text(&output.stdout).contains("compiled confined"),
        "{REQUIREMENT}: {output:?}"
    );
}

#[test]
fn an_update_refuses_an_image_larger_than_update_image_size() {
    const REQUIREMENT: &str = "An Update Refuses An Image Larger Than update.image-size";
    let deployment = Deployment::new("image-size", &EVERY_PINNED_FILE);
    let output = deployment.update(&["--update.image-size=100MiB"]);
    assert_refused_and_unchanged(&deployment, &output, None, REQUIREMENT);
    assert!(
        text(&output.stderr).contains("update.image-size"),
        "{REQUIREMENT}: {output:?}"
    );

    let output = deployment.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
}

#[test]
fn a_change_to_update_own_databases_alone_publishes_a_new_generation() {
    const REQUIREMENT: &str = "A Change To update.own-databases Alone Publishes A New Generation";
    let deployment = Deployment::new("own-databases", &EVERY_PINNED_FILE);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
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

    let deployment = Deployment::new("unread-files", EVERY_PINNED_FILE.as_slice());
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
    let deployment = Deployment::new("folders-and-locks", &["main.cvd", "main-63.cvd.sign"]);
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
    let deployment = Deployment::new("keep-previous", &["main.cvd", "main-63.cvd.sign"]);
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

    let rolled_back_to = generations_folder
        .join(&second)
        .join("compiled")
        .join("image");
    let link = deployment.root.join("rollback-link");
    fs::hard_link(&rolled_back_to, &link).unwrap();
    fs::rename(&link, &deployment.image_path).unwrap();
    let fourth = update();
    assert_eq!(
        generations(),
        [second, fourth],
        "{REQUIREMENT}: the generation rolled back to by hand stays, the newer {third} goes"
    );
}

#[test]
fn an_update_ended_at_any_moment_leaves_image_path_naming_one_whole_generation_s_image() {
    const REQUIREMENT: &str =
        "An Update Ended At Any Moment Leaves image.path Naming One Whole Generation's Image";
    let deployment = Deployment::new("ended-at-any-moment", &EVERY_PINNED_FILE);
    let own = deployment.root.join("own");
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
    let own_setting = format!("--update.own-databases={}", own.display());
    let whole = |deployment: &Deployment| match deployment.published() {
        None => true,
        Some(_) => deployment
            .generation_of_the_published_image()
            .is_some_and(|generation| {
                generation.join("databases").join("main.cvd").is_file()
                    && generation.join("databases.list").is_file()
            }),
    };
    for (round, delay) in [10u64, 200, 1_000, 4_000, 15_000, 45_000]
        .into_iter()
        .enumerate()
    {
        fs::write(
            own.join("own.hdb"),
            format!("{round:032x}:1:Debar.Round.{round}\n"),
        )
        .unwrap();
        let mut child = deployment.command(&[&own_setting]).spawn().unwrap();
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(delay) {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = child.kill();
        child.wait().unwrap();
        assert!(whole(&deployment), "{REQUIREMENT}: after {delay} ms");
    }
    let finished = deployment.update(&[&own_setting]);
    assert_eq!(
        finished.status.code(),
        Some(0),
        "{REQUIREMENT}: {finished:?}"
    );
    assert!(whole(&deployment), "{REQUIREMENT}");
}

#[test]
fn an_update_refuses_to_publish_over_an_image_no_generation_in_update_directory_accounts_for() {
    const REQUIREMENT: &str =
        "An Update Refuses To Publish Over An Image No Generation In update.directory Accounts For";
    let first = Deployment::new("first-store", &EVERY_PINNED_FILE);
    let output = first.update(&[]);
    assert_eq!(output.status.code(), Some(0), "{REQUIREMENT}: {output:?}");
    let published = first.published();

    let second = Deployment::new("second-store", &EVERY_PINNED_FILE);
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
    for file in EVERY_PINNED_FILE {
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
}

#[test]
fn a_generation_serving_without_its_published_record_stays_a_rollback_target() {
    let deployment = Deployment::new("serving-unrecorded", &["main.cvd", "main-63.cvd.sign"]);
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
    const EICAR_HASH: &str = "44d88612fea8a8f36de82e1278abb02f:68:Debar.Own.Eicar";
    let deployment = Deployment::new(
        "own-beyond-download-size",
        &["bytecode.cvd", "bytecode-339.cvd.sign"],
    );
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
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    let held_bytes = fs::metadata(own.join("own.hdb")).unwrap().len();

    fs::write(own.join("own.hdb"), format!("{EICAR_HASH}\n")).unwrap();
    let lowered = format!("--update.download-size={}B", held_bytes / 2);
    let second = deployment.update(&[&own_setting, &lowered]);
    assert_eq!(second.status.code(), Some(0), "{second:?}");
}

#[test]
fn a_held_own_database_whose_name_is_not_text_refuses_the_update() {
    use std::os::unix::ffi::OsStrExt as _;

    let deployment = Deployment::new("own-name-not-text", &["main.cvd", "main-63.cvd.sign"]);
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
fn a_publication_refused_before_its_rename_leaves_no_unpublished_generation() {
    let deployment = Deployment::new("publication-refused", &EVERY_PINNED_FILE);
    fs::create_dir(&deployment.image_path).unwrap();
    fs::write(deployment.image_path.join("in-the-way"), b"").unwrap();
    let before = deployment.published();
    let output = deployment.update(&["--replace-unaccounted-image"]);
    assert_refused_and_unchanged(&deployment, &output, before, "publication refused");
    assert!(
        text(&output.stderr).contains("move into place"),
        "the refusal comes from the publishing rename: {output:?}"
    );
    let generations: Vec<String> = fs::read_dir(deployment.directory.join("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        generations.is_empty(),
        "no unpublished generation is kept: {generations:?}"
    );
    let left_links: Vec<String> = fs::read_dir(deployment.image_path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(".image.partial-"))
        .collect();
    assert!(
        left_links.is_empty(),
        "the link made for the rename is removed: {left_links:?}"
    );
}

#[test]
fn the_sweep_of_abandoned_publication_links_removes_only_links_to_this_store_s_generations() {
    let deployment = Deployment::new("partial-link-sweep", &["main.cvd", "main-63.cvd.sign"]);
    let first = deployment.update(&[]);
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    let folder = deployment.image_path.parent().unwrap().to_path_buf();
    let generation_image = deployment
        .generation_of_the_published_image()
        .unwrap()
        .join("compiled")
        .join("image");
    let abandoned = folder.join(".image.partial-0123456789abcdef");
    fs::hard_link(&generation_image, &abandoned).unwrap();
    let another_deployment_s = folder.join(".image.partial-fedcba9876543210");
    fs::write(&another_deployment_s, b"another deployment's image").unwrap();
    let unrelated = folder.join(".image.partial-notes");
    fs::write(&unrelated, b"the operator's own file").unwrap();
    let output = deployment.update(&["--update.max-age=1s"]);
    assert_eq!(output.status.code(), Some(REFUSED), "{output:?}");
    assert!(!abandoned.exists(), "the abandoned link is swept");
    assert_eq!(
        fs::read(&another_deployment_s).unwrap(),
        b"another deployment's image"
    );
    assert_eq!(fs::read(&unrelated).unwrap(), b"the operator's own file");
}
