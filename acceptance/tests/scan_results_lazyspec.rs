#![forbid(unsafe_code)]

#[path = "builders/iso_9660_image.rs"]
#[allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod iso_9660_image;
#[path = "builders/pictures.rs"]
mod pictures;
#[path = "builders/udf_image.rs"]
#[allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod udf_image;

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use acceptance::bzip2_files::bzip2_file;
use acceptance::cabinet::{Compression, File as CabFile, Folder as CabFolder, cabinet};
use acceptance::coded_streams::{ImplodeShape, imploded};
use acceptance::hangul_document;
use acceptance::hangul3_document::{self, Hangul3Document};
use acceptance::help_file::HelpFile;
use acceptance::ole2_document::{
    Node, directory_entry_offset, ole2_document,
    ole2_document_whose_first_stream_has_two_sectors_exchanged, ole2_document_with_layout,
};
use acceptance::onenote_file::section_saved_online;
use acceptance::result_schema::{RESULT_LINE_SCHEMA, matches_the_result_line_schema};
use acceptance::rtf_document::{ole1_object, package};
use acceptance::seven_zip_archive::{
    Archive, Entry as SevenZipEntry, Folder, Method as SevenZipMethod, seven_zip_archive,
};
use acceptance::tar_archive::{Entry as TarEntry, tar_archive};
use acceptance::tnef_file;
use acceptance::vba_project::{Module, compressed, dir_stream, dir_stream_in_codepage};
use acceptance::windows_executable::{
    program_resources_address, program_with_resources, raw_data_resource,
};
use acceptance::xml_document::{DECLARATION, Language};
use acceptance::xz_files::{Check, crc32, xz_file};
use acceptance::zip_archive::{Member, deflate, zip_archive, zip_archive_listing};
use acceptance::{
    CompiledImage, Outcome, compile, lowercase_hex, release_binaries, scratch_directory, write_file,
};
use debar::{EffectiveSettings, GivenSettings, Image, Scanner, json_line};
use flate2::Compression as GzipCompression;
use flate2::write::GzEncoder;
use md5::{Digest as _, Md5};
use pictures::{STUDY_PNG_FINGERPRINT, png_beyond_the_reference_bound, study_fixture};
use serde_json::Value;

type Checked<T> = Outcome<T>;

const OLE2_TYPE_AT: usize = 66;
const OLE2_SIZE_AT: usize = 120;
const OLE2_SIZE_BELOW_THE_TEXTS: u32 = 4_200;
const BODY: &[u8] = b"BCDE";
const CRYPTFF_FILE: &[u8] = b"\xb6\xb9\xac\xae\xfe\xff\xff\xffbytes of an encrypted file";
const DATABASE: &str = "Test.Body:0:0:42434445\nTest.Anywhere:0:*:414e5957484552452d424f4459\n";
const ANYWHERE: &[u8] = b"ANYWHERE-BODY";
const EXPRESSION: &str = "Test.Expression;Target:0;0&1;4d41524b;0/abc/\n";
const ZIP_FILE_TYPE: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const DETECTION: &str = "Test.Body.UNOFFICIAL";
const LONGEST_WAIT: Duration = Duration::from_secs(120);
const LONG_SCAN_BYTES: u64 = 1 << 32;
const UNBOUNDED_SCAN: [&str; 3] = [
    "--limits.file-size=unbounded",
    "--limits.scan-size=unbounded",
    "--limits.scan-work=unbounded",
];

fn images(
    test: &str,
    false_positive: Option<&[u8]>,
) -> Checked<(acceptance::ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    write_file(&databases.join("types.ftm"), ZIP_FILE_TYPE.as_bytes())?;
    write_file(&databases.join("local.ldb"), EXPRESSION.as_bytes())?;
    if let Some(contents) = false_positive {
        let listed = format!(
            "{}:{}:Test.Trusted\n",
            lowercase_hex(&Md5::digest(contents)),
            contents.len()
        );
        write_file(&databases.join("local.fp"), listed.as_bytes())?;
    }
    let compiled = compile(&databases, &directory, "loose")?;
    std::fs::create_dir(directory.join("files"))?;
    Ok((directory, compiled))
}

fn detected_contents() -> Vec<u8> {
    let mut contents = BODY.to_vec();
    contents.extend_from_slice(b" and the rest of a detected file");
    contents
}

fn clean_contents() -> Vec<u8> {
    b"nothing any signature here looks for".to_vec()
}

fn debar_scan(image: &Path) -> Checked<Command> {
    let mut command = Command::new(&release_binaries()?.debar);
    command.env_clear().arg("scan").arg("--image").arg(image);
    Ok(command)
}

const FEWEST_DESCRIPTORS_TRIED: u32 = 4;
const MOST_DESCRIPTORS_TRIED: u32 = 64;

const LOCKED_KIBIBYTES_FOR_SIXTEEN_KEYS: u32 = 64;
const SCANS_PAST_SIXTEEN_KEYS: usize = 32;

fn debar_scan_within_descriptors(image: &Path, descriptors: u32) -> Checked<Command> {
    debar_scan_under_a_limit(image, "-n", descriptors)
}

fn debar_scan_within_locked_memory(image: &Path, kibibytes: u32) -> Checked<Command> {
    debar_scan_under_a_limit(image, "-l", kibibytes)
}

fn debar_scan_under_a_limit(image: &Path, limit: &str, value: u32) -> Checked<Command> {
    let mut command = Command::new("sh");
    command
        .env_clear()
        .arg("-c")
        .arg(format!(r#"ulimit {limit} "$0" && exec "$@""#))
        .arg(value.to_string())
        .arg(&release_binaries()?.debar)
        .arg("scan")
        .arg("--image")
        .arg(image);
    Ok(command)
}

fn kill(child_id: u32) {
    let _ = Command::new("kill")
        .arg("-9")
        .arg(child_id.to_string())
        .status();
}

fn output_within(command: &mut Command) -> Checked<Output> {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let id = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(child.wait_with_output()));
    received_within(
        &receiver,
        id,
        format!("debar scan did not end within {LONGEST_WAIT:?}"),
    )
}

fn ended_within(child: Child) -> Checked<ExitStatus> {
    let id = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut child = child;
        sender.send(child.wait())
    });
    received_within(
        &receiver,
        id,
        format!("debar scan did not end within {LONGEST_WAIT:?}"),
    )
}

fn scanned(command: &mut Command) -> Checked<(Option<i32>, Vec<Value>)> {
    let output = output_within(command)?;
    let mut records = Vec::new();
    for line in String::from_utf8(output.stdout)?.lines() {
        let record = serde_json::from_str(line)?;
        matches_the_result_line_schema(&record)?;
        records.push(record);
    }
    Ok((output.status.code(), records))
}

fn record_for<'a>(records: &'a [Value], path: &Path) -> Checked<&'a Value> {
    records
        .iter()
        .find(|record| record.get("path").and_then(Value::as_str) == path.to_str())
        .ok_or_else(|| format!("no result for {}: {records:?}", path.display()).into())
}

fn text_of<'a>(record: &'a Value, field: &str) -> Checked<&'a str> {
    record
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} is not text in {record}").into())
}

fn names(record: &Value) -> Checked<Vec<&str>> {
    let detections = record
        .get("detections")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("no detections in {record}"))?;
    detections
        .iter()
        .map(|detection| text_of(detection, "name"))
        .collect()
}

fn findings(record: &Value) -> Checked<Vec<(String, Option<String>)>> {
    let findings = record
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("no findings in {record}"))?;
    findings
        .iter()
        .filter(|finding| finding.get("kind").and_then(Value::as_str) == Some("not-scanned"))
        .filter(|finding| finding.get("limit").is_some())
        .map(|finding| {
            Ok((
                text_of(finding, "limit")?.to_owned(),
                finding
                    .get("setting")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            ))
        })
        .collect()
}

const DIGEST_BYTES: usize = 32;

fn holds_digest(bytes: &[u8], digest: &str) -> bool {
    bytes
        .windows(DIGEST_BYTES)
        .any(|window| lowercase_hex(window) == digest)
}

fn make_fifo(path: &Path) -> Checked<()> {
    if Command::new("mkfifo").arg(path).status()?.success() {
        Ok(())
    } else {
        Err(format!("mkfifo {} failed", path.display()).into())
    }
}

fn long_scan_file(test: &str) -> Checked<PathBuf> {
    let directory = std::env::temp_dir().join(format!("{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory)?;
    let path = directory.join("long");
    std::fs::File::create(&path)?.set_len(LONG_SCAN_BYTES)?;
    Ok(path)
}

fn first_line_of(child: &mut Child) -> Checked<String> {
    let stdout = child.stdout.take().ok_or("no standard output")?;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut first = String::new();
        let read = reader.read_line(&mut first).map(|_| first);
        let _ = sender.send(read);
        drop(reader);
    });
    received_within(&receiver, child.id(), "no result arrived")
}

fn received_within<T, E: std::fmt::Display>(
    receiver: &mpsc::Receiver<Result<T, E>>,
    child_id: u32,
    what: impl std::fmt::Display,
) -> Checked<T> {
    if let Ok(received) = receiver.recv_timeout(LONGEST_WAIT) {
        return Ok(received?);
    }
    kill(child_id);
    Err(what.into())
}

fn is_lowercase_digest(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

#[test]
fn debar_scan_writes_one_result_per_file_as_that_file_finishes() -> Checked<()> {
    const REQUIREMENT: &str = "debar scan Writes One Result Per File As That File Finishes";
    let (scratch, compiled) = images("scan-results-one-per-file", None)?;
    let files = scratch.join("files");
    let named = files.join("named");
    let tree = files.join("tree");
    std::fs::create_dir_all(tree.join("inner"))?;
    write_file(&named, &clean_contents())?;
    write_file(&tree.join("first"), &detected_contents())?;
    write_file(&tree.join("inner").join("second"), &clean_contents())?;

    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&named).arg(&tree))?;
    let mut paths = records
        .iter()
        .map(|record| text_of(record, "path"))
        .collect::<Checked<Vec<&str>>>()?;
    paths.sort_unstable();
    let mut expected = [
        named.display().to_string(),
        tree.join("first").display().to_string(),
        tree.join("inner").join("second").display().to_string(),
    ];
    expected.sort_unstable();
    assert_eq!(paths, expected, "{REQUIREMENT}");

    for format in ["json-lines", "auto"] {
        let (_, records) = scanned(
            debar_scan(&compiled.image)?
                .arg(format!("--output.format={format}"))
                .arg(&tree),
        )?;
        assert_eq!(records.len(), 2, "{REQUIREMENT}: {format}");
    }

    let text = output_within(
        debar_scan(&compiled.image)?
            .arg("--output.format=text")
            .arg(&named)
            .arg(&tree),
    )?;
    let text = String::from_utf8(text.stdout)?;
    assert_eq!(text.lines().count(), 3, "{REQUIREMENT}: {text}");
    for line in text.lines() {
        assert!(
            expected
                .iter()
                .any(|path| line.starts_with(&format!("\"{path}\": "))),
            "{REQUIREMENT}: {line}"
        );
        assert!(
            line.ends_with(']') && line.contains(" [image ") && line.contains(", settings "),
            "{REQUIREMENT}: {line}"
        );
    }

    let long = long_scan_file("debar-scan-results-streaming")?;
    let mut child = debar_scan(&compiled.image)?
        .args(UNBOUNDED_SCAN)
        .arg("--threads.scans=1")
        .arg(&named)
        .arg(&long)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let first: Value = serde_json::from_str(&first_line_of(&mut child)?)?;
    let still_scanning = child.try_wait()?.is_none();
    kill(child.id());
    let _ = child.wait();
    assert_eq!(first["path"], named.display().to_string(), "{REQUIREMENT}");
    assert!(
        still_scanning,
        "{REQUIREMENT}: the first result arrived while the next file was still being scanned"
    );
    Ok(())
}

#[test]
fn a_result_names_the_file_its_verdict_its_detections_its_findings_the_image_and_the_settings()
-> Checked<()> {
    const REQUIREMENT: &str = "A Result Names The File, Its Verdict, Its Detections, Its Findings, The Image And The Settings";
    let (scratch, compiled) = images("scan-results-record", None)?;
    let files = scratch.join("files");
    let (_scratch, other) = images("scan-results-record-other", Some(b"anything at all"))?;
    let detected = files.join("detected");
    write_file(&detected, &detected_contents())?;

    let result = |image: &Path, options: &[&str]| -> Checked<Value> {
        let (_, records) = scanned(debar_scan(image)?.args(options).arg(&detected))?;
        assert_eq!(records.len(), 1, "{REQUIREMENT}");
        records.into_iter().next().ok_or_else(|| "no result".into())
    };
    let record = result(&compiled.image, &[])?;
    assert_eq!(
        record["path"],
        detected.display().to_string(),
        "{REQUIREMENT}"
    );
    assert_eq!(record["verdict"], "detected", "{REQUIREMENT}");
    assert_eq!(names(&record)?, [DETECTION], "{REQUIREMENT}");
    assert_eq!(findings(&record)?, [], "{REQUIREMENT}");
    assert!(is_lowercase_digest(&record["image"]), "{REQUIREMENT}");
    assert!(
        holds_digest(&std::fs::read(&compiled.image)?, text_of(&record, "image")?),
        "{REQUIREMENT}"
    );
    assert!(is_lowercase_digest(&record["settings"]), "{REQUIREMENT}");

    assert_eq!(
        result(&compiled.image, &[])?["image"],
        record["image"],
        "{REQUIREMENT}"
    );
    assert_ne!(
        result(&other.image, &[])?["image"],
        record["image"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        result(
            &compiled.image,
            &["--threads.scans=3", "--output.format=json-lines"]
        )?["settings"],
        record["settings"],
        "{REQUIREMENT}"
    );
    assert_ne!(
        result(&compiled.image, &["--matching.every-match=true"])?["settings"],
        record["settings"],
        "{REQUIREMENT}"
    );
    assert_ne!(
        result(&compiled.image, &["--walk.depth=3"])?["settings"],
        record["settings"],
        "{REQUIREMENT}"
    );

    let two_parts = files.join("two-parts.zip");
    write_file(
        &two_parts,
        &zip_archive(&[
            Member::deflated("first", b"MARK in the first part"),
            Member::deflated("second", b"MARK in the second part"),
        ]),
    )?;
    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--limits.regular-expression-object-size=10B")
            .arg(&two_parts),
    )?;
    let each_part = record_for(&records, &two_parts)?;
    let regular_expression_skips = findings(each_part)?
        .into_iter()
        .filter(|(limit, _)| limit == "regular-expression-object-size")
        .count();
    assert_eq!(regular_expression_skips, 2, "{REQUIREMENT}: {each_part}");

    for (setting, value) in [("depth", "0"), ("objects", "1"), ("scan-work", "0ms")] {
        let (_, records) = scanned(
            debar_scan(&compiled.image)?
                .arg(format!("--limits.{setting}={value}"))
                .arg(&two_parts),
        )?;
        let cut = record_for(&records, &two_parts)?;
        assert!(
            findings(cut)?.contains(&(setting.to_owned(), Some(format!("limits.{setting}")))),
            "{REQUIREMENT}: {cut}"
        );
    }
    Ok(())
}

#[test]
fn a_file_is_clean_detected_or_incomplete_and_detected_wins() -> Checked<()> {
    const REQUIREMENT: &str = "A File Is Clean, Detected Or Incomplete, And Detected Wins";
    let trusted_contents = {
        let mut contents = detected_contents();
        contents.extend_from_slice(b" but listed as a false positive");
        contents
    };
    let (scratch, compiled) = images("scan-results-verdicts", Some(&trusted_contents))?;
    let files = scratch.join("files");
    let clean = files.join("clean");
    let detected = files.join("detected");
    let trusted = files.join("trusted");
    let archive = files.join("archive.zip");
    write_file(&clean, &clean_contents())?;
    write_file(&detected, &detected_contents())?;
    write_file(&trusted, &trusted_contents)?;
    write_file(
        &archive,
        &zip_archive(&[
            Member::stored("body", ANYWHERE),
            Member::deflated("more", &clean_contents()),
        ]),
    )?;

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg(&clean)
            .arg(&detected)
            .arg(&trusted),
    )?;
    assert_eq!(
        record_for(&records, &clean)?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &detected)?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &trusted)?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    assert_eq!(
        names(record_for(&records, &trusted)?)?,
        Vec::<&str>::new(),
        "{REQUIREMENT}"
    );

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--limits.depth=0")
            .arg("--matching.every-match=true")
            .arg(&archive),
    )?;
    let both = record_for(&records, &archive)?;
    assert_eq!(both["verdict"], "detected", "{REQUIREMENT}");
    assert!(
        findings(both)?.contains(&("depth".to_owned(), Some("limits.depth".to_owned()))),
        "{REQUIREMENT}: {both}"
    );

    for (option, limit, setting) in [
        ("--limits.scan-work=0ms", "scan-work", "limits.scan-work"),
        ("--limits.file-size=10B", "file-size", "limits.file-size"),
    ] {
        let (_, records) = scanned(debar_scan(&compiled.image)?.arg(option).arg(&clean))?;
        let cut = record_for(&records, &clean)?;
        assert_eq!(cut["verdict"], "incomplete", "{REQUIREMENT}: {cut}");
        assert!(
            findings(cut)?.contains(&(limit.to_owned(), Some(setting.to_owned()))),
            "{REQUIREMENT}: {cut}"
        );
    }

    a_small_file_is_incomplete_only_over_the_file_size(&files, &compiled.image, REQUIREMENT)?;
    a_view_a_size_setting_leaves_unmatched_is_named(REQUIREMENT)?;

    let marked = files.join("marked");
    write_file(&marked, b"MARK and no expression")?;
    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--limits.regular-expression-object-size=10B")
            .arg(&marked),
    )?;
    let skipped = record_for(&records, &marked)?;
    assert_eq!(skipped["verdict"], "incomplete", "{REQUIREMENT}: {skipped}");
    assert!(
        findings(skipped)?.contains(&(
            "regular-expression-object-size".to_owned(),
            Some("limits.regular-expression-object-size".to_owned())
        )),
        "{REQUIREMENT}: {skipped}"
    );
    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&marked))?;
    assert_eq!(
        record_for(&records, &marked)?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    Ok(())
}

fn a_view_a_size_setting_leaves_unmatched_is_named(requirement: &str) -> Checked<()> {
    let directory = scratch_directory("scan-results-view-sizes")?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(
        &databases.join("types.ftm"),
        b"0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n0:0:504c41494e:Text:CL_TYPE_ANY:CL_TYPE_TEXT_ASCII\n",
    )?;
    write_file(
        &databases.join("local.ndb"),
        b"Test.Page:3:*:6e65766572206f6e2061207061676520766965770a\nTest.Text:7:*:6e65766572206f6e20746865206e6f726d616c69736564207465787420766965770a\n",
    )?;
    let compiled = compile(&databases, &directory, "loose")?;
    let page = directory.join("page.html");
    write_file(
        &page,
        format!("<html><body>{}</body></html>", "words ".repeat(400)).as_bytes(),
    )?;
    let text = directory.join("text.txt");
    write_file(&text, format!("PLAIN {}", "words ".repeat(400)).as_bytes())?;
    for (path, setting) in [
        (&page, "normalised-page-size"),
        (&page, "page-without-tags-size"),
        (&text, "normalised-text-size"),
    ] {
        let (_, records) = scanned(debar_scan(&compiled.image)?.arg(path))?;
        let whole = record_for(&records, path)?;
        assert_eq!(whole["verdict"], "clean", "{requirement}: {whole}");
        let (_, records) = scanned(
            debar_scan(&compiled.image)?
                .arg(format!("--limits.{setting}=1KiB"))
                .arg(path),
        )?;
        let short = record_for(&records, path)?;
        assert_eq!(short["verdict"], "incomplete", "{requirement}: {short}");
        assert_eq!(
            findings(short)?,
            [(setting.to_owned(), Some(format!("limits.{setting}")))],
            "{requirement}: {short}"
        );
    }
    Ok(())
}

fn a_small_file_is_incomplete_only_over_the_file_size(
    files: &Path,
    image: &Path,
    requirement: &str,
) -> Checked<()> {
    let tiny = files.join("tiny");
    write_file(&tiny, BODY)?;
    let (_, records) = scanned(debar_scan(image)?.arg("--limits.file-size=3B").arg(&tiny))?;
    let over = record_for(&records, &tiny)?;
    assert_eq!(over["verdict"], "incomplete", "{requirement}: {over}");
    assert_eq!(
        findings(over)?,
        [("file-size".to_owned(), Some("limits.file-size".to_owned()))],
        "{requirement}: {over}"
    );
    let (_, records) = scanned(debar_scan(image)?.arg("--limits.file-size=4B").arg(&tiny))?;
    let within = record_for(&records, &tiny)?;
    assert_eq!(within["verdict"], "clean", "{requirement}: {within}");
    assert_eq!(findings(within)?, [], "{requirement}: {within}");
    Ok(())
}

#[test]
fn a_file_that_cannot_be_scanned_gets_an_error_record_and_is_never_clean() -> Checked<()> {
    const REQUIREMENT: &str =
        "A File That Cannot Be Scanned Gets An Error Record, And Is Never Clean";
    let (scratch, compiled) = images("scan-results-error-record", None)?;
    let files = scratch.join("files");
    let missing = files.join("missing");
    let detected = files.join("detected");
    let fifo = files.join("fifo");
    write_file(&detected, &detected_contents())?;
    make_fifo(&fifo)?;

    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg(&missing)
            .arg(&fifo)
            .arg(&detected),
    )?;
    let error = record_for(&records, &missing)?;
    assert_eq!(error["verdict"], Value::Null, "{REQUIREMENT}");
    assert!(error["error"]["kind"].is_string(), "{REQUIREMENT}: {error}");
    assert!(
        error["error"]["message"].is_string(),
        "{REQUIREMENT}: {error}"
    );
    assert_eq!(error["error"]["retryable"], false, "{REQUIREMENT}: {error}");
    let not_read = record_for(&records, &fifo)?;
    assert_eq!(
        not_read["error"]["kind"], "not-a-file",
        "{REQUIREMENT}: {not_read}"
    );
    assert_eq!(not_read["verdict"], Value::Null, "{REQUIREMENT}");
    assert_eq!(
        record_for(&records, &detected)?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert_eq!(code, Some(1), "{REQUIREMENT}");
    Ok(())
}

#[test]
fn a_file_holding_more_than_the_size_it_stated_gets_an_error_record_and_is_never_clean()
-> Checked<()> {
    const REQUIREMENT: &str =
        "A File Holding More Than The Size It Stated Gets An Error Record, And Is Never Clean";
    let (scratch, compiled) = images("scan-results-longer-than-stated", None)?;
    let empty = scratch.join("files").join("empty");
    write_file(&empty, b"")?;
    let mut holder = Command::new("sh")
        .args([
            "-c",
            "echo started; read ended",
            std::str::from_utf8(ANYWHERE)?,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut started = [0; 8];
    holder
        .stdout
        .as_mut()
        .ok_or("the holder has no standard output")?
        .read_exact(&mut started)?;
    let process = PathBuf::from(format!("/proc/{}", holder.id()));
    let stating_nothing = process.join("cmdline");
    let judged = (|| -> Checked<()> {
        assert_eq!(std::fs::metadata(&stating_nothing)?.len(), 0);
        assert_ne!(std::fs::read(&stating_nothing)?, Vec::<u8>::new());

        let (code, records) = scanned(debar_scan(&compiled.image)?.arg(&stating_nothing))?;
        assert_eq!(code, Some(3), "{REQUIREMENT}: {records:?}");
        let named = record_for(&records, &stating_nothing)?;
        let (_, met) = scanned(
            debar_scan(&compiled.image)?
                .arg("--walk.depth=1")
                .arg(&process),
        )?;
        let met = record_for(&met, &stating_nothing)?;
        let settings = EffectiveSettings::from_given(&GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: Vec::new(),
        })?;
        let image = Image::open(&compiled.image, &settings)?;
        let scanner = Scanner::new(&image, settings)?;
        let (result, provenance) = scanner.per_scan_settings(&[])?.scan_opened_file(
            std::fs::File::open(&stating_nothing)?.into(),
            stating_nothing.clone(),
        );
        let opened: Value = serde_json::from_str(&json_line(&result, &provenance))?;
        for record in [named, met, &opened] {
            assert_eq!(
                record["error"]["kind"], "longer-than-stated",
                "{REQUIREMENT}: {record}"
            );
            assert_eq!(
                record["error"]["retryable"], false,
                "{REQUIREMENT}: {record}"
            );
            assert_eq!(record["verdict"], Value::Null, "{REQUIREMENT}: {record}");
        }

        let report = scratch.join("report");
        let refused = output_within(
            Command::new(&release_binaries()?.debar)
                .arg("comparison-report")
                .arg("--image")
                .arg(&compiled.image)
                .arg(&stating_nothing)
                .arg(&report),
        )?;
        assert_eq!(refused.status.code(), Some(1), "{REQUIREMENT}: {refused:?}");
        assert!(!report.exists(), "{REQUIREMENT}");
        Ok(())
    })();
    holder.kill()?;
    holder.wait()?;
    judged?;

    let end_unreadable = Path::new("/proc/self/mem");
    let (code, records) = scanned(debar_scan(&compiled.image)?.arg(end_unreadable))?;
    assert_eq!(code, Some(3), "{REQUIREMENT}: {records:?}");
    let record = record_for(&records, end_unreadable)?;
    assert_eq!(
        record["error"]["kind"], "unreadable",
        "{REQUIREMENT}: {record}"
    );
    assert_eq!(record["verdict"], Value::Null, "{REQUIREMENT}: {record}");

    let (code, records) = scanned(debar_scan(&compiled.image)?.arg(&empty))?;
    assert_eq!(code, Some(0), "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &empty)?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    Ok(())
}

#[test]
fn every_result_line_matches_the_published_result_line_schema() -> Checked<()> {
    const REQUIREMENT: &str = "Every Result Line Matches The Published Result Line Schema";
    let schema: Value = serde_json::from_slice(&std::fs::read(
        acceptance::workspace_root().join(RESULT_LINE_SCHEMA),
    )?)?;
    assert_eq!(
        schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
        "{REQUIREMENT}"
    );

    let (files, compiled) = images("scan-results-schema", None)?;
    let tree = files.join("tree");
    std::fs::create_dir(&tree)?;
    write_file(&tree.join("clean"), &clean_contents())?;
    write_file(&tree.join("detected"), &detected_contents())?;
    write_file(&tree.join("large"), &[0x41; 4096])?;
    std::os::unix::fs::symlink(tree.join("clean"), tree.join("link"))?;
    let missing = files.join("missing");
    let byte_names =
        std::env::temp_dir().join(format!("debar-scan-results-schema-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&byte_names);
    std::fs::create_dir(&byte_names)?;
    let not_text = byte_names.join(OsStr::from_bytes(b"not-utf-8-\xff"));
    write_file(&not_text, &clean_contents())?;

    let output = output_within(
        debar_scan(&compiled.image)?
            .arg("--output.format=json-lines")
            .arg("--limits.file-size=1KiB")
            .arg(&tree)
            .arg(&missing)
            .arg(&not_text),
    )?;
    let _ = std::fs::remove_dir_all(&byte_names);
    let lines = String::from_utf8(output.stdout)?;
    let records: Vec<Value> = lines
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(records.len(), 6, "{REQUIREMENT}: {lines}");
    for record in &records {
        matches_the_result_line_schema(record)?;
    }
    let shapes = |field: &str, value: &str| {
        records
            .iter()
            .any(|record| record.pointer(field).and_then(Value::as_str) == Some(value))
    };
    for (field, value) in [
        ("/verdict", "clean"),
        ("/verdict", "detected"),
        ("/verdict", "incomplete"),
        ("/skipped/reason", "link"),
    ] {
        assert!(
            shapes(field, value),
            "{REQUIREMENT}: no {field} {value}: {lines}"
        );
    }
    assert!(
        records.iter().any(|record| record.get("error").is_some()),
        "{REQUIREMENT}: no error record: {lines}"
    );
    assert!(
        records
            .iter()
            .any(|record| record.get("path_bytes").is_some()),
        "{REQUIREMENT}: no path that is not UTF-8 text: {lines}"
    );

    let mut forged = records.first().cloned().ok_or("no record")?;
    if let Some(record) = forged.as_object_mut() {
        record.insert("unnamed".to_owned(), Value::Bool(true));
    }
    assert!(
        matches_the_result_line_schema(&forged).is_err(),
        "{REQUIREMENT}: a field the schema does not name matched: {forged}"
    );
    Ok(())
}

#[test]
fn debar_scan_exits_with_the_worst_outcome_of_its_files() -> Checked<()> {
    const REQUIREMENT: &str = "debar scan Exits With The Worst Outcome Of Its Files";
    let (scratch, compiled) = images("scan-results-exit-codes", None)?;
    let files = scratch.join("files");
    let clean = files.join("clean");
    let detected = files.join("detected");
    let missing = files.join("missing");
    write_file(&clean, &clean_contents())?;
    write_file(&detected, &detected_contents())?;
    let not_an_image = files.join("not-an-image");
    write_file(&not_an_image, b"this is not a compiled image")?;

    let image = &compiled.image;
    let code = |arguments: &[&OsStr]| -> Checked<Option<i32>> {
        Ok(output_within(debar_scan(image)?.args(arguments))?
            .status
            .code())
    };
    let scan_time_off = OsStr::new("--limits.scan-work=0ms");
    for (arguments, expected, why) in [
        (vec![clean.as_os_str()], 0, "clean"),
        (vec![clean.as_os_str(), detected.as_os_str()], 1, "detected"),
        (vec![scan_time_off, clean.as_os_str()], 2, "incomplete"),
        (
            vec![scan_time_off, clean.as_os_str(), detected.as_os_str()],
            2,
            "nothing is detected within no work",
        ),
        (
            vec![detected.as_os_str(), missing.as_os_str(), clean.as_os_str()],
            1,
            "a detection outranks an error",
        ),
        (vec![missing.as_os_str(), clean.as_os_str()], 3, "an error"),
        (
            vec![scan_time_off, missing.as_os_str(), clean.as_os_str()],
            3,
            "an error outranks incomplete",
        ),
    ] {
        assert_eq!(code(&arguments)?, Some(expected), "{REQUIREMENT}: {why}");
    }

    let tree = files.join("tree");
    std::fs::create_dir(&tree)?;
    std::os::unix::fs::symlink(&detected, tree.join("link"))?;
    let skipped_only = output_within(debar_scan(image)?.arg(&tree))?;
    assert_eq!(skipped_only.status.code(), Some(0), "{REQUIREMENT}");
    assert!(
        String::from_utf8(skipped_only.stdout)?.contains("\"skipped\""),
        "{REQUIREMENT}: a tree of links shows what it skipped"
    );

    let long = long_scan_file("debar-scan-results-unwritable")?;
    let mut child = debar_scan(image)?
        .args(UNBOUNDED_SCAN)
        .arg("--threads.scans=1")
        .arg(&clean)
        .arg(&long)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let _first = first_line_of(&mut child)?;
    let unwritable = ended_within(child)?;
    assert_eq!(
        unwritable.code(),
        Some(5),
        "{REQUIREMENT}: results written to a pipe its reader closed"
    );

    for refused in [
        debar_scan(image)?.arg("--no-such-option").arg(&clean),
        debar_scan(image)?.arg("--limits.depth=100").arg(&clean),
        debar_scan(image)?
            .arg("--limits.depth")
            .arg("3")
            .arg(&clean),
        &mut debar_scan(image)?,
        debar_scan(&not_an_image)?.arg(&clean),
    ] {
        let output = output_within(refused)?;
        assert_eq!(output.status.code(), Some(4), "{REQUIREMENT}: {refused:?}");
        assert!(output.stdout.is_empty(), "{REQUIREMENT}: {refused:?}");
    }
    Ok(())
}

#[test]
fn a_name_in_a_result_cannot_end_it_forge_another_or_reach_a_terminal() -> Checked<()> {
    const REQUIREMENT: &str = "A Name In A Result Cannot End It, Forge Another Or Reach A Terminal";
    let (scratch, compiled) = images("scan-results-names", None)?;
    let files = scratch.join("files");
    let hostile = files.join("a\nforged\x1b[31m\u{202e}\u{9b}\u{2028}\u{2029}b");
    let missing = files.join("missing\nforged\x1b[31m\u{202e}\u{9b}\u{2028}");
    let byte_names =
        std::env::temp_dir().join(format!("debar-scan-results-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&byte_names);
    std::fs::create_dir(&byte_names)?;
    let not_text = byte_names.join(OsStr::from_bytes(b"not-text-\xff"));
    write_file(&hostile, &detected_contents())?;
    write_file(&not_text, &clean_contents())?;

    for format in ["json-lines", "text"] {
        let output = output_within(
            debar_scan(&compiled.image)?
                .arg(format!("--output.format={format}"))
                .arg(&files)
                .arg(&byte_names)
                .arg(&missing),
        )?;
        let text = String::from_utf8(output.stdout)?;
        assert_eq!(text.lines().count(), 3, "{REQUIREMENT}: {format}: {text}");
        for forbidden in ['\x1b', '\u{202e}', '\u{9b}', '\u{2028}', '\u{2029}'] {
            assert!(
                !text.contains(forbidden),
                "{REQUIREMENT}: {format}: {text:?}"
            );
        }
    }

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg(&files)
            .arg(&byte_names)
            .arg(&missing),
    )?;
    assert_eq!(
        record_for(&records, &hostile)?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert!(
        record_for(&records, &missing)?["error"]["message"].is_string(),
        "{REQUIREMENT}: an error record for a hostile path is one escaped line"
    );
    let not_text_record = records
        .iter()
        .find(|record| record["path_bytes"].is_string())
        .ok_or("no record with path_bytes")?;
    assert_eq!(
        not_text_record["path_bytes"],
        lowercase_hex(not_text.as_os_str().as_bytes()),
        "{REQUIREMENT}"
    );
    assert!(not_text_record["path"].is_string(), "{REQUIREMENT}");
    a_detection_s_name_is_written_escaped()
}

fn a_detection_s_name_is_written_escaped() -> Checked<()> {
    const REQUIREMENT: &str = "A Name In A Result Cannot End It, Forge Another Or Reach A Terminal";
    let directory = scratch_directory("scan-results-hostile-detection-name")?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(
        &databases.join("local.ndb"),
        "Test.Forged\x1b[31m\u{202e}\u{9b}:0:*:42434445\n".as_bytes(),
    )?;
    let compiled = compile(&databases, &directory, "hostile-names")?;
    let detected = directory.join("detected");
    write_file(&detected, &detected_contents())?;
    for format in ["json-lines", "text"] {
        let output = output_within(
            debar_scan(&compiled.image)?
                .arg(format!("--output.format={format}"))
                .arg(&detected),
        )?;
        assert_eq!(output.status.code(), Some(1), "{REQUIREMENT}: {output:?}");
        let text = String::from_utf8(output.stdout)?;
        assert!(text.contains("Test.Forged"), "{REQUIREMENT}: {text}");
        for forbidden in ['\x1b', '\u{202e}', '\u{9b}'] {
            assert!(
                !text.contains(forbidden),
                "{REQUIREMENT}: {format}: {text:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_walk_follows_a_link_named_and_a_link_inside_a_directory_only_as_the_follow_settings_allow()
-> Checked<()> {
    const REQUIREMENT: &str = "A Walk Follows A Link Named, And A Link Inside A Directory Only As walk.follow-file-links And walk.follow-directory-links Allow";
    let (scratch, compiled) = images("scan-results-links", None)?;
    let files = scratch.join("files");
    let outside = files.join("outside");
    let tree = files.join("tree");
    std::fs::create_dir_all(outside.join("directory"))?;
    std::fs::create_dir(&tree)?;
    write_file(&outside.join("detected"), &detected_contents())?;
    write_file(
        &outside.join("directory").join("detected"),
        &detected_contents(),
    )?;
    write_file(&tree.join("clean"), &clean_contents())?;
    std::os::unix::fs::symlink(outside.join("detected"), tree.join("file-link"))?;
    std::os::unix::fs::symlink(outside.join("directory"), tree.join("directory-link"))?;
    make_fifo(&tree.join("fifo"))?;
    std::os::unix::fs::symlink(tree.join("fifo"), tree.join("fifo-link"))?;

    let (code, records) = scanned(debar_scan(&compiled.image)?.arg(&tree))?;
    assert_eq!(code, Some(0), "{REQUIREMENT}: {records:?}");
    assert_eq!(records.len(), 5, "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &tree.join("clean"))?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    for (entry, reason) in [
        ("file-link", "link"),
        ("directory-link", "link"),
        ("fifo-link", "link"),
        ("fifo", "not-a-file"),
    ] {
        let skipped = record_for(&records, &tree.join(entry))?;
        assert_eq!(
            skipped["skipped"]["reason"], reason,
            "{REQUIREMENT}: {skipped}"
        );
        assert_eq!(skipped["verdict"], Value::Null, "{REQUIREMENT}: {skipped}");
    }

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.follow-file-links=true")
            .arg(&tree),
    )?;
    assert_eq!(
        record_for(&records, &tree.join("file-link"))?["verdict"],
        "detected",
        "{REQUIREMENT}: {records:?}"
    );
    for (entry, reason) in [("directory-link", "link"), ("fifo-link", "not-a-file")] {
        assert_eq!(
            record_for(&records, &tree.join(entry))?["skipped"]["reason"],
            reason,
            "{REQUIREMENT}: {records:?}"
        );
    }

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.follow-directory-links=true")
            .arg(&tree),
    )?;
    assert_eq!(
        record_for(&records, &tree.join("directory-link").join("detected"))?["verdict"],
        "detected",
        "{REQUIREMENT}: {records:?}"
    );
    assert_eq!(
        record_for(&records, &tree.join("file-link"))?["skipped"]["reason"],
        "link",
        "{REQUIREMENT}: {records:?}"
    );

    a_link_out_of_the_paths_named_is_read_only_when_its_target_is_named_too(
        &compiled,
        REQUIREMENT,
    )?;

    let named_file = tree.join("file-link");
    let named_directory = tree.join("directory-link");
    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg(&named_file)
            .arg(&named_directory),
    )?;
    assert_eq!(
        record_for(&records, &named_file)?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &named_directory.join("detected"))?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    Ok(())
}

fn a_link_out_of_the_paths_named_is_read_only_when_its_target_is_named_too(
    compiled: &CompiledImage,
    requirement: &str,
) -> Checked<()> {
    let linking = scratch_directory("scan-results-links-out")?;
    let elsewhere = scratch_directory("scan-results-links-elsewhere")?;
    write_file(&elsewhere.join("detected"), &detected_contents())?;
    let file_link = linking.join("file-link");
    let directory_link = linking.join("directory-link");
    std::os::unix::fs::symlink(elsewhere.join("detected"), &file_link)?;
    std::os::unix::fs::symlink(&*elsewhere, &directory_link)?;
    let following = |named: &[&Path]| -> Checked<(Option<i32>, Vec<Value>)> {
        scanned(
            debar_scan(&compiled.image)?
                .arg("--walk.follow-file-links=true")
                .arg("--walk.follow-directory-links=true")
                .args(named),
        )
    };

    let (code, records) = following(&[&linking])?;
    assert_eq!(code, Some(3), "{requirement}: {records:?}");
    for (link, kind) in [
        (&file_link, "unopenable"),
        (&directory_link, "unreadable-directory"),
    ] {
        let refused = record_for(&records, link)?;
        assert_eq!(
            refused.pointer("/error/kind").and_then(Value::as_str),
            Some(kind),
            "{requirement}: {refused}"
        );
        assert!(refused.get("verdict").is_none(), "{requirement}: {refused}");
    }

    let (_, records) = following(&[&linking, &elsewhere])?;
    for reached in [&file_link, &directory_link.join("detected")] {
        assert_eq!(
            record_for(&records, reached)?
                .get("verdict")
                .and_then(Value::as_str),
            Some("detected"),
            "{requirement}: {records:?}"
        );
    }
    Ok(())
}

#[test]
fn a_walk_never_enters_a_directory_it_is_already_inside() -> Checked<()> {
    const REQUIREMENT: &str = "A Walk Never Enters A Directory It Is Already Inside";
    let (scratch, compiled) = images("scan-results-loop", None)?;
    let files = scratch.join("files");
    let tree = files.join("tree");
    let inner = tree.join("inner");
    std::fs::create_dir_all(&inner)?;
    write_file(&inner.join("detected"), &detected_contents())?;
    std::os::unix::fs::symlink(&tree, inner.join("back-to-the-top"))?;
    std::os::unix::fs::symlink(&inner, inner.join("back-to-itself"))?;

    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.follow-directory-links=true")
            .arg("--walk.depth=64")
            .arg(&tree),
    )?;
    assert_eq!(code, Some(1), "{REQUIREMENT}: {records:?}");
    assert_eq!(records.len(), 3, "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &inner.join("detected"))?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    for entry in ["back-to-the-top", "back-to-itself"] {
        let skipped = record_for(&records, &inner.join(entry))?;
        assert_eq!(
            skipped["skipped"]["reason"], "loop",
            "{REQUIREMENT}: {skipped}"
        );
    }
    Ok(())
}

#[test]
fn walk_one_filesystem_keeps_a_walk_on_the_filesystem_of_the_path_named() -> Checked<()> {
    const REQUIREMENT: &str =
        "walk.one-filesystem Keeps A Walk On The Filesystem Of The Path Named";
    let (_scratch, compiled) = images("scan-results-one-filesystem", None)?;
    let named = Path::new("/dev");
    let named_filesystem = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(named)?);
    let mut mounted_inside = Vec::new();
    for entry in std::fs::read_dir(named)? {
        let path = entry?.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.is_dir() && std::os::unix::fs::MetadataExt::dev(&metadata) != named_filesystem {
            mounted_inside.push(path);
        }
    }
    assert!(
        !mounted_inside.is_empty(),
        "{REQUIREMENT}: the test needs a filesystem mounted on a directory inside /dev"
    );

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.one-filesystem=true")
            .arg("--walk.depth=1")
            .arg(named),
    )?;
    for mount in &mounted_inside {
        let skipped = record_for(&records, mount)?;
        assert_eq!(
            skipped["skipped"]["reason"], "other-filesystem",
            "{REQUIREMENT}: {skipped}"
        );
    }

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.depth=1")
            .arg(named),
    )?;
    assert!(
        records
            .iter()
            .all(|record| record["skipped"]["reason"] != "other-filesystem"),
        "{REQUIREMENT}: {records:?}"
    );
    Ok(())
}

#[test]
fn walk_exclude_keeps_a_walk_out_of_the_paths_it_matches() -> Checked<()> {
    const REQUIREMENT: &str = "walk.exclude Keeps A Walk Out Of The Paths It Matches";
    let (scratch, compiled) = images("scan-results-exclude", None)?;
    let files = scratch.join("files");
    let tree = files.join("tree");
    std::fs::create_dir_all(tree.join("kept-out"))?;
    write_file(
        &tree.join("kept-out").join("detected"),
        &detected_contents(),
    )?;
    write_file(&tree.join("skip-me.bin"), &detected_contents())?;
    write_file(&tree.join("clean"), &clean_contents())?;

    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.exclude=kept-out|\\.bin$")
            .arg(&tree),
    )?;
    assert_eq!(code, Some(0), "{REQUIREMENT}: {records:?}");
    assert_eq!(records.len(), 3, "{REQUIREMENT}: {records:?}");
    for entry in ["kept-out", "skip-me.bin"] {
        let skipped = record_for(&records, &tree.join(entry))?;
        assert_eq!(
            skipped["skipped"]["reason"], "excluded",
            "{REQUIREMENT}: {skipped}"
        );
        assert_eq!(skipped["verdict"], Value::Null, "{REQUIREMENT}: {skipped}");
    }

    let named = tree.join("skip-me.bin");
    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.exclude=\\.bin$")
            .arg(&named),
    )?;
    assert_eq!(
        record_for(&records, &named)?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );

    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&tree))?;
    assert_eq!(
        record_for(&records, &tree.join("kept-out").join("detected"))?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );

    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg(format!(
                "--walk.exclude=^/proc(/|$)|^{}(/|$)",
                tree.join("kept-out").display()
            ))
            .arg(&tree),
    )?;
    assert_eq!(code, Some(1), "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &tree.join("kept-out"))?["skipped"]["reason"],
        "excluded",
        "{REQUIREMENT}: {records:?}"
    );

    let refused = output_within(
        debar_scan(&compiled.image)?
            .arg("--walk.exclude=(unclosed")
            .arg(&tree),
    )?;
    assert_eq!(refused.status.code(), Some(4), "{REQUIREMENT}");

    for by_environment in [false, true] {
        let mut command = debar_scan(&compiled.image)?;
        if by_environment {
            command.env("DEBAR_WALK__EXCLUDE", "");
        } else {
            command.arg("--walk.exclude=");
        }
        let refused = output_within(command.arg(&tree))?;
        assert_eq!(refused.status.code(), Some(4), "{REQUIREMENT}: {refused:?}");
        assert!(refused.stdout.is_empty(), "{REQUIREMENT}: {refused:?}");
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(
            error.contains("walk.exclude") && error.contains("write none"),
            "{REQUIREMENT}: {error}"
        );
    }
    Ok(())
}

const NO_FILE_LEFT: &str =
    "A Walk That walk.exclude Leaves No File To Scan Never Ends As Nothing Found";

fn walk_excluding(
    image: &Path,
    exclude: &str,
    options: &[&str],
    paths: &[&Path],
) -> Checked<(Option<i32>, String, String)> {
    let output = output_within(
        debar_scan(image)?
            .arg(format!("--walk.exclude={exclude}"))
            .args(options)
            .args(paths),
    )?;
    Ok((
        output.status.code(),
        String::from_utf8(output.stdout)?,
        String::from_utf8(output.stderr)?,
    ))
}

#[test]
fn a_walk_that_walk_exclude_leaves_no_file_to_scan_never_ends_as_nothing_found() -> Checked<()> {
    let (scratch, compiled) = images("scan-results-no-file-left", None)?;
    let files = scratch.join("files");
    let tree = files.join("tree");
    std::fs::create_dir_all(tree.join("inner"))?;
    write_file(&tree.join("detected"), &detected_contents())?;
    write_file(&tree.join("inner").join("detected"), &detected_contents())?;
    std::os::unix::fs::symlink("detected", tree.join("link"))?;

    for every_path in [
        ".*", "x*", "^", "$", ".", "/", "/.", "..", "[^/]", ".+/.+", "^/proc/|", "/[a-z]+$",
    ] {
        for format in ["json-lines", "text"] {
            let format = format!("--output.format={format}");
            let (code, written, said) =
                walk_excluding(&compiled.image, every_path, &[&format], &[&tree])?;
            assert_eq!(code, Some(2), "{NO_FILE_LEFT}: {every_path}: {said}");
            assert!(
                said.contains("no file was scanned") && said.contains("walk.exclude"),
                "{NO_FILE_LEFT}: {every_path}: {said}"
            );
            assert_eq!(
                written.matches("excluded").count(),
                3,
                "{NO_FILE_LEFT}: {every_path}: {written}"
            );
        }
    }

    let (code, written, said) = walk_excluding(&compiled.image, "/detected$", &[], &[&tree])?;
    assert_eq!(code, Some(2), "{NO_FILE_LEFT}: {said}");
    assert!(
        written.contains(r#""reason":"link""#) && said.contains("walk.exclude"),
        "{NO_FILE_LEFT}: a link is no file scanned: {written}{said}"
    );

    let missing = files.join("missing");
    let (code, _, said) = walk_excluding(&compiled.image, ".", &[], &[&tree, &missing])?;
    assert_eq!(code, Some(3), "{NO_FILE_LEFT}: {said}");
    assert!(
        said.contains("no file was scanned") && said.contains("walk.exclude"),
        "{NO_FILE_LEFT}: beside a path that does not exist: {said}"
    );
    Ok(())
}

#[test]
fn a_walk_that_walk_exclude_leaves_no_file_under_one_path_says_so_and_keeps_its_exit_code()
-> Checked<()> {
    let (scratch, compiled) = images("scan-results-no-file-left-under-one", None)?;
    let files = scratch.join("files");
    let [left_out, kept, empty, links] =
        ["left-out", "kept", "empty", "links"].map(|name| files.join(name));
    for directory in [&left_out, &kept, &empty, &links] {
        std::fs::create_dir(directory)?;
    }
    write_file(&left_out.join("detected"), &detected_contents())?;
    write_file(&kept.join("clean"), &clean_contents())?;
    std::os::unix::fs::symlink("nowhere", links.join("link"))?;
    let under = format!("^{}(/|$)", left_out.display());
    let under_left_out = |said: &str| {
        said.contains(&format!("no file under {} was scanned", left_out.display()))
            && said.contains("walk.exclude")
    };

    for paths in [
        [left_out.as_path(), kept.as_path()],
        [kept.as_path(), left_out.as_path()],
        [left_out.as_path(), &kept.join("clean")],
    ] {
        let (code, _, said) = walk_excluding(&compiled.image, &under, &[], &paths)?;
        assert_eq!(code, Some(0), "{NO_FILE_LEFT}: {said}");
        assert!(under_left_out(&said), "{NO_FILE_LEFT}: {said}");
        assert_eq!(
            said.matches("walk.exclude").count(),
            1,
            "{NO_FILE_LEFT}: {said}"
        );
    }

    write_file(
        &kept.join("left-out-beside-a-file-scanned"),
        &clean_contents(),
    )?;
    let (code, written, said) =
        walk_excluding(&compiled.image, "beside-a-file-scanned", &[], &[&kept])?;
    assert_eq!(code, Some(0), "{NO_FILE_LEFT}: {said}");
    assert!(
        written.contains("excluded") && !said.contains("walk.exclude"),
        "{NO_FILE_LEFT}: a path with a file scanned is not named: {said}"
    );

    let named = left_out.join("detected");
    for (paths, expected) in [
        ([left_out.as_path(), named.as_path()], 1),
        ([left_out.as_path(), kept.as_path()], 0),
        ([left_out.as_path(), left_out.as_path()], 2),
    ] {
        let (without_a_reader, writer) = std::io::pipe()?;
        drop(without_a_reader);
        let output = debar_scan(&compiled.image)?
            .arg(format!("--walk.exclude={under}"))
            .args(paths)
            .stderr(writer)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{NO_FILE_LEFT}: a message standard error does not take changes no exit code: {output:?}"
        );
    }

    let (code, _, said) = walk_excluding(&compiled.image, &under, &[], &[&left_out, &named])?;
    assert_eq!(code, Some(1), "{NO_FILE_LEFT}: {said}");
    assert!(under_left_out(&said), "{NO_FILE_LEFT}: {said}");

    for nothing_left_out in [&empty, &links] {
        let (code, _, said) = walk_excluding(&compiled.image, ".", &[], &[nothing_left_out])?;
        let excluded = nothing_left_out == &links;
        assert_eq!(
            code,
            Some(if excluded { 2 } else { 0 }),
            "{NO_FILE_LEFT}: {said}"
        );
        assert_eq!(
            said.contains("walk.exclude"),
            excluded,
            "{NO_FILE_LEFT}: {said}"
        );

        let (code, _, said) = walk_excluding(&compiled.image, &under, &[], &[nothing_left_out])?;
        assert_eq!(code, Some(0), "{NO_FILE_LEFT}: {said}");
        assert!(!said.contains("walk.exclude"), "{NO_FILE_LEFT}: {said}");
    }
    let (code, _, _) = walk_excluding(&compiled.image, &under, &[], &[&empty, &left_out])?;
    assert_eq!(
        code,
        Some(2),
        "{NO_FILE_LEFT}: an empty directory is no file scanned"
    );
    Ok(())
}

#[test]
fn walk_entries_bounds_how_many_entries_a_walk_lists() -> Checked<()> {
    const REQUIREMENT: &str = "walk.entries Bounds How Many Entries A Walk Lists";
    let (scratch, compiled) = images("scan-results-walk-entries", None)?;
    let files = scratch.join("files");
    let tree = files.join("tree");
    let inner = tree.join("inner");
    std::fs::create_dir_all(&inner)?;
    for index in 0..4 {
        write_file(&inner.join(format!("file-{index}")), &clean_contents())?;
    }
    let later = files.join("later");
    write_file(&later, &clean_contents())?;

    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--threads.scans=1")
            .arg("--walk.entries=3")
            .arg(&tree)
            .arg(&later),
    )?;
    assert_eq!(code, Some(3), "{REQUIREMENT}: {records:?}");
    let scanned_files = records
        .iter()
        .filter(|record| record["verdict"] == "clean")
        .count();
    assert_eq!(scanned_files, 2, "{REQUIREMENT}: {records:?}");
    for unwalked in [&inner, &tree, &later] {
        let record = record_for(&records, unwalked)?;
        assert!(
            record["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("walk.entries")),
            "{REQUIREMENT}: {record}"
        );
    }

    let (code, records) = scanned(debar_scan(&compiled.image)?.arg(&tree).arg(&later))?;
    assert_eq!(code, Some(0), "{REQUIREMENT}: {records:?}");
    assert_eq!(records.len(), 5, "{REQUIREMENT}: {records:?}");
    Ok(())
}

#[test]
fn a_walk_judges_an_entry_by_its_rules_in_one_order_and_the_first_that_holds_names_the_result()
-> Checked<()> {
    const REQUIREMENT: &str = "A Walk Judges An Entry By Its Rules In One Order, And The First That Holds Names The Result";
    let (scratch, compiled) = images("scan-results-walk-order", None)?;
    let tree = scratch.join("files").join("tree");
    let spill = tree.join("spill");
    let inner = tree.join("inner");
    std::fs::create_dir_all(&spill)?;
    std::fs::create_dir(&inner)?;
    std::os::unix::fs::symlink(&tree, inner.join("back"))?;
    let spill_setting = format!("--spill.directory={}", spill.display());
    let reason_of = |options: &[&str], name: &str| -> Checked<Value> {
        let (_, records) = scanned(
            debar_scan(&compiled.image)?
                .arg(&spill_setting)
                .args(options)
                .arg(&tree),
        )?;
        records
            .iter()
            .find(|record| {
                record["path"]
                    .as_str()
                    .is_some_and(|path| path.contains(name))
            })
            .map(|record| record["skipped"]["reason"].clone())
            .ok_or_else(|| format!("{REQUIREMENT}: no {name}: {records:?}").into())
    };
    for (options, name, reason) in [
        (
            &["--walk.exclude=debar-spill-"][..],
            "debar-spill-",
            "excluded",
        ),
        (
            &["--walk.one-filesystem=true"],
            "debar-spill-",
            "own-spill-directory",
        ),
        (&["--walk.exclude=back$"], "back", "excluded"),
        (&["--walk.depth=1"], "back", "link"),
        (
            &["--walk.depth=1", "--walk.follow-directory-links=true"],
            "back",
            "loop",
        ),
    ] {
        assert_eq!(
            reason_of(options, name)?,
            reason,
            "{REQUIREMENT}: {options:?}"
        );
    }

    let counted = scratch.join("files").join("counted");
    std::fs::create_dir(&counted)?;
    for index in 0..4 {
        write_file(&counted.join(format!("file-{index}")), &clean_contents())?;
    }
    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.exclude=file-")
            .arg("--walk.entries=3")
            .arg(&counted),
    )?;
    assert_eq!(code, Some(3), "{REQUIREMENT}: {records:?}");
    assert_eq!(
        records
            .iter()
            .filter(|record| record["skipped"]["reason"] == "excluded")
            .count(),
        3,
        "{REQUIREMENT}: {records:?}"
    );
    assert_eq!(
        record_for(&records, &counted)?["error"]["kind"],
        "more-than-walk-entries",
        "{REQUIREMENT}: {records:?}"
    );
    Ok(())
}

#[test]
fn walk_depth_bounds_how_deep_a_walk_goes() -> Checked<()> {
    const REQUIREMENT: &str = "walk.depth Bounds How Deep A Walk Goes";
    let (scratch, compiled) = images("scan-results-walk-depth", None)?;
    let files = scratch.join("files");
    let first = files.join("first");
    let second = first.join("second");
    std::fs::create_dir_all(&second)?;
    write_file(&files.join("top"), &clean_contents())?;
    write_file(&first.join("within"), &clean_contents())?;
    write_file(&second.join("beyond"), &detected_contents())?;

    let (code, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.depth=1")
            .arg(&files),
    )?;
    assert_eq!(code, Some(3), "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &files.join("top"))?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &first.join("within"))?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    let not_walked = record_for(&records, &second)?;
    assert_eq!(not_walked["verdict"], Value::Null, "{REQUIREMENT}");
    assert!(
        not_walked["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("walk.depth")),
        "{REQUIREMENT}: {not_walked}"
    );
    assert_eq!(records.len(), 3, "{REQUIREMENT}: {records:?}");

    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--walk.depth=2")
            .arg(&files),
    )?;
    assert_eq!(
        record_for(&records, &second.join("beyond"))?["verdict"],
        "detected",
        "{REQUIREMENT}"
    );

    let refused = output_within(
        debar_scan(&compiled.image)?
            .arg("--walk.depth=unbounded")
            .arg(&files),
    )?;
    assert_eq!(refused.status.code(), Some(4), "{REQUIREMENT}");
    Ok(())
}

#[test]
fn debar_scan_gives_each_file_the_same_result_at_any_threads_scans() -> Checked<()> {
    const REQUIREMENT: &str = "debar scan Gives Each File The Same Result At Any threads.scans";
    let (scratch, compiled) = images("scan-results-threads", None)?;
    let files = scratch.join("files");
    for index in 0..12 {
        let contents = if index % 3 == 0 {
            detected_contents()
        } else {
            clean_contents()
        };
        write_file(&files.join(format!("file-{index}")), &contents)?;
    }
    let sorted = |threads: &str, spill_space: &str| -> Checked<Vec<Value>> {
        let (_, mut records) = scanned(
            debar_scan(&compiled.image)?
                .arg(format!("--threads.scans={threads}"))
                .arg(format!("--spill.space={spill_space}"))
                .arg("--matching.every-match=true")
                .arg(&files),
        )?;
        records.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
        Ok(records)
    };
    let one = sorted("1", "1GiB")?;
    assert_eq!(one.len(), 12, "{REQUIREMENT}");
    assert_eq!(sorted("4", "1GiB")?, one, "{REQUIREMENT}");
    assert_eq!(sorted("auto", "1GiB")?, one, "{REQUIREMENT}");
    let but_for_the_digest = |mut records: Vec<Value>| -> Checked<Vec<Value>> {
        for record in &mut records {
            let digest = record
                .as_object_mut()
                .and_then(|record| record.remove("settings"));
            assert!(digest.is_some_and(|digest| digest.is_string()));
        }
        Ok(records)
    };
    let one = but_for_the_digest(one)?;
    for threads in ["1", "4", "auto"] {
        assert_eq!(
            but_for_the_digest(sorted(threads, "auto")?)?,
            one,
            "{REQUIREMENT}: spill.space at auto, {threads} scans at once"
        );
    }
    for count in ["0", "4097", "99999999999999999999999"] {
        let refused = output_within(
            debar_scan(&compiled.image)?
                .arg(format!("--threads.scans={count}"))
                .arg(&files),
        )?;
        assert_eq!(refused.status.code(), Some(4), "{REQUIREMENT}: {count}");
        assert!(refused.stdout.is_empty(), "{REQUIREMENT}: {count}");
    }
    Ok(())
}

const XZ_FILE_TYPE: &str = "0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ\n";
const DECODED_PAST_A_MEBIBYTE: usize = 2 << 20;

fn xz_images(test: &str) -> Checked<(acceptance::ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    write_file(&databases.join("types.ftm"), XZ_FILE_TYPE.as_bytes())?;
    let compiled = compile(&databases, &directory, "xz")?;
    std::fs::create_dir(directory.join("files"))?;
    Ok((directory, compiled))
}

const SPILL_REQUIREMENT: &str =
    "A File Whose Produced Bytes Cannot Be Spilled Gets An Error Record, And Is Never Clean";

fn is_a_retryable_spill_short(error: &Value) -> bool {
    text_of(error, "kind").ok() == Some("spill-short")
        && error.get("retryable").and_then(Value::as_bool) == Some(true)
}

fn is_detected(record: &Value) -> bool {
    text_of(record, "verdict").ok() == Some("detected")
}

fn descriptor_limits_give_spill_short(image: &Path, packed: &Path) -> Checked<()> {
    let under_each_descriptor_limit = (FEWEST_DESCRIPTORS_TRIED..=MOST_DESCRIPTORS_TRIED)
        .map(|descriptors| {
            scanned(
                debar_scan_within_descriptors(image, descriptors)?
                    .arg("--memory.produced-bytes=0B")
                    .arg("--threads.scans=1")
                    .arg(packed),
            )
            .map(|(_, records)| records)
        })
        .collect::<Checked<Vec<_>>>()?;
    let kinds: Vec<&Value> = under_each_descriptor_limit
        .iter()
        .flatten()
        .filter_map(|record| record.get("error"))
        .collect();
    assert!(
        kinds.iter().any(|error| is_a_retryable_spill_short(error)),
        "{SPILL_REQUIREMENT}: no descriptor limit gave a retryable spill-short: {kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .all(|error| text_of(error, "kind").ok() != Some("spill-write-failed")),
        "{SPILL_REQUIREMENT}: a descriptor limit gave spill-write-failed: {kinds:?}"
    );
    Ok(())
}

fn a_low_memory_lock_limit_scans_the_files_whose_keys_fit(
    image: &Path,
    files: &Path,
    contents: &[u8],
) -> Checked<()> {
    let many = files.join("many");
    std::fs::create_dir(&many)?;
    for copy in 0..SCANS_PAST_SIXTEEN_KEYS {
        write_file(
            &many.join(format!("{copy}.xz")),
            &xz_file(contents, Check::Crc32),
        )?;
    }
    let (_, under_a_low_lock_limit) = scanned(
        debar_scan_within_locked_memory(image, LOCKED_KIBIBYTES_FOR_SIXTEEN_KEYS)?
            .arg("--memory.produced-bytes=0B")
            .arg(format!("--threads.scans={SCANS_PAST_SIXTEEN_KEYS}"))
            .arg(&many),
    )?;
    assert_eq!(
        under_a_low_lock_limit.len(),
        SCANS_PAST_SIXTEEN_KEYS,
        "{SPILL_REQUIREMENT}: {under_a_low_lock_limit:?}"
    );
    assert!(
        under_a_low_lock_limit
            .iter()
            .all(|record| is_detected(record)
                || record.get("error").is_some_and(is_a_retryable_spill_short)),
        "{SPILL_REQUIREMENT}: under a 64 KiB memory-lock limit: {under_a_low_lock_limit:?}"
    );
    assert!(
        under_a_low_lock_limit.iter().any(is_detected),
        "{SPILL_REQUIREMENT}: no file was scanned whole under a 64 KiB memory-lock limit: {under_a_low_lock_limit:?}"
    );
    Ok(())
}

#[test]
fn a_file_whose_produced_bytes_cannot_be_spilled_gets_an_error_record_and_is_never_clean()
-> Checked<()> {
    const REQUIREMENT: &str = SPILL_REQUIREMENT;
    let (scratch, compiled) = xz_images("scan-results-spill")?;
    let files = scratch.join("files");
    let mut contents: Vec<u8> = (0..DECODED_PAST_A_MEBIBYTE)
        .map(|at| b'a' + u8::try_from(at % 23).unwrap_or(0))
        .collect();
    contents.extend_from_slice(ANYWHERE);
    let packed = files.join("packed.xz");
    write_file(&packed, &xz_file(&contents, Check::Crc32))?;

    let (spilled_exit, spilled) = scanned(
        debar_scan(&compiled.image)?
            .arg("--memory.produced-bytes=0B")
            .arg(&packed),
    )?;
    let missing = files.join("no-such-directory");
    let (unspilled_exit, unspilled) = scanned(
        debar_scan(&compiled.image)?
            .arg("--memory.produced-bytes=0B")
            .arg(format!("--spill.directory={}", missing.display()))
            .arg(&packed),
    )?;

    let spilled = record_for(&spilled, &packed)?;
    assert_eq!(spilled["verdict"], "detected", "{REQUIREMENT}: {spilled}");
    assert_eq!(spilled_exit, Some(1), "{REQUIREMENT}");
    let unspilled = record_for(&unspilled, &packed)?;
    assert_eq!(
        unspilled["error"]["kind"], "spill-write-failed",
        "{REQUIREMENT}: {unspilled}"
    );
    assert_eq!(
        unspilled["error"]["retryable"], false,
        "{REQUIREMENT}: {unspilled}"
    );
    assert!(
        unspilled.get("verdict").is_none(),
        "{REQUIREMENT}: {unspilled}"
    );
    assert_eq!(unspilled_exit, Some(3), "{REQUIREMENT}");
    descriptor_limits_give_spill_short(&compiled.image, &packed)?;
    a_low_memory_lock_limit_scans_the_files_whose_keys_fit(&compiled.image, &files, &contents)?;
    let (closed_reader, writer) = std::io::pipe()?;
    drop(closed_reader);
    let unwritten = debar_scan(&compiled.image)?
        .arg("--memory.produced-bytes=0B")
        .arg(format!("--spill.directory={}", missing.display()))
        .arg(&packed)
        .stdout(writer)
        .stderr(Stdio::null())
        .spawn()?;
    assert_eq!(
        ended_within(unwritten)?.code(),
        Some(5),
        "{REQUIREMENT}: its record written to a pipe its reader closed"
    );
    Ok(())
}

const UNOPENED_TYPES: &[(&str, &str)] = &[
    ("CL_TYPE_GPT", "gpt-partition-table"),
    ("CL_TYPE_APM", "apple-partition-map"),
    ("CL_TYPE_MBR", "mbr-partition-table"),
    ("CL_TYPE_HTML_UTF16", "utf-16-web-page"),
    ("CL_TYPE_UUENCODED", "uuencoded-file"),
    ("CL_TYPE_SCRENC", "encoded-script"),
    ("CL_TYPE_CRYPTFF", "cryptff-file"),
];

const CONTAINER_TYPES: &str = "\
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:377abcaf271c:7Z:CL_TYPE_ANY:CL_TYPE_7Z
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:255044462d:PDF:CL_TYPE_ANY:CL_TYPE_PDF
0:0:4d5a:DOS/W32 executable:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
1:*:60ea{7}0002:ARJ-SFX:CL_TYPE_ANY:CL_TYPE_ARJSFX
1:510:55aa:MBR:CL_TYPE_ANY:CL_TYPE_MBR
1:*:a3484bbe986c4aa9994c530a86d6487d4155332145413035:AUTOIT:CL_TYPE_ANY:CL_TYPE_AUTOIT
1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
0:0:465753:SWF:CL_TYPE_ANY:CL_TYPE_SWF
0:0:7b5c7274:RTF:CL_TYPE_ANY:CL_TYPE_RTF
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
";

fn tag_of(index: usize) -> Vec<u8> {
    format!("UNOPENED{index:02}").into_bytes()
}

fn tagged(index: usize) -> Vec<u8> {
    let mut contents = tag_of(index);
    contents.extend_from_slice(&clean_contents());
    contents
}

fn tagged_as(wanted: &str) -> Checked<Vec<u8>> {
    let index = UNOPENED_TYPES
        .iter()
        .position(|(type_name, _)| *type_name == wanted)
        .ok_or_else(|| format!("{wanted} is not a type Debar leaves unopened"))?;
    Ok(tagged(index))
}

fn unopened_type_rules() -> Checked<String> {
    let mut rules = CONTAINER_TYPES.to_owned();
    for (index, (type_name, _)) in UNOPENED_TYPES.iter().enumerate() {
        writeln!(
            rules,
            "0:0:{}:Unopened:CL_TYPE_ANY:{type_name}",
            lowercase_hex(&tag_of(index))
        )?;
    }
    Ok(rules)
}

const WORKSHEET: u8 = 0;
const MACRO_SHEET: u8 = 1;

fn workbook_with_a_sheet(kind: u8) -> Vec<u8> {
    let mut stream = vec![0x09, 0x08, 0x08, 0x00, 0x00, 0x05, 0x05, 0x00, 0, 0, 0, 0];
    stream.extend_from_slice(&[0x85, 0x00, 0x08, 0x00, 0, 0, 0, 0, 0x00, kind, 0x01, b'S']);
    stream.extend_from_slice(&[0x0a, 0x00, 0x00, 0x00]);
    stream
}

fn workbook_with_a_sheet_and_a_drawing_group(kind: u8) -> Vec<u8> {
    let mut stream = workbook_with_a_sheet(kind);
    stream.extend_from_slice(&[0xeb, 0x00, 0x08, 0x00, 0x0f, 0x00, 0x00, 0xf0, 0, 0, 0, 0]);
    stream
}

fn macro_sheets_left_unlisted() -> Vec<LeftUnopened> {
    let book = Node::stream("Book", &workbook_with_a_sheet(MACRO_SHEET));
    [
        ("macro-sheet-in-a-book", vec![book.clone()]),
        (
            "macro-sheet-in-a-book-in-capitals",
            vec![Node::stream("BOOK", &workbook_with_a_sheet(MACRO_SHEET))],
        ),
        (
            "macro-sheet-in-a-book-after-a-clean-workbook",
            vec![
                Node::stream("Workbook", &workbook_with_a_sheet(WORKSHEET)),
                book.clone(),
            ],
        ),
        (
            "macro-sheet-in-a-book-before-a-clean-workbook",
            vec![
                book.clone(),
                Node::stream("Workbook", &workbook_with_a_sheet(WORKSHEET)),
            ],
        ),
        (
            "macro-sheet-in-a-book-after-a-workbook-with-its-own-and-a-drawing-group",
            vec![
                Node::stream(
                    "Workbook",
                    &workbook_with_a_sheet_and_a_drawing_group(MACRO_SHEET),
                ),
                book,
            ],
        ),
    ]
    .into_iter()
    .map(|(name, streams)| {
        left(
            name,
            ole2_document(&streams),
            "excel-4-macro-sheet",
            "not-built",
        )
    })
    .collect()
}

const ENCRYPTED_AND_SIZED_BY_THE_DIRECTORY_ALONE: &str =
    "encrypted-zip-member-whose-header-gives-no-compressed-size";
const SIZED_BY_A_ZIP64_FIELD_OF_THE_DIRECTORY_ALONE: &str =
    "zip-member-whose-directory-gives-zip64-sizes-and-whose-header-gives-none";

struct LeftUnopened {
    name: String,
    contents: Vec<u8>,
    what: &'static str,
    cause: &'static str,
}

fn left(name: &str, contents: Vec<u8>, what: &'static str, cause: &'static str) -> LeftUnopened {
    LeftUnopened {
        name: name.to_owned(),
        contents,
        what,
        cause,
    }
}

fn ole2_documents_left_encrypted() -> Vec<LeftUnopened> {
    let mut files = Vec::new();
    for (name, streams) in [
        (
            "ole2-encrypted-before-its-other-streams",
            vec![
                Node::stream("EncryptionInfo", &clean_contents()),
                Node::stream("Alpha", &clean_contents()),
                Node::stream("Beta", &clean_contents()),
            ],
        ),
        (
            "ole2-encrypted-after-its-other-streams",
            vec![
                Node::stream("Alpha", &clean_contents()),
                Node::stream("Beta", &clean_contents()),
                Node::stream("EncryptionInfo", &clean_contents()),
            ],
        ),
        (
            "ole2-encrypted-word-header-before-a-plain-one",
            vec![
                Node::stream("WordDocument", &word_header(true)),
                Node::stream("PowerPoint Document", &word_header(false)),
            ],
        ),
        (
            "ole2-encrypted-word-header-after-a-plain-one",
            vec![
                Node::stream("PowerPoint Document", &word_header(false)),
                Node::stream("WordDocument", &word_header(true)),
            ],
        ),
    ] {
        files.push(left(
            name,
            ole2_document(&streams),
            "encrypted-document",
            "encrypted",
        ));
    }
    files
}

fn content_found_by_modules_and_at_offsets() -> Vec<LeftUnopened> {
    vec![
        left(
            "pdf-with-a-full-object-table-and-its-encrypt-key-on-the-next-page",
            pdf_with_a_full_object_table_and_an_encrypt_key_pages_later(0),
            "encrypted-document",
            "encrypted",
        ),
        left(
            "pdf-with-a-full-object-table-and-its-encrypt-key-after-an-unread-page",
            pdf_with_a_full_object_table_and_an_encrypt_key_pages_later(1),
            "encrypted-document",
            "encrypted",
        ),
        left(
            "eleventh-cab-self-extractor-past-the-count",
            holding_marks(b"\x00\x01binary", CAB_SELF_EXTRACTOR_MARK, 11),
            "object-found-past-the-recorded-count",
            "limit",
        ),
        left(
            "rtf-document-with-a-picture",
            rtf_document(&format!(
                "{{\\pict\\pngblip {}}}{}",
                lowercase_hex(&clean_contents()),
                rtf_object_data()
            )),
            "rtf-content-outside-object-data",
            "not-built",
        ),
        left(
            "web-page-stopped-at-its-style-end",
            web_page_stopped_at_its_style_end(),
            "web-page-cut-short-at-a-style-end",
            "not-built",
        ),
        left(
            "web-page-style-with-data-after-undecodable-data",
            b"<html><style>p{b:url(data:;base64,QR==)} q{b:url(data:;base64,QUJD)}</style>x"
                .to_vec(),
            "web-page-style-after-undecodable-data",
            "not-built",
        ),
        left(
            "arj-self-extractor-whose-files-cannot-be-read-in-an-executable",
            executable_carrying(&arj_main_header()),
            "arj-archive",
            "damage",
        ),
        left(
            "pdf-encrypted-behind-a-malformed-startxref",
            pdf_with_a_trailer_behind_a_malformed_start_of_its_cross_reference(),
            "encrypted-document",
            "encrypted",
        ),
        left(
            "pdf-encrypted-in-its-trailer",
            pdf_with_a_trailer(b"<< /Root 1 0 R /Encrypt 2 0 R >>"),
            "encrypted-document",
            "encrypted",
        ),
        left(
            "pdf-encrypted-in-its-cross-reference-stream",
            pdf_with_an_encrypting_cross_reference_stream_far_from_its_end(),
            "encrypted-document",
            "encrypted",
        ),
    ]
}

fn rtf_document(body: &str) -> Vec<u8> {
    format!("{{\\rtf1\\ansi{{\\fonttbl{{\\f0 Arial;}}}}{body}\\par text}}").into_bytes()
}

fn rtf_object_data() -> String {
    format!(
        "{{\\object\\objemb{{\\*\\objclass Package}}{{\\*\\objdata {}}}}}",
        lowercase_hex(&ole1_object(
            b"Package\0",
            &package("clean.txt", &clean_contents())
        ))
    )
}

fn content_in_a_form_not_read() -> Checked<Vec<LeftUnopened>> {
    let mut sized_by_the_directory_alone =
        zip_archive(&[Member::deflated("secret", &clean_contents()).flagged_encrypted()]);
    put(
        &mut sized_by_the_directory_alone,
        ZIP_COMPRESSED_SIZE_AT,
        &[0; 4],
    )?;
    let dir = dir_stream(
        "Project",
        &[Module {
            name: "ThisModule".to_owned(),
            source: Vec::new(),
        }],
    );
    let without_unicode_names = dir_records_without_unicode_module_names(&dir)?;
    Ok(vec![
        left(
            "zip-member-whose-sizes-are-zip64-fields",
            zip_member_with_zip64_sizes(&clean_contents())?,
            "zip64-member-sizes",
            "not-built",
        ),
        left(
            "ole2-vba-project-without-unicode-module-names",
            ole2_document_holding_a_project(&compressed(&without_unicode_names)),
            "vba-project-without-unicode-module-names",
            "not-built",
        ),
        left(
            "ole2-vba-project-in-a-code-page-debar-does-not-decode",
            ole2_document_holding_a_project(&compressed(&dir_stream_in_codepage(
                "VBAProject",
                u16::MAX,
                &[],
            ))),
            "vba-project-code-page",
            "not-built",
        ),
        left(
            ENCRYPTED_AND_SIZED_BY_THE_DIRECTORY_ALONE,
            sized_by_the_directory_alone,
            "encrypted-archive-member",
            "encrypted",
        ),
        left(
            SIZED_BY_A_ZIP64_FIELD_OF_THE_DIRECTORY_ALONE,
            zip_member_sized_by_a_zip64_field_of_the_directory()?,
            "zip64-member-sizes",
            "not-built",
        ),
        left(
            "encrypted-zip-member-that-does-not-inflate",
            zip_archive(&[Member::coded(
                "secret",
                ZIP_DEFLATED,
                0,
                &data_that_does_not_inflate(),
                &clean_contents(),
            )
            .flagged_encrypted()]),
            "encrypted-archive-member",
            "encrypted",
        ),
    ])
}

fn mail_messages_left_unopened() -> [LeftUnopened; 4] {
    let mail = |entity: &str| format!("From: a@b.c\nMIME-Version: 1.0\n{entity}").into_bytes();
    [
        left(
            "binhex-file-in-a-mail-message",
            mail(
                "Content-Type: text/plain\n\nwords\n\
(This file must be converted with BinHex 4.0)\n\n:#(0PF'0[FQP`Eh*TE#!:\n",
            ),
            "binhex-file",
            "not-built",
        ),
        left(
            "encrypted-part-of-a-mail-message",
            mail(
                "Content-Type: multipart/encrypted; boundary=b\n\n\
--b\n\nwords\n--b\n\nwords\n--b--\n",
            ),
            "encrypted-mail-part",
            "encrypted",
        ),
        left(
            "s-mime-message",
            mail("Content-Type: application/pkcs7-mime; name=smime.p7m\n\nwords\n"),
            "s-mime-message",
            "not-built",
        ),
        left(
            "mail-message-fragment",
            mail("Content-Type: message/partial; id=a; number=1; total=2\n\nwords\n"),
            "mail-message-fragment",
            "not-built",
        ),
    ]
}

fn ole2_documents_with_bytes_in_use_no_part_holds() -> Checked<Vec<LeftUnopened>> {
    let text = text_that_compresses_to_several_sectors();
    let in_no_directory_entry = {
        let (mut document, layout) = ole2_document_with_layout(&[
            Node::stream("Kept", &clean_contents()),
            Node::stream("Lost", &text),
        ]);
        let entry = directory_entry_offset(layout, 2);
        put(&mut document, entry.saturating_add(OLE2_TYPE_AT), &[0])?;
        document
    };
    let longer_than_it_declares = {
        let (mut document, layout) = ole2_document_with_layout(&[Node::stream("Short", &text)]);
        let entry = directory_entry_offset(layout, 1);
        put(
            &mut document,
            entry.saturating_add(OLE2_SIZE_AT),
            &OLE2_SIZE_BELOW_THE_TEXTS.to_le_bytes(),
        )?;
        document
    };
    Ok([
        (
            "ole2-stream-no-directory-entry-names",
            in_no_directory_entry,
            "bytes-in-use",
        ),
        (
            "ole2-stream-longer-than-it-declares",
            longer_than_it_declares,
            "bytes-in-use",
        ),
    ]
    .map(|(name, contents, what)| left(name, contents, what, "not-accounted-for"))
    .into())
}

fn content_left_unopened() -> Checked<Vec<LeftUnopened>> {
    let mut files = ole2_documents_with_bytes_in_use_no_part_holds()?;
    for (index, (type_name, what)) in UNOPENED_TYPES.iter().enumerate() {
        let contents = if *type_name == "CL_TYPE_MBR" {
            disk_image_with_a_partition_table(&tagged(index))
        } else if *type_name == "CL_TYPE_UUENCODED" {
            [tagged(index), format!("\n{UUENCODED_LINES}").into_bytes()].concat()
        } else {
            tagged(index)
        };
        files.push(left(what, contents, what, "not-built"));
    }
    files.extend(mail_messages_left_unopened());
    let inside = zip_archive(&[
        Member::stored("plain", &clean_contents()),
        Member::stored("inner", &tagged_as("CL_TYPE_CRYPTFF")?),
    ]);
    files.push(left(
        "cryptff-file-inside-a-zip",
        inside,
        "cryptff-file",
        "not-built",
    ));
    files.push(left(
        "encrypted-zip-member",
        zip_archive(&[Member::stored("secret", &clean_contents()).flagged_encrypted()]),
        "encrypted-archive-member",
        "encrypted",
    ));
    files.push(left(
        "zip-member-of-an-unread-method",
        zip_archive(&[Member::coded(
            "packed",
            14,
            0,
            b"bytes of a method Debar does not read",
            &clean_contents(),
        )]),
        "zip-member-compression-method",
        "not-built",
    ));
    files.push(left(
        "encrypted-deflated-zip-member",
        zip_archive(&[Member::deflated("secret", &clean_contents()).flagged_encrypted()]),
        "encrypted-archive-member",
        "encrypted",
    ));
    let mut masked = Member::stored("masked", &clean_contents()).local_record();
    if let Some(flags) = masked.get_mut(ZIP_FLAGS_AT + 1) {
        *flags |= ZIP_MASKED_HEADER;
    }
    files.push(left(
        "zip-member-whose-header-is-masked",
        masked,
        "encrypted-archive-member",
        "encrypted",
    ));
    files.extend(content_in_a_form_not_read()?);
    let encrypted_folder = Archive::new(
        &[Folder::of(SevenZipMethod::Aes)],
        vec![SevenZipEntry::file("secret.txt", &clean_contents(), 0)],
    );
    files.push(left(
        "encrypted-7z-folder",
        seven_zip_archive(&encrypted_folder)?.bytes,
        "encrypted-archive-member",
        "encrypted",
    ));
    let encrypted_header = Archive::new(
        &[Folder::of(SevenZipMethod::Copy)],
        vec![SevenZipEntry::file("plain.txt", &clean_contents(), 0)],
    )
    .with_an_encoded_header(SevenZipMethod::Aes);
    files.push(left(
        "7z-archive-whose-header-is-encrypted",
        seven_zip_archive(&encrypted_header)?.bytes,
        "encrypted-archive-member",
        "encrypted",
    ));
    files.push(left(
        "encrypted-ole2-document",
        ole2_document(&[
            Node::stream("EncryptionInfo", &clean_contents()),
            Node::stream("EncryptedPackage", &clean_contents()),
        ]),
        "encrypted-document",
        "encrypted",
    ));
    files.extend(ole2_documents_left_encrypted());
    files.extend(macro_sheets_left_unlisted());
    files.extend(content_found_by_modules_and_at_offsets());
    files.extend(installers_left_unopened()?);
    Ok(files)
}

const INNO_SETUP_TABLE_RESOURCE: u32 = 11111;
const INNO_SETUP_POINTER_AT: usize = 0x30;

fn inno_setup_table(mark: &[u8], declared: &[u8]) -> Vec<u8> {
    let mut table = b"rDlPtS".to_vec();
    table.extend_from_slice(mark);
    table.extend_from_slice(declared);
    table.resize(table.len().max(44), 0);
    table
}

const INNO_SETUP_MARK_BEFORE_A_REVISION: &[u8] = b"\xcd\xe6\xd7\x7b\x0b\x2a";

fn current_inno_setup_table() -> Vec<u8> {
    table_of_revision_1([0x200, 0, 0])
}

fn table_of_revision_1([program, data, files]: [u32; 3]) -> Vec<u8> {
    let declared: Vec<u8> = [1, 0x200, program, 0x100, 0, data, files]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect();
    inno_setup_table(INNO_SETUP_MARK_BEFORE_A_REVISION, &declared)
}

fn table_of_revision_2([program, data, files]: [u64; 3]) -> Vec<u8> {
    let mut declared = 2u32.to_le_bytes().to_vec();
    for field in [0x4000, program, 0, data, files] {
        declared.extend_from_slice(&field.to_le_bytes());
    }
    declared.resize(52, 0);
    inno_setup_table(INNO_SETUP_MARK_BEFORE_A_REVISION, &declared)
}

fn program_with_an_inno_setup_table(table: &[u8]) -> Vec<u8> {
    program_with_resources(&raw_data_resource(
        program_resources_address(),
        INNO_SETUP_TABLE_RESOURCE,
        table,
    ))
}

fn followed_by(mut program: Vec<u8>, data: &[u8]) -> Vec<u8> {
    program.extend_from_slice(data);
    program.extend_from_slice(&clean_contents());
    program
}

fn inno_setup_installer_whose_header_points_at_its_table() -> Checked<Vec<u8>> {
    let mut installer = followed_by(program_with_resources(&[]), b"");
    let table_at = u32::try_from(installer.len())?;
    installer.extend(inno_setup_table(b"07\x87eVx", &[0, 2, 0, 0, 0, 1, 0, 0]));
    let mut pointer = b"Inno".to_vec();
    pointer.extend_from_slice(&table_at.to_le_bytes());
    pointer.extend_from_slice(&(!table_at).to_le_bytes());
    put(&mut installer, INNO_SETUP_POINTER_AT, &pointer)?;
    Ok(installer)
}

fn with_its_last_section_reaching_the_end(mut program: Vec<u8>, data: &[u8]) -> Checked<Vec<u8>> {
    let end_before = u32::try_from(program.len())?;
    let start_and_length = (0..program.len().min(0x400))
        .step_by(4)
        .find(|at| {
            let field = |at: usize| {
                program
                    .get(at..at.saturating_add(4))
                    .and_then(|bytes| bytes.try_into().ok())
                    .map_or(0, u32::from_le_bytes)
            };
            let length = field(*at);
            length > 0 && field(at.saturating_add(4)).checked_add(length) == Some(end_before)
        })
        .ok_or("no section ends the program")?;
    let start = program
        .get(start_and_length.saturating_add(4)..start_and_length.saturating_add(8))
        .ok_or("no start")?;
    let start = u32::from_le_bytes(start.try_into()?);
    program.extend_from_slice(data);
    program.resize(program.len().next_multiple_of(512), 0);
    let length = u32::try_from(program.len())?.saturating_sub(start);
    put(&mut program, start_and_length, &length.to_le_bytes())?;
    Ok(program)
}

fn installers_left_unopened() -> Checked<Vec<LeftUnopened>> {
    let inno_setup = followed_by(
        program_with_an_inno_setup_table(&current_inno_setup_table()),
        b"zlb\x1a",
    );
    let places_named = |table: Vec<u8>| followed_by(program_with_an_inno_setup_table(&table), b"");
    let inno_setup_in_its_last_section = with_its_last_section_reaching_the_end(
        program_with_an_inno_setup_table(&current_inno_setup_table()),
        b"zlb\x1a",
    )?;
    let inside_a_zip = zip_archive(&[Member::deflated("setup.exe", &inno_setup)]);
    Ok([
        ("inno-setup", inno_setup, "inno-setup-installer"),
        (
            "inno-setup-inside-a-zip",
            inside_a_zip,
            "inno-setup-installer",
        ),
        (
            "inno-setup-whose-last-section-holds-its-files",
            inno_setup_in_its_last_section,
            "inno-setup-installer",
        ),
        (
            "inno-setup-whose-table-names-only-its-data",
            places_named(table_of_revision_1([0, 0x200, 0])),
            "inno-setup-installer",
        ),
        (
            "inno-setup-whose-table-names-only-its-files",
            places_named(table_of_revision_1([0, 0, 0x200])),
            "inno-setup-installer",
        ),
        (
            "inno-setup-whose-table-has-places-of-eight-bytes",
            places_named(table_of_revision_2([1 << 40, 0x200, 0])),
            "inno-setup-installer",
        ),
        (
            "inno-setup-whose-header-points-at-its-table",
            inno_setup_installer_whose_header_points_at_its_table()?,
            "inno-setup-installer",
        ),
    ]
    .into_iter()
    .map(|(name, contents, what)| left(name, contents, what, "not-built"))
    .collect())
}

fn inno_setup_installer_with_its_header_changed(at: usize, byte: u8) -> Checked<Vec<u8>> {
    let mut installer = inno_setup_installer_whose_header_points_at_its_table()?;
    put(
        &mut installer,
        INNO_SETUP_POINTER_AT.saturating_add(at),
        &[byte],
    )?;
    Ok(installer)
}

fn programs_that_carry_no_installer() -> Checked<Vec<(&'static str, Vec<u8>)>> {
    const WITHIN_THE_COMPLEMENT: usize = 8;
    let holding =
        |table: Vec<u8>| followed_by(program_with_an_inno_setup_table(&table), b"signature");
    let mut without_its_mark = current_inno_setup_table();
    put(&mut without_its_mark, 0, b"R")?;
    let past_the_end = u32::try_from(1 << 24)?;
    Ok(vec![
        (
            "program-with-data-after-it",
            followed_by(program_with_resources(&[]), b"appended"),
        ),
        (
            "program-with-an-installer-mark-later-in-the-data-after-it",
            followed_by(program_with_resources(&[]), b"text, ISSetupStream\0"),
        ),
        (
            "inno-setup-program-whose-files-are-not-in-it",
            holding(table_of_revision_1([past_the_end; 3])),
        ),
        (
            "inno-setup-program-not-yet-given-files",
            holding(table_of_revision_1([0; 3])),
        ),
        (
            "inno-setup-program-with-places-of-eight-bytes-not-yet-given-files",
            holding(table_of_revision_2([0; 3])),
        ),
        (
            "inno-setup-table-without-its-mark",
            holding(without_its_mark),
        ),
        (
            "header-pointing-at-a-table-without-its-mark",
            inno_setup_installer_with_its_header_changed(0, b'J')?,
        ),
        (
            "header-whose-pointer-does-not-match-its-complement",
            inno_setup_installer_with_its_header_changed(WITHIN_THE_COMPLEMENT, 0x55)?,
        ),
    ])
}

const PDF_CATALOGUE: &[u8] = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";

fn pdf_with_a_trailer(trailer: &[u8]) -> Vec<u8> {
    let mut document = PDF_CATALOGUE.to_vec();
    document.extend_from_slice(b"trailer\n");
    document.extend_from_slice(trailer);
    document.extend_from_slice(b"\nstartxref\n0\n%%EOF\n");
    document
}

fn pdf_with_an_encrypting_cross_reference_stream_far_from_its_end() -> Vec<u8> {
    let mut document = PDF_CATALOGUE.to_vec();
    let cross_reference = document.len();
    document.extend_from_slice(
        b"5 0 obj\n<< /Type /XRef /Encrypt 2 0 R /Length 3 >>\nstream\nabc\nendstream\nendobj\n",
    );
    for _ in 0..80 {
        document.extend_from_slice(b"% a comment line that keeps the end of the file away\n");
    }
    document.extend_from_slice(format!("startxref\n{cross_reference}\n%%EOF\n").as_bytes());
    document
}

fn pdf_with_a_trailer_behind_a_malformed_start_of_its_cross_reference() -> Vec<u8> {
    let mut document = PDF_CATALOGUE.to_vec();
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R /Encrypt 2 0 R >>\n");
    for _ in 0..60 {
        document.extend_from_slice(b"% a comment line that keeps the end of the file away\n");
    }
    document.extend_from_slice(b"startxref\nnot-an-offset\n%%EOF\n");
    document
}

fn word_header(encrypted: bool) -> Vec<u8> {
    let flags_high_byte = u8::from(encrypted);
    let mut header = vec![0xec, 0xa5, 0, 0, 0, 0, 0, 0, 0, 0, 0, flags_high_byte];
    header.extend_from_slice(&clean_contents());
    header
}

const PDF_PAGE_BYTES: usize = 16 * 1024;
const MOST_PDF_OBJECTS: usize = 64 * 1024;
const NSIS_MARK: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const AUTOIT_MARK: &[u8] =
    b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA05";
const CAB_SELF_EXTRACTOR_MARK: &[u8] = b"MSCF\0\0\0\0";

fn pdf_padded_to(document: &mut Vec<u8>, length: usize) {
    while document.len() < length {
        let left = length.saturating_sub(document.len());
        let line = b"% padding that holds no object\n";
        if left > line.len() {
            document.extend_from_slice(line);
        } else {
            document.extend(std::iter::repeat_n(b' ', left));
        }
    }
}

fn pdf_with_a_full_object_table_and_an_encrypt_key_pages_later(pages_skipped: usize) -> Vec<u8> {
    let mut document = PDF_CATALOGUE.to_vec();
    for number in 2..MOST_PDF_OBJECTS + 2 {
        document.extend_from_slice(format!("{number} 0 obj\nnull\nendobj\n").as_bytes());
    }
    let next_page = document.len().div_ceil(PDF_PAGE_BYTES).saturating_add(1);
    let key_page_start = next_page
        .saturating_add(pages_skipped)
        .saturating_mul(PDF_PAGE_BYTES);
    pdf_padded_to(&mut document, key_page_start.saturating_add(100));
    document.extend_from_slice(b"\ntrailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\n");
    pdf_padded_to(&mut document, key_page_start.saturating_add(6000));
    document.extend_from_slice(b"\n%%EOF\n");
    document
}

fn holding_marks(start: &[u8], mark: &[u8], count: usize) -> Vec<u8> {
    let mut contents = start.to_vec();
    for _ in 0..count {
        contents.extend_from_slice(&[0x01, 0x02, 0x03, 0xfe, 0xff, 0x00, 0x10, 0x11]);
        contents.extend_from_slice(mark);
    }
    contents.extend_from_slice(&[0x01, 0x02, 0x03, 0xfe, 0xff, 0x00]);
    contents
}

fn cab_marks_past_the_count_inside_zips_taken() -> Vec<u8> {
    let mut host = b"\x00\x01binary host \xfe\xff".to_vec();
    host.extend_from_slice(&zip_archive(&[
        Member::stored(
            "first",
            &holding_marks(b"first", CAB_SELF_EXTRACTOR_MARK, 5),
        ),
        Member::stored(
            "second",
            &holding_marks(b"second", CAB_SELF_EXTRACTOR_MARK, 6),
        ),
    ]));
    host.extend_from_slice(&zip_archive(&[Member::stored(
        "last",
        &holding_marks(b"last", CAB_SELF_EXTRACTOR_MARK, 1),
    )]));
    host.extend_from_slice(&[0x01, 0x02, 0x03, 0xfe, 0xff, 0x00]);
    host
}

fn cab_mark_past_the_count_between_two_zips_taken() -> Vec<u8> {
    let first_zip = zip_archive(&[
        Member::stored(
            "first",
            &holding_marks(b"first", CAB_SELF_EXTRACTOR_MARK, 5),
        ),
        Member::stored(
            "second",
            &holding_marks(b"second", CAB_SELF_EXTRACTOR_MARK, 6),
        ),
    ]);
    let second_zip = zip_archive(&[Member::stored(
        "last",
        &holding_marks(b"last", CAB_SELF_EXTRACTOR_MARK, 1),
    )]);
    let mut host = b"\x00\x01binary host \xfe\xff".to_vec();
    host.extend_from_slice(&first_zip);
    host.extend_from_slice(&holding_marks(b"\xfe\xff", CAB_SELF_EXTRACTOR_MARK, 1));
    host.extend_from_slice(&second_zip);
    host.extend_from_slice(&[0x01, 0x02, 0x03, 0xfe, 0xff, 0x00]);
    host
}

fn cab_covering_ten_more_marks() -> Checked<Vec<u8>> {
    let inner = holding_marks(b"\x00\x01inner", CAB_SELF_EXTRACTOR_MARK, 10);
    let cab = cabinet(&[CabFolder::of(
        Compression::Stored,
        vec![CabFile::new("inner", &inner)],
    )])?;
    let mut host = b"\x00\x01binary host \xfe\xff".to_vec();
    host.extend_from_slice(&cab);
    host.extend_from_slice(&[0x01, 0x02, 0x03, 0xfe, 0xff, 0x00]);
    Ok(host)
}

fn listed_as_a_false_positive() -> Checked<Vec<u8>> {
    let mut contents = tagged_as("CL_TYPE_CRYPTFF")?;
    contents.extend_from_slice(b" and listed as a false positive");
    Ok(contents)
}

const ARJ_MARK_WITHOUT_A_HEADER: &[u8] = b"\x60\xea\x01\x02\x03\x04\x05\x06\x07\x00\x02";
const PARTITION_ENTRIES_AT: usize = 446;
const ONE_PARTITION: &[u8] = b"\x80\0\x01\0\x07\0\x01\0\x01\0\0\0\x08\0\0\0";
const ONE_FOR_A_GUID_TABLE: &[u8] = b"\0\0\x01\0\xee\0\x01\0\x01\0\0\0\x08\0\0\0";
const MBR_MARK_OFFSET: usize = 510;
const MBR_MARK: &[u8] = b"\x55\xaa";

const DISK_SECTOR_BYTES: usize = 512;
const PARTITION_STATUS_AT: usize = 446;

fn disk_image_with_a_partition_table(boot_code: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; DISK_SECTOR_BYTES.saturating_mul(2)];
    if let Some(start) = disk.get_mut(..boot_code.len()) {
        start.copy_from_slice(boot_code);
    }
    if let Some(signature) =
        disk.get_mut(MBR_MARK_OFFSET..MBR_MARK_OFFSET.saturating_add(MBR_MARK.len()))
    {
        signature.copy_from_slice(MBR_MARK);
    }
    disk
}

fn random_sectors_with_only_an_mbr_mark() -> Vec<u8> {
    let mut sectors = seeded_bytes(0x2545_f491_4f6c_dd1d, DISK_SECTOR_BYTES.saturating_mul(8));
    if let Some(status) = sectors.get_mut(PARTITION_STATUS_AT) {
        *status = 0x13;
    }
    if let Some(signature) =
        sectors.get_mut(MBR_MARK_OFFSET..MBR_MARK_OFFSET.saturating_add(MBR_MARK.len()))
    {
        signature.copy_from_slice(MBR_MARK);
    }
    sectors
}

fn arj_behind_a_cabinet_that_is_opened() -> Checked<LeftUnopened> {
    let opened = cabinet(&[CabFolder::of(
        Compression::Stored,
        vec![CabFile::new("inner", ARJ_MARK_WITHOUT_A_HEADER)],
    )])?;
    Ok(left(
        "arj-self-extractor-behind-a-cabinet-that-is-opened",
        [
            executable_carrying(ARJ_MARK_WITHOUT_A_HEADER),
            opened,
            arj_main_header(),
        ]
        .concat(),
        "arj-archive",
        "damage",
    ))
}

fn repeating_arj_marks() -> Vec<u8> {
    ARJ_MARK_WITHOUT_A_HEADER.repeat((1usize << 20).div_ceil(ARJ_MARK_WITHOUT_A_HEADER.len()))
}

fn arj_main_header() -> Vec<u8> {
    let mut header = vec![0u8; 30];
    if let Some([size, version, oldest, host, flags, security, file_type]) =
        header.first_chunk_mut::<7>()
    {
        *size = 30;
        *version = 11;
        *oldest = 1;
        *host = 0;
        *flags = 0;
        *security = 0;
        *file_type = 2;
    }
    let mut crc = flate2::Crc::new();
    crc.update(&header);
    let mut arj = b"\x60\xea".to_vec();
    arj.extend_from_slice(&30u16.to_le_bytes());
    arj.extend_from_slice(&header);
    arj.extend_from_slice(&crc.sum().to_le_bytes());
    arj
}

fn seeded_bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn with_marks_planted(mut bytes: Vec<u8>, every: usize) -> Vec<u8> {
    let mut at: usize = 64;
    while at.saturating_add(64) < bytes.len() {
        if let Some(place) = bytes.get_mut(at..at.saturating_add(ARJ_MARK_WITHOUT_A_HEADER.len())) {
            place.copy_from_slice(ARJ_MARK_WITHOUT_A_HEADER);
        }
        at = at.saturating_add(every);
    }
    if let Some(place) =
        bytes.get_mut(MBR_MARK_OFFSET..MBR_MARK_OFFSET.saturating_add(MBR_MARK.len()))
    {
        place.copy_from_slice(MBR_MARK);
    }
    bytes
}

fn archive_of_many_members_with_marks() -> Vec<u8> {
    let members: Vec<Member> = (0..2000u64)
        .map(|index| {
            let contents = with_marks_planted(seeded_bytes(index.saturating_add(7), 600), 200);
            Member::stored(&format!("member-{index}"), &contents)
        })
        .collect();
    zip_archive(&members)
}

fn executable_carrying(found: &[u8]) -> Vec<u8> {
    let mut executable = b"MZ".to_vec();
    executable.extend_from_slice(&[0u8; 126]);
    executable.extend_from_slice(found);
    executable.extend_from_slice(&clean_contents());
    executable
}

fn content_findings(record: &Value) -> Checked<Vec<(String, String)>> {
    let findings = record
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("no findings in {record}"))?;
    findings
        .iter()
        .filter(|finding| finding.get("kind").and_then(Value::as_str) == Some("not-scanned"))
        .filter(|finding| finding.get("what").is_some())
        .map(|finding| {
            Ok((
                text_of(finding, "what")?.to_owned(),
                text_of(finding, "cause")?.to_owned(),
            ))
        })
        .collect()
}

fn a_limit_leaves_the_encryption_named(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let encrypted_pdf_holding_a_stream = files.join("encrypted-pdf-holding-a-stream");
    let mut pdf = PDF_CATALOGUE.to_vec();
    pdf.extend_from_slice(b"2 0 obj\n<< /Length 36 >>\nstream\n");
    pdf.extend_from_slice(&clean_contents());
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\n");
    pdf.extend_from_slice(b"startxref\n0\n%%EOF\n");
    write_file(&encrypted_pdf_holding_a_stream, &pdf)?;
    let (_, records) = scanned(
        debar_scan(image)?
            .arg("--limits.depth=0")
            .arg(&encrypted_pdf_holding_a_stream),
    )?;
    let record = record_for(&records, &encrypted_pdf_holding_a_stream)?;
    assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
    assert_eq!(
        content_findings(record)?,
        [("encrypted-document".to_owned(), "encrypted".to_owned())],
        "{requirement}: {record}"
    );
    assert!(
        findings(record)?
            .iter()
            .any(|(_, setting)| setting.as_deref() == Some("limits.depth")),
        "{requirement}: {record}"
    );
    Ok(())
}

fn an_encrypted_stream_names_its_encryption_and_no_damage(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let encrypted_pdf = files.join("encrypted-pdf-holding-a-flate-stream");
    let mut pdf = pdf_with_a_flate_stream(b"not yet deciphered, so no zlib stream");
    pdf.extend_from_slice(b"trailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n0\n%%EOF\n");
    write_file(&encrypted_pdf, &pdf)?;
    let (_, records) = scanned(debar_scan(image)?.arg(&encrypted_pdf))?;
    let record = record_for(&records, &encrypted_pdf)?;
    assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
    assert_eq!(
        content_findings(record)?,
        [("encrypted-document".to_owned(), "encrypted".to_owned())],
        "{requirement}: {record}"
    );
    assert_eq!(findings(record)?, [], "{requirement}: {record}");
    Ok(())
}

fn files_that_stay_clean(requirement: &str, image: &Path, files: &Path) -> Checked<()> {
    let mut flash = b"FWS\x0a".to_vec();
    flash.extend_from_slice(&clean_contents());
    let clean = [
        ("uncompressed-flash-file", flash),
        (
            "rtf-document-holding-only-object-data",
            rtf_document(&rtf_object_data()),
        ),
        (
            "unencrypted-pdf",
            pdf_with_a_trailer(b"<< /Root 1 0 R /EncryptMetadata false >>"),
        ),
        (
            "pdf-with-ten-autoit-marks",
            holding_marks(PDF_CATALOGUE, AUTOIT_MARK, 10),
        ),
        (
            "pdf-with-eleven-autoit-marks",
            holding_marks(PDF_CATALOGUE, AUTOIT_MARK, 11),
        ),
        (
            "cab-covering-ten-more-cab-self-extractor-marks",
            cab_covering_ten_more_marks()?,
        ),
        (
            "executable-with-an-arj-mark-but-no-arj-header",
            executable_carrying(ARJ_MARK_WITHOUT_A_HEADER),
        ),
        (
            "seeded-data-with-planted-arj-and-mbr-marks",
            with_marks_planted(seeded_bytes(0x9e37_79b9_7f4a_7c15, 4 << 20), 512 << 10),
        ),
        (
            "random-sectors-with-only-an-mbr-mark",
            random_sectors_with_only_an_mbr_mark(),
        ),
        (
            "zip-of-many-members-with-planted-marks",
            archive_of_many_members_with_marks(),
        ),
        (
            "ten-cab-self-extractors",
            holding_marks(b"\x00\x01binary", CAB_SELF_EXTRACTOR_MARK, 10),
        ),
        (
            "cryptff-file-listed-as-a-false-positive",
            listed_as_a_false_positive()?,
        ),
    ];
    let clean: Vec<_> = clean
        .into_iter()
        .chain(programs_that_carry_no_installer()?)
        .collect();
    let mut command = debar_scan(image)?;
    for (name, contents) in &clean {
        let path = files.join(name);
        write_file(&path, contents)?;
        command.arg(&path);
    }
    let (_, records) = scanned(&mut command)?;
    for (name, _) in &clean {
        let record = record_for(&records, &files.join(name))?;
        assert_eq!(
            record["verdict"], "clean",
            "{requirement}: {name}: {record}"
        );
    }
    Ok(())
}

fn a_mark_past_the_count_between_objects_taken_is_named(
    requirement: &str,
    files: &Path,
) -> Checked<()> {
    let official = acceptance::official_image()?;
    let covered = files.join("cab-marks-past-the-count-inside-zips-taken");
    write_file(&covered, &cab_marks_past_the_count_inside_zips_taken())?;
    let (_, records) = scanned(debar_scan(&official.image)?.arg(&covered))?;
    let record = record_for(&records, &covered)?;
    assert_eq!(record["verdict"], "clean", "{requirement}: {record}");
    let between = files.join("cab-mark-past-the-count-between-two-zips-taken");
    write_file(&between, &cab_mark_past_the_count_between_two_zips_taken())?;
    let (_, records) = scanned(debar_scan(&official.image)?.arg(&between))?;
    let record = record_for(&records, &between)?;
    assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
    assert_eq!(
        content_findings(record)?,
        [(
            "object-found-past-the-recorded-count".to_owned(),
            "limit".to_owned()
        )],
        "{requirement}: {record}"
    );
    Ok(())
}

fn repeating_marks_cost_a_small_multiple_of_the_file(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let marks = files.join("repeating-arj-marks");
    let contents = repeating_arj_marks();
    write_file(&marks, &contents)?;
    let (_, records) = scanned(
        debar_scan(image)?
            .arg(format!("--limits.scan-size={}B", contents.len()))
            .arg("--limits.reads-per-scanned-byte=4")
            .arg(&marks),
    )?;
    let record = record_for(&records, &marks)?;
    assert_eq!(record["verdict"], "clean", "{requirement}: {record}");
    assert_eq!(content_findings(record)?, [], "{requirement}: {record}");
    assert_eq!(findings(record)?, [], "{requirement}: {record}");
    let reference = acceptance::comparison_report(image, &marks, files)?;
    assert_eq!(
        reference.get("verdict").and_then(Value::as_str),
        Some("nothing_found"),
        "{requirement}: {reference}"
    );
    Ok(())
}

fn a_detection_leaves_unopened_content_named(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let detected_with_unopened_content = files.join("detected-cryptff-file");
    let mut contents = tagged_as("CL_TYPE_CRYPTFF")?;
    contents.extend_from_slice(ANYWHERE);
    write_file(&detected_with_unopened_content, &contents)?;
    for every_match in [false, true] {
        let mut command = debar_scan(image)?;
        if every_match {
            command.arg("--matching.every-match=true");
        }
        let (_, records) = scanned(command.arg(&detected_with_unopened_content))?;
        let record = record_for(&records, &detected_with_unopened_content)?;
        assert_eq!(
            record["verdict"], "detected",
            "{requirement}: every match {every_match}: {record}"
        );
        assert_eq!(
            content_findings(record)?,
            [("cryptff-file".to_owned(), "not-built".to_owned())],
            "{requirement}: every match {every_match}"
        );
    }
    Ok(())
}

fn content_a_database_switch_leaves_unopened_names_the_switch(
    directory: &Path,
    databases: &Path,
    requirement: &str,
) -> Checked<()> {
    write_file(&databases.join("own.cfg"), b"DOCUMENT:0x7FB\n")?;
    let compiled = compile(databases, directory, "pdf-switched-off")?;
    let path = directory.join("switched-off.pdf");
    write_file(&path, b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n")?;
    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&path))?;
    let record = record_for(&records, &path)?;
    assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
    assert_eq!(
        record["findings"],
        serde_json::json!([{
            "kind": "not-scanned",
            "what": "pdf-document",
            "cause": "database-switch",
            "switch": "document-pdf"
        }]),
        "{requirement}"
    );
    write_file(&databases.join("own.cfg"), b"ARCHIVE:0x3fffdfff\n")?;
    let without_autoit = compile(databases, directory, "autoit-switched-off")?;
    let both = directory.join("switched-off.lha");
    write_file(
        &both,
        &disk_image(&[(0, LHA_ARCHIVE_OF_ONE_WORD), (200, AUTOIT_MARK)]),
    )?;
    let (_, records) = scanned(debar_scan(&without_autoit.image)?.arg(&both))?;
    let record = record_for(&records, &both)?;
    assert_eq!(
        content_findings(record)?,
        [("autoit-script".to_owned(), "database-switch".to_owned())],
        "{requirement}: {record}"
    );
    Ok(())
}

#[test]
fn a_file_holding_content_debar_does_not_unpack_or_decode_is_incomplete_naming_that_content()
-> Checked<()> {
    const REQUIREMENT: &str =
        "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content";
    let directory = scratch_directory("scan-results-unopened")?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    let listed = listed_as_a_false_positive()?;
    write_file(
        &databases.join("local.fp"),
        format!(
            "{}:{}:Test.Listed\n",
            lowercase_hex(&Md5::digest(&listed)),
            listed.len()
        )
        .as_bytes(),
    )?;
    write_file(
        &databases.join("types.ftm"),
        unopened_type_rules()?.as_bytes(),
    )?;
    let compiled = compile(&databases, &directory, "loose")?;
    let files = directory.join("files");
    std::fs::create_dir(&files)?;
    let mut left_unopened = content_left_unopened()?;
    left_unopened.push(arj_behind_a_cabinet_that_is_opened()?);
    let mut command = debar_scan(&compiled.image)?;
    for unopened in &left_unopened {
        let path = files.join(&unopened.name);
        write_file(&path, &unopened.contents)?;
        command.arg(&path);
    }
    let (_, records) = scanned(&mut command)?;

    for LeftUnopened {
        name, what, cause, ..
    } in &left_unopened
    {
        let path = files.join(name);
        let record = record_for(&records, &path)?;
        assert_eq!(
            record["verdict"], "incomplete",
            "{REQUIREMENT}: {name}: {record}"
        );
        assert_eq!(
            content_findings(record)?,
            [((*what).to_owned(), (*cause).to_owned())],
            "{REQUIREMENT}: {name}"
        );
        let its_header_and_directory_disagree = [
            ENCRYPTED_AND_SIZED_BY_THE_DIRECTORY_ALONE,
            SIZED_BY_A_ZIP64_FIELD_OF_THE_DIRECTORY_ALONE,
        ]
        .contains(&name.as_str());
        assert_eq!(
            findings(record)?,
            its_header_and_directory_disagree
                .then(|| ("damaged-structure".to_owned(), None))
                .into_iter()
                .collect::<Vec<_>>(),
            "{REQUIREMENT}: {name}: one cause gives one finding"
        );
        let reference = acceptance::comparison_report(&compiled.image, &path, &directory)?;
        assert_eq!(
            reference["verdict"], "nothing_found",
            "{REQUIREMENT}: {name}"
        );
    }
    content_a_database_switch_leaves_unopened_names_the_switch(
        &directory,
        &databases,
        REQUIREMENT,
    )?;
    files_that_stay_clean(REQUIREMENT, &compiled.image, &files)?;
    repeating_marks_cost_a_small_multiple_of_the_file(REQUIREMENT, &compiled.image, &files)?;
    a_mark_past_the_count_between_objects_taken_is_named(REQUIREMENT, &files)?;
    a_limit_leaves_the_encryption_named(REQUIREMENT, &compiled.image, &files)?;
    an_encrypted_stream_names_its_encryption_and_no_damage(REQUIREMENT, &compiled.image, &files)?;
    a_detection_leaves_unopened_content_named(REQUIREMENT, &compiled.image, &files)?;
    a_rar_self_extractor_read_in_part_is_never_clean(REQUIREMENT, &compiled.image, &files)?;
    a_picture_without_a_hash_is_named(REQUIREMENT)?;
    a_disk_image_is_named_wherever_its_format_puts_its_mark(REQUIREMENT)?;
    a_volume_is_named_by_its_header(REQUIREMENT)?;
    a_format_debar_opens_is_named_where_the_mark_of_another_hides_it(REQUIREMENT)?;
    a_format_left_unopened_is_named_behind_the_mark_of_one_debar_opens(REQUIREMENT)?;
    a_volume_and_a_file_one_mark_alone_lists_are_both_named_in_an_image_of_two_marks(REQUIREMENT)?;
    a_disk_is_named_whatever_format_the_file_starts_as(REQUIREMENT)?;
    a_disc_is_opened_or_named_whatever_format_the_file_starts_as(REQUIREMENT)?;
    a_kind_is_named_in_each_form_programs_write_it(REQUIREMENT)?;
    encoded_data_is_named_wherever_in_a_text_it_starts(REQUIREMENT)?;
    a_file_that_starts_uuencoded_is_named_however_its_lines_are_written(REQUIREMENT)?;
    only_what_a_program_wrote_as_a_kind_is_named(REQUIREMENT)?;
    a_page_whose_view_alone_is_trusted_names_the_views_after_it(REQUIREMENT)?;
    scripts_trusted_as_a_page_leave_only_data_files_to_name(REQUIREMENT)?;
    naming_zip64_sizes_costs_no_detection(REQUIREMENT)?;
    Ok(())
}

const DISK_IMAGE_LENGTH: usize = 160 * 512;

const HFS_PLUS_VOLUME_HEADER: usize = 1_024;

fn disk_image(marks: &[(usize, &[u8])]) -> Vec<u8> {
    marked(&vec![0u8; DISK_IMAGE_LENGTH], marks)
}

fn marked(file: &[u8], marks: &[(usize, &[u8])]) -> Vec<u8> {
    let mut image = file.to_vec();
    for (at, mark) in marks {
        for (byte, marked) in image.iter_mut().skip(*at).zip(*mark) {
            *byte = *marked;
        }
    }
    image
}

fn a_disk_image_is_named_wherever_its_format_puts_its_mark(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-disk-images")?;

    let hfs_plus = |mark: &[u8]| {
        disk_image(&[
            (HFS_PLUS_VOLUME_HEADER, mark),
            (HFS_PLUS_VOLUME_HEADER + 40, b"\0\0\x10\0"),
        ])
    };
    let boot_sector = |at: usize, mark: &[u8]| {
        disk_image(&[(0, b"\xeb\x76\x90"), (at, mark), (510, b"\x55\xaa")])
    };
    for (name, contents, named) in [
        (
            "hfs-plus",
            hfs_plus(b"H+\0\x04\x80\0"),
            Some("hfs-plus-partition"),
        ),
        (
            "hfs-plus-case-sensitive",
            hfs_plus(b"HX\0\x05\x80\0"),
            Some("hfs-plus-partition"),
        ),
        (
            "apfs",
            disk_image(&[(32, b"NXSB\0\x10\0\0")]),
            Some("apfs-volume"),
        ),
        ("exfat", boot_sector(3, b"EXFAT   "), Some("exfat-volume")),
        ("ntfs", boot_sector(3, b"NTFS    "), Some("ntfs-volume")),
        ("fat-12", boot_sector(54, b"FAT12   "), Some("fat-volume")),
        ("fat-16", boot_sector(54, b"FAT16   "), Some("fat-volume")),
        ("fat-32", boot_sector(82, b"FAT32   "), Some("fat-volume")),
        (
            "gpt-behind-its-protective-mbr",
            disk_image(&[
                (PARTITION_ENTRIES_AT, ONE_FOR_A_GUID_TABLE),
                (MBR_MARK_OFFSET, MBR_MARK),
                (512, b"EFI PART"),
            ]),
            Some("gpt-partition-table"),
        ),
        ("zeros", disk_image(&[]), None),
        (
            "apfs-mark-without-a-block-size",
            disk_image(&[(32, b"NXSB")]),
            None,
        ),
        (
            "hfs-plus-mark-without-a-block-size",
            disk_image(&[(HFS_PLUS_VOLUME_HEADER, b"H+\0\x04")]),
            None,
        ),
        (
            "exfat-mark-without-a-boot-signature",
            disk_image(&[(3, b"EXFAT   ")]),
            None,
        ),
    ] {
        let named = named.map(|what| (what, "not-built"));
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(name),
            &contents,
            named,
        )?;
    }
    Ok(())
}

fn only_what_is_named_is_left(
    requirement: &str,
    image: &Path,
    file: &Path,
    contents: &[u8],
    named: Option<(&str, &str)>,
) -> Checked<()> {
    only_these_are_left(requirement, image, file, contents, named.as_slice())
}

fn only_these_are_left(
    requirement: &str,
    image: &Path,
    file: &Path,
    contents: &[u8],
    named: &[(&str, &str)],
) -> Checked<()> {
    write_file(file, contents)?;
    let (exit, records) = scanned(debar_scan(image)?.arg(file))?;
    let record = records.first().ok_or("no record")?;
    let expected: Vec<(String, String)> = named
        .iter()
        .map(|(what, cause)| ((*what).to_owned(), (*cause).to_owned()))
        .collect();
    assert_eq!(
        content_findings(record)?,
        expected,
        "{requirement}: {}: {record}",
        file.display()
    );
    let (verdict, code) = if named.is_empty() {
        ("clean", 0)
    } else {
        ("incomplete", 2)
    };
    assert_eq!(
        record["verdict"],
        verdict,
        "{requirement}: {}",
        file.display()
    );
    assert_eq!(exit, Some(code), "{requirement}: {}", file.display());
    Ok(())
}

const NOT_BUILT: &str = "not-built";
const UUENCODED_LINES: &str = "begin 644 words.txt\nM96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@96YC;V1E9\"!W;W)D<RP@\n`\nend\n";
const LINES_LIKE_UUENCODING: &str =
    "begin 644 x\nbegin-base64 644 x\n(This file must be converted with BinHex\n#@~^\n";
const SHORT_UUENCODED_EXAMPLE: &str = "begin 644 words.txt\n%=V]R9',`\n`\nend\n";
const BASE64_LINES: &str = "begin-base64 644 words.txt\nZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3JkcywgZW5jb2RlZCB3b3Jkcywg\n====\n";
const BINHEX_LINES: &str = "(This file must be converted with BinHex 4.0)\n\n:#de39dPNEf`ZFfPd!&0*9#&6593K!*!%#aJ!N!3jU90*9#%!!`!!#aKb6'&e!I)\n";
const ENCODED_SCRIPT: &str = "'**Start Encode**#@~^DgAAAA==\\ko$K6,JCJPAAA==^#~@\n";
const WORKBOOK_ELEMENT: &str =
    "<ss:Workbook xmlns:ss=\"urn:schemas-microsoft-com:office:spreadsheet\"/>";

fn after_a_line(contents: &str) -> Vec<u8> {
    format!("The file you asked for:\n\n{contents}").into_bytes()
}

fn far_into_a_text(contents: &str) -> Vec<u8> {
    format!("{}{contents}", "a line of a long text\n".repeat(20_000)).into_bytes()
}

fn in_utf_16(text: &str) -> Vec<u8> {
    format!("\u{feff}{text}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn a_kind_is_named_in_each_form_programs_write_it(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-forms-of-a-kind")?;
    let word = "<?xml version='1.0'?><w:wordDocument xmlns:w='http://schemas.microsoft.com/office/word/2003/wordml'/>";
    let hangul = "<?xml version=\"1.0\" standalone=\"no\"?><HWPML Version=\"2.91\"></HWPML>";
    let before_bytes_that_are_no_text =
        |document: &str| [document.as_bytes(), b"MSCF\0\0\0\0abc"].concat();
    let contents_of_a_notebook = disk_image(&[(
        0,
        b"\xa1\x2f\xff\x43\xd9\xef\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f",
    )]);
    for (name, contents, what) in [
        (
            "uu-after-text",
            after_a_line(UUENCODED_LINES),
            "uuencoded-file",
        ),
        ("uu-in-base64", BASE64_LINES.into(), "uuencoded-file"),
        (
            "binhex-after-text",
            after_a_line(BINHEX_LINES),
            "binhex-file",
        ),
        (
            "script-after-a-comment",
            ENCODED_SCRIPT.into(),
            "encoded-script",
        ),
        (
            "excel-any-prefix",
            WORKBOOK_ELEMENT.into(),
            "excel-2003-xml-document",
        ),
        (
            "excel-utf-16",
            in_utf_16(WORKBOOK_ELEMENT),
            "excel-2003-xml-document",
        ),
        ("word-other-quotes", word.into(), "word-2003-xml-document"),
        (
            "hwpml-without-a-byte-order-mark",
            hangul.into(),
            "hwp-xml-document",
        ),
        (
            "hwpml-before-bytes-that-are-no-text",
            before_bytes_that_are_no_text(&format!("\u{feff}{hangul}")),
            "hwp-xml-document",
        ),
        (
            "word-before-bytes-that-are-no-text",
            before_bytes_that_are_no_text(word),
            "word-2003-xml-document",
        ),
        (
            "excel-before-bytes-that-are-no-text",
            before_bytes_that_are_no_text(WORKBOOK_ELEMENT),
            "excel-2003-xml-document",
        ),
        (
            "onenote-contents",
            contents_of_a_notebook,
            "onenote-document",
        ),
        (
            "lha-by-pmarc",
            disk_image(&[(0, b"!I-pm2-\xca\xeb")]),
            "lha-archive",
        ),
        (
            "dmg-sparse",
            disk_image(&[(0, b"sprs\0\0\0\x03")]),
            "dmg-image",
        ),
    ] {
        let named = Some((what, NOT_BUILT));
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(name),
            &contents,
            named,
        )?;
    }
    Ok(())
}

fn encoded_data_is_named_wherever_in_a_text_it_starts(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-encoded-data-in-texts")?;
    for (name, contents, what) in [
        (
            "uu-far-into-a-text",
            far_into_a_text(UUENCODED_LINES),
            "uuencoded-file",
        ),
        (
            "uu-in-base64-far-into-a-text",
            far_into_a_text(BASE64_LINES),
            "uuencoded-file",
        ),
        (
            "binhex-far-into-a-text",
            far_into_a_text(BINHEX_LINES),
            "binhex-file",
        ),
        (
            "script-far-into-a-text",
            far_into_a_text(ENCODED_SCRIPT),
            "encoded-script",
        ),
        (
            "uu-after-a-byte-order-mark",
            [b"\xef\xbb\xbf", UUENCODED_LINES.as_bytes()].concat(),
            "uuencoded-file",
        ),
        (
            "uu-in-utf-16",
            in_utf_16(&format!("caf\u{e9}\n{UUENCODED_LINES}")),
            "uuencoded-file",
        ),
        (
            "uu-in-a-text-in-utf-8",
            format!("caf\u{e9} \u{2014} o\u{f9}\n{UUENCODED_LINES}").into_bytes(),
            "uuencoded-file",
        ),
        (
            "uu-quoted",
            format!("You wrote:\n> {}", UUENCODED_LINES.replace('\n', "\n> ")).into_bytes(),
            "uuencoded-file",
        ),
        (
            "script-in-a-text-like-utf-16",
            [
                b"' caf\xe9 \xa9 2014\n".as_slice(),
                ENCODED_SCRIPT.as_bytes(),
            ]
            .concat(),
            "encoded-script",
        ),
        (
            "script-in-utf-16",
            in_utf_16(ENCODED_SCRIPT),
            "encoded-script",
        ),
        (
            "uu-far-into-an-sql-script",
            [b"begin work;\n".to_vec(), far_into_a_text(UUENCODED_LINES)].concat(),
            "uuencoded-file",
        ),
        (
            "uu-after-many-lines-like-it",
            format!("{}{UUENCODED_LINES}", LINES_LIKE_UUENCODING.repeat(4_000)).into_bytes(),
            "uuencoded-file",
        ),
    ] {
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(name),
            &contents,
            Some((what, NOT_BUILT)),
        )?;
    }
    Ok(())
}

fn a_file_that_starts_uuencoded_is_named_however_its_lines_are_written(
    requirement: &str,
) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-uuencoded-files")?;
    for (name, contents) in [
        ("no-mode", UUENCODED_LINES.replace(" 644", "")),
        ("no-name", UUENCODED_LINES.replace(" words.txt", "")),
        ("mode-of-one-digit", UUENCODED_LINES.replace("644", "0")),
        ("mode-of-letters", UUENCODED_LINES.replace("644", "rw-")),
        (
            "blank-line-first",
            UUENCODED_LINES.replacen('\n', "\n\n", 1),
        ),
        (
            "words-first",
            UUENCODED_LINES.replacen('\n', "\nHere it is\n", 1),
        ),
        ("ends-of-lines-cut", UUENCODED_LINES.replace("P@\n", "P\n")),
        (
            "ends-of-lines-added",
            UUENCODED_LINES.replace("P@\n", "P@    \n"),
        ),
        (
            "longer-lines",
            UUENCODED_LINES
                .replace("\nM", "\nP")
                .replace("P@\n", "P@96YC\n"),
        ),
        (
            "xxencoded",
            "begin 644 words.txt\n3RqxgNG+\n+\nend\n".to_owned(),
        ),
        (
            "in-base64-with-no-mode",
            format!("begin words.txt\n{}", "ZW5jb2RlZCB3b3Jkcywg\n".repeat(4)),
        ),
        (
            "as-html-writes-it-with-no-mode",
            "begin words.txt\n%=V&lt;9&gt;,`\n`\nend\n".to_owned(),
        ),
    ] {
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(name),
            contents.as_bytes(),
            Some(("uuencoded-file", NOT_BUILT)),
        )?;
    }
    Ok(())
}

fn only_what_a_program_wrote_as_a_kind_is_named(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-like-a-kind")?;
    let encrypted = disk_image(&[(0, b"encrcdsa\0\0\0\x02")]);
    only_what_is_named_is_left(
        requirement,
        &official.image,
        &directory.join("dmg-encrypted"),
        &encrypted,
        Some(("dmg-image", "encrypted")),
    )?;
    for (name, contents) in [
        (
            "sql",
            "begin transaction;\ncreate table zones (id int);\n".into(),
        ),
        ("ruby", "begin work do |line|\n  line\nend\n".into()),
        (
            "many-lines-like-uuencoding",
            after_a_line(&LINES_LIKE_UUENCODING.repeat(4_000)),
        ),
        (
            "example-of-uuencoding",
            after_a_line(SHORT_UUENCODED_EXAMPLE),
        ),
        (
            "words-on-binhex",
            after_a_line(
                "(This file must be converted with BinHex 4.0) is its first line.\nThe data follows.\n",
            ),
        ),
        (
            "another-workbook",
            b"<?xml version='1.0'?><Workbook><Sheet/></Workbook>".to_vec(),
        ),
        (
            "words-on-parsley",
            b"sprs of parsley, chopped, and a little salt\n".to_vec(),
        ),
    ] {
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(name),
            &contents,
            None,
        )?;
    }
    Ok(())
}

fn a_volume_is_named_by_its_header(requirement: &str) -> Checked<()> {
    const AFTER_THE_BOOT_BLOCKS: usize = 1_024;
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-volumes")?;
    let hfs = |embedded: &[u8]| {
        disk_image(&[
            (AFTER_THE_BOOT_BLOCKS, b"BD"),
            (AFTER_THE_BOOT_BLOCKS + 18, b"\x1f\xf9\0\0\x02\0"),
            (AFTER_THE_BOOT_BLOCKS + 36, b"\x05words"),
            (AFTER_THE_BOOT_BLOCKS + 124, embedded),
        ])
    };
    let ext = |mark: &[u8]| {
        disk_image(&[
            (AFTER_THE_BOOT_BLOCKS, b"\x10"),
            (AFTER_THE_BOOT_BLOCKS + 32, b"\0\x20"),
            (AFTER_THE_BOOT_BLOCKS + 56, mark),
            (AFTER_THE_BOOT_BLOCKS + 76, b"\x01"),
        ])
    };
    for (name, contents, what) in [
        ("hfs", hfs(b""), Some("hfs-volume")),
        ("hfs-around-hfs-plus", hfs(b"H+"), Some("hfs-volume")),
        ("ext", ext(b"\x53\xef"), Some("ext-volume")),
        ("ext-without-its-mark", ext(b""), None),
        (
            "xfs",
            disk_image(&[(0, b"XFSB\0\0\x10\0")]),
            Some("xfs-volume"),
        ),
        (
            "xfs-without-a-block-size",
            disk_image(&[(0, b"XFSB")]),
            None,
        ),
        (
            "btrfs",
            disk_image(&[(65_600, b"_BHRfS_M")]),
            Some("btrfs-volume"),
        ),
        (
            "squashfs",
            disk_image(&[(0, b"hsqs"), (28, b"\x04\0")]),
            Some("squashfs-volume"),
        ),
        (
            "squashfs-without-a-version",
            disk_image(&[(0, b"hsqs")]),
            None,
        ),
    ] {
        let named = what.map(|what| (what, NOT_BUILT));
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(name),
            &contents,
            named,
        )?;
    }
    Ok(())
}

fn a_format_debar_opens_is_named_where_the_mark_of_another_hides_it(
    requirement: &str,
) -> Checked<()> {
    const HIDING_AT: usize = 400;
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-hidden-by-a-mark")?;
    let script_start = [AUTOIT_MARK, &[0; 16]].concat();
    let starts: [(&str, &[u8]); 2] = [
        ("autoit-script", &script_start),
        (
            "hwp-xml-document",
            b"\xef\xbb\xbf<?xml version=\"1.0\"?><HWPML Version=\"2.91\">",
        ),
    ];
    let program = [b"MZ".as_slice(), &[0; 62], b"PE\0\0"].concat();
    let hiding: [(&str, &[u8]); 4] = [
        ("nsis", NSIS_MARK),
        ("7z", b"7z\xbc\xaf\x27\x1c"),
        ("xdp", b"<xdp:xdp"),
        ("program", &program),
    ];
    for (what, start) in starts {
        for (by, mark) in hiding {
            let path = directory.join(format!("{what}-hidden-by-{by}"));
            write_file(&path, &disk_image(&[(0, start), (HIDING_AT, mark)]))?;
            let (_, records) = scanned(debar_scan(&official.image)?.arg(&path))?;
            let record = record_for(&records, &path)?;
            let named = content_findings(record)?;
            assert!(
                named.contains(&(what.to_owned(), NOT_BUILT.to_owned())),
                "{requirement}: {what} hidden by {by}: {record}"
            );
            assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
        }
    }
    Ok(())
}

type Marked<'m> = (&'m str, &'m [(usize, &'m [u8])]);

const EGG_ARCHIVE_OF_ONE_WORD: &[u8] =
    b"EGGA\0\x01\x11\x11\x11\x11\0\0\0\0\x22\x82\xe2\x08\xe3\x90\x85\x0a\0\0\0\0\x06\0\0\0\
    \0\0\0\0\xac\x91\x85\x0a\0\x01\0a\x22\x82\xe2\x08\x13\x0c\xb5\x02\0\0\x06\0\0\0\x06\
    \0\0\0U\xf8\x1eQ\x22\x82\xe2\x08a word\x22\x82\xe2\x08";
const ALZ_ARCHIVE_OF_ONE_WORD: &[u8] =
    b"ALZ\x01\x0a\0\0\0BLZ\x01\x01\0 \0\0\0\0\x10\0\0\0U\xf8\x1eQ\x06\x06aa wordCLZ\x01\0\
    \0\0\0\0\0\0\0CLZ\x02";
const ARJ_ARCHIVE_OF_ONE_WORD: &[u8] = b"`\xea%\0\x1e\x0b\x01\0\0\0\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0 \0\0\0a.arj\0\0\x01(G^\0\0\
    `\xea!\0\x1e\x0b\x01\0\0\0\0\0\0\0\0\0\x05\0\0\0\x05\0\0\0\x8c\x1e}q\0\0 \0\0\0a\0\0\x88\xaepQ\0\0words`\xea\0\0";
const LHA_ARCHIVE_OF_ONE_WORD: &[u8] =
    b"\x17--lh0-\x05\0\0\0\x05\0\0\0\0\0\0\0 \0\x01a\x22!words\0";

fn a_format_left_unopened_is_named_behind_the_mark_of_one_debar_opens(
    requirement: &str,
) -> Checked<()> {
    const FREE_IN_EACH: usize = 200;
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-behind-a-mark")?;
    let hfs_plus = [(1_024, b"H+\0\x04".as_slice()), (1_064, b"\0\0\x10\0")];
    let hfs = [
        (1_024, b"BD".as_slice()),
        (1_042, b"\x1f\xf9\0\0\x02\0"),
        (1_060, b"\x05words"),
    ];
    let ext = [
        (1_024, b"\x10".as_slice()),
        (1_056, b"\0\x20"),
        (1_080, b"\x53\xef"),
        (1_100, b"\x01"),
    ];
    let behind_any: [Marked<'_>; 7] = [
        ("hfs-plus-partition", &hfs_plus),
        ("hfs-volume", &hfs),
        ("ext-volume", &ext),
        ("btrfs-volume", &[(65_600, b"_BHRfS_M")]),
        ("gpt-partition-table", &[(512, b"EFI PART")]),
        ("gpt-partition-table", &[(4_096, b"EFI PART")]),
        (
            "mbr-partition-table",
            &[(PARTITION_ENTRIES_AT, ONE_PARTITION), (510, b"\x55\xaa")],
        ),
    ];
    let hidden_by_a_mark_behind_it: [Marked<'_>; 4] = [
        ("xfs-volume", &[(0, b"XFSB\0\0\x10\0")]),
        ("squashfs-volume", &[(0, b"hsqs"), (28, b"\x04\0")]),
        (
            "onenote-document",
            &[(
                0,
                b"\xa1\x2f\xff\x43\xd9\xef\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f",
            )],
        ),
        ("dmg-image", &[(0, b"sprs\0\0\0\x03")]),
    ];
    let seven_zip = seven_zip_archive(&Archive::new(
        &[Folder::of(SevenZipMethod::Copy)],
        vec![SevenZipEntry::file("a", b"words", 0)],
    ))?
    .bytes;
    let files = behind_any
        .iter()
        .flat_map(|(what, marks)| {
            [
                (*what, *marks, FREE_IN_EACH, AUTOIT_MARK, "autoit"),
                (*what, *marks, FREE_IN_EACH, NSIS_MARK, "nsis"),
                (*what, *marks, 0, LHA_ARCHIVE_OF_ONE_WORD, "lha"),
                (*what, *marks, 0, EGG_ARCHIVE_OF_ONE_WORD, "egg"),
                (*what, *marks, 0, ALZ_ARCHIVE_OF_ONE_WORD, "alz"),
                (*what, *marks, 0, ARJ_ARCHIVE_OF_ONE_WORD, "arj"),
                (*what, *marks, 0, &seven_zip, "7z"),
            ]
        })
        .chain(hidden_by_a_mark_behind_it.iter().flat_map(|(what, marks)| {
            [(AUTOIT_MARK, "autoit"), (NSIS_MARK, "nsis")]
                .map(|(mark, by)| (*what, *marks, FREE_IN_EACH, mark, by))
        }));
    for (what, marks, at, opened, by) in files {
        only_what_is_named_is_left(
            requirement,
            &official.image,
            &directory.join(format!("{what}-behind-{by}")),
            &disk_image(&[marks, &[(at, opened)]].concat()),
            Some((what, NOT_BUILT)),
        )?;
    }
    for (what, marks) in behind_any {
        for (by, contents) in documents_holding(marks)? {
            let mut named = vec![(what, NOT_BUILT)];
            let its_first_sector_starts_a_document =
                what == "mbr-partition-table" && by == "ole2-behind-its-size";
            if its_first_sector_starts_a_document {
                named.insert(0, ("bytes-in-use", "not-accounted-for"));
            }
            only_these_are_left(
                requirement,
                &official.image,
                &directory.join(format!("{what}-in-{by}")),
                &contents,
                &named,
            )?;
        }
    }
    Ok(())
}

fn a_volume_and_a_file_one_mark_alone_lists_are_both_named_in_an_image_of_two_marks(
    requirement: &str,
) -> Checked<()> {
    const HIDDEN: u8 = 1;
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-two-marks")?;
    let hidden = iso_9660_image::Node::file_with(
        "HIDDEN.CFF;1",
        CRYPTFF_FILE,
        iso_9660_image::Fields {
            flags: HIDDEN,
            ..iso_9660_image::Fields::default()
        },
    );
    let iso_9660 = iso_9660_image::iso_9660_image(&iso_9660_image::Contents {
        primary: vec![hidden],
        sectors_after_the_descriptors: 5,
        ..iso_9660_image::Contents::default()
    });
    let of_two_marks = udf_image::udf_volume_put_on(
        &iso_9660,
        udf_image::Volume::default(),
        18 * iso_9660_image::SECTOR_BYTES,
        &[udf_image::UdfNode::file("listed.txt", b"words")],
    );
    let hfs_plus = [
        (0, b"%PDF-1.4\n".as_slice()),
        (HFS_PLUS_VOLUME_HEADER, b"H+\0\x04"),
        (HFS_PLUS_VOLUME_HEADER + 40, b"\0\0\x10\0"),
    ];
    for (name, image) in [("iso-9660", iso_9660), ("iso-9660-and-udf", of_two_marks)] {
        let file = directory.join(name);
        write_file(&file, &marked(&image, &hfs_plus))?;
        let (exit, records) = scanned(debar_scan(&official.image)?.arg(&file))?;
        let record = records.first().ok_or("no record")?;
        let mut named = content_findings(record)?;
        named.sort();
        assert_eq!(
            named,
            ["cryptff-file", "hfs-plus-partition"]
                .map(|what| (what.to_owned(), NOT_BUILT.to_owned())),
            "{requirement}: {name}: {record}"
        );
        assert_eq!(exit, Some(2), "{requirement}: {name}");
    }
    Ok(())
}

const STARTS_OF_FORMATS: [(&str, &[u8]); 30] = [
    ("zip", b"PK\x03\x04"),
    ("gzip", b"\x1f\x8b\x08"),
    ("bzip2", b"BZh9"),
    ("xz", b"\xfd7zXZ\0"),
    ("rar", b"Rar!\x1a\x07\0"),
    ("rar5", b"Rar!\x1a\x07\x01\0"),
    ("cab", b"MSCF\0\0\0\0"),
    ("szdd", b"SZDD\x88\xf0'3A"),
    ("cpio", b"070701"),
    ("old-cpio", b"\xc7\x71"),
    ("arj", b"\x60\xea"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("ole2", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("program", b"MZ"),
    ("elf", b"\x7fELF"),
    ("mach-o", b"\xcf\xfa\xed\xfe"),
    ("java-class", b"\xca\xfe\xba\xbe"),
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("gif", b"GIF89a"),
    ("jpeg", b"\xff\xd8\xff\xe0\0\x10JFIF"),
    ("tiff", b"II\x2a\0"),
    ("bmp", b"BM"),
    ("flash", b"FWS"),
    ("pdf", b"%PDF-1.7\n"),
    ("rtf", b"{\\rtf1 "),
    ("page", b"<html>"),
    ("mail", b"From: a\nSubject: b\n\n"),
    ("text", b"plain words\n"),
    ("font", b"\0\x01\0\0\0"),
    ("tnef", b"\x78\x9f\x3e\x22"),
];

fn a_disk_is_named_whatever_format_the_file_starts_as(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-disk-behind-any-start")?;
    let disks: [Marked<'_>; 7] = [
        (
            "hfs-plus-partition",
            &[(1_024, b"H+\0\x04"), (1_064, b"\0\0\x10\0")],
        ),
        (
            "hfs-volume",
            &[
                (1_024, b"BD"),
                (1_042, b"\x1f\xf9\0\0\x02\0"),
                (1_060, b"\x05words"),
            ],
        ),
        (
            "ext-volume",
            &[
                (1_024, b"\x10"),
                (1_056, b"\0\x20"),
                (1_080, b"\x53\xef"),
                (1_100, b"\x01"),
            ],
        ),
        ("btrfs-volume", &[(65_600, b"_BHRfS_M")]),
        ("gpt-partition-table", &[(512, b"EFI PART")]),
        ("gpt-partition-table", &[(4_096, b"EFI PART")]),
        (
            "mbr-partition-table",
            &[
                (446, b"\x80\0\x01\0\x07\0\x01\0\x01\0\0\0\x08\0\0\0"),
                (510, b"\x55\xaa"),
            ],
        ),
    ];
    for (start, first_bytes) in STARTS_OF_FORMATS {
        let file = directory.join(start);
        let without = names_in_a_scan(&official.image, &file, &disk_image(&[(0, first_bytes)]))?;
        for (what, marks) in disks {
            assert!(
                !without.iter().any(|named| named == what),
                "{requirement}: {start} alone names {what}"
            );
            let contents = disk_image(&[&[(0, first_bytes)], marks].concat());
            let named = names_in_a_scan(&official.image, &file, &contents)?;
            assert!(
                named.iter().any(|named| named == what),
                "{requirement}: {what} behind {start}: {named:?}"
            );
        }
    }
    Ok(())
}

fn a_disc_is_opened_or_named_whatever_format_the_file_starts_as(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let directory = scratch_directory("scan-results-disc-behind-any-start")?;
    let iso_9660 = iso_9660_image::iso_9660_image(&iso_9660_image::Contents {
        primary: vec![iso_9660_image::Node::file("SETUP.CFF;1", CRYPTFF_FILE)],
        ..iso_9660_image::Contents::default()
    });
    let udf = udf_image::udf_image(
        udf_image::Volume::default(),
        &[udf_image::UdfNode::file("setup.cff", CRYPTFF_FILE)],
    );
    for (what, disc) in [("iso-9660-image", iso_9660), ("udf-image", udf)] {
        let alone = names_in_a_scan(&official.image, &directory.join(what), &disc)?;
        assert_eq!(alone, ["cryptff-file"], "{requirement}: {what}");
        for (start, first_bytes) in STARTS_OF_FORMATS {
            let file = directory.join(format!("{what}-behind-{start}"));
            let named =
                names_in_a_scan(&official.image, &file, &marked(&disc, &[(0, first_bytes)]))?;
            assert!(
                named
                    .iter()
                    .any(|named| named == what || named == "cryptff-file"),
                "{requirement}: {what} behind {start}: {named:?}"
            );
        }
    }
    Ok(())
}

fn names_in_a_scan(image: &Path, file: &Path, contents: &[u8]) -> Checked<Vec<String>> {
    write_file(file, contents)?;
    let (_, records) = scanned(debar_scan(image)?.arg(file))?;
    let record = records.first().ok_or("no record")?;
    let named = content_findings(record)?;
    assert!(
        named.is_empty() || record["verdict"] != "clean",
        "{}: {record}",
        file.display()
    );
    Ok(named.into_iter().map(|(what, _)| what).collect())
}

const HWP_3_FREE_TEXT_END: usize = 1_166;

fn documents_holding(marks: &[(usize, &[u8])]) -> Checked<Vec<(&'static str, Vec<u8>)>> {
    let attached = |contents: &[u8]| {
        tnef_file::tnef_file(&[
            tnef_file::version(),
            tnef_file::rendering(),
            tnef_file::title(b"disk"),
            tnef_file::data(contents),
        ])
    };
    let around = attached(b"DATA");
    let attached_from = around
        .windows(4)
        .position(|bytes| bytes == b"DATA")
        .ok_or("no data")?;
    let attached_length = DISK_IMAGE_LENGTH.saturating_sub(around.len().saturating_sub(4));
    let mut hangul3 = Hangul3Document::compressed(hangul3_document::body(&[], &[])).file();
    hangul3.resize(DISK_IMAGE_LENGTH, 0);
    let hangul5 = ole2_document(&[
        Node::stream("FileHeader", &hangul_document::header(0)),
        Node::stream("DocInfo", &hangul_document::document_information(&[])),
        Node::stream("PrvText", &[b' '; 16 * OLE2_SECTOR_BYTES]),
    ]);
    let disk = disk_image(marks);
    let mut documents = vec![(
        "tnef",
        attached(
            disk.get(attached_from..)
                .and_then(|rest| rest.get(..attached_length))
                .ok_or("a short disk")?,
        ),
    )];
    let around = section_saved_online(&[&vec![b'D'; DISK_IMAGE_LENGTH]]);
    let begins = around
        .windows(OLE2_SECTOR_BYTES)
        .position(|bytes| bytes == [b'D'; OLE2_SECTOR_BYTES])
        .ok_or("no attached file")?;
    if marks.iter().all(|(at, _)| *at >= begins) {
        let attached = vec![0; (2 * DISK_IMAGE_LENGTH).saturating_sub(around.len())];
        documents.push((
            "onenote",
            marked(&section_saved_online(&[&attached]), marks),
        ));
    }
    let mut help = HelpFile::of(&[("/a.htm", b"words")])
        .written()
        .ok_or("no help file")?
        .bytes;
    help.resize(DISK_IMAGE_LENGTH, 0);
    let is_free =
        |at: usize, length: usize| help.iter().skip(at).take(length).all(|byte| *byte == 0);
    if marks.iter().all(|(at, mark)| is_free(*at, mark.len())) {
        documents.push(("chm", marked(&help, marks)));
    }
    if marks
        .iter()
        .all(|(at, _)| *at < iso_9660_image::FIRST_DESCRIPTOR_AT)
    {
        let iso_9660 = iso_9660_image::iso_9660_image(&iso_9660_image::Contents {
            primary: vec![iso_9660_image::Node::file("WORDS.TXT;1", b"words")],
            ..iso_9660_image::Contents::default()
        });
        let udf = udf_image::udf_image(
            udf_image::Volume::default(),
            &[udf_image::UdfNode::file("words.txt", b"words")],
        );
        let like_a_document = [&[(0, b"%PDF-1.4\n".as_slice())], marks].concat();
        let like_a_program = [&[(0, b"MZ".as_slice())], marks].concat();
        documents.push(("iso-9660", marked(&iso_9660, marks)));
        documents.push((
            "iso-9660-like-a-document",
            marked(&iso_9660, &like_a_document),
        ));
        documents.push((
            "iso-9660-like-a-program",
            marked(&iso_9660, &like_a_program),
        ));
        documents.push(("udf", marked(&udf, marks)));
        documents.push(("udf-like-a-document", marked(&udf, &like_a_document)));
        documents.push(("udf-like-a-program", marked(&udf, &like_a_program)));
    }
    if marks.iter().all(|(at, _)| *at < HWP_3_FREE_TEXT_END) {
        documents.push(("hwp3", marked(&hangul3, marks)));
    }
    if marks.iter().all(|(at, _)| *at < OLE2_SECTOR_BYTES) {
        let entries = [&[(462, [0; 48].as_slice())], marks].concat();
        documents.push(("hwp5", marked(&hangul5, &entries)));
        let mut behind_its_size = u32::try_from(hangul5.len())?.to_le_bytes().to_vec();
        behind_its_size.extend_from_slice(&hangul5);
        behind_its_size.resize(hangul5.len().saturating_add(OLE2_SECTOR_BYTES), 0);
        documents.push(("ole2-behind-its-size", marked(&behind_its_size, &entries)));
    }
    documents.extend(xml_documents_holding(marks));
    Ok(documents)
}

fn xml_documents_holding(marks: &[(usize, &[u8])]) -> Vec<(&'static str, Vec<u8>)> {
    let are_text = marks
        .iter()
        .all(|(_, mark)| mark.iter().all(|byte| matches!(byte, b' '..=b'~')));
    if !are_text {
        return Vec::new();
    }
    [
        (Language::Word, "", "word-2003-xml"),
        (Language::Package, "", "xdp"),
        (Language::Hangul, "\u{feff}", "hwpml"),
    ]
    .into_iter()
    .map(|(language, starts, named)| {
        let document = language.document(&format!("<!--{}-->", " ".repeat(DISK_IMAGE_LENGTH)));
        let free = [starts.as_bytes(), DECLARATION.as_bytes(), &document].concat();
        (named, marked(&free, marks))
    })
    .collect()
}

const PAGE: &[u8] = b"<html><BODY>Alpha  <B>Beta</B> <!-- hidden --> Gamma</BODY></HTML>\n";
const PAGE_WITHOUT_COMMENTS: &[u8] = b"<html><body>alpha <b>beta</b>gamma</body></html>";

const PAGE_AND_ZIP_TYPES: &str = "0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const OLE2_AND_EMBEDDED_ZIP_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n1:*:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n";

fn image_listing(
    directory: &str,
    trusted: &[u8],
    types: &str,
    signature: &str,
) -> Checked<(acceptance::ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(directory)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("types.ftm"), types.as_bytes())?;
    write_file(&databases.join("local.ndb"), signature.as_bytes())?;
    write_file(
        &databases.join("local.fp"),
        format!(
            "{}:{}:Test.Listed\n",
            lowercase_hex(&Md5::digest(trusted)),
            trusted.len()
        )
        .as_bytes(),
    )?;
    let compiled = compile(&databases, &directory, "loose")?;
    Ok((directory, compiled))
}

fn naming_zip64_sizes_costs_no_detection(requirement: &str) -> Checked<()> {
    const HEADERS: usize = 28_000;
    const LONGEST_EXTRA: usize = 65_535;
    let (directory, compiled) = image_listing(
        "scan-results-many-zip64-headers",
        b"nothing listed",
        PAGE_AND_ZIP_TYPES,
        "Test.InAMember:0:*:616c706861206265746120616c7068612062657461\n",
    )?;
    let mut claiming = Member::stored("", b"").local_record();
    put(&mut claiming, ZIP_COMPRESSED_SIZE_AT, &[0xff; 8])?;
    put(&mut claiming, ZIP_EXTRA_LENGTH_AT, &[0xff; 2])?;
    let mut archive = claiming.repeat(HEADERS);
    archive.resize(archive.len().saturating_add(LONGEST_EXTRA), b'.');
    archive.extend(Member::deflated("member", b"alpha beta alpha beta").local_record());
    archive.extend_from_slice(&[0; 40]);
    let path = directory.join("archive");
    write_file(&path, &archive)?;
    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&path))?;
    let record = record_for(&records, &path)?;
    assert_eq!(record["verdict"], "detected", "{requirement}: {record}");
    Ok(())
}

const SCRIPT_AS_NORMALISED: &[u8] = b"<script>var n000=\"ab\";</script>";

fn scripts_trusted_as_a_page_leave_only_data_files_to_name(requirement: &str) -> Checked<()> {
    let (directory, compiled) = image_listing(
        "scan-results-trusted-scripts",
        SCRIPT_AS_NORMALISED,
        PAGE_AND_ZIP_TYPES,
        "Test.ScriptsAsAPage:3:*:6e3030303d226162223b\nTest.ScriptsAsText:7:*:6e3030303d226162223b\n",
    )?;
    let script = "<script>var Payload = unescape('%41%42');</script>";
    for (name, after_the_script, named) in [
        ("scripts-alone", "", None),
        (
            "scripts-and-a-data-file",
            "<img src=\"data:image/png;base64,bm90IGEgcGljdHVyZSBhdCBhbGw=\">",
            Some("web-page-views-after-a-trusted-view"),
        ),
    ] {
        let page = directory.join(name);
        write_file(
            &page,
            format!("<html>{script}{after_the_script}</html>").as_bytes(),
        )?;
        let (_, records) = scanned(
            debar_scan(&compiled.image)?
                .arg("--matching.every-match=true")
                .arg(&page),
        )?;
        let record = record_for(&records, &page)?;
        let expected: Vec<(String, String)> = named
            .iter()
            .map(|what| ((*what).to_owned(), "not-built".to_owned()))
            .collect();
        assert_eq!(
            content_findings(record)?,
            expected,
            "{requirement}: {name}: {record}"
        );
        assert_eq!(
            record["verdict"],
            if named.is_some() {
                "incomplete"
            } else {
                "clean"
            },
            "{requirement}: {name}: {record}"
        );
    }
    Ok(())
}

fn a_page_whose_view_alone_is_trusted_names_the_views_after_it(requirement: &str) -> Checked<()> {
    let signature = "Test.WithoutComments:3:*:616c706861203c623e62657461\n";
    let trusting = |directory: &str, trusted: &[u8]| {
        image_listing(directory, trusted, PAGE_AND_ZIP_TYPES, signature)
    };

    let (directory, compiled) = trusting("scan-results-trusted-view", PAGE_WITHOUT_COMMENTS)?;
    let page = directory.join("page");
    write_file(&page, PAGE)?;
    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&page))?;
    let record = record_for(&records, &page)?;
    assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
    assert_eq!(
        content_findings(record)?,
        [(
            "web-page-views-after-a-trusted-view".to_owned(),
            "not-built".to_owned()
        )],
        "{requirement}: {record}"
    );
    let reference = acceptance::comparison_report(&compiled.image, &page, &directory)?;
    assert_eq!(
        reference.get("verdict").and_then(Value::as_str),
        Some("nothing_found"),
        "{requirement}: {reference}"
    );

    let (directory, compiled) = trusting("scan-results-trusted-page", PAGE)?;
    let archive = directory.join("archive");
    write_file(&archive, &zip_archive(&[Member::stored("page", PAGE)]))?;
    let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&archive))?;
    let record = record_for(&records, &archive)?;
    assert_eq!(
        record["verdict"], "clean",
        "{requirement}: a page trusted with its view: {record}"
    );
    Ok(())
}

fn a_picture_without_a_hash_is_named(requirement: &str) -> Checked<()> {
    let directory = scratch_directory("scan-results-pictures")?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(
        &databases.join("types.ftm"),
        b"0:0:89504e47:PNG:CL_TYPE_ANY:CL_TYPE_PNG\n",
    )?;
    write_file(
        &databases.join("local.ldb"),
        format!("Test.Picture;Engine:150-255,Target:5;0;fuzzy_img#{STUDY_PNG_FINGERPRINT}\n")
            .as_bytes(),
    )?;
    let compiled = compile(&databases, &directory, "loose")?;
    for (name, contents, cause) in [
        (
            "truncated-png",
            study_fixture("png-truncated-idat-96x64.png"),
            "damage",
        ),
        (
            "png-beyond-the-reference-bound",
            png_beyond_the_reference_bound(),
            "unsupported",
        ),
    ] {
        let path = directory.join(name);
        write_file(&path, &contents)?;
        let (_, records) = scanned(debar_scan(&compiled.image)?.arg(&path))?;
        let record = record_for(&records, &path)?;
        assert_eq!(
            record["verdict"], "incomplete",
            "{requirement}: {name}: {record}"
        );
        assert_eq!(
            content_findings(record)?,
            [("fact".to_owned(), cause.to_owned())],
            "{requirement}: {name}"
        );
        let reference = acceptance::comparison_report(&compiled.image, &path, &directory)?;
        assert_eq!(
            reference.get("verdict").and_then(Value::as_str),
            Some("nothing_found"),
            "{requirement}: {name}: {reference}"
        );
    }
    Ok(())
}

fn a_rar_self_extractor_read_in_part_is_never_clean(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let carrier = files.join("rar-self-extractor-in-an-executable");
    write_file(&carrier, &executable_carrying(b"Rar!\x1a\x07\x00"))?;
    let (_, records) = scanned(debar_scan(image)?.arg(&carrier))?;
    let record = record_for(&records, &carrier)?;
    assert_eq!(record["verdict"], "incomplete", "{requirement}: {record}");
    assert!(
        findings(record)?
            .iter()
            .any(|(limit, _)| limit == "damaged-structure"),
        "{requirement}: {record}"
    );
    Ok(())
}

const OLE2_SECTOR_SHIFT_AT: usize = 30;
const GZIP_LENGTH_BYTES: usize = 4;
const GZIP_PADDING_BYTES: usize = 512;
const SEVEN_ZIP_SIGNATURE_AND_VERSION: &[u8] = b"7z\xbc\xaf\x27\x1c\x00\x04";
const BZIP2_END_BYTES: usize = 6;
const NEXT_HEADER_PAST_THE_DECODER_HISTORY: u64 = (64 << 20) + 1;
const START_HEADER_CHECK_THAT_FAILS: [u8; 4] = [0; 4];
const TEXT_SHORT_OF_THE_NEXT_HEADER_BYTES: usize = 1024;

struct DamagedAndWhole {
    name: &'static str,
    damaged: Vec<u8>,
    whole: Vec<u8>,
}

fn with_its_last_byte_flipped(mut bytes: Vec<u8>) -> Vec<u8> {
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xff;
    }
    bytes
}

fn cut_short_by(mut bytes: Vec<u8>, cut: usize) -> Vec<u8> {
    bytes.truncate(bytes.len().saturating_sub(cut));
    bytes
}

fn gzip_file(contents: &[u8]) -> Checked<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), GzipCompression::best());
    encoder.write_all(contents)?;
    Ok(encoder.finish()?)
}

fn xz_file_whose_block_fails_its_check(contents: &[u8]) -> Checked<Vec<u8>> {
    let mut file = xz_file(contents, Check::Crc32);
    let check = crc32(contents).to_le_bytes();
    let at = file
        .windows(check.len())
        .position(|window| window == check)
        .ok_or("no block check in the xz file")?;
    let byte = file.get_mut(at).ok_or("no block check in the xz file")?;
    *byte ^= 0xff;
    Ok(file)
}

fn ole2_document_whose_header_is_refused(whole: &[u8]) -> Vec<u8> {
    let mut refused = whole.to_vec();
    if let Some(shift) =
        refused.get_mut(OLE2_SECTOR_SHIFT_AT..OLE2_SECTOR_SHIFT_AT.saturating_add(2))
    {
        shift.copy_from_slice(&[0xff, 0xff]);
    }
    refused
}

fn compressed_flash_file(stream: &[u8]) -> Checked<Vec<u8>> {
    let declared = u32::try_from(clean_contents().len().saturating_add(8))?;
    let mut file = b"CWS\x0a".to_vec();
    file.extend_from_slice(&declared.to_le_bytes());
    file.extend_from_slice(stream);
    Ok(file)
}

fn zlib_stream(contents: &[u8]) -> Checked<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), GzipCompression::best());
    encoder.write_all(contents)?;
    Ok(encoder.finish()?)
}

const COPIES_FROM_ITS_START: [u8; 7] = [0x4b, 0x4c, 0x4a, 0x06, 0xa2, 0x2a, 0x00];
const COPIES_FROM_BEFORE_ITS_START: [u8; 6] = [0x4b, 0x4c, 0x02, 0xa2, 0x2a, 0x00];
const RESERVED_BLOCK: &[u8] = &[0b111];
const LAST_EMPTY_BLOCK: &[u8] = &[1, 0, 0, 0xff, 0xff];
const ZLIB_CHECK_BYTES: usize = 4;

fn gzip_member(deflated: &[u8], as_decoded: &[u8]) -> Checked<Vec<u8>> {
    const HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut check = flate2::Crc::new();
    check.update(as_decoded);
    Ok([
        &HEADER,
        deflated,
        &check.sum().to_le_bytes(),
        &u32::try_from(as_decoded.len())?.to_le_bytes(),
    ]
    .concat())
}

fn zlib_of_a_stored_block(contents: &[u8], then: &[u8]) -> Checked<Vec<u8>> {
    const ADLER_MODULUS: u32 = 65_521;
    let length = u16::try_from(contents.len())?;
    let (low, high) = contents.iter().fold((1u32, 0u32), |(low, high), byte| {
        let low = low.saturating_add(u32::from(*byte)) % ADLER_MODULUS;
        (low, high.saturating_add(low) % ADLER_MODULUS)
    });
    Ok([
        &[0x78, 0x01, 0],
        &length.to_le_bytes()[..],
        &(!length).to_le_bytes(),
        contents,
        then,
        &(high << 16 | low).to_be_bytes(),
    ]
    .concat())
}

const ZIP_DEFLATED: u16 = 8;
const ZIP_DEFLATED_64: u16 = 9;
const ZIP_BZIP2: u16 = 12;
const ZIP_IMPLODED: u16 = 6;
const IMPLODED_SHAPE: ImplodeShape = ImplodeShape {
    large_window: true,
    literal_code: true,
};
const ZIP_FLAGS_AT: usize = 6;
const ZIP_COMPRESSED_SIZE_AT: usize = 18;
const ZIP_CENTRAL_COMPRESSED_SIZE_AT: usize = 20;
const CABINET_BYTES_BESIDE_TWO_NAMES: usize = 36 + 8 + 2 * 17;
const ZIP_EXTRA_LENGTH_AT: usize = 28;
const ZIP_FIXED_LOCAL_HEADER_BYTES: usize = 30;
const ZIP_SIZES_IN_A_DATA_DESCRIPTOR: u8 = 0x08;
const ZIP_MASKED_HEADER: u8 = 0x20;
const DEFLATE_BLOCK_OF_NO_KIND: u8 = 0x07;
const DEFLATE_64_STORED_BLOCK_CUT_SHORT: &[u8] = b"\x01\x0a\x00\xf5\xffcut";
const IMPLODE_TREES_CUT_SHORT: &[u8] = &[5];

const OLE2_SECTOR_BYTES: usize = 512;
const STREAM_SIZE_IN_AN_ENTRY: usize = 120;
const OLE2_STREAM_OF_WHOLE_SECTORS: usize = 5120;
const VBA_MODULE_NAME_UNICODE: &[u8] = &[0x47, 0x00];

fn put(bytes: &mut [u8], at: usize, piece: &[u8]) -> Checked<()> {
    bytes
        .get_mut(at..at.saturating_add(piece.len()))
        .ok_or("a piece past the end")?
        .copy_from_slice(piece);
    Ok(())
}

fn data_that_does_not_inflate() -> Vec<u8> {
    let mut data = deflate(&clean_contents());
    if let Some(block) = data.first_mut() {
        *block = DEFLATE_BLOCK_OF_NO_KIND;
    }
    data
}

fn broken_zip() -> Vec<u8> {
    let data = data_that_does_not_inflate();
    Member::coded("lost", ZIP_DEFLATED, 0, &data, &clean_contents()).local_record()
}

fn text_that_compresses_to_several_sectors() -> Vec<u8> {
    let mut text = String::new();
    for line in 0u32..2_000 {
        text.push_str(&line.wrapping_mul(7_919).wrapping_rem(100_003).to_string());
        text.push(' ');
    }
    text.into_bytes()
}

type StreamOf = fn(&ArchiveInAStream) -> Vec<u8>;

struct ArchiveInAStream {
    before_it: Vec<u8>,
    archive: Vec<u8>,
    last_sector: Vec<u8>,
    a_sector_of_its_data: usize,
}

fn zip_whose_second_members_data_starts_a_sector(before_it: &[u8]) -> ArchiveInAStream {
    let name = "n".repeat(OLE2_SECTOR_BYTES.saturating_sub(ZIP_FIXED_LOCAL_HEADER_BYTES));
    let archive = zip_archive(&[
        Member::stored(&name, &[b' '; OLE2_SECTOR_BYTES]),
        Member::deflated(&name, &text_that_compresses_to_several_sectors()),
    ]);
    ArchiveInAStream {
        before_it: before_it.to_vec(),
        archive,
        last_sector: NO_ARCHIVE_DATA.to_vec(),
        a_sector_of_its_data: before_it
            .len()
            .div_euclid(OLE2_SECTOR_BYTES)
            .saturating_add(3),
    }
}

fn cabinet_whose_data_starts_a_sector() -> Checked<ArchiveInAStream> {
    let names_together = OLE2_SECTOR_BYTES.saturating_sub(CABINET_BYTES_BESIDE_TWO_NAMES);
    let file = |letter: &str| {
        CabFile::new(
            &letter.repeat(names_together.div_euclid(2)),
            &text_that_compresses_to_several_sectors(),
        )
    };
    Ok(ArchiveInAStream {
        before_it: vec![b' '; OLE2_SECTOR_BYTES],
        archive: cabinet(&[CabFolder::of(
            Compression::Mszip,
            vec![file("a"), file("b")],
        )])?,
        last_sector: NO_ARCHIVE_DATA.to_vec(),
        a_sector_of_its_data: 2,
    })
}

const NO_ARCHIVE_DATA: &[u8] = &[0xff; OLE2_SECTOR_BYTES];

fn stored_deflate_block(contents: &[u8], is_the_last: bool) -> Checked<Vec<u8>> {
    let length = u16::try_from(contents.len())?;
    Ok([
        [u8::from(is_the_last)].as_slice(),
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        contents,
    ]
    .concat())
}

fn flushed_zlib_stream(contents: &[u8]) -> Checked<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), GzipCompression::best());
    encoder.write_all(contents)?;
    encoder.flush()?;
    Ok(encoder.get_ref().clone())
}

fn zlib_refused_at_its_first_block() -> Vec<u8> {
    [&[0x78, 0x01], RESERVED_BLOCK].concat()
}

fn pdf_with_a_flate_stream(stream: &[u8]) -> Vec<u8> {
    pdf_with_a_stream("/Filter /FlateDecode", stream)
}

fn pdf_naming_its_flate_filter_twice(stream: &[u8]) -> Vec<u8> {
    pdf_with_a_stream(
        "/Filter /FlateDecode /Type /XObject /Filter /FlateDecode",
        stream,
    )
}

fn pdf_naming_a_second_filter_key(stream: &[u8]) -> Vec<u8> {
    pdf_with_a_stream(
        "/Filter /ASCIIHexDecode /Type /XObject /Filter /FlateDecode",
        format!("{}>", lowercase_hex(stream)).as_bytes(),
    )
}

fn pdf_with_a_stream(filter_keys: &str, stream: &[u8]) -> Vec<u8> {
    [
        format!(
            "%PDF-1.5\n1 0 obj\n<< {filter_keys} /Length {}>>\nstream\n",
            stream.len()
        )
        .as_bytes(),
        stream,
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    ]
    .concat()
}

fn zip_member_with_another_end_in_the_last_sector() -> Checked<ArchiveInAStream> {
    const BLOCK_HEADER_BYTES: usize = 5;
    let header_bytes = ZIP_FIXED_LOCAL_HEADER_BYTES.saturating_add("m".len());
    let first = vec![
        b'.';
        OLE2_SECTOR_BYTES
            .saturating_sub(header_bytes)
            .saturating_sub(BLOCK_HEADER_BYTES)
    ];
    let first_block = stored_deflate_block(&first, false)?;
    let end_in_the_stream =
        stored_deflate_block(&[b'.'; OLE2_SECTOR_BYTES - BLOCK_HEADER_BYTES], true)?;
    let hidden = [broken_zip(), vec![b' '; OLE2_SECTOR_BYTES]].concat();
    let mut end_in_the_last_sector = deflate(&hidden);
    end_in_the_last_sector.resize(OLE2_SECTOR_BYTES, 0);
    let member = Member::coded(
        "m",
        ZIP_DEFLATED,
        0,
        &[first_block, end_in_the_stream].concat(),
        &[first, hidden].concat(),
    );
    let mut archive = member.local_record();
    archive.extend_from_slice(&[b' '; 8 * OLE2_SECTOR_BYTES]);
    Ok(ArchiveInAStream {
        before_it: Vec::new(),
        archive,
        last_sector: end_in_the_last_sector,
        a_sector_of_its_data: 1,
    })
}

impl ArchiveInAStream {
    fn stream(&self) -> Vec<u8> {
        let mut stream = [self.before_it.as_slice(), &self.archive].concat();
        stream.resize(stream.len().next_multiple_of(OLE2_SECTOR_BYTES), 0);
        stream.extend_from_slice(&self.last_sector);
        stream
    }

    fn stream_ending_in_padding(&self) -> Vec<u8> {
        let mut stream = self.stream();
        let last_sector_at = stream.len().saturating_sub(self.last_sector.len());
        if let Some(last_sector) = stream.get_mut(last_sector_at..) {
            last_sector.fill(b' ');
        }
        stream
    }

    fn in_a_document_across_exchanged_sectors(&self, beside: &[Node]) -> Checked<Vec<u8>> {
        let stream = self.stream();
        let the_last_sector = stream.len().div_euclid(OLE2_SECTOR_BYTES).saturating_sub(1);
        let mut nodes = vec![Node::stream("Data", &stream)];
        nodes.extend_from_slice(beside);
        ole2_document_whose_first_stream_has_two_sectors_exchanged(
            &nodes,
            [self.a_sector_of_its_data, the_last_sector],
        )
        .ok_or_else(|| "a sector the stream does not have".into())
    }
}

fn a_stream_holding(first: &[u8]) -> Vec<u8> {
    let mut stream = first.to_vec();
    stream.resize(stream.len().next_multiple_of(OLE2_SECTOR_BYTES), 0);
    stream
}

fn long_stream_holding(first: &[u8]) -> Vec<u8> {
    let mut stream = a_stream_holding(first);
    stream.resize(stream.len().max(OLE2_STREAM_OF_WHOLE_SECTORS), 0);
    stream
}

fn ole2_document_declaring_its_only_stream_as(stream: &[u8], declared: usize) -> Checked<Vec<u8>> {
    let (mut document, layout) = ole2_document_with_layout(&[Node::stream("Data", stream)]);
    put(
        &mut document,
        directory_entry_offset(layout, 1).saturating_add(STREAM_SIZE_IN_AN_ENTRY),
        &u32::try_from(declared)?.to_le_bytes(),
    )?;
    Ok(document)
}

fn broken_zips_no_stream_scanned_whole() -> Checked<Vec<DamagedAndWhole>> {
    let text = vec![b' '; OLE2_STREAM_OF_WHOLE_SECTORS];
    let broken = broken_zip();
    let clean = Member::deflated("kept", &clean_contents()).local_record();
    let after_zlib_data = |archive: &[u8]| -> Checked<Vec<u8>> {
        let compressed = [
            u32::try_from(clean_contents().len())?
                .to_le_bytes()
                .to_vec(),
            zlib_stream(&clean_contents())?,
        ]
        .concat();
        Ok(ole2_document(&[Node::stream(
            "Compressed",
            &long_stream_holding(&[a_stream_holding(&compressed), archive.to_vec()].concat()),
        )]))
    };
    let nested = |archive: &[u8]| Member::deflated("inner.zip", archive).local_record();
    let past_the_end_of_a_stream = |archive: &[u8], held: usize| {
        ole2_document_declaring_its_only_stream_as(
            &[text.as_slice(), archive].concat(),
            text.len().saturating_add(held),
        )
    };
    let after_a_tar = |archive: &[u8]| {
        ole2_document(&[Node::stream(
            "Data",
            &long_stream_holding(
                &[
                    tar_archive(&[TarEntry::file("a.txt", &clean_contents())]),
                    archive.to_vec(),
                ]
                .concat(),
            ),
        )])
    };
    let mut cases = vec![
        DamagedAndWhole {
            name: "ole2-broken-zip-after-the-zlib-data-of-a-stream",
            damaged: after_zlib_data(&broken)?,
            whole: after_zlib_data(&clean)?,
        },
        DamagedAndWhole {
            name: "ole2-zip-holding-a-broken-one-after-the-zlib-data-of-a-stream",
            damaged: after_zlib_data(&nested(&broken))?,
            whole: after_zlib_data(&nested(&clean))?,
        },
        DamagedAndWhole {
            name: "ole2-broken-zip-in-a-stream-too-small-to-be-scanned",
            damaged: ole2_document_declaring_its_only_stream_as(&broken, 5)?,
            whole: ole2_document(&[Node::stream("Data", &clean)]),
        },
        DamagedAndWhole {
            name: "ole2-broken-zip-after-a-tar-archive-in-a-stream",
            damaged: after_a_tar(&broken),
            whole: after_a_tar(&clean),
        },
    ];
    for (name, held) in [
        ("ole2-broken-zip-whose-mark-ends-a-stream", 4),
        ("ole2-broken-zip-whose-header-ends-a-stream", 34),
        ("ole2-broken-zip-whose-data-goes-on-past-a-stream", 40),
    ] {
        cases.push(DamagedAndWhole {
            name,
            damaged: past_the_end_of_a_stream(&broken, held)?,
            whole: past_the_end_of_a_stream(&clean, clean.len())?,
        });
    }
    Ok(cases)
}

fn zips_in_the_raw_bytes_of_an_ole2_document() -> Checked<Vec<DamagedAndWhole>> {
    let broken_in_a_sector_no_stream_holds = |whole: &[u8]| {
        let mut sector = broken_zip();
        sector.resize(OLE2_SECTOR_BYTES, 0);
        [whole, &sector].concat()
    };
    let project = Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &clean_contents()),
            Node::stream("dir", b"\xcc not the records of a project"),
        ],
    );
    let word_document = Node::stream("WordDocument", &word_header(false));
    let text_first = vec![b' '; OLE2_SECTOR_BYTES];
    let in_text = || zip_whose_second_members_data_starts_a_sector(&text_first);
    let mut cases = Vec::new();
    for (name, archive, beside) in [
        (
            "ole2-document-with-a-broken-zip-in-no-stream",
            in_text(),
            Vec::new(),
        ),
        (
            "ole2-document-whose-stream-is-a-zip-with-a-broken-one-in-no-stream",
            zip_whose_second_members_data_starts_a_sector(&[]),
            Vec::new(),
        ),
        (
            "ole2-macro-document-with-a-broken-zip-in-no-stream",
            in_text(),
            vec![project],
        ),
        (
            "ole2-word-document-with-a-broken-zip-in-no-stream",
            in_text(),
            vec![word_document],
        ),
    ] {
        let whole = archive.in_a_document_across_exchanged_sectors(&beside)?;
        cases.push(DamagedAndWhole {
            name,
            damaged: broken_in_a_sector_no_stream_holds(&whole),
            whole,
        });
    }
    let undamaged_as: [(&str, ArchiveInAStream, StreamOf); 2] = [
        (
            "ole2-document-holding-a-cabinet-across-exchanged-sectors",
            cabinet_whose_data_starts_a_sector()?,
            ArchiveInAStream::stream,
        ),
        (
            "ole2-document-whose-raw-bytes-give-a-zip-member-another-end",
            zip_member_with_another_end_in_the_last_sector()?,
            ArchiveInAStream::stream_ending_in_padding,
        ),
    ];
    for (name, archive, undamaged) in undamaged_as {
        cases.push(DamagedAndWhole {
            name,
            damaged: archive.in_a_document_across_exchanged_sectors(&[])?,
            whole: ole2_document(&[Node::stream("Data", &undamaged(&archive))]),
        });
    }
    Ok(cases)
}

fn end_record(members: usize, directory_bytes: usize, directory_at: usize) -> Checked<Vec<u8>> {
    let count = u16::try_from(members)?.to_le_bytes();
    Ok([
        b"PK\x05\x06\0\0\0\0".as_slice(),
        &count,
        &count,
        &u32::try_from(directory_bytes)?.to_le_bytes(),
        &u32::try_from(directory_at)?.to_le_bytes(),
        &[0, 0],
    ]
    .concat())
}

fn zip_archive_whose_members_lie_inside_each_other(depth: usize) -> Checked<Vec<u8>> {
    let mut members = vec![Member::stored("m", &clean_contents())];
    for _ in 1..depth {
        let inner = members.last().map_or_else(Vec::new, Member::local_record);
        members.push(Member::stored("m", &inner));
    }
    let mut archive = members.last().map_or_else(Vec::new, Member::local_record);
    let header_bytes = ZIP_FIXED_LOCAL_HEADER_BYTES.saturating_add("m".len());
    let mut directory = Vec::new();
    for (level, member) in members.iter().rev().enumerate() {
        directory.extend(member.central_record(u32::try_from(level.saturating_mul(header_bytes))?));
    }
    let end = end_record(depth, directory.len(), archive.len())?;
    archive.extend(directory);
    archive.extend(end);
    Ok(archive)
}

fn zip_members_whose_headers_give_less_than_the_directory() -> Checked<Vec<DamagedAndWhole>> {
    let contents = clean_contents();
    let deflated = zip_archive(&[Member::deflated("member", &contents)]);
    let stored = zip_archive(&[Member::stored("member", &contents)]);
    let giving = |archive: &[u8], size: u32| -> Checked<Vec<u8>> {
        let mut archive = archive.to_vec();
        put(&mut archive, ZIP_COMPRESSED_SIZE_AT, &size.to_le_bytes())?;
        Ok(archive)
    };
    Ok(vec![
        DamagedAndWhole {
            name: "zip-member-whose-header-gives-no-compressed-size",
            damaged: giving(&deflated, 0)?,
            whole: deflated,
        },
        DamagedAndWhole {
            name: "zip-stored-member-whose-header-gives-a-smaller-size",
            damaged: giving(&stored, 8)?,
            whole: stored,
        },
        DamagedAndWhole {
            name: "zip-archive-of-members-inside-each-other",
            damaged: zip_archive_whose_members_lie_inside_each_other(3)?,
            whole: zip_archive_whose_members_lie_inside_each_other(1)?,
        },
    ])
}

fn with_an_end_record_comment(mut archive: Vec<u8>, comment: &[u8]) -> Checked<Vec<u8>> {
    let length_at = archive
        .len()
        .checked_sub(2)
        .ok_or("an archive without an end record")?;
    put(
        &mut archive,
        length_at,
        &u16::try_from(comment.len())?.to_le_bytes(),
    )?;
    archive.extend_from_slice(comment);
    Ok(archive)
}

fn zip_archive_whose_comment_reads_as_a_member_cut_short() -> Checked<Vec<u8>> {
    let archive = zip_archive(&[Member::stored("a.txt", &clean_contents())]);
    with_an_end_record_comment(archive, &[b"PK\x03\x04".as_slice(), &[b'a'; 60]].concat())
}

fn zip_archives_whose_names_and_comments_hold_a_members_mark() -> Checked<Vec<(String, Vec<u8>)>> {
    let mark = b"PK\x03\x04";
    let archive = || zip_archive(&[Member::stored("a.txt", &clean_contents())]);
    let named_by_it = zip_archive(&[Member::stored("PK\u{3}\u{4}.txt", &clean_contents())]);
    Ok(vec![
        (
            "zip-whose-comment-is-a-members-mark".to_owned(),
            with_an_end_record_comment(archive(), mark)?,
        ),
        (
            "zip-whose-member-is-named-by-a-members-mark".to_owned(),
            named_by_it,
        ),
    ])
}

const LARGEST_FILE: usize = 8_500;

fn deflated_without_a_final_block(contents: &[u8]) -> Checked<Vec<u8>> {
    let mut deflater = flate2::Compress::new(GzipCompression::default(), false);
    let mut data = Vec::with_capacity(contents.len());
    deflater.compress_vec(contents, &mut data, flate2::FlushCompress::Sync)?;
    Ok(data)
}

fn a_whole_member_past_the_file_size_names_only_that_limit(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let contents = text_that_compresses_to_several_sectors();
    let without_a_final_block = deflated_without_a_final_block(&contents)?;
    let cut_short = cut_short_by(without_a_final_block.clone(), 8);
    let holding =
        |data: &[u8]| zip_archive(&[Member::coded("member", ZIP_DEFLATED, 0, data, &contents)]);
    for (name, archive, limits) in [
        (
            "member-past-the-file-size",
            holding(&deflate(&contents)),
            ["file-size"].as_slice(),
        ),
        (
            "member-past-the-file-size-without-a-final-block",
            holding(&without_a_final_block),
            &["file-size"],
        ),
        (
            "member-past-the-file-size-cut-short",
            holding(&cut_short),
            &["damaged-structure", "file-size"],
        ),
    ] {
        let path = files.join(name);
        write_file(&path, &archive)?;
        let (_, records) = scanned(
            debar_scan(image)?
                .arg(format!("--limits.file-size={LARGEST_FILE}B"))
                .arg(&path),
        )?;
        let record = record_for(&records, &path)?;
        let mut named: Vec<String> = findings(record)?
            .into_iter()
            .map(|(limit, _)| limit)
            .collect();
        named.sort_unstable();
        assert_eq!(named, limits, "{requirement}: {name}: {record}");
    }
    Ok(())
}

fn zip_archive_whose_found_members_overlap_the_listed_ones() -> Checked<Vec<u8>> {
    const MEMBERS: usize = 7;
    let listed = Member::stored("listed", &clean_contents());
    let mut found = Member::stored("found", &clean_contents()).local_record();
    found.truncate(ZIP_FIXED_LOCAL_HEADER_BYTES.saturating_add("found".len()));
    let mut archive = Vec::new();
    let mut directory = Vec::new();
    for _ in 0..MEMBERS {
        archive.extend_from_slice(&found);
        directory.extend(listed.central_record(u32::try_from(archive.len())?));
        archive.extend(listed.local_record());
    }
    let end = end_record(MEMBERS, directory.len(), archive.len())?;
    archive.extend(directory);
    archive.extend(end);
    Ok(archive)
}

fn members_left_out_for_their_overlaps_are_named(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let path = files.join("zip-archive-whose-found-members-overlap-the-listed-ones");
    write_file(
        &path,
        &zip_archive_whose_found_members_overlap_the_listed_ones()?,
    )?;
    let (_, records) = scanned(
        debar_scan(image)?
            .arg("--matching.every-match=true")
            .arg(&path),
    )?;
    let record = record_for(&records, &path)?;
    let named: Vec<String> = findings(record)?
        .into_iter()
        .map(|(limit, _)| limit)
        .collect();
    assert_eq!(named, ["damaged-structure"], "{requirement}: {record}");
    assert_eq!(
        record["detections"],
        serde_json::json!([{"name": "Heuristics.Zip.OverlappingFiles"}]),
        "{requirement}: {record}"
    );
    Ok(())
}

fn a_fragment_of_a_trusted_stream_names_no_damage(requirement: &str) -> Checked<()> {
    let archive = zip_whose_second_members_data_starts_a_sector(&[b' '; OLE2_SECTOR_BYTES]);
    let document = archive.in_a_document_across_exchanged_sectors(&[])?;
    let stream = archive.stream();
    let (directory, compiled) = image_listing(
        "scan-results-trusted-stream",
        &stream,
        OLE2_AND_EMBEDDED_ZIP_TYPES,
        "Test.EndRecord:0:*:504b05060000\n",
    )?;
    let path = directory.join("document");
    write_file(&path, &document)?;
    let (_, records) = scanned(
        debar_scan(&compiled.image)?
            .arg("--matching.every-match=true")
            .arg(&path),
    )?;
    let record = record_for(&records, &path)?;
    assert_eq!(findings(record)?, [], "{requirement}: {record}");
    Ok(())
}

fn zip_member_of_all_its_bytes_and_no_final_block() -> Checked<Vec<u8>> {
    let contents = clean_contents();
    let length = u16::try_from(contents.len())?;
    let block = [
        [0x00].as_slice(),
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        &contents,
    ]
    .concat();
    Ok(zip_archive(&[Member::coded(
        "member",
        ZIP_DEFLATED,
        0,
        &block,
        &contents,
    )]))
}

fn zip_member_with_zip64_sizes(contents: &[u8]) -> Checked<Vec<u8>> {
    let size = u64::try_from(contents.len())?.to_le_bytes();
    let field = [
        [0x01, 0x00].as_slice(),
        &16u16.to_le_bytes(),
        size.as_slice(),
        size.as_slice(),
    ]
    .concat();
    let mut member = Member::stored("m", contents).local_record();
    put(&mut member, ZIP_COMPRESSED_SIZE_AT, &[0xff; 8])?;
    put(
        &mut member,
        ZIP_EXTRA_LENGTH_AT,
        &u16::try_from(field.len())?.to_le_bytes(),
    )?;
    let data = member.split_off(ZIP_FIXED_LOCAL_HEADER_BYTES.saturating_add("m".len()));
    Ok([member, field, data].concat())
}

fn zip_member_sized_by_a_zip64_field_of_the_directory() -> Checked<Vec<u8>> {
    let mut archive = zip_archive(&[Member::stored("m", &clean_contents())]);
    put(&mut archive, ZIP_COMPRESSED_SIZE_AT, &[0; 4])?;
    let central_at = archive
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .ok_or("no central record")?;
    put(
        &mut archive,
        central_at.saturating_add(ZIP_CENTRAL_COMPRESSED_SIZE_AT),
        &[0xff; 4],
    )?;
    Ok(archive)
}

fn dir_records_without_unicode_module_names(dir: &[u8]) -> Checked<Vec<u8>> {
    let name = "ThisModule";
    let mut record = VBA_MODULE_NAME_UNICODE.to_vec();
    record.extend_from_slice(&u32::try_from(name.len().saturating_mul(2))?.to_le_bytes());
    record.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    let at = dir
        .windows(record.len())
        .position(|window| window == record)
        .ok_or("no Unicode module name")?;
    let (before, rest) = dir.split_at(at);
    Ok([before, rest.get(record.len()..).unwrap_or_default()].concat())
}

fn dir_records_cut_short_after_a_module_name(dir: &[u8]) -> Checked<Vec<u8>> {
    let mut records = dir_records_without_unicode_module_names(dir)?;
    let next_record_at = dir
        .windows(VBA_MODULE_NAME_UNICODE.len())
        .position(|window| window == VBA_MODULE_NAME_UNICODE)
        .ok_or("no Unicode module name")?;
    records.truncate(next_record_at.saturating_add(3));
    Ok(records)
}

fn damaged_and_whole_zip_archives() -> Vec<DamagedAndWhole> {
    let contents = clean_contents();
    let members = [
        Member::stored("first.txt", &contents),
        Member::stored("second.txt", &contents),
    ];
    let whole = zip_archive(&members);
    let local_records: Vec<u8> = members.iter().flat_map(Member::local_record).collect();
    let members_before_a_cut_header: &[u8] = &local_records.clone();
    let mut sizes_after_the_data = Member::stored("a.txt", &contents).local_record();
    if let Some(flags) = sizes_after_the_data.get_mut(ZIP_FLAGS_AT) {
        *flags |= ZIP_SIZES_IN_A_DATA_DESCRIPTOR;
    }
    let deflated = deflate(&contents);
    let corrupt = data_that_does_not_inflate();
    let holding =
        |code: u16, data: &[u8]| zip_archive(&[Member::coded("member", code, 0, data, &contents)]);
    let imploded_member = |data: &[u8]| {
        zip_archive(&[Member::coded(
            "member",
            ZIP_IMPLODED,
            IMPLODED_SHAPE.flags(),
            data,
            &contents,
        )])
    };
    let implode_data = imploded(&contents, IMPLODED_SHAPE);
    let half = |data: Vec<u8>| cut_short_by(data.clone(), data.len() / 2);
    [
        (
            "zip-archive-cut-short-inside-a-member",
            cut_short_by(local_records, 10),
        ),
        (
            "zip-archive-cut-short-inside-a-local-header",
            [members_before_a_cut_header, b"PK\x03\x04\x14\x00"].concat(),
        ),
        (
            "zip-archive-listing-a-member-twice",
            zip_archive_listing(&members, &[0, 0, 1]),
        ),
        (
            "zip-member-of-sizes-no-directory-gives",
            sizes_after_the_data,
        ),
        (
            "zip-archive-with-a-header-cut-short-after-its-end",
            [whole.as_slice(), b"PK\x03\x04\x14\x00"].concat(),
        ),
        (
            "zip-member-that-does-not-inflate",
            holding(ZIP_DEFLATED, &corrupt),
        ),
        (
            "zip-member-whose-deflate-data-is-cut-short",
            holding(ZIP_DEFLATED, &half(deflated)),
        ),
        (
            "zip-member-whose-deflate64-data-is-cut-short",
            holding(ZIP_DEFLATED_64, DEFLATE_64_STORED_BLOCK_CUT_SHORT),
        ),
        (
            "zip-member-whose-bzip2-data-is-cut-short",
            holding(ZIP_BZIP2, &half(bzip2_file(&contents))),
        ),
        (
            "zip-member-whose-implode-data-is-cut-short",
            holding(ZIP_IMPLODED, IMPLODE_TREES_CUT_SHORT),
        ),
    ]
    .map(|(name, damaged)| DamagedAndWhole {
        name,
        damaged,
        whole: whole.clone(),
    })
    .into_iter()
    .chain([DamagedAndWhole {
        name: "zip-member-whose-implode-data-ends-halfway",
        damaged: imploded_member(&half(implode_data.clone())),
        whole: imploded_member(&implode_data),
    }])
    .collect()
}

fn ole2_document_holding_compressed(zlib: &[u8]) -> Checked<Vec<u8>> {
    let mut stream = u32::try_from(clean_contents().len())?
        .to_le_bytes()
        .to_vec();
    stream.extend_from_slice(zlib);
    Ok(ole2_document(&[Node::stream("Compressed", &stream)]))
}

fn ole2_document_holding_a_project(dir: &[u8]) -> Vec<u8> {
    ole2_document_holding_a_project_and_module(dir, &compressed(b"rem no macro\r\n"))
}

fn ole2_document_holding_a_project_and_module(dir: &[u8], module: &[u8]) -> Vec<u8> {
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &clean_contents()),
            Node::stream("dir", dir),
            Node::stream("ThisModule", module),
        ],
    )])
}

fn damaged_and_whole_ole2_documents() -> Checked<Vec<DamagedAndWhole>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), GzipCompression::default());
    encoder.write_all(&clean_contents())?;
    let zlib = encoder.finish()?;
    let whole = ole2_document_holding_compressed(&zlib)?;
    let dir = dir_stream(
        "Project",
        &[Module {
            name: "ThisModule".to_owned(),
            source: b"rem no macro\r\n".to_vec(),
        }],
    );
    let whole_project = ole2_document_holding_a_project(&compressed(&dir));
    let mut documents = vec![
        DamagedAndWhole {
            name: "ole2-compressed-stream-that-does-not-inflate",
            damaged: ole2_document_holding_compressed(b"\x78\x9cnot zlib data")?,
            whole: whole.clone(),
        },
        DamagedAndWhole {
            name: "ole2-compressed-stream-cut-short",
            damaged: ole2_document_holding_compressed(&cut_short_by(zlib.clone(), zlib.len() / 2))?,
            whole,
        },
        DamagedAndWhole {
            name: "ole2-compressed-stream-failing-its-check",
            damaged: ole2_document_holding_compressed(&with_its_last_byte_flipped(zlib.clone()))?,
            whole: ole2_document_holding_compressed(&cut_short_by(zlib, ZLIB_CHECK_BYTES))?,
        },
        DamagedAndWhole {
            name: "ole2-vba-project-whose-dir-records-are-cut-short",
            damaged: ole2_document_holding_a_project(&compressed(&cut_short_by(dir.clone(), 3))),
            whole: whole_project.clone(),
        },
        DamagedAndWhole {
            name: "ole2-vba-project-cut-short-after-a-name-without-its-unicode-form",
            damaged: ole2_document_holding_a_project(&compressed(
                &dir_records_cut_short_after_a_module_name(&dir)?,
            )),
            whole: whole_project.clone(),
        },
        DamagedAndWhole {
            name: "ole2-vba-project-whose-dir-stream-does-not-decompress",
            damaged: ole2_document_holding_a_project(b"\x01\x00\xb0\xff"),
            whole: whole_project.clone(),
        },
        DamagedAndWhole {
            name: "ole2-vba-project-whose-module-does-not-decompress",
            damaged: ole2_document_holding_a_project_and_module(
                &compressed(&dir),
                b"\x01\x01\xb0\x01S",
            ),
            whole: whole_project.clone(),
        },
        DamagedAndWhole {
            name: "ole2-stream-named-dir-that-holds-no-project",
            damaged: ole2_document_holding_a_project(b"\x01 not the records of a project"),
            whole: ole2_document_holding_a_project(b"\xcc not the records of a project"),
        },
    ];
    documents.extend(zips_in_the_raw_bytes_of_an_ole2_document()?);
    documents.extend(broken_zips_no_stream_scanned_whole()?);
    Ok(documents)
}

fn damaged_and_whole_mail_messages() -> [DamagedAndWhole; 3] {
    const UUENCODED: &str = "Content-Type: text/plain\n\nbegin 644 a.bin\n#86)C\n#86)C\n`\nend\n";
    let mail = |entity: &str| format!("From: a@b.c\nMIME-Version: 1.0\n{entity}").into_bytes();
    let multipart = |stated: &str| {
        mail(&format!(
            "Content-Type: multipart/mixed{stated}\n\n--b\n\nwords\n--b--\n"
        ))
    };
    [
        DamagedAndWhole {
            name: "mail-message-whose-boundary-is-not-stated",
            damaged: multipart(""),
            whole: multipart("; boundary=b"),
        },
        DamagedAndWhole {
            name: "mail-message-whose-boundary-never-appears",
            damaged: multipart("; boundary=another"),
            whole: multipart("; boundary=b"),
        },
        DamagedAndWhole {
            name: "mail-message-with-a-damaged-uuencoded-block",
            damaged: mail(&UUENCODED.replacen("#86)C", "zz", 1)),
            whole: mail(UUENCODED),
        },
    ]
}

fn an_encrypted_pdf_names_its_encryption_and_no_damage(requirement: &str) -> Checked<()> {
    let official = acceptance::official_image()?;
    let files = scratch_directory("scan-results-encrypted-pdf")?;
    let path = files.join("encrypted.pdf");
    let stored_as_encrypted = pdf_with_a_flate_stream(b"what no reader can inflate");
    let trailer = b"trailer\n<< /Root 1 0 R /Encrypt 2 0 R >>\nstartxref\n0\n%%EOF\n";
    write_file(&path, &[stored_as_encrypted.as_slice(), trailer].concat())?;
    let (_, records) = scanned(debar_scan(&official.image)?.arg(&path))?;
    let record = record_for(&records, &path)?;
    assert_eq!(
        content_findings(record)?,
        [("encrypted-document".to_owned(), "encrypted".to_owned())],
        "{requirement}: {record}"
    );
    assert_eq!(findings(record)?, [], "{requirement}: {record}");
    Ok(())
}

fn damaged_and_whole_pdfs() -> Checked<Vec<DamagedAndWhole>> {
    let contents = clean_contents();
    Ok(vec![
        DamagedAndWhole {
            name: "pdf-whose-flate-stream-is-refused-at-its-first-block",
            damaged: pdf_with_a_flate_stream(&zlib_refused_at_its_first_block()),
            whole: pdf_with_a_flate_stream(&zlib_stream(b"")?),
        },
        DamagedAndWhole {
            name: "pdf-whose-flate-stream-is-cut-inside-a-block",
            damaged: pdf_with_a_flate_stream(&cut_short_by(
                flushed_zlib_stream(&contents)?,
                contents.len().div_euclid(2),
            )),
            whole: pdf_with_a_flate_stream(&flushed_zlib_stream(&contents)?),
        },
        DamagedAndWhole {
            name: "pdf-whose-flate-stream-holds-one-byte",
            damaged: pdf_with_a_flate_stream(b"x"),
            whole: pdf_with_a_flate_stream(b""),
        },
        DamagedAndWhole {
            name: "pdf-whose-flate-stream-holds-white-space",
            damaged: pdf_with_a_flate_stream(b"\0 \0x"),
            whole: pdf_with_a_flate_stream(b"\0 \0"),
        },
        DamagedAndWhole {
            name: "pdf-naming-its-flate-filter-twice",
            damaged: pdf_naming_its_flate_filter_twice(&zlib_of_a_stored_block(
                &contents,
                RESERVED_BLOCK,
            )?),
            whole: pdf_naming_its_flate_filter_twice(&zlib_of_a_stored_block(
                &contents,
                LAST_EMPTY_BLOCK,
            )?),
        },
        DamagedAndWhole {
            name: "pdf-whose-second-filter-key-names-another-filter",
            damaged: pdf_naming_a_second_filter_key(&zlib_refused_at_its_first_block()),
            whole: pdf_naming_a_second_filter_key(&zlib_stream(&contents)?),
        },
        DamagedAndWhole {
            name: "pdf-whose-flate-stream-ends-before-its-data",
            damaged: pdf_with_a_flate_stream(&cut_short_by(
                zlib_of_a_stored_block(&contents, LAST_EMPTY_BLOCK)?,
                ZLIB_CHECK_BYTES
                    .saturating_add(LAST_EMPTY_BLOCK.len())
                    .saturating_add(1),
            )),
            whole: pdf_with_a_flate_stream(&cut_short_by(
                zlib_of_a_stored_block(&contents, LAST_EMPTY_BLOCK)?,
                ZLIB_CHECK_BYTES,
            )),
        },
        DamagedAndWhole {
            name: "pdf-whose-flate-stream-is-damaged-part-way",
            damaged: pdf_with_a_flate_stream(&zlib_of_a_stored_block(&contents, RESERVED_BLOCK)?),
            whole: pdf_with_a_flate_stream(&with_its_last_byte_flipped(zlib_of_a_stored_block(
                &contents,
                LAST_EMPTY_BLOCK,
            )?)),
        },
    ])
}

fn damaged_and_whole_documents() -> Checked<Vec<DamagedAndWhole>> {
    let mut documents = damaged_and_whole_pdfs()?;
    documents.extend(damaged_and_whole_ole2_documents()?);
    documents.extend(damaged_and_whole_mail_messages());
    Ok(documents)
}

fn damaged_and_whole_files() -> Checked<Vec<DamagedAndWhole>> {
    let contents = clean_contents();
    let seven_zip = seven_zip_archive(&Archive::new(
        &[Folder::of(SevenZipMethod::Copy)],
        vec![SevenZipEntry::file("plain.txt", &contents, 0)],
    ))?
    .bytes;
    let gzip = gzip_file(&contents)?;
    let bzip2 = bzip2_file(&contents);
    let whole_tar = tar_archive(&[
        TarEntry::file("first.txt", &contents),
        TarEntry::file("second.txt", &contents),
    ]);
    let damaged_tar = tar_archive(&[
        TarEntry::file("first.txt", &contents),
        TarEntry::file("second.txt", &contents).without_magic(),
    ]);
    let mut text = b"plain text before ".to_vec();
    text.extend_from_slice(&contents);
    let damaged_seven_zip = with_its_last_byte_flipped(seven_zip.clone());
    let mut padded_gzip = gzip.clone();
    padded_gzip.extend_from_slice(&[0u8; GZIP_PADDING_BYTES]);
    let mut padded_gzip_then_junk = padded_gzip.clone();
    padded_gzip_then_junk.extend_from_slice(b"junk");
    let ole2 = ole2_document(&[Node::stream("Contents", &contents)]);
    let mut damaged_stream = vec![0x78, 0x9c, 0xff, 0xff, 0xff, 0xff];
    damaged_stream.extend_from_slice(&contents);
    Ok(vec![
        DamagedAndWhole {
            name: "7z-archive-whose-header-fails-its-check",
            damaged: damaged_seven_zip.clone(),
            whole: seven_zip.clone(),
        },
        DamagedAndWhole {
            name: "executable-carrying-a-7z-whose-header-fails-its-check",
            damaged: executable_carrying(&damaged_seven_zip),
            whole: executable_carrying(&seven_zip),
        },
        DamagedAndWhole {
            name: "text-carrying-a-7z-whose-header-fails-its-check",
            damaged: [text.as_slice(), &damaged_seven_zip, &contents].concat(),
            whole: [text.as_slice(), &seven_zip, &contents].concat(),
        },
        DamagedAndWhole {
            name: "gzip-file-padded-with-zeros-then-other-bytes",
            damaged: padded_gzip_then_junk,
            whole: padded_gzip,
        },
        DamagedAndWhole {
            name: "gzip-file-cut-short",
            damaged: cut_short_by(gzip.clone(), GZIP_LENGTH_BYTES),
            whole: gzip,
        },
        DamagedAndWhole {
            name: "gzip-file-copying-from-before-its-start",
            damaged: gzip_member(&COPIES_FROM_BEFORE_ITS_START, b"ab\0abz")?,
            whole: gzip_member(&COPIES_FROM_ITS_START, b"abcabcz")?,
        },
        DamagedAndWhole {
            name: "bzip2-file-cut-short",
            damaged: cut_short_by(bzip2.clone(), BZIP2_END_BYTES),
            whole: bzip2,
        },
        DamagedAndWhole {
            name: "xz-file-whose-block-fails-its-check",
            damaged: xz_file_whose_block_fails_its_check(&contents)?,
            whole: xz_file(&contents, Check::Crc32),
        },
        DamagedAndWhole {
            name: "posix-tar-archive-with-a-later-header-lacking-its-magic",
            damaged: damaged_tar,
            whole: whole_tar,
        },
        DamagedAndWhole {
            name: "ole2-document-whose-header-is-refused",
            damaged: ole2_document_whose_header_is_refused(&ole2),
            whole: ole2,
        },
        DamagedAndWhole {
            name: "compressed-flash-file-whose-stream-is-damaged",
            damaged: compressed_flash_file(&damaged_stream)?,
            whole: compressed_flash_file(&zlib_stream(&contents)?)?,
        },
    ])
}

fn text_carrying_a_7z_signature_whose_start_header_fails_its_check(
    next_header_length: u64,
    bytes_after_the_start_header: usize,
) -> Vec<u8> {
    let mut text = b"plain text before ".to_vec();
    text.extend_from_slice(SEVEN_ZIP_SIGNATURE_AND_VERSION);
    text.extend_from_slice(&START_HEADER_CHECK_THAT_FAILS);
    text.extend_from_slice(&0u64.to_le_bytes());
    text.extend_from_slice(&next_header_length.to_le_bytes());
    text.extend_from_slice(&[0u8; 4]);
    text.extend(
        b"plain text "
            .iter()
            .cycle()
            .take(bytes_after_the_start_header),
    );
    text.extend_from_slice(&clean_contents());
    text
}

fn files_carrying_a_bare_7z_signature() -> [(&'static str, Vec<u8>); 2] {
    let contents = clean_contents();
    let mut text = b"plain text before ".to_vec();
    text.extend_from_slice(&contents);
    [
        (
            "executable-carrying-a-bare-7z-signature",
            executable_carrying(SEVEN_ZIP_SIGNATURE_AND_VERSION),
        ),
        (
            "text-carrying-a-bare-7z-signature",
            [text.as_slice(), SEVEN_ZIP_SIGNATURE_AND_VERSION, &contents].concat(),
        ),
    ]
}

fn alone_and_inside_a_zip(name: &str, contents: &[u8]) -> [(String, Vec<u8>); 2] {
    [
        (name.to_owned(), contents.to_vec()),
        (
            format!("{name}-inside-a-zip"),
            zip_archive(&[Member::stored(name, contents)]),
        ),
    ]
}

fn text_naming_a_next_header_past_the_decoder_history() -> Checked<(String, Vec<u8>)> {
    Ok((
        "text-carrying-a-7z-signature-whose-start-header-fails-its-check-before-a-next-header-past-the-decoder-history".to_owned(),
        text_carrying_a_7z_signature_whose_start_header_fails_its_check(
            NEXT_HEADER_PAST_THE_DECODER_HISTORY,
            usize::try_from(NEXT_HEADER_PAST_THE_DECODER_HISTORY)?,
        ),
    ))
}

fn a_member_cut_short_in_a_comment_is_named(
    requirement: &str,
    image: &Path,
    files: &Path,
) -> Checked<()> {
    let path = files.join("zip-whose-comment-reads-as-a-members-header");
    write_file(
        &path,
        &zip_archive_whose_comment_reads_as_a_member_cut_short()?,
    )?;
    let (_, records) = scanned(debar_scan(image)?.arg(&path))?;
    assert_eq!(
        record_for(&records, &path)?["findings"],
        serde_json::json!([{"kind": "extra-not-scanned", "limit": "damaged-structure"}]),
        "{requirement}: a member cut short in a comment"
    );
    Ok(())
}

#[test]
fn a_file_whose_structure_is_damaged_where_debar_reads_it_is_incomplete_naming_damaged_structure()
-> Checked<()> {
    const REQUIREMENT: &str = "A File Whose Structure Is Damaged Where Debar Reads It Is Incomplete, Naming Damaged Structure";
    let official = acceptance::official_image()?;
    an_encrypted_pdf_names_its_encryption_and_no_damage(REQUIREMENT)?;
    let files = scratch_directory("scan-results-damaged-structure")?;
    let mut damaged = Vec::new();
    let mut whole = Vec::new();
    for file in damaged_and_whole_files()?
        .into_iter()
        .chain(damaged_and_whole_documents()?)
        .chain(damaged_and_whole_zip_archives())
        .chain(zip_members_whose_headers_give_less_than_the_directory()?)
    {
        damaged.extend(alone_and_inside_a_zip(file.name, &file.damaged));
        whole.extend(alone_and_inside_a_zip(
            &format!("{}-undamaged", file.name),
            &file.whole,
        ));
    }
    whole.extend(alone_and_inside_a_zip(
        "zip-member-of-all-its-bytes-and-no-final-block",
        &zip_member_of_all_its_bytes_and_no_final_block()?,
    ));
    whole.extend(zip_archives_whose_names_and_comments_hold_a_members_mark()?);
    for (name, contents) in files_carrying_a_bare_7z_signature() {
        whole.extend(alone_and_inside_a_zip(name, &contents));
    }
    whole.push((
        "text-carrying-a-7z-signature-whose-start-header-fails-its-check-before-a-next-header-past-the-end".to_owned(),
        text_carrying_a_7z_signature_whose_start_header_fails_its_check(
            NEXT_HEADER_PAST_THE_DECODER_HISTORY,
            TEXT_SHORT_OF_THE_NEXT_HEADER_BYTES,
        ),
    ));
    let past_the_decoder_history = text_naming_a_next_header_past_the_decoder_history()?;
    let mut command = debar_scan(&official.image)?;
    for (name, contents) in damaged
        .iter()
        .chain(&whole)
        .chain([&past_the_decoder_history])
    {
        let path = files.join(name);
        write_file(&path, contents)?;
        command.arg(&path);
    }
    let (_, records) = scanned(&mut command)?;

    for (name, _) in &damaged {
        let path = files.join(name);
        let record = record_for(&records, &path)?;
        assert_eq!(
            record["verdict"], "incomplete",
            "{REQUIREMENT}: {name}: {record}"
        );
        assert!(
            findings(record)?
                .iter()
                .any(|(limit, _)| limit == "damaged-structure"),
            "{REQUIREMENT}: {name}: {record}"
        );
        let reference = acceptance::comparison_report(&official.image, &path, &files)?;
        assert_eq!(
            reference["verdict"], "nothing_found",
            "{REQUIREMENT}: {name}: {reference}"
        );
    }
    for (name, _) in &whole {
        let record = record_for(&records, &files.join(name))?;
        assert_eq!(
            record["verdict"], "clean",
            "{REQUIREMENT}: {name}: {record}"
        );
        let reference = acceptance::comparison_report(&official.image, &files.join(name), &files)?;
        assert_eq!(
            reference["limits"],
            serde_json::json!([]),
            "{REQUIREMENT}: {name}: {reference}"
        );
    }
    a_member_cut_short_in_a_comment_is_named(REQUIREMENT, &official.image, &files)?;
    let (name, _) = &past_the_decoder_history;
    let record = record_for(&records, &files.join(name))?;
    assert_eq!(
        record["verdict"], "incomplete",
        "{REQUIREMENT}: {name}: {record}"
    );
    assert!(
        findings(record)?
            .iter()
            .any(|(limit, _)| limit == "decoder"),
        "{REQUIREMENT}: {name}: {record}"
    );
    a_whole_member_past_the_file_size_names_only_that_limit(REQUIREMENT, &official.image, &files)?;
    a_fragment_of_a_trusted_stream_names_no_damage(REQUIREMENT)?;
    members_left_out_for_their_overlaps_are_named(REQUIREMENT, &official.image, &files)?;
    Ok(())
}

fn web_page_stopped_at_its_style_end() -> Vec<u8> {
    const PIECE: usize = 8191;
    let head = b"<html><style>a{b:c}".as_slice();
    let end = b"</style>".as_slice();
    let filler = vec![b'c'; PIECE.saturating_sub(head.len()).saturating_sub(end.len())];
    [head, &filler, end, b" after"].concat()
}
