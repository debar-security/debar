#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::{BufRead as _, BufReader};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use acceptance::xz_files::{Check, xz_file};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, Outcome, compile, lowercase_hex, release_binaries, scratch_directory, write_file,
};
use md5::{Digest as _, Md5};
use serde_json::Value;

type Checked<T> = Outcome<T>;

const BODY: &[u8] = b"BCDE";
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
    "--limits.scan-time=unbounded",
];

fn images(test: &str, false_positive: Option<&[u8]>) -> Checked<(PathBuf, CompiledImage)> {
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
    let files = directory.join("files");
    std::fs::create_dir(&files)?;
    Ok((files, compiled))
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
        records.push(serde_json::from_str(line)?);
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
    let (files, compiled) = images("scan-results-one-per-file", None)?;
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
    let (files, compiled) = images("scan-results-record", None)?;
    let (_, other) = images("scan-results-record-other", Some(b"anything at all"))?;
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
    let (files, compiled) = images("scan-results-verdicts", Some(&trusted_contents))?;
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
        findings(both)?.contains(&("recursion".to_owned(), Some("limits.depth".to_owned()))),
        "{REQUIREMENT}: {both}"
    );

    for (option, limit, setting) in [
        ("--limits.scan-time=0ms", "scan-time", "limits.scan-time"),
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
    let (files, compiled) = images("scan-results-error-record", None)?;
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
fn debar_scan_exits_with_the_worst_outcome_of_its_files() -> Checked<()> {
    const REQUIREMENT: &str = "debar scan Exits With The Worst Outcome Of Its Files";
    let (files, compiled) = images("scan-results-exit-codes", None)?;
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
    let scan_time_off = OsStr::new("--limits.scan-time=0ms");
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
    let (files, compiled) = images("scan-results-names", None)?;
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
    Ok(())
}

#[test]
fn a_walk_follows_a_link_only_when_it_is_named() -> Checked<()> {
    const REQUIREMENT: &str = "A Walk Follows A Link Only When It Is Named";
    let (files, compiled) = images("scan-results-links", None)?;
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

    let (code, records) = scanned(debar_scan(&compiled.image)?.arg(&tree))?;
    assert_eq!(code, Some(0), "{REQUIREMENT}: {records:?}");
    assert_eq!(records.len(), 4, "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &tree.join("clean"))?["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    for (entry, reason) in [
        ("file-link", "link"),
        ("directory-link", "link"),
        ("fifo", "not-a-file"),
    ] {
        let skipped = record_for(&records, &tree.join(entry))?;
        assert_eq!(
            skipped["skipped"]["reason"], reason,
            "{REQUIREMENT}: {skipped}"
        );
        assert_eq!(skipped["verdict"], Value::Null, "{REQUIREMENT}: {skipped}");
    }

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

#[test]
fn walk_depth_bounds_how_deep_a_walk_goes() -> Checked<()> {
    const REQUIREMENT: &str = "walk.depth Bounds How Deep A Walk Goes";
    let (files, compiled) = images("scan-results-walk-depth", None)?;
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
    let (files, compiled) = images("scan-results-threads", None)?;
    for index in 0..12 {
        let contents = if index % 3 == 0 {
            detected_contents()
        } else {
            clean_contents()
        };
        write_file(&files.join(format!("file-{index}")), &contents)?;
    }
    let sorted = |threads: &str| -> Checked<Vec<Value>> {
        let (_, mut records) = scanned(
            debar_scan(&compiled.image)?
                .arg(format!("--threads.scans={threads}"))
                .arg("--matching.every-match=true")
                .arg(&files),
        )?;
        records.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
        Ok(records)
    };
    let one = sorted("1")?;
    assert_eq!(one.len(), 12, "{REQUIREMENT}");
    assert_eq!(sorted("4")?, one, "{REQUIREMENT}");
    assert_eq!(sorted("auto")?, one, "{REQUIREMENT}");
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

fn xz_images(test: &str) -> Checked<(PathBuf, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    write_file(&databases.join("types.ftm"), XZ_FILE_TYPE.as_bytes())?;
    let compiled = compile(&databases, &directory, "xz")?;
    let files = directory.join("files");
    std::fs::create_dir(&files)?;
    Ok((files, compiled))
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
    let (files, compiled) = xz_images("scan-results-spill")?;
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
