#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::ffi::OsStr;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, compile, lowercase_hex, release_binaries, scratch_directory, write_file,
};
use md5::{Digest as _, Md5};
use serde_json::Value;

const BODY: &[u8] = b"BCDE";
const DATABASE: &str = "Test.Body:0:0:42434445\nTest.Anywhere:0:*:414e5957484552452d424f4459\n";
const ANYWHERE: &[u8] = b"ANYWHERE-BODY";
const EXPRESSION: &str = "Test.Expression;Target:0;0&1;4d41524b;0/abc/\n";
const ZIP_FILE_TYPE: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const DETECTION: &str = "Test.Body.UNOFFICIAL";
const LONGEST_WAIT: Duration = Duration::from_secs(120);

fn images(test: &str, false_positive: Option<&[u8]>) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes()).unwrap();
    write_file(&databases.join("types.ftm"), ZIP_FILE_TYPE.as_bytes()).unwrap();
    write_file(&databases.join("local.ldb"), EXPRESSION.as_bytes()).unwrap();
    if let Some(contents) = false_positive {
        let listed = format!(
            "{}:{}:Test.Trusted\n",
            lowercase_hex(&Md5::digest(contents)),
            contents.len()
        );
        write_file(&databases.join("local.fp"), listed.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let files = directory.join("files");
    std::fs::create_dir(&files).unwrap();
    (files, compiled)
}

fn detected_contents() -> Vec<u8> {
    let mut contents = BODY.to_vec();
    contents.extend_from_slice(b" and the rest of a detected file");
    contents
}

fn clean_contents() -> Vec<u8> {
    b"nothing any signature here looks for".to_vec()
}

fn debar_scan(image: &Path) -> Command {
    let mut command = Command::new(&release_binaries().unwrap().debar);
    command.env_clear().arg("scan").arg("--image").arg(image);
    command
}

fn output_within(command: &mut Command) -> Output {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let id = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(child.wait_with_output().unwrap()));
    let output = receiver.recv_timeout(LONGEST_WAIT);
    if output.is_err() {
        let _ = Command::new("kill").arg("-9").arg(id.to_string()).status();
    }
    assert!(
        output.is_ok(),
        "debar scan did not end within {LONGEST_WAIT:?}"
    );
    output.unwrap()
}

fn scanned(command: &mut Command) -> (Option<i32>, Vec<Value>) {
    let output = output_within(command);
    let records = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (output.status.code(), records)
}

fn record_for<'a>(records: &'a [Value], path: &Path) -> &'a Value {
    let found = records
        .iter()
        .find(|record| record["path"] == path.to_str().unwrap());
    assert!(
        found.is_some(),
        "no result for {}: {records:?}",
        path.display()
    );
    found.unwrap()
}

fn names(record: &Value) -> Vec<&str> {
    record["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap())
        .collect()
}

fn findings(record: &Value) -> Vec<(String, Option<String>)> {
    record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == "not-scanned")
        .map(|finding| {
            (
                finding["limit"].as_str().unwrap().to_owned(),
                finding["setting"].as_str().map(str::to_owned),
            )
        })
        .collect()
}

fn make_fifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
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
fn debar_scan_writes_one_result_per_file_as_that_file_finishes() {
    const REQUIREMENT: &str = "debar scan Writes One Result Per File As That File Finishes";
    let (files, compiled) = images("scan-results-one-per-file", None);
    let named = files.join("named");
    let tree = files.join("tree");
    std::fs::create_dir_all(tree.join("inner")).unwrap();
    write_file(&named, &clean_contents()).unwrap();
    write_file(&tree.join("first"), &detected_contents()).unwrap();
    write_file(&tree.join("inner").join("second"), &clean_contents()).unwrap();

    let (_, records) = scanned(debar_scan(&compiled.image).arg(&named).arg(&tree));
    let mut paths: Vec<&str> = records
        .iter()
        .map(|record| record["path"].as_str().unwrap())
        .collect();
    paths.sort_unstable();
    let mut expected = [
        named.to_str().unwrap().to_owned(),
        tree.join("first").to_str().unwrap().to_owned(),
        tree.join("inner")
            .join("second")
            .to_str()
            .unwrap()
            .to_owned(),
    ];
    expected.sort_unstable();
    assert_eq!(paths, expected, "{REQUIREMENT}");

    for format in ["json-lines", "auto"] {
        let (_, records) = scanned(
            debar_scan(&compiled.image)
                .arg(format!("--output.format={format}"))
                .arg(&tree),
        );
        assert_eq!(records.len(), 2, "{REQUIREMENT}: {format}");
    }

    let text = output_within(
        debar_scan(&compiled.image)
            .arg("--output.format=text")
            .arg(&named)
            .arg(&tree),
    );
    let text = String::from_utf8(text.stdout).unwrap();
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

    the_first_result_arrives_before_the_next_path_is_opened(REQUIREMENT, &files, &compiled, &named);
}

fn the_first_result_arrives_before_the_next_path_is_opened(
    requirement: &str,
    files: &Path,
    compiled: &CompiledImage,
    named: &Path,
) {
    let waiting = files.join("waiting");
    make_fifo(&waiting);
    let mut child = debar_scan(&compiled.image)
        .arg("--threads.scans=1")
        .arg(named)
        .arg(&waiting)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        sender.send(first).unwrap();
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
    });
    let id = child.id();
    let kill = || {
        let _ = Command::new("kill").arg("-9").arg(id.to_string()).status();
    };
    let first = receiver.recv_timeout(LONGEST_WAIT);
    if first.is_err() {
        kill();
    }
    assert!(
        first.is_ok(),
        "{requirement}: no result before the FIFO was written"
    );
    let waiting_for_writer = waiting.clone();
    std::thread::spawn(move || {
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&waiting_for_writer)
            .unwrap();
        writer.write_all(&clean_contents()).unwrap();
    });
    let (ended_sender, ended) = mpsc::channel();
    std::thread::spawn(move || ended_sender.send(child.wait().unwrap()));
    let status = ended.recv_timeout(LONGEST_WAIT);
    if status.is_err() {
        kill();
    }
    assert!(status.is_ok(), "{requirement}: debar scan did not end");
    let first: Value = serde_json::from_str(&first.unwrap()).unwrap();
    assert_eq!(first["path"], named.to_str().unwrap(), "{requirement}");
}

#[test]
fn a_result_names_the_file_its_verdict_its_detections_its_findings_the_image_and_the_settings() {
    const REQUIREMENT: &str = "A Result Names The File, Its Verdict, Its Detections, Its Findings, The Image And The Settings";
    let (files, compiled) = images("scan-results-record", None);
    let (_, other) = images("scan-results-record-other", Some(b"anything at all"));
    let detected = files.join("detected");
    write_file(&detected, &detected_contents()).unwrap();

    let result = |image: &Path, options: &[&str]| -> Value {
        let (_, records) = scanned(debar_scan(image).args(options).arg(&detected));
        assert_eq!(records.len(), 1, "{REQUIREMENT}");
        records.into_iter().next().unwrap()
    };
    let record = result(&compiled.image, &[]);
    assert_eq!(record["path"], detected.to_str().unwrap(), "{REQUIREMENT}");
    assert_eq!(record["verdict"], "detected", "{REQUIREMENT}");
    assert_eq!(names(&record), [DETECTION], "{REQUIREMENT}");
    assert_eq!(findings(&record), [], "{REQUIREMENT}");
    assert!(is_lowercase_digest(&record["image"]), "{REQUIREMENT}");
    assert!(is_lowercase_digest(&record["settings"]), "{REQUIREMENT}");

    assert_eq!(
        result(&compiled.image, &[])["image"],
        record["image"],
        "{REQUIREMENT}"
    );
    assert_ne!(
        result(&other.image, &[])["image"],
        record["image"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        result(
            &compiled.image,
            &["--threads.scans=3", "--output.format=json-lines"]
        )["settings"],
        record["settings"],
        "{REQUIREMENT}"
    );
    assert_ne!(
        result(&compiled.image, &["--matching.every-match=true"])["settings"],
        record["settings"],
        "{REQUIREMENT}"
    );
    assert_ne!(
        result(&compiled.image, &["--walk.depth=3"])["settings"],
        record["settings"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_file_is_clean_detected_or_incomplete_and_detected_wins() {
    const REQUIREMENT: &str = "A File Is Clean, Detected Or Incomplete, And Detected Wins";
    let trusted_contents = {
        let mut contents = detected_contents();
        contents.extend_from_slice(b" but listed as a false positive");
        contents
    };
    let (files, compiled) = images("scan-results-verdicts", Some(&trusted_contents));
    let clean = files.join("clean");
    let detected = files.join("detected");
    let trusted = files.join("trusted");
    let archive = files.join("archive.zip");
    write_file(&clean, &clean_contents()).unwrap();
    write_file(&detected, &detected_contents()).unwrap();
    write_file(&trusted, &trusted_contents).unwrap();
    write_file(
        &archive,
        &zip_archive(&[
            Member::stored("body", ANYWHERE),
            Member::deflated("more", &clean_contents()),
        ]),
    )
    .unwrap();

    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg(&clean)
            .arg(&detected)
            .arg(&trusted),
    );
    assert_eq!(
        record_for(&records, &clean)["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &detected)["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &trusted)["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    assert_eq!(
        names(record_for(&records, &trusted)),
        Vec::<&str>::new(),
        "{REQUIREMENT}"
    );

    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg("--limits.depth=0")
            .arg("--matching.every-match=true")
            .arg(&archive),
    );
    let both = record_for(&records, &archive);
    assert_eq!(both["verdict"], "detected", "{REQUIREMENT}");
    assert!(
        findings(both).contains(&("recursion".to_owned(), Some("limits.depth".to_owned()))),
        "{REQUIREMENT}: {both}"
    );

    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg("--limits.scan-time=0ms")
            .arg(&clean),
    );
    let cut = record_for(&records, &clean);
    assert_eq!(cut["verdict"], "incomplete", "{REQUIREMENT}");
    assert!(
        findings(cut).contains(&("scan-time".to_owned(), Some("limits.scan-time".to_owned()))),
        "{REQUIREMENT}: {cut}"
    );

    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg("--limits.file-size=10B")
            .arg(&clean),
    );
    let large = record_for(&records, &clean);
    assert_eq!(large["verdict"], "incomplete", "{REQUIREMENT}");
    assert!(
        findings(large).contains(&("file-size".to_owned(), Some("limits.file-size".to_owned()))),
        "{REQUIREMENT}: {large}"
    );

    a_skipped_regular_expression_leaves_the_file_incomplete(REQUIREMENT, &files, &compiled);
}

fn a_skipped_regular_expression_leaves_the_file_incomplete(
    requirement: &str,
    files: &Path,
    compiled: &CompiledImage,
) {
    let marked = files.join("marked");
    write_file(&marked, b"MARK and no expression").unwrap();
    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg("--limits.regular-expression-object-size=10B")
            .arg(&marked),
    );
    let skipped = record_for(&records, &marked);
    assert_eq!(skipped["verdict"], "incomplete", "{requirement}: {skipped}");
    assert!(
        findings(skipped).contains(&(
            "regular-expression-object-size".to_owned(),
            Some("limits.regular-expression-object-size".to_owned())
        )),
        "{requirement}: {skipped}"
    );
    let (_, records) = scanned(debar_scan(&compiled.image).arg(&marked));
    assert_eq!(
        record_for(&records, &marked)["verdict"],
        "clean",
        "{requirement}"
    );
}

#[test]
fn a_file_that_cannot_be_scanned_gets_an_error_record_and_is_never_clean() {
    const REQUIREMENT: &str =
        "A File That Cannot Be Scanned Gets An Error Record, And Is Never Clean";
    let (files, compiled) = images("scan-results-error-record", None);
    let missing = files.join("missing");
    let detected = files.join("detected");
    write_file(&detected, &detected_contents()).unwrap();

    let (_, records) = scanned(debar_scan(&compiled.image).arg(&missing).arg(&detected));
    let error = record_for(&records, &missing);
    assert_eq!(error["verdict"], Value::Null, "{REQUIREMENT}");
    assert!(error["error"]["kind"].is_string(), "{REQUIREMENT}: {error}");
    assert!(
        error["error"]["message"].is_string(),
        "{REQUIREMENT}: {error}"
    );
    assert_eq!(error["error"]["retryable"], false, "{REQUIREMENT}: {error}");
    assert_eq!(
        record_for(&records, &detected)["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
}

#[test]
fn debar_scan_exits_with_the_worst_outcome_of_its_files() {
    const REQUIREMENT: &str = "debar scan Exits With The Worst Outcome Of Its Files";
    let (files, compiled) = images("scan-results-exit-codes", None);
    let clean = files.join("clean");
    let detected = files.join("detected");
    let missing = files.join("missing");
    write_file(&clean, &clean_contents()).unwrap();
    write_file(&detected, &detected_contents()).unwrap();
    let not_an_image = files.join("not-an-image");
    write_file(&not_an_image, b"this is not a compiled image").unwrap();

    let code = |command: &mut Command| output_within(command).status.code();
    let image = &compiled.image;
    assert_eq!(
        code(debar_scan(image).arg(&clean)),
        Some(0),
        "{REQUIREMENT}"
    );
    assert_eq!(
        code(debar_scan(image).arg(&clean).arg(&detected)),
        Some(1),
        "{REQUIREMENT}"
    );
    assert_eq!(
        code(debar_scan(image).arg("--limits.scan-time=0ms").arg(&clean)),
        Some(2),
        "{REQUIREMENT}"
    );
    assert_eq!(
        code(
            debar_scan(image)
                .arg("--limits.scan-time=0ms")
                .arg(&clean)
                .arg(&detected)
        ),
        Some(2),
        "{REQUIREMENT}: nothing is detected within no work"
    );
    assert_eq!(
        code(debar_scan(image).arg(&detected).arg(&missing).arg(&clean)),
        Some(1),
        "{REQUIREMENT}: a detection outranks an error"
    );
    assert_eq!(
        code(debar_scan(image).arg(&missing).arg(&clean)),
        Some(3),
        "{REQUIREMENT}"
    );
    assert_eq!(
        code(
            debar_scan(image)
                .arg("--limits.scan-time=0ms")
                .arg(&missing)
                .arg(&clean)
        ),
        Some(3),
        "{REQUIREMENT}: an error outranks incomplete"
    );
    let tree = files.join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::os::unix::fs::symlink(&detected, tree.join("link")).unwrap();
    let skipped_only = output_within(debar_scan(image).arg(&tree));
    assert_eq!(skipped_only.status.code(), Some(0), "{REQUIREMENT}");
    assert!(
        String::from_utf8(skipped_only.stdout)
            .unwrap()
            .contains("\"skipped\""),
        "{REQUIREMENT}: a tree of links shows what it skipped"
    );
    for refused in [
        debar_scan(image).arg("--no-such-option").arg(&clean),
        debar_scan(image).arg("--limits.depth=100").arg(&clean),
        debar_scan(image).arg("--limits.depth").arg("3").arg(&clean),
        &mut debar_scan(image),
        debar_scan(&not_an_image).arg(&clean),
    ] {
        let output = output_within(refused);
        assert_eq!(output.status.code(), Some(4), "{REQUIREMENT}: {refused:?}");
        assert!(output.stdout.is_empty(), "{REQUIREMENT}: {refused:?}");
    }
}

#[test]
fn a_name_in_a_result_cannot_end_it_forge_another_or_reach_a_terminal() {
    const REQUIREMENT: &str = "A Name In A Result Cannot End It, Forge Another Or Reach A Terminal";
    let (files, compiled) = images("scan-results-names", None);
    let hostile = files.join("a\nforged\x1b[31m\u{202e}\u{9b}\u{2028}\u{2029}b");
    let missing = files.join("missing\nforged\x1b[31m\u{202e}\u{9b}\u{2028}");
    let byte_names =
        std::env::temp_dir().join(format!("debar-scan-results-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&byte_names);
    std::fs::create_dir(&byte_names).unwrap();
    let not_text = byte_names.join(OsStr::from_bytes(b"not-text-\xff"));
    write_file(&hostile, &detected_contents()).unwrap();
    write_file(&not_text, &clean_contents()).unwrap();

    for format in ["json-lines", "text"] {
        let output = output_within(
            debar_scan(&compiled.image)
                .arg(format!("--output.format={format}"))
                .arg(&files)
                .arg(&byte_names)
                .arg(&missing),
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text.lines().count(), 3, "{REQUIREMENT}: {format}: {text}");
        for forbidden in ['\x1b', '\u{202e}', '\u{9b}', '\u{2028}', '\u{2029}'] {
            assert!(
                !text.contains(forbidden),
                "{REQUIREMENT}: {format}: {text:?}"
            );
        }
    }

    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg(&files)
            .arg(&byte_names)
            .arg(&missing),
    );
    assert_eq!(
        record_for(&records, &hostile)["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert!(
        record_for(&records, &missing)["error"]["message"].is_string(),
        "{REQUIREMENT}: an error record for a hostile path is one escaped line"
    );
    let not_text_record = records
        .iter()
        .find(|record| record["path_bytes"].is_string())
        .unwrap();
    assert_eq!(
        not_text_record["path_bytes"],
        lowercase_hex(not_text.as_os_str().as_bytes()),
        "{REQUIREMENT}"
    );
    assert!(not_text_record["path"].is_string(), "{REQUIREMENT}");
}

#[test]
fn a_walk_follows_a_link_only_when_it_is_named() {
    const REQUIREMENT: &str = "A Walk Follows A Link Only When It Is Named";
    let (files, compiled) = images("scan-results-links", None);
    let outside = files.join("outside");
    let tree = files.join("tree");
    std::fs::create_dir_all(outside.join("directory")).unwrap();
    std::fs::create_dir(&tree).unwrap();
    write_file(&outside.join("detected"), &detected_contents()).unwrap();
    write_file(
        &outside.join("directory").join("detected"),
        &detected_contents(),
    )
    .unwrap();
    write_file(&tree.join("clean"), &clean_contents()).unwrap();
    std::os::unix::fs::symlink(outside.join("detected"), tree.join("file-link")).unwrap();
    std::os::unix::fs::symlink(outside.join("directory"), tree.join("directory-link")).unwrap();
    make_fifo(&tree.join("fifo"));

    let (code, records) = scanned(debar_scan(&compiled.image).arg(&tree));
    assert_eq!(code, Some(0), "{REQUIREMENT}: {records:?}");
    assert_eq!(records.len(), 4, "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &tree.join("clean"))["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    for (entry, reason) in [
        ("file-link", "link"),
        ("directory-link", "link"),
        ("fifo", "not-a-file"),
    ] {
        let skipped = record_for(&records, &tree.join(entry));
        assert_eq!(
            skipped["skipped"]["reason"], reason,
            "{REQUIREMENT}: {skipped}"
        );
        assert_eq!(skipped["verdict"], Value::Null, "{REQUIREMENT}: {skipped}");
    }

    let named_file = tree.join("file-link");
    let named_directory = tree.join("directory-link");
    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg(&named_file)
            .arg(&named_directory),
    );
    assert_eq!(
        record_for(&records, &named_file)["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &named_directory.join("detected"))["verdict"],
        "detected",
        "{REQUIREMENT}"
    );
}

#[test]
fn walk_depth_bounds_how_deep_a_walk_goes() {
    const REQUIREMENT: &str = "walk.depth Bounds How Deep A Walk Goes";
    let (files, compiled) = images("scan-results-walk-depth", None);
    let first = files.join("first");
    let second = first.join("second");
    std::fs::create_dir_all(&second).unwrap();
    write_file(&files.join("top"), &clean_contents()).unwrap();
    write_file(&first.join("within"), &clean_contents()).unwrap();
    write_file(&second.join("beyond"), &detected_contents()).unwrap();

    let (code, records) = scanned(
        debar_scan(&compiled.image)
            .arg("--walk.depth=1")
            .arg(&files),
    );
    assert_eq!(code, Some(3), "{REQUIREMENT}: {records:?}");
    assert_eq!(
        record_for(&records, &files.join("top"))["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    assert_eq!(
        record_for(&records, &first.join("within"))["verdict"],
        "clean",
        "{REQUIREMENT}"
    );
    let not_walked = record_for(&records, &second);
    assert_eq!(not_walked["verdict"], Value::Null, "{REQUIREMENT}");
    assert!(
        not_walked["error"]["message"]
            .as_str()
            .unwrap()
            .contains("walk.depth"),
        "{REQUIREMENT}: {not_walked}"
    );
    assert_eq!(records.len(), 3, "{REQUIREMENT}: {records:?}");

    let (_, records) = scanned(
        debar_scan(&compiled.image)
            .arg("--walk.depth=2")
            .arg(&files),
    );
    assert_eq!(
        record_for(&records, &second.join("beyond"))["verdict"],
        "detected",
        "{REQUIREMENT}"
    );

    let refused = output_within(
        debar_scan(&compiled.image)
            .arg("--walk.depth=unbounded")
            .arg(&files),
    );
    assert_eq!(refused.status.code(), Some(4), "{REQUIREMENT}");
}

#[test]
fn debar_scan_gives_each_file_the_same_result_at_any_threads_scans() {
    const REQUIREMENT: &str = "debar scan Gives Each File The Same Result At Any threads.scans";
    let (files, compiled) = images("scan-results-threads", None);
    for index in 0..12 {
        let contents = if index % 3 == 0 {
            detected_contents()
        } else {
            clean_contents()
        };
        write_file(&files.join(format!("file-{index}")), &contents).unwrap();
    }
    let sorted = |threads: &str| {
        let (_, mut records) = scanned(
            debar_scan(&compiled.image)
                .arg(format!("--threads.scans={threads}"))
                .arg("--matching.every-match=true")
                .arg(&files),
        );
        records.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
        records
    };
    let one = sorted("1");
    assert_eq!(one.len(), 12, "{REQUIREMENT}");
    assert_eq!(sorted("4"), one, "{REQUIREMENT}");
    assert_eq!(sorted("auto"), one, "{REQUIREMENT}");
    for count in ["0", "4097", "99999999999999999999999"] {
        let refused = output_within(
            debar_scan(&compiled.image)
                .arg(format!("--threads.scans={count}"))
                .arg(&files),
        );
        assert_eq!(refused.status.code(), Some(4), "{REQUIREMENT}: {count}");
        assert!(refused.stdout.is_empty(), "{REQUIREMENT}: {count}");
    }
}
