#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::Path;
use std::process::{ChildStdin, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use acceptance::{
    CompiledImage, Outcome, ScratchDirectory, compile, release_binaries, scratch_directory,
    write_file,
};
use serde_json::Value;

type Checked<T> = Outcome<T>;

const DATABASE: &str = "Test.Body:0:0:42434445\nTest.Anywhere:0:*:414e5957484552452d424f4459\n";
const BODY: &[u8] = b"BCDE";
const ANYWHERE: &[u8] = b"ANYWHERE-BODY";
const BODY_DETECTION: &str = "Test.Body.UNOFFICIAL";
const ANYWHERE_DETECTION: &str = "Test.Anywhere.UNOFFICIAL";
const LONGEST_WAIT: Duration = Duration::from_secs(120);
const PAST_THE_STREAM_HOLD: usize = 17 << 20;
const FILE_SIZE_PAST_THE_HOLD: &str = "--limits.file-size=1GiB";

const DETECTED_EXIT: i32 = 1;
const CLEAN_EXIT: i32 = 0;
const INCOMPLETE_EXIT: i32 = 2;
const ERROR_EXIT: i32 = 3;
const REFUSED_EXIT: i32 = 4;

fn image(test: &str) -> Checked<(ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    let compiled = compile(&databases, &directory, "streamed")?;
    Ok((directory, compiled))
}

fn detected_contents() -> Vec<u8> {
    let mut contents = BODY.to_vec();
    contents.extend_from_slice(b" and the rest of a detected stream");
    contents
}

fn clean_contents() -> Vec<u8> {
    b"nothing any signature here looks for".to_vec()
}

fn debar_scan(image: &Path) -> Checked<Command> {
    let mut command = Command::new(&release_binaries()?.debar);
    command
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(command)
}

enum Input {
    Written(Vec<u8>),
    HeldOpenUnwritten,
}

struct Scanned {
    code: Option<i32>,
    records: Vec<Value>,
}

fn scanned(command: &mut Command, input: Input) -> Checked<Scanned> {
    let mut child = command.stdin(Stdio::piped()).spawn()?;
    let stdin = child.stdin.take().ok_or("no standard input")?;
    let held_open: Option<ChildStdin> = match input {
        Input::Written(bytes) => {
            std::thread::spawn(move || {
                let mut stdin = stdin;
                let _ = stdin.write_all(&bytes);
            });
            None
        }
        Input::HeldOpenUnwritten => Some(stdin),
    };
    let id = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(child.wait_with_output()));
    let Ok(output) = receiver.recv_timeout(LONGEST_WAIT) else {
        let _ = Command::new("kill").arg("-9").arg(id.to_string()).status();
        return Err(format!("debar scan did not end within {LONGEST_WAIT:?}").into());
    };
    drop(held_open);
    records_of(&output?)
}

fn records_of(output: &Output) -> Checked<Scanned> {
    let mut records = Vec::new();
    for line in String::from_utf8(output.stdout.clone())?.lines() {
        records.push(serde_json::from_str(line)?);
    }
    Ok(Scanned {
        code: output.status.code(),
        records,
    })
}

fn the_one_record(scanned: &Scanned) -> Checked<&Value> {
    match scanned.records.as_slice() {
        [record] => Ok(record),
        records => Err(format!("not one record: {records:?}").into()),
    }
}

fn detection_names(record: &Value) -> Vec<String> {
    record
        .get("detections")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |detections| {
            detections
                .iter()
                .filter_map(|detection| detection.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
}

fn what_a_signature_sees(record: &Value) -> (Value, Vec<String>, Value) {
    (
        record.get("verdict").cloned().unwrap_or(Value::Null),
        detection_names(record),
        record.get("findings").cloned().unwrap_or(Value::Null),
    )
}

fn error_kind(record: &Value) -> Option<&str> {
    record.get("error")?.get("kind")?.as_str()
}

fn is_a_lasting_error_with_no_verdict(record: &Value, kind: &str) -> bool {
    error_kind(record) == Some(kind)
        && record.get("error").and_then(|error| error.get("retryable")) == Some(&Value::Bool(false))
        && record.get("verdict").is_none()
}

fn file_size_reached(record: &Value) -> bool {
    record.get("verdict").and_then(Value::as_str) == Some("incomplete")
        && record
            .get("findings")
            .and_then(Value::as_array)
            .is_some_and(|findings| {
                findings.iter().any(|finding| {
                    finding.get("limit").and_then(Value::as_str) == Some("file-size")
                })
            })
}

#[test]
fn debar_scan_dash_scans_standard_input_as_one_file_named_stdin() -> Checked<()> {
    const REQUIREMENT: &str = "debar scan - Scans Standard Input As One File Named stdin";
    let (directory, compiled) = image("streamed-input-stdin")?;
    let as_a_file = directory.join("detected");
    write_file(&as_a_file, &detected_contents())?;

    let streamed = scanned(
        debar_scan(&compiled.image)?.arg("-"),
        Input::Written(detected_contents()),
    )?;
    let record = the_one_record(&streamed)?;
    assert_eq!(record["path"], "stdin", "{REQUIREMENT}: {record}");
    assert_eq!(
        streamed.code,
        Some(DETECTED_EXIT),
        "{REQUIREMENT}: {record}"
    );
    let file = scanned(
        debar_scan(&compiled.image)?.arg(&as_a_file),
        Input::Written(Vec::new()),
    )?;
    assert_eq!(
        what_a_signature_sees(record),
        what_a_signature_sees(the_one_record(&file)?),
        "{REQUIREMENT}"
    );
    assert_eq!(detection_names(record), [BODY_DETECTION], "{REQUIREMENT}");

    let clean = scanned(
        debar_scan(&compiled.image)?.arg("-"),
        Input::Written(clean_contents()),
    )?;
    let record = the_one_record(&clean)?;
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");
    assert_eq!(clean.code, Some(CLEAN_EXIT), "{REQUIREMENT}: {record}");

    let over_the_file_size = scanned(
        debar_scan(&compiled.image)?
            .arg("--limits.file-size=3B")
            .arg("-"),
        Input::Written(BODY.to_vec()),
    )?;
    let record = the_one_record(&over_the_file_size)?;
    assert!(file_size_reached(record), "{REQUIREMENT}: {record}");
    assert_eq!(
        over_the_file_size.code,
        Some(INCOMPLETE_EXIT),
        "{REQUIREMENT}: {record}"
    );

    let past_the_hold = scanned(
        debar_scan(&compiled.image)?
            .arg(FILE_SIZE_PAST_THE_HOLD)
            .arg("-"),
        Input::Written(vec![b'.'; PAST_THE_STREAM_HOLD]),
    )?;
    let record = the_one_record(&past_the_hold)?;
    assert!(
        is_a_lasting_error_with_no_verdict(record, "stream-too-large"),
        "{REQUIREMENT}: {record}"
    );
    assert_eq!(
        past_the_hold.code,
        Some(ERROR_EXIT),
        "{REQUIREMENT}: {record}"
    );

    let refused: [&[&std::ffi::OsStr]; 3] = [
        &["-".as_ref(), "-".as_ref()],
        &["-".as_ref(), as_a_file.as_os_str()],
        &[
            "--stdin-length".as_ref(),
            "4".as_ref(),
            as_a_file.as_os_str(),
        ],
    ];
    for operands in refused {
        let refusal = scanned(
            debar_scan(&compiled.image)?.args(operands),
            Input::Written(detected_contents()),
        )?;
        assert_eq!(
            refusal.code,
            Some(REFUSED_EXIT),
            "{REQUIREMENT}: {operands:?}"
        );
        assert!(refusal.records.is_empty(), "{REQUIREMENT}: {operands:?}");
    }
    Ok(())
}

#[test]
fn a_stream_announced_with_stdin_length_is_scanned_as_exactly_that_many_bytes() -> Checked<()> {
    const REQUIREMENT: &str =
        "A Stream Announced With --stdin-length Is Scanned As Exactly That Many Bytes";
    let (_directory, compiled) = image("streamed-input-announced")?;
    let announced = clean_contents();
    let mut stream = announced.clone();
    stream.extend_from_slice(ANYWHERE);

    let whole = scanned(
        debar_scan(&compiled.image)?
            .arg("--stdin-length")
            .arg(stream.len().to_string())
            .arg("-"),
        Input::Written(stream.clone()),
    )?;
    let record = the_one_record(&whole)?;
    assert_eq!(
        detection_names(record),
        [ANYWHERE_DETECTION],
        "{REQUIREMENT}: {record}"
    );

    let followed = scanned(
        debar_scan(&compiled.image)?
            .arg("--stdin-length")
            .arg(announced.len().to_string())
            .arg("-"),
        Input::Written(stream),
    )?;
    let record = the_one_record(&followed)?;
    assert!(
        is_a_lasting_error_with_no_verdict(record, "stream-longer-than-announced"),
        "{REQUIREMENT}: {record}"
    );
    assert_eq!(followed.code, Some(ERROR_EXIT), "{REQUIREMENT}: {record}");
    Ok(())
}

fn debar_scan_with_standard_input_redirected(image: &Path, redirection: &str) -> Checked<Command> {
    let mut command = Command::new("sh");
    command
        .env_clear()
        .arg("-c")
        .arg(format!(r#"exec "$0" "$@" {redirection}"#))
        .arg(&release_binaries()?.debar)
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("-")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(command)
}

#[test]
fn standard_input_that_cannot_be_read_gets_an_error_record_and_is_never_clean() -> Checked<()> {
    const REQUIREMENT: &str =
        "Standard Input That Cannot Be Read Gets An Error Record, And Is Never Clean";
    let (directory, compiled) = image("streamed-input-unreadable")?;
    let written_only = directory.join("written-only");
    write_file(&written_only, &detected_contents())?;
    let open_for_writing = format!("0>>'{}'", written_only.display());
    for (redirection, kind) in [
        ("<&-", "unopenable"),
        ("</dev/null", "unopenable"),
        (open_for_writing.as_str(), "unopenable"),
        ("</", "unreadable"),
    ] {
        let unread = scanned(
            &mut debar_scan_with_standard_input_redirected(&compiled.image, redirection)?,
            Input::Written(detected_contents()),
        )?;
        let record = the_one_record(&unread)?;
        assert!(
            is_a_lasting_error_with_no_verdict(record, kind),
            "{REQUIREMENT}: {redirection}: {record}"
        );
        assert_eq!(
            unread.code,
            Some(ERROR_EXIT),
            "{REQUIREMENT}: {redirection}: {record}"
        );
    }
    Ok(())
}

#[test]
fn a_stream_that_ends_before_its_announced_length_gets_an_error_record_of_kind_stream_cut_short()
-> Checked<()> {
    const REQUIREMENT: &str = "A Stream That Ends Before Its Announced Length Gets An Error Record Of Kind stream-cut-short, And Is Never Clean";
    let (_directory, compiled) = image("streamed-input-cut-short")?;
    for contents in [detected_contents(), clean_contents()] {
        let announced = contents.len().saturating_add(1000);
        let cut_short = scanned(
            debar_scan(&compiled.image)?
                .arg("--stdin-length")
                .arg(announced.to_string())
                .arg("-"),
            Input::Written(contents),
        )?;
        let record = the_one_record(&cut_short)?;
        assert!(
            is_a_lasting_error_with_no_verdict(record, "stream-cut-short"),
            "{REQUIREMENT}: {record}"
        );
        assert_eq!(cut_short.code, Some(ERROR_EXIT), "{REQUIREMENT}: {record}");
    }
    Ok(())
}

#[test]
fn a_stream_announced_past_what_is_scanned_is_answered_before_any_byte_is_read() -> Checked<()> {
    const REQUIREMENT: &str =
        "A Stream Announced Past What Is Scanned Is Answered Before Any Byte Is Read";
    let (_directory, compiled) = image("streamed-input-announced-past")?;

    let past_the_file_size = scanned(
        debar_scan(&compiled.image)?
            .arg("--limits.file-size=1KiB")
            .arg("--stdin-length")
            .arg("2048")
            .arg("-"),
        Input::HeldOpenUnwritten,
    )?;
    let record = the_one_record(&past_the_file_size)?;
    assert!(file_size_reached(record), "{REQUIREMENT}: {record}");
    assert_eq!(
        past_the_file_size.code,
        Some(INCOMPLETE_EXIT),
        "{REQUIREMENT}: {record}"
    );

    let past_the_hold = scanned(
        debar_scan(&compiled.image)?
            .arg(FILE_SIZE_PAST_THE_HOLD)
            .arg("--stdin-length")
            .arg(PAST_THE_STREAM_HOLD.to_string())
            .arg("-"),
        Input::HeldOpenUnwritten,
    )?;
    let record = the_one_record(&past_the_hold)?;
    assert!(
        is_a_lasting_error_with_no_verdict(record, "stream-too-large"),
        "{REQUIREMENT}: {record}"
    );
    assert_eq!(
        past_the_hold.code,
        Some(ERROR_EXIT),
        "{REQUIREMENT}: {record}"
    );
    Ok(())
}
