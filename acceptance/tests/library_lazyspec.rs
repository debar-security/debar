#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use acceptance::xz_files::{Check, xz_file};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, Failure, Outcome, compile, release_binaries, scratch_directory, workspace_root,
    write_file,
};
use debar::directory::{Directory, Entry, EntryKind, FileIdentity, OpenEntryError};
use debar::{
    Amount, Bound, Continue, DetectionName, EffectiveSettings, FileResult, GivenSettings, Image,
    Kind, PathsScanError, PeakMemory, PerRequest, PerScanRefusal, PerScanSettings, Provenance,
    ScanStop, Scanner, Setting, StopReason, Value, WrittenValue, json_line, settings_table,
};
use serde_json::Value as Json;

type Checked<T> = Outcome<T>;

const DATABASE: &str = "Test.Body:0:*:42434445\nTest.Other:0:*:4f544852\n";
const TYPES: &str =
    "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ\n";
const DETECTION: &str = "Test.Body.UNOFFICIAL";
const OTHER_DETECTION: &str = "Test.Other.UNOFFICIAL";
const UNWANTED_DATABASE: &str = "PUA.Test.Unwanted:0:*:554e5754\n";
const UNWANTED_DETECTION: &str = "PUA.Test.Unwanted.UNOFFICIAL";
const UNWANTED: &[u8] = b"a file holding UNWT among other bytes";
const DETECTED: &[u8] = b"a file holding BCDE among other bytes";
const OTHER: &[u8] = b"a file holding OTHR among other bytes";
const LONGEST_WAIT: Duration = Duration::from_secs(120);
const DECODED_PAST_A_MEBIBYTE: usize = 2 << 20;
const JUST_PAST_THE_STREAM_HOLD: usize = (16 << 20) + 1;
const PAST_THE_STREAM_HOLD: usize = 20 << 20;
const PAST_A_FILE_SIZE_PAST_THE_HOLD: usize = 21 << 20;

fn image(test: &str) -> Checked<(acceptance::ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes())?;
    write_file(&databases.join("local.ndu"), UNWANTED_DATABASE.as_bytes())?;
    write_file(&databases.join("types.ftm"), TYPES.as_bytes())?;
    let compiled = compile(&databases, &directory, "library")?;
    std::fs::create_dir(directory.join("files"))?;
    Ok((directory, compiled))
}

fn settings(command_line: &[(&str, &str)]) -> Checked<EffectiveSettings> {
    Ok(EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: given(command_line),
    })?)
}

fn given(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn opened(path: &Path) -> Checked<OwnedFd> {
    Ok(OwnedFd::from(File::open(path)?))
}

fn results_of_paths(
    per_scan: &PerScanSettings<'_>,
    paths: Vec<PathBuf>,
) -> Checked<Vec<(FileResult, Provenance)>> {
    let mut results = Vec::new();
    per_scan.scan_paths(
        paths,
        |result, provenance| {
            results.push((result.clone(), provenance.clone()));
            Continue::Next
        },
        |_, _| {},
    )?;
    Ok(results)
}

fn record((result, provenance): &(FileResult, Provenance)) -> Checked<Json> {
    Ok(serde_json::from_str(&json_line(result, provenance))?)
}

fn without_path(mut record: Json) -> Json {
    if let Some(fields) = record.as_object_mut() {
        fields.remove("path");
    }
    record
}

fn without_confinement(mut record: Json) -> Json {
    if let Some(fields) = record.as_object_mut() {
        fields.remove("confinement");
    }
    record
}

fn debar_scan_records(image: &Path, paths: &[&Path]) -> Checked<Vec<Json>> {
    let output = Command::new(&release_binaries()?.debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--")
        .args(paths)
        .output()?;
    String::from_utf8(output.stdout)?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

fn past_the_stream_hold() -> Vec<u8> {
    let mut contents = DETECTED.to_vec();
    contents.resize(PAST_THE_STREAM_HOLD, b'.');
    contents
}

#[test]
fn paths_handed_to_the_library_get_the_records_debar_scan_writes_for_them() -> Checked<()> {
    const REQUIREMENT: &str =
        "Paths Handed To The Library Get The Records debar scan Writes For Them";
    let (scratch, compiled) = image("library-paths")?;
    let files = scratch.join("files");
    let walked = files.join("walked");
    std::fs::create_dir(&walked)?;
    let detected = walked.join("detected");
    write_file(&detected, DETECTED)?;
    write_file(
        &walked.join("encrypted.zip"),
        &zip_archive(&[Member {
            encrypted: true,
            ..Member::deflated("locked", DETECTED)
        }]),
    )?;
    std::os::unix::fs::symlink(&detected, walked.join("link"))?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(&opened_image, settings(&[])?)?;
    let per_scan = scanner.per_scan_settings(&[])?;

    let written_by_the_library = results_of_paths(&per_scan, vec![walked.clone(), detected])?
        .iter()
        .map(record)
        .collect::<Checked<Vec<Json>>>()?;
    let confinements: Vec<&Json> = written_by_the_library
        .iter()
        .filter_map(|written| written.get("confinement"))
        .collect();
    assert!(
        !confinements.is_empty()
            && confinements
                .iter()
                .all(|in_force| *in_force == "unconfined"),
        "{REQUIREMENT}: nothing confines this test's own process: {written_by_the_library:?}"
    );
    let mut by_the_library: Vec<Json> = written_by_the_library
        .into_iter()
        .map(without_confinement)
        .collect();
    let mut by_debar_scan: Vec<Json> =
        debar_scan_records(&compiled.image, &[&walked, &walked.join("detected")])?
            .into_iter()
            .map(without_confinement)
            .collect();
    by_the_library.sort_by_key(ToString::to_string);
    by_debar_scan.sort_by_key(ToString::to_string);
    assert_eq!(by_the_library.len(), 4, "{REQUIREMENT}: {by_the_library:?}");
    assert_eq!(by_the_library, by_debar_scan, "{REQUIREMENT}");
    let causes: Vec<&Json> = by_the_library
        .iter()
        .map(|written| &written["findings"][0]["cause"])
        .collect();
    assert!(
        causes.contains(&&Json::from("encrypted")),
        "{REQUIREMENT}: {by_the_library:?}"
    );
    assert!(
        by_the_library
            .iter()
            .any(|written| written["skipped"]["reason"] == "link"),
        "{REQUIREMENT}: {by_the_library:?}"
    );
    nothing_a_link_met_in_a_walk_points_to_is_read(&per_scan, &files, REQUIREMENT)
}

const NOT_WAITING: i32 = 0o4000;

fn nothing_a_link_met_in_a_walk_points_to_is_read(
    per_scan: &PerScanSettings<'_>,
    files: &Path,
    requirement: &str,
) -> Checked<()> {
    let pointed_to = files.join("pointed-to");
    std::fs::create_dir(&pointed_to)?;
    write_file(&pointed_to.join("detected"), DETECTED)?;
    let pipe = pointed_to.join("pipe");
    run(Command::new("mkfifo").arg(&pipe))?;
    let mut pipe_held_here = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(NOT_WAITING)
        .open(&pipe)?;
    std::io::Write::write_all(&mut pipe_held_here, DETECTED)?;

    let links = files.join("links");
    std::fs::create_dir(&links)?;
    for (link, target) in [
        ("to-a-pipe", pipe),
        ("to-a-file", pointed_to.join("detected")),
        ("to-a-directory", pointed_to),
    ] {
        std::os::unix::fs::symlink(target, links.join(link))?;
    }
    let records = results_of_paths(per_scan, vec![links])?
        .iter()
        .map(record)
        .collect::<Checked<Vec<Json>>>()?;
    assert_eq!(records.len(), 3, "{requirement}: {records:?}");
    assert!(
        records
            .iter()
            .all(|written| written.pointer("/skipped/reason") == Some(&Json::from("link"))),
        "{requirement}: a link met in a walk got a record other than skipped: {records:?}"
    );

    let mut left_in_the_pipe: Vec<u8> = Vec::new();
    let mut piece = [0_u8; 64];
    loop {
        match std::io::Read::read(&mut pipe_held_here, &mut piece) {
            Ok(0) => break,
            Ok(read) => left_in_the_pipe.extend(piece.iter().take(read)),
            Err(empty) if empty.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(failed) => return Err(failed.into()),
        }
    }
    assert_eq!(
        left_in_the_pipe.as_slice(),
        DETECTED,
        "{requirement}: the walk read from a pipe a link met in it points to"
    );
    Ok(())
}

#[test]
fn an_opened_file_gets_the_result_its_path_gets() -> Checked<()> {
    const REQUIREMENT: &str = "An Opened File Gets The Result Its Path Gets";
    let (scratch, compiled) = image("library-opened-file")?;
    let files = scratch.join("files");
    let detected = files.join("detected");
    write_file(&detected, DETECTED)?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(&opened_image, settings(&[])?)?;
    let per_scan = scanner.per_scan_settings(&[])?;

    let through_the_path = results_of_paths(&per_scan, vec![detected.clone()])?;
    let [through_the_path] = through_the_path.as_slice() else {
        return Err(format!("{REQUIREMENT}: one result expected, got {through_the_path:?}").into());
    };
    let by_path = record(through_the_path)?;
    assert_eq!(by_path["verdict"], "detected", "{REQUIREMENT}: {by_path}");
    assert_eq!(by_path["detections"][0]["name"], DETECTION, "{REQUIREMENT}");
    let by_opened_file =
        record(&per_scan.scan_opened_file(opened(&detected)?, PathBuf::from("handed in")))?;
    assert_eq!(by_opened_file["path"], "handed in", "{REQUIREMENT}");
    assert_digests_debar_scan_writes(&compiled.image, &detected, &by_opened_file, REQUIREMENT)?;
    assert_eq!(
        without_path(by_path),
        without_path(by_opened_file),
        "{REQUIREMENT}"
    );
    Ok(())
}

fn assert_digests_debar_scan_writes(
    image: &Path,
    file: &Path,
    record: &Json,
    requirement: &str,
) -> Checked<()> {
    let written = debar_scan_records(image, &[file])?;
    let [written] = written.as_slice() else {
        return Err(
            format!("{requirement}: one debar scan record expected, got {written:?}").into(),
        );
    };
    assert_eq!(record["image"], written["image"], "{requirement}: {record}");
    assert_eq!(
        record["settings"], written["settings"],
        "{requirement}: {record}"
    );
    Ok(())
}

#[test]
fn a_stream_gets_the_result_its_bytes_get_as_a_file_held_whole_up_to_16_mib() -> Checked<()> {
    const REQUIREMENT: &str =
        "A Stream Gets The Result Its Bytes Get As A File, Held Whole Up To 16 MiB";
    let (scratch, compiled) = image("library-stream")?;
    let files = scratch.join("files");
    let detected = files.join("detected");
    write_file(&detected, DETECTED)?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(&opened_image, settings(&[])?)?;
    let per_scan = scanner.per_scan_settings(&[])?;

    let as_a_file =
        record(&per_scan.scan_opened_file(opened(&detected)?, PathBuf::from("as a file")))?;
    let by_stream = record(&per_scan.scan_stream(&mut &DETECTED[..], PathBuf::from("streamed")))?;
    assert_eq!(
        as_a_file["verdict"], "detected",
        "{REQUIREMENT}: {as_a_file}"
    );
    assert_eq!(by_stream["path"], "streamed", "{REQUIREMENT}");
    assert_digests_debar_scan_writes(&compiled.image, &detected, &by_stream, REQUIREMENT)?;
    assert_eq!(
        without_path(as_a_file),
        without_path(by_stream),
        "{REQUIREMENT}"
    );

    let held_too_long = a_stream_past_its_hold(&per_scan)?;
    assert_eq!(
        held_too_long["error"]["kind"], "stream-too-large",
        "{REQUIREMENT}: {held_too_long}"
    );
    assert_eq!(
        held_too_long["error"]["retryable"], false,
        "{REQUIREMENT}: {held_too_long}"
    );
    assert!(
        held_too_long.get("verdict").is_none(),
        "{REQUIREMENT}: {held_too_long}"
    );

    for (file_size, length) in [
        ("1MiB", PAST_THE_STREAM_HOLD),
        ("16MiB", JUST_PAST_THE_STREAM_HOLD),
        ("20MiB", PAST_A_FILE_SIZE_PAST_THE_HOLD),
    ] {
        let (as_a_file, as_a_stream) =
            file_and_stream_results(&scanner, &files, &[("limits.file-size", file_size)], length)?;
        assert_eq!(
            as_a_file["verdict"], "incomplete",
            "{REQUIREMENT}: limits.file-size={file_size}, {length} bytes: {as_a_file}"
        );
        assert_eq!(
            as_a_file["findings"][0]["setting"], "limits.file-size",
            "{REQUIREMENT}: limits.file-size={file_size}, {length} bytes: {as_a_file}"
        );
        assert_eq!(
            as_a_stream, as_a_file,
            "{REQUIREMENT}: limits.file-size={file_size}, {length} bytes"
        );
    }

    let failing = a_stream_failing_past_its_file_size(&scanner)?;
    assert_eq!(failing["verdict"], "incomplete", "{REQUIREMENT}: {failing}");
    assert_eq!(
        failing["findings"][0]["setting"], "limits.file-size",
        "{REQUIREMENT}: {failing}"
    );

    let endless = a_stream_that_never_ends(&opened_image)?;
    assert_eq!(endless["verdict"], "incomplete", "{REQUIREMENT}: {endless}");
    assert_eq!(
        endless["findings"][0]["setting"], "limits.reads-per-scanned-byte",
        "{REQUIREMENT}: {endless}"
    );

    let (as_a_file, as_a_stream) =
        file_and_stream_results(&scanner, &files, &[("limits.scan-size", "1KiB")], 64 << 10)?;
    assert!(
        as_a_file.get("verdict").is_some(),
        "{REQUIREMENT}: {as_a_file}"
    );
    assert_eq!(
        as_a_stream, as_a_file,
        "{REQUIREMENT}: limits.scan-size=1KiB"
    );
    Ok(())
}

#[test]
fn an_opened_file_that_is_not_a_regular_file_gets_an_error_record_before_any_read() -> Checked<()> {
    const REQUIREMENT: &str =
        "An Opened File That Is Not A Regular File Gets An Error Record Before Any Read";
    let (scratch, compiled) = image("library-opened-not-a-file")?;
    let files = scratch.join("files");
    let fifo = files.join("fifo");
    if !Command::new("mkfifo").arg(&fifo).status()?.success() {
        return Err(format!("mkfifo {} failed", fifo.display()).into());
    }
    let opened_image: &'static Image =
        Box::leak(Box::new(Image::open(&compiled.image, &settings(&[])?)?));
    let (sent, received) = mpsc::channel();
    let directory = files.clone();
    thread::spawn(move || {
        let records = (|| -> Checked<Vec<Json>> {
            let scanner = Scanner::new(opened_image, settings(&[])?)?;
            let per_scan = scanner.per_scan_settings(&[])?;
            let (socket, _peer) = UnixStream::pair()?;
            let descriptors = [
                OwnedFd::from(File::options().read(true).write(true).open(&fifo)?),
                OwnedFd::from(File::open(&directory)?),
                OwnedFd::from(socket),
            ];
            descriptors
                .into_iter()
                .map(|descriptor| {
                    record(&per_scan.scan_opened_file(descriptor, PathBuf::from("handed in")))
                })
                .collect()
        })();
        let _ = sent.send(records.map_err(|failure| failure.0));
    });
    let records = received
        .recv_timeout(LONGEST_WAIT)
        .map_err(|_| format!("{REQUIREMENT}: a scan of an opened descriptor did not end"))??;
    assert_eq!(records.len(), 3, "{REQUIREMENT}");
    for (record, handed_in) in records.iter().zip(["FIFO", "directory", "socket"]) {
        assert_eq!(
            record["error"]["kind"], "not-a-file",
            "{REQUIREMENT}: {handed_in}: {record}"
        );
        assert!(
            record.get("verdict").is_none(),
            "{REQUIREMENT}: {handed_in}: {record}"
        );
    }
    Ok(())
}

fn bare(written: &WrittenValue) -> String {
    match written {
        WrittenValue::Text(text) => text.clone(),
        WrittenValue::Number(number) => number.to_string(),
        WrittenValue::Switch(on) => on.to_string(),
    }
}

fn bounded(setting: &Setting) -> Value {
    match setting.kind.default_value() {
        Value::Amount(Amount::Unbounded) | Value::OfAnotherSetting => {
            Value::Amount(Amount::Bounded(1000))
        }
        bounded => bounded,
    }
}

fn one_more(setting: &Setting, value: &Value) -> Checked<String> {
    let more = match value {
        Value::Amount(Amount::Bounded(amount)) => {
            Value::Amount(Amount::Bounded(amount.saturating_add(1)))
        }
        Value::Count(count) => Value::Count(count.saturating_add(1)),
        Value::Depth(level) => return Ok(level.get().saturating_add(1).to_string()),
        other => return Err(format!("{} is not a bound: {other:?}", setting.name()).into()),
    };
    Ok(bare(&setting.kind.written(more)))
}

#[test]
fn settings_per_scan_tighten_a_bound_and_never_lift_one_past_the_processs_own() -> Checked<()> {
    const REQUIREMENT: &str =
        "Settings Per Scan Tighten A Bound And Never Lift One Past The Process's Own";
    let (scratch, compiled) = image("library-per-scan-settings")?;
    let files = scratch.join("files");
    let detected = files.join("detected");
    write_file(&detected, DETECTED)?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;

    every_row_tightens_only(&opened_image)?;

    let scanner = Scanner::new(&opened_image, settings(&[("limits.file-size", "1KiB")])?)?;
    let refused = scanner
        .per_scan_settings(&given(&[("threads.scans", "1")]))
        .err()
        .ok_or(format!(
            "{REQUIREMENT}: threads.scans was taken for one scan"
        ))?;
    assert!(
        refused.to_string().contains("threads.scans"),
        "{REQUIREMENT}: {refused}"
    );
    for lifted in ["2KiB", "unbounded"] {
        let refused = scanner
            .per_scan_settings(&given(&[("limits.file-size", lifted)]))
            .err()
            .ok_or(format!(
                "{REQUIREMENT}: limits.file-size={lifted} was taken"
            ))?;
        let refusal = refused.to_string();
        assert!(
            refusal.contains("limits.file-size") && refusal.contains("1KiB"),
            "{REQUIREMENT}: {refusal}"
        );
    }

    let own = scanner.per_scan_settings(&[])?;
    let tightened = scanner.per_scan_settings(&given(&[
        ("limits.file-size", "4B"),
        ("matching.every-match", "true"),
    ]))?;
    let tight = record(&tightened.scan_opened_file(opened(&detected)?, detected.clone()))?;
    assert_eq!(tight["verdict"], "incomplete", "{REQUIREMENT}: {tight}");
    assert_eq!(
        tight["findings"][0]["setting"], "limits.file-size",
        "{REQUIREMENT}: {tight}"
    );
    let untouched = record(&own.scan_opened_file(opened(&detected)?, detected.clone()))?;
    assert_eq!(
        untouched["verdict"], "detected",
        "{REQUIREMENT}: {untouched}"
    );
    assert_ne!(tight["settings"], untouched["settings"], "{REQUIREMENT}");

    let narrow = Scanner::new(&opened_image, settings(&[("limits.file-size", "4B")])?)?;
    let wide = Scanner::new(&opened_image, settings(&[])?)?;
    let of_the_narrow = narrow.per_scan_settings(&[])?;
    let of_the_wide = wide.per_scan_settings(&[])?;
    let narrowly = record(&of_the_narrow.scan_opened_file(opened(&detected)?, detected.clone()))?;
    let widely = record(&of_the_wide.scan_opened_file(opened(&detected)?, detected.clone()))?;
    assert_eq!(
        narrowly["verdict"], "incomplete",
        "{REQUIREMENT}: {narrowly}"
    );
    assert_eq!(widely["verdict"], "detected", "{REQUIREMENT}: {widely}");
    assert_ne!(narrowly["settings"], widely["settings"], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn the_library_reports_each_detection_as_made_beside_the_set_of_names() -> Checked<()> {
    const REQUIREMENT: &str = "The Library Reports Each Detection As Made, Beside The Set Of Names";
    let (scratch, compiled) = image("library-detections-as-made")?;
    let files = scratch.join("files");
    let archive = files.join("three.zip");
    write_file(
        &archive,
        &zip_archive(&[
            Member::deflated("first", OTHER),
            Member::deflated("second", DETECTED),
            Member::deflated("third", OTHER),
        ]),
    )?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(
        &opened_image,
        settings(&[("matching.every-match", "true")])?,
    )?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let with_its_provenance = per_scan.scan_opened_file(opened(&archive)?, archive.clone());
    let result = &with_its_provenance.0;

    assert_eq!(
        result.detections(),
        vec![OTHER_DETECTION, DETECTION],
        "{REQUIREMENT}"
    );
    let as_made = result.detections_as_made();
    assert!(
        as_made.starts_with(&[
            OTHER_DETECTION.into(),
            DETECTION.into(),
            OTHER_DETECTION.into()
        ]),
        "{REQUIREMENT}: {as_made:?}"
    );
    assert!(
        as_made
            .iter()
            .all(|name| name == OTHER_DETECTION || name == DETECTION),
        "{REQUIREMENT}: {as_made:?}"
    );
    let held_at = |name: &DetectionName| name.as_str().as_ptr();
    assert_eq!(
        as_made.first().map(held_at),
        as_made.get(2).map(held_at),
        "{REQUIREMENT}: a name detected twice is held once"
    );
    let written = record(&with_its_provenance)?;
    assert_eq!(
        written["detections"],
        serde_json::json!([{ "name": OTHER_DETECTION }, { "name": DETECTION }]),
        "{REQUIREMENT}: {written}"
    );

    let unwanted_first = files.join("unwanted-first.zip");
    write_file(
        &unwanted_first,
        &zip_archive(&[
            Member::deflated("first", UNWANTED),
            Member::deflated("second", DETECTED),
        ]),
    )?;
    let reporting_unwanted = Scanner::new(
        &opened_image,
        settings(&[
            ("matching.every-match", "true"),
            ("matching.potentially-unwanted", "true"),
        ])?,
    )?;
    let (result, _) = reporting_unwanted
        .per_scan_settings(&[])?
        .scan_opened_file(opened(&unwanted_first)?, unwanted_first.clone());
    let as_made = result.detections_as_made();
    assert!(
        as_made.starts_with(&[UNWANTED_DETECTION.into(), DETECTION.into()]),
        "{REQUIREMENT}: a potentially unwanted detection made before a strong one comes first: {as_made:?}"
    );
    Ok(())
}

#[test]
fn a_result_reaches_its_caller_only_after_its_files_scan_has_ended() -> Checked<()> {
    const REQUIREMENT: &str = "A Result Reaches Its Caller Only After Its File's Scan Has Ended";
    let (scratch, compiled) = image("library-callbacks")?;
    let files = scratch.join("files");
    let mut contents: Vec<u8> = (0..DECODED_PAST_A_MEBIBYTE)
        .map(|at| b'a' + u8::try_from(at % 23).unwrap_or(0))
        .collect();
    contents.extend_from_slice(b"BCDE");
    let packed = xz_file(&contents, Check::Crc32);
    let named: Vec<PathBuf> = (0..3)
        .map(|index| files.join(format!("packed-{index}.xz")))
        .collect();
    for path in &named {
        write_file(path, &packed)?;
    }
    let opened_image: &'static Image =
        Box::leak(Box::new(Image::open(&compiled.image, &settings(&[])?)?));
    for scans_at_once in ["1", "2"] {
        let spill_directory = files.join(format!("spill-{scans_at_once}"));
        std::fs::create_dir(&spill_directory)?;
        let verdicts = results_scanned_again_from_each_result(
            opened_image,
            &[
                ("memory.produced-bytes", "0B"),
                ("threads.scans", scans_at_once),
                ("spill.directory", &spill_directory.display().to_string()),
            ],
            named.clone(),
            packed.clone(),
        )?;
        assert!(
            std::fs::read_dir(&spill_directory)?.next().is_some(),
            "{REQUIREMENT}: threads.scans={scans_at_once}: nothing was spilled"
        );
        assert_eq!(
            verdicts.len(),
            3,
            "{REQUIREMENT}: threads.scans={scans_at_once}"
        );
        for (named, again, elsewhere) in verdicts {
            for result in [named, again, elsewhere?] {
                assert_eq!(
                    result.detections(),
                    vec![DETECTION],
                    "{REQUIREMENT}: threads.scans={scans_at_once}: {result:?}"
                );
            }
        }
    }
    Ok(())
}

type ScannedAgain = (FileResult, FileResult, Result<FileResult, &'static str>);

fn results_scanned_again_from_each_result(
    opened_image: &'static Image,
    process_settings: &[(&str, &str)],
    named: Vec<PathBuf>,
    packed: Vec<u8>,
) -> Checked<Vec<ScannedAgain>> {
    const REQUIREMENT: &str = "A Result Reaches Its Caller Only After Its File's Scan Has Ended";
    let scanner = Scanner::new(opened_image, settings(process_settings)?)?;
    let (finished, ended) = mpsc::channel();
    thread::spawn(move || {
        let per_scan = match scanner.per_scan_settings(&[]) {
            Ok(per_scan) => per_scan,
            Err(refused) => {
                let _ = finished.send((Err(refused.to_string()), Vec::new()));
                return;
            }
        };
        let mut verdicts = Vec::new();
        let walk_ended = per_scan.scan_paths(
            named,
            |result, _| {
                let (on_this_thread, _) =
                    per_scan.scan_stream(&mut packed.as_slice(), PathBuf::from("again"));
                let on_another_thread = thread::scope(|inner| {
                    inner
                        .spawn(|| {
                            per_scan
                                .scan_stream(&mut packed.as_slice(), PathBuf::from("elsewhere"))
                                .0
                        })
                        .join()
                });
                verdicts.push((
                    result.clone(),
                    on_this_thread,
                    on_another_thread.map_err(|_| "a scan panicked"),
                ));
                Continue::Next
            },
            |_, _| {},
        );
        let _ = finished.send((walk_ended.map_err(|error| error.to_string()), verdicts));
    });
    let (walk_ended, verdicts) = ended
        .recv_timeout(LONGEST_WAIT)
        .map_err(|_| format!("{REQUIREMENT}: the scans did not finish"))?;
    walk_ended?;
    Ok(verdicts)
}

fn every_row_tightens_only(opened_image: &Image) -> Checked<()> {
    const REQUIREMENT: &str =
        "Settings Per Scan Tighten A Bound And Never Lift One Past The Process's Own";
    for setting in settings_table() {
        let name = setting.name();
        match (setting.per_request, setting.bound) {
            (PerRequest::NotAllowed, _) => {
                let scanner = Scanner::new(opened_image, settings(&[])?)?;
                let default = bare(&setting.kind.written(setting.kind.default_value()));
                let refused = scanner.per_scan_settings(&given(&[(&name, &default)]));
                assert!(
                    matches!(refused, Err(PerScanRefusal::NotSettablePerScan { .. })),
                    "{REQUIREMENT}: {name} was taken for one scan"
                );
            }
            (PerRequest::Allowed, Bound::Ceiling { .. }) => {
                let process = bounded(&setting);
                let process_text = bare(&setting.kind.written(process.clone()));
                let scanner = Scanner::new(opened_image, settings(&[(&name, &process_text)])?)?;
                assert!(
                    scanner
                        .per_scan_settings(&given(&[(&name, &process_text)]))
                        .is_ok(),
                    "{REQUIREMENT}: {name}={process_text}, the process's own, was refused"
                );
                for lifted in [one_more(&setting, &process)?, "unbounded".to_owned()] {
                    assert!(
                        scanner
                            .per_scan_settings(&given(&[(&name, &lifted)]))
                            .is_err(),
                        "{REQUIREMENT}: {name}={lifted} was taken over the process's {process_text}"
                    );
                }
            }
            (PerRequest::Allowed, Bound::Grant { .. }) => {
                assert!(
                    matches!(setting.kind, Kind::Switch { .. }),
                    "{REQUIREMENT}: {name} grants something per request and is not a switch"
                );
                let granting = Scanner::new(opened_image, settings(&[(&name, "true")])?)?;
                for switched in ["true", "false"] {
                    assert!(
                        granting
                            .per_scan_settings(&given(&[(&name, switched)]))
                            .is_ok(),
                        "{REQUIREMENT}: {name}={switched} was refused where the process grants it"
                    );
                }
                let withholding = Scanner::new(opened_image, settings(&[(&name, "false")])?)?;
                assert!(
                    withholding
                        .per_scan_settings(&given(&[(&name, "false")]))
                        .is_ok(),
                    "{REQUIREMENT}: {name}=false was refused where the process withholds it"
                );
                let lifted = withholding.per_scan_settings(&given(&[(&name, "true")]));
                assert!(
                    matches!(&lifted, Err(PerScanRefusal::LiftsABound { name: refused, .. }) if *refused == name),
                    "{REQUIREMENT}: {name}=true was taken over the process's false"
                );
            }
            (PerRequest::Allowed, Bound::NotABound) => {
                let scanner = Scanner::new(opened_image, settings(&[])?)?;
                assert!(
                    matches!(setting.kind, Kind::Switch { .. }),
                    "{REQUIREMENT}: {name} is set per request and is neither a bound nor a switch"
                );
                for on in ["true", "false"] {
                    assert!(
                        scanner.per_scan_settings(&given(&[(&name, on)])).is_ok(),
                        "{REQUIREMENT}: {name}={on} was refused"
                    );
                }
            }
            (PerRequest::Allowed, unchecked) => {
                return Err(Failure(format!(
                    "{REQUIREMENT}: {name} is set per request and bound as {unchecked:?}, which this test does not check"
                )));
            }
        }
    }

    let scanner = Scanner::new(opened_image, settings(&[])?)?;
    let moment = scanner.per_scan_settings(&given(&[(
        "matching.certificate-validity-time",
        "2001-01-01T00:00:00Z",
    )]));
    assert!(
        matches!(&moment, Err(PerScanRefusal::NotSettablePerScan { name }) if name == "matching.certificate-validity-time"),
        "{REQUIREMENT}: matching.certificate-validity-time was taken for one scan"
    );
    for trust_bound in ["limits.certificate-trust-work", "memory.certificate-trust"] {
        assert!(
            settings_table()
                .iter()
                .any(|setting| setting.name() == trust_bound
                    && matches!(setting.bound, Bound::Ceiling { .. })),
            "{REQUIREMENT}: {trust_bound} is not a bound one scan may only tighten"
        );
    }

    Ok(())
}

fn file_and_stream_results(
    scanner: &Scanner,
    files: &Path,
    per_scan_settings: &[(&str, &str)],
    length: usize,
) -> Checked<(Json, Json)> {
    let mut contents = DETECTED.to_vec();
    contents.resize(length, b'.');
    let file = files.join(format!("{length}-bytes"));
    write_file(&file, &contents)?;
    let per_scan = scanner.per_scan_settings(&given(per_scan_settings))?;
    let as_a_file = record(&per_scan.scan_opened_file(opened(&file)?, PathBuf::from("compared")))?;
    let as_a_stream =
        record(&per_scan.scan_stream(&mut contents.as_slice(), PathBuf::from("compared")))?;
    Ok((as_a_file, as_a_stream))
}

fn a_stream_that_never_ends(opened_image: &Image) -> Checked<Json> {
    let scanner = Scanner::new(
        opened_image,
        settings(&[("limits.file-size", "1TiB"), ("limits.scan-size", "1MiB")])?,
    )?;
    let per_scan = scanner.per_scan_settings(&[])?;
    record(&per_scan.scan_stream(&mut std::io::repeat(b'.'), PathBuf::from("endless")))
}

struct FailingAfter(u64);

impl std::io::Read for FailingAfter {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if self.0 == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        }
        let read = usize::try_from(self.0).map_or(into.len(), |left| left.min(into.len()));
        into.iter_mut().take(read).for_each(|byte| *byte = b'.');
        self.0 = self
            .0
            .saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
        Ok(read)
    }
}

fn a_stream_failing_past_its_file_size(scanner: &Scanner) -> Checked<Json> {
    let per_scan = scanner.per_scan_settings(&given(&[("limits.file-size", "1MiB")]))?;
    record(&per_scan.scan_stream(&mut FailingAfter(2 << 20), PathBuf::from("failing")))
}

fn a_stream_past_its_hold(per_scan: &PerScanSettings<'_>) -> Checked<Json> {
    let long = past_the_stream_hold();
    record(&per_scan.scan_stream(&mut long.as_slice(), PathBuf::from("long")))
}

struct HeldStream {
    reading: Option<mpsc::Sender<()>>,
    released: mpsc::Receiver<()>,
    left: &'static [u8],
}

impl HeldStream {
    const fn new(reading: mpsc::Sender<()>, released: mpsc::Receiver<()>) -> Self {
        Self {
            reading: Some(reading),
            released,
            left: DETECTED,
        }
    }
}

impl std::io::Read for HeldStream {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if let Some(reading) = self.reading.take() {
            let _ = reading.send(());
            let _ = self.released.recv_timeout(LONGEST_WAIT);
        }
        self.left.read(into)
    }
}

struct WatchedStream {
    read: Arc<AtomicBool>,
    left: &'static [u8],
}

impl WatchedStream {
    fn new(read: &Arc<AtomicBool>) -> Self {
        Self {
            read: Arc::clone(read),
            left: DETECTED,
        }
    }
}

impl std::io::Read for WatchedStream {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        self.read.store(true, Ordering::Release);
        self.left.read(into)
    }
}

struct EndlessStreamStoppedOnItsSecondRead {
    stop: ScanStop,
    reason: StopReason,
    reads: u32,
}

impl std::io::Read for EndlessStreamStoppedOnItsSecondRead {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        self.reads = self.reads.saturating_add(1);
        if self.reads == 2 {
            self.stop.request(self.reason);
        }
        into.fill(b'.');
        Ok(into.len())
    }
}

struct StreamStoppedAsItEnds {
    stop: ScanStop,
    reason: StopReason,
    left: Vec<u8>,
    at: usize,
}

impl std::io::Read for StreamStoppedAsItEnds {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left.get(self.at..).unwrap_or_default();
        if left.is_empty() {
            self.stop.request(self.reason);
            return Ok(0);
        }
        let read = left.len().min(into.len());
        into.iter_mut()
            .zip(left)
            .for_each(|(into, byte)| *into = *byte);
        self.at = self.at.saturating_add(read);
        Ok(read)
    }
}

fn until_waiting(scanner: &Scanner, waiting: usize, requirement: &str) -> Checked<()> {
    let started = Instant::now();
    while scanner.scans_waiting() != waiting {
        if started.elapsed() > LONGEST_WAIT {
            return Err(Failure(format!(
                "{requirement}: {waiting} scans never waited to be admitted"
            )));
        }
        thread::yield_now();
    }
    Ok(())
}

const PATH_ONLY: u32 = 0o10_000_000;

fn opened_for_reading_in_this_process(file: &Path) -> Checked<bool> {
    let file = file.canonicalize()?;
    for descriptor in std::fs::read_dir("/proc/self/fd")? {
        let descriptor = descriptor?;
        if !std::fs::read_link(descriptor.path()).is_ok_and(|target| target == file) {
            continue;
        }
        let information =
            std::fs::read_to_string(Path::new("/proc/self/fdinfo").join(descriptor.file_name()))?;
        let flags = information
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
            .ok_or_else(|| Failure(format!("no flags for {}", file.display())))?;
        if flags & PATH_ONLY == 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

type Ended = (&'static str, Checked<Json>);

struct Gate {
    reading: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
}

fn gated_stream() -> (HeldStream, Gate) {
    let (reading_sender, reading) = mpsc::channel();
    let (release, released) = mpsc::channel();
    (
        HeldStream::new(reading_sender, released),
        Gate { reading, release },
    )
}

fn names_ended(ends: &mpsc::Receiver<Ended>, count: usize) -> Checked<Vec<&'static str>> {
    let mut names = Vec::new();
    for _ in 0..count {
        let (name, record) = ends.recv_timeout(LONGEST_WAIT)?;
        if record?.get("verdict").and_then(Json::as_str) != Some("detected") {
            return Err(Failure(format!("{name} was not scanned whole")));
        }
        names.push(name);
    }
    names.sort_unstable();
    Ok(names)
}

#[test]
fn a_scanner_admits_every_way_in_in_arrival_order_reading_no_stream_and_opening_no_walked_file_while_a_scan_waits()
-> Checked<()> {
    const REQUIREMENT: &str = "A Scanner Admits Every Way In In Arrival Order, Reading No Stream And Opening No Walked File While A Scan Waits";
    let (scratch, compiled) = image("library-admission-order")?;
    let files = scratch.join("files");
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(&opened_image, settings(&[("threads.scans", "1")])?)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let file = files.join("opened");
    write_file(&file, DETECTED)?;
    let walked_directory = files.join("walked");
    std::fs::create_dir(&walked_directory)?;
    let walked = walked_directory.join("walked-file");
    write_file(&walked, DETECTED)?;
    let (ended, ends) = mpsc::channel::<Ended>();
    thread::scope(|scope| -> Checked<()> {
        let per_scan = &per_scan;
        let held_stream = |name: &'static str, mut stream: HeldStream| {
            let finished = ended.clone();
            scope.spawn(move || {
                let result = per_scan.scan_stream(&mut stream, PathBuf::from(name));
                let _ = finished.send((name, record(&result)));
            });
        };

        let (stream, first) = gated_stream();
        held_stream("first", stream);
        first.reading.recv_timeout(LONGEST_WAIT)?;

        let finished = ended.clone();
        let descriptor = opened(&file)?;
        scope.spawn(move || {
            let result = per_scan.scan_opened_file(descriptor, PathBuf::from("opened"));
            let _ = finished.send(("opened", record(&result)));
        });
        until_waiting(&scanner, 1, REQUIREMENT)?;

        let (stream, second) = gated_stream();
        held_stream("second", stream);
        until_waiting(&scanner, 2, REQUIREMENT)?;

        let finished = ended.clone();
        let named = vec![walked_directory.clone()];
        scope.spawn(move || {
            let walk_ended = per_scan.scan_paths(
                named,
                |result, provenance| {
                    let _ = finished.send(("paths", record(&(result.clone(), provenance.clone()))));
                    Continue::Next
                },
                |_, _| {},
            );
            if let Err(error) = walk_ended {
                let _ = finished.send(("paths", Err(Failure(error.to_string()))));
            }
        });
        until_waiting(&scanner, 3, REQUIREMENT)?;

        let (stream, last) = gated_stream();
        held_stream("last", stream);
        until_waiting(&scanner, 4, REQUIREMENT)?;

        assert!(
            second.reading.try_recv().is_err() && last.reading.try_recv().is_err(),
            "{REQUIREMENT}: a stream was read while it waited to be admitted"
        );
        assert!(
            !opened_for_reading_in_this_process(&walked)?,
            "{REQUIREMENT}: scan_paths opened a file before its scan was admitted"
        );

        first.release.send(())?;
        second.reading.recv_timeout(LONGEST_WAIT)?;
        assert_eq!(
            names_ended(&ends, 2)?,
            ["first", "opened"],
            "{REQUIREMENT}: the scans that arrived before the second stream did not end before it was admitted"
        );
        assert_eq!(scanner.scans_waiting(), 2, "{REQUIREMENT}");
        assert!(
            !opened_for_reading_in_this_process(&walked)? && last.reading.try_recv().is_err(),
            "{REQUIREMENT}: a scan that arrived after the second stream was admitted before it"
        );

        second.release.send(())?;
        last.reading.recv_timeout(LONGEST_WAIT)?;
        assert_eq!(
            names_ended(&ends, 2)?,
            ["paths", "second"],
            "{REQUIREMENT}: the scans that arrived before the last stream did not end before it was admitted"
        );
        last.release.send(())?;
        assert_eq!(names_ended(&ends, 1)?, ["last"], "{REQUIREMENT}");
        Ok(())
    })?;
    a_walk_ends_while_its_callback_holds_the_permit(&scanner, &files, REQUIREMENT)
}

fn a_walk_ends_while_its_callback_holds_the_permit(
    scanner: &Scanner,
    files: &Path,
    requirement: &str,
) -> Checked<()> {
    let one_file = files.join("one-file");
    std::fs::create_dir(&one_file)?;
    write_file(&one_file.join("only"), DETECTED)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let (walk_returned, returned) = mpsc::channel::<()>();
    let (holding_ended, holding_ends) = mpsc::channel();
    let ended_in_time = thread::scope(|scope| -> Checked<bool> {
        let per_scan = &per_scan;
        let (stream, gate) = gated_stream();
        let mut first_result = Some((stream, returned));
        let mut ended_in_time = None;
        let walk_ended = per_scan.scan_paths(
            vec![one_file],
            |_, _| {
                let Some((mut stream, returned)) = first_result.take() else {
                    return Continue::Next;
                };
                let holding_ended = holding_ended.clone();
                scope.spawn(move || {
                    let result = per_scan.scan_stream(&mut stream, PathBuf::from("holding"));
                    let _ = holding_ended.send(record(&result));
                });
                let _ = gate.reading.recv_timeout(LONGEST_WAIT);
                let release = gate.release.clone();
                ended_in_time = Some(scope.spawn(move || {
                    let in_time = returned.recv_timeout(LONGEST_WAIT).is_ok();
                    let _ = release.send(());
                    in_time
                }));
                Continue::Next
            },
            |_, _| {},
        );
        let still_holding = scanner.scans_running();
        walk_returned.send(())?;
        walk_ended?;
        assert_eq!(
            still_holding, 1,
            "{requirement}: the stream started from the walk's result did not hold the permit"
        );
        ended_in_time
            .ok_or_else(|| Failure(format!("{requirement}: the walk gave no result")))?
            .join()
            .map_err(|_| Failure(format!("{requirement}: the watch panicked")))
    })?;
    assert!(
        ended_in_time,
        "{requirement}: a walk whose last file was scanned waited for a permit another scan held"
    );
    let held = holding_ends.recv_timeout(LONGEST_WAIT)??;
    assert_eq!(
        held.get("verdict").and_then(Json::as_str),
        Some("detected"),
        "{requirement}: {held}"
    );
    Ok(())
}

const STOPPED: [(StopReason, &str); 2] = [
    (StopReason::ShuttingDown, "shutting-down"),
    (StopReason::ScanWallTime, "scan-wall-time"),
];
const SCANNED_FOR_LONGER_THAN_ANY_TEST_WAITS: u64 = 64 << 30;
const NOTHING_BOUNDS_ITS_SCAN: [(&str, &str); 4] = [
    ("threads.scans", "1"),
    ("limits.file-size", "unbounded"),
    ("limits.scan-size", "unbounded"),
    ("limits.scan-work", "unbounded"),
];

fn stopped_kind(record: &Json) -> Option<&str> {
    record.pointer("/error/kind").and_then(Json::as_str)
}

fn a_file_scanned_for_longer_than_any_test_waits(path: &Path) -> Checked<()> {
    File::create(path)?.set_len(SCANNED_FOR_LONGER_THAN_ANY_TEST_WAITS)?;
    Ok(())
}

fn until_running(scanner: &Scanner, requirement: &str) -> Checked<()> {
    let started = Instant::now();
    while scanner.scans_running() != 1 {
        if started.elapsed() > LONGEST_WAIT {
            return Err(Failure(format!("{requirement}: the scan never started")));
        }
        thread::yield_now();
    }
    Ok(())
}

#[test]
fn a_library_scan_stops_when_its_caller_asks_waiting_or_running() -> Checked<()> {
    const REQUIREMENT: &str = "A Library Scan Stops When Its Caller Asks, Waiting Or Running";
    let (scratch, compiled) = image("library-stop")?;
    let files = scratch.join("files");
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(&opened_image, settings(&NOTHING_BOUNDS_ITS_SCAN)?)?;
    streams_stopped_as_they_are_read_and_once_read(&scanner, REQUIREMENT)?;
    an_opened_file_stopped_as_it_is_scanned(&scanner, &files, REQUIREMENT)?;
    a_waiting_scan_stopped(&scanner, REQUIREMENT)?;
    walks_stopped(&scanner, &files, REQUIREMENT)?;
    let mut two_at_once = NOTHING_BOUNDS_ITS_SCAN;
    two_at_once[0] = ("threads.scans", "2");
    let two_at_once = Scanner::new(&opened_image, settings(&two_at_once)?)?;
    a_walk_that_ended_stopped_while_its_file_waits(&two_at_once, &files, REQUIREMENT)
}

fn a_walk_that_ended_stopped_while_its_file_waits(
    scanner: &Scanner,
    files: &Path,
    requirement: &str,
) -> Checked<()> {
    let ended_walk = files.join("ended-walk");
    std::fs::create_dir(&ended_walk)?;
    let walked = ended_walk.join("walked");
    write_file(&walked, DETECTED)?;
    let plain = scanner.per_scan_settings(&[])?;
    let stop = ScanStop::new();
    let stoppable = scanner.per_scan_settings(&[])?.stopped_by(&stop);
    let (records, walk_ended) = thread::scope(|scope| -> Checked<_> {
        let plain = &plain;
        let mut gates = Vec::new();
        let mut held = Vec::new();
        for name in ["held-first", "held-second"] {
            let (mut stream, gate) = gated_stream();
            held.push(
                scope.spawn(move || record(&plain.scan_stream(&mut stream, PathBuf::from(name)))),
            );
            gate.reading.recv_timeout(LONGEST_WAIT)?;
            gates.push(gate);
        }
        let walking = scope.spawn(|| {
            let mut records = Vec::new();
            let walk_ended = stoppable.scan_paths(
                vec![ended_walk.clone()],
                |result, provenance| {
                    records.push(record(&(result.clone(), provenance.clone())));
                    Continue::Next
                },
                |_, _| {},
            );
            (records, walk_ended)
        });
        until_waiting(scanner, 1, requirement)?;
        let started = Instant::now();
        while held_in_this_process(&ended_walk)? {
            if started.elapsed() > LONGEST_WAIT {
                return Err(Failure(format!(
                    "{requirement}: the walk never ended while its file waited"
                )));
            }
            thread::yield_now();
        }
        stop.request(StopReason::ScanWallTime);
        let walked_and_stopped = walking
            .join()
            .map_err(|_| Failure(format!("{requirement}: the walk panicked")))?;
        for gate in gates {
            gate.release.send(())?;
        }
        for held in held {
            held.join()
                .map_err(|_| Failure(format!("{requirement}: a held scan panicked")))??;
        }
        Ok(walked_and_stopped)
    })?;
    assert_eq!(
        records.len(),
        1,
        "{requirement}: a file stopped while it waited after its walk ended was not reported once"
    );
    for stopped in records {
        let stopped = stopped?;
        assert_eq!(
            stopped_kind(&stopped),
            Some("scan-wall-time"),
            "{requirement}: a file stopped while it waited after its walk ended: {stopped}"
        );
    }
    assert!(
        matches!(
            walk_ended,
            Err(PathsScanError::StoppedBeforeEveryFileWasScanned(
                StopReason::ScanWallTime
            ))
        ),
        "{requirement}: a walk that ended before a stop left its file unscanned ended {walk_ended:?}"
    );
    Ok(())
}

fn streams_stopped_as_they_are_read_and_once_read(
    scanner: &Scanner,
    requirement: &str,
) -> Checked<()> {
    for (reason, kind) in STOPPED {
        let stop = ScanStop::new();
        let per_scan = scanner.per_scan_settings(&[])?.stopped_by(&stop);
        let mut endless = EndlessStreamStoppedOnItsSecondRead {
            stop: stop.clone(),
            reason,
            reads: 0,
        };
        let as_read = record(&per_scan.scan_stream(&mut endless, PathBuf::from("endless")))?;
        assert_eq!(
            stopped_kind(&as_read),
            Some(kind),
            "{requirement}: a stream asked to stop as it is read: {as_read}"
        );
        assert_eq!(
            endless.reads, 2,
            "{requirement}: a stream asked to stop on its second read was read again"
        );
        assert_eq!(scanner.scans_running(), 0, "{requirement}");

        let stop = ScanStop::new();
        let per_scan = scanner.per_scan_settings(&[])?.stopped_by(&stop);
        let mut contents = DETECTED.to_vec();
        contents.resize(PAST_THE_STREAM_HOLD.min(8 << 20), b'.');
        let mut ending = StreamStoppedAsItEnds {
            stop: stop.clone(),
            reason,
            left: contents,
            at: 0,
        };
        let once_read = record(&per_scan.scan_stream(&mut ending, PathBuf::from("read")))?;
        assert_eq!(
            stopped_kind(&once_read),
            Some(kind),
            "{requirement}: a stream asked to stop once it was read: {once_read}"
        );
    }
    Ok(())
}

fn an_opened_file_stopped_as_it_is_scanned(
    scanner: &Scanner,
    files: &Path,
    requirement: &str,
) -> Checked<()> {
    let long = files.join("long");
    a_file_scanned_for_longer_than_any_test_waits(&long)?;
    for (reason, kind) in STOPPED {
        let stop = ScanStop::new();
        let per_scan = scanner.per_scan_settings(&[])?.stopped_by(&stop);
        let descriptor = opened(&long)?;
        let stopped = thread::scope(|scope| -> Checked<Json> {
            let scanning = scope
                .spawn(|| record(&per_scan.scan_opened_file(descriptor, PathBuf::from("long"))));
            until_running(scanner, requirement)?;
            stop.request(reason);
            scanning
                .join()
                .map_err(|_| Failure(format!("{requirement}: the scan panicked")))?
        })?;
        assert_eq!(
            stopped_kind(&stopped),
            Some(kind),
            "{requirement}: an opened file asked to stop as it is scanned: {stopped}"
        );
    }
    Ok(())
}

fn a_waiting_scan_stopped(scanner: &Scanner, requirement: &str) -> Checked<()> {
    let plain = scanner.per_scan_settings(&[])?;
    let stop = ScanStop::new();
    let stoppable = scanner.per_scan_settings(&[])?.stopped_by(&stop);
    let stopped_read = Arc::new(AtomicBool::new(false));
    let (ended, ends) = mpsc::channel::<Ended>();
    thread::scope(|scope| -> Checked<()> {
        let (plain, stoppable) = (&plain, &stoppable);
        let held_stream = |name: &'static str, mut stream: HeldStream| {
            let finished = ended.clone();
            scope.spawn(move || {
                let result = plain.scan_stream(&mut stream, PathBuf::from(name));
                let _ = finished.send((name, record(&result)));
            });
        };
        let (stream, held) = gated_stream();
        held_stream("held", stream);
        held.reading.recv_timeout(LONGEST_WAIT)?;
        let (stream, before) = gated_stream();
        held_stream("before", stream);
        until_waiting(scanner, 1, requirement)?;
        let finished = ended.clone();
        let mut stream = WatchedStream::new(&stopped_read);
        scope.spawn(move || {
            let result = stoppable.scan_stream(&mut stream, PathBuf::from("waiting"));
            let _ = finished.send(("waiting", record(&result)));
        });
        until_waiting(scanner, 2, requirement)?;
        let (stream, after) = gated_stream();
        held_stream("after", stream);
        until_waiting(scanner, 3, requirement)?;

        stop.request(StopReason::ScanWallTime);
        let (name, waiting) = ends.recv_timeout(LONGEST_WAIT)?;
        let waiting = waiting?;
        assert_eq!(name, "waiting", "{requirement}: {name} ended first");
        assert_eq!(
            stopped_kind(&waiting),
            Some("scan-wall-time"),
            "{requirement}: a waiting scan asked to stop: {waiting}"
        );
        assert!(
            waiting
                .get("detections")
                .and_then(Json::as_array)
                .is_none_or(std::vec::Vec::is_empty),
            "{requirement}: a scan stopped while waiting has detections: {waiting}"
        );
        assert!(
            !stopped_read.load(Ordering::Acquire),
            "{requirement}: a scan stopped while waiting read its stream"
        );
        until_waiting(scanner, 2, requirement)?;

        held.release.send(())?;
        before.reading.recv_timeout(LONGEST_WAIT)?;
        assert!(
            after.reading.try_recv().is_err(),
            "{requirement}: the scan after the stopped one started before the scan before it"
        );
        before.release.send(())?;
        after.reading.recv_timeout(LONGEST_WAIT)?;
        after.release.send(())?;
        assert_eq!(
            names_ended(&ends, 3)?,
            ["after", "before", "held"],
            "{requirement}: the scans around the stopped one did not finish"
        );
        Ok(())
    })
}

fn held_in_this_process(file: &Path) -> Checked<bool> {
    let file = file.canonicalize()?;
    for descriptor in std::fs::read_dir("/proc/self/fd")? {
        if std::fs::read_link(descriptor?.path()).is_ok_and(|target| target == file) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn a_walked_file_stopped_while_it_waits(
    scanner: &Scanner,
    files: &Path,
    requirement: &str,
) -> Checked<()> {
    let waiting_walk = files.join("waiting-walk");
    std::fs::create_dir(&waiting_walk)?;
    let walked = waiting_walk.join("walked");
    write_file(&walked, DETECTED)?;
    let plain = scanner.per_scan_settings(&[])?;
    let stop = ScanStop::new();
    let stoppable = scanner.per_scan_settings(&[])?.stopped_by(&stop);
    let (records, walk_ended) = thread::scope(|scope| -> Checked<_> {
        let (mut stream, holding) = gated_stream();
        let plain = &plain;
        let held =
            scope.spawn(move || record(&plain.scan_stream(&mut stream, PathBuf::from("held"))));
        holding.reading.recv_timeout(LONGEST_WAIT)?;
        let walking = scope.spawn(|| {
            let mut records = Vec::new();
            let walk_ended = stoppable.scan_paths(
                vec![waiting_walk.clone()],
                |result, provenance| {
                    records.push(record(&(result.clone(), provenance.clone())));
                    Continue::Next
                },
                |_, _| {},
            );
            (records, walk_ended)
        });
        until_waiting(scanner, 1, requirement)?;
        assert!(
            held_in_this_process(&walked)? && !opened_for_reading_in_this_process(&walked)?,
            "{requirement}: the walked file was not waiting, located and unopened"
        );
        stop.request(StopReason::ScanWallTime);
        let walked_and_stopped = walking
            .join()
            .map_err(|_| Failure(format!("{requirement}: the walk panicked")))?;
        holding.release.send(())?;
        held.join()
            .map_err(|_| Failure(format!("{requirement}: the held scan panicked")))??;
        Ok(walked_and_stopped)
    })?;
    assert_eq!(
        records.len(),
        1,
        "{requirement}: a walked file stopped while it waited was not reported once"
    );
    for stopped in records {
        let stopped = stopped?;
        assert_eq!(
            stopped_kind(&stopped),
            Some("scan-wall-time"),
            "{requirement}: a walked file stopped while it waited: {stopped}"
        );
    }
    assert!(
        walk_ended.is_err(),
        "{requirement}: a walk stopped while its file waited ended {walk_ended:?}"
    );
    assert!(
        !held_in_this_process(&walked)?,
        "{requirement}: a walked file stopped while it waited is still held"
    );
    Ok(())
}

fn walks_stopped(scanner: &Scanner, files: &Path, requirement: &str) -> Checked<()> {
    a_walked_file_stopped_while_it_waits(scanner, files, requirement)?;
    let walked = files.join("stopped-walk");
    std::fs::create_dir(&walked)?;
    for index in 0..3 {
        write_file(&walked.join(format!("file-{index}")), DETECTED)?;
    }
    let stop = ScanStop::new();
    let per_scan = scanner.per_scan_settings(&[])?.stopped_by(&stop);
    let mut results: u32 = 0;
    let mut after_the_stop: u32 = 0;
    let walk_ended = per_scan.scan_paths(
        vec![walked],
        |_, _| {
            results = results.saturating_add(1);
            stop.request(StopReason::ShuttingDown);
            Continue::Next
        },
        |_, _| after_the_stop = after_the_stop.saturating_add(1),
    );
    assert_eq!(
        (results, after_the_stop),
        (1, 0),
        "{requirement}: scan_paths walked on after it was asked to stop"
    );
    assert!(
        matches!(
            walk_ended,
            Err(PathsScanError::StoppedBeforeEveryFileWasScanned(
                StopReason::ShuttingDown
            ))
        ),
        "{requirement}: a walk cut short by a stop ended {walk_ended:?}"
    );

    let long_walk = files.join("long-walk");
    std::fs::create_dir(&long_walk)?;
    for index in 0..2 {
        a_file_scanned_for_longer_than_any_test_waits(&long_walk.join(format!("long-{index}")))?;
    }
    let stop = ScanStop::new();
    let per_scan = scanner.per_scan_settings(&[])?.stopped_by(&stop);
    let mut records = Vec::new();
    let walk_ended = thread::scope(|scope| -> Checked<_> {
        let walking = scope.spawn(|| {
            per_scan.scan_paths(
                vec![long_walk.clone()],
                |result, provenance| {
                    records.push(record(&(result.clone(), provenance.clone())));
                    Continue::Next
                },
                |_, _| {},
            )
        });
        until_running(scanner, requirement)?;
        stop.request(StopReason::ScanWallTime);
        walking
            .join()
            .map_err(|_| Failure(format!("{requirement}: the walk panicked")))
    })?;
    assert_eq!(
        records.len(),
        1,
        "{requirement}: a walk stopped as its file is scanned reached another"
    );
    for stopped in records {
        let stopped = stopped?;
        assert_eq!(
            stopped_kind(&stopped),
            Some("scan-wall-time"),
            "{requirement}: a walked file asked to stop as it is scanned: {stopped}"
        );
    }
    assert!(
        matches!(
            walk_ended,
            Err(PathsScanError::StoppedBeforeEveryFileWasScanned(
                StopReason::ScanWallTime
            ))
        ),
        "{requirement}: a walk stopped as its file is scanned ended {walk_ended:?}"
    );
    Ok(())
}

#[test]
fn a_scan_paths_call_that_walk_exclude_leaves_no_file_ends_with_an_error() -> Checked<()> {
    const REQUIREMENT: &str =
        "A scan_paths Call That walk.exclude Leaves No File Ends With An Error";
    let (scratch, compiled) = image("library-no-file-left")?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let [left_out, kept] = ["left-out", "kept"].map(|name| scratch.join(name));
    for directory in [&left_out, &kept] {
        std::fs::create_dir(directory)?;
        write_file(&directory.join("file"), DETECTED)?;
    }
    let scanner = Scanner::new(&opened_image, settings(&[("walk.exclude", "/left-out/")])?)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let walk_of =
        |paths: Vec<PathBuf>| per_scan.scan_paths(paths, |_, _| Continue::Next, |_, _| {});

    let nothing_left = walk_of(vec![left_out.clone()]);
    assert!(
        matches!(nothing_left, Err(PathsScanError::WalkExcludeLeftNoFile)),
        "{REQUIREMENT}: {nothing_left:?}"
    );
    assert_eq!(
        walk_of(vec![left_out.clone(), kept.clone()])?.walk_exclude_left_no_file_under,
        [left_out],
        "{REQUIREMENT}"
    );
    assert!(
        walk_of(vec![kept])?
            .walk_exclude_left_no_file_under
            .is_empty(),
        "{REQUIREMENT}"
    );
    Ok(())
}

#[test]
fn a_program_walks_a_directory_through_the_librarys_directory_gate_without_following_a_link()
-> Checked<()> {
    const REQUIREMENT: &str =
        "A Program Walks A Directory Through The Library's Directory Gate Without Following A Link";
    let (scratch, compiled) = image("library-directory-gate")?;
    let files = scratch.join("files");
    let walked = files.join("walked");
    std::fs::create_dir(&walked)?;
    write_file(&walked.join("detected"), DETECTED)?;
    std::fs::create_dir(walked.join("inner"))?;
    std::os::unix::fs::symlink(walked.join("detected"), walked.join("file-link"))?;
    std::os::unix::fs::symlink(walked.join("inner"), walked.join("directory-link"))?;

    let directory = Directory::open(&walked)?;
    let mut entries = directory
        .entries()?
        .map(|entry| entry.map(|entry| (entry.name().to_string_lossy().into_owned(), entry)))
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|one, other| one.0.cmp(&other.0));
    let kinds: Vec<(&str, EntryKind)> = entries
        .iter()
        .map(|(name, entry)| (name.as_str(), entry.kind()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("detected", EntryKind::File),
            ("directory-link", EntryKind::Link),
            ("file-link", EntryKind::Link),
            ("inner", EntryKind::Directory),
        ],
        "{REQUIREMENT}"
    );
    names_the_filesystem_of_each_entry(&directory, &entries, REQUIREMENT)?;
    let identities: Vec<FileIdentity> = entries.iter().map(|(_, entry)| entry.identity()).collect();
    assert!(
        identities
            .iter()
            .enumerate()
            .all(|(at, identity)| !identities
                .iter()
                .skip(at + 1)
                .any(|other| other == identity)),
        "{REQUIREMENT}: each entry has its own identity: {identities:?}"
    );
    let listed = |name: &str| {
        entries
            .iter()
            .find(|(listed_name, _)| listed_name == name)
            .map(|(_, entry)| entry)
            .ok_or_else(|| Failure(format!("{REQUIREMENT}: {name} was not listed")))
    };
    let file_link = directory.open_file(listed("file-link")?);
    assert!(
        matches!(
            file_link,
            Err(OpenEntryError::NotARegularFile {
                kind: EntryKind::Link
            })
        ),
        "{REQUIREMENT}: a link to a file was opened: {file_link:?}"
    );
    refuses_an_entry_opened_as_another_kind(
        &directory,
        [
            listed("detected")?,
            listed("inner")?,
            listed("directory-link")?,
        ],
        REQUIREMENT,
    );
    assert!(
        directory
            .open_directory(listed("inner")?)?
            .entries()?
            .next()
            .is_none(),
        "{REQUIREMENT}"
    );

    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let scanner = Scanner::new(&opened_image, settings(&[])?)?;
    let per_scan = scanner.per_scan_settings(&[])?;
    let through_the_gate = record(&per_scan.scan_opened_file(
        directory.open_file(listed("detected")?)?,
        PathBuf::from("detected"),
    ))?;
    let handed_in = record(
        &per_scan.scan_opened_file(opened(&walked.join("detected"))?, PathBuf::from("detected")),
    )?;
    assert_eq!(through_the_gate["verdict"], "detected", "{REQUIREMENT}");
    assert_eq!(through_the_gate, handed_in, "{REQUIREMENT}");
    refuses_what_stands_in_for_a_listed_entry(REQUIREMENT)?;
    Ok(())
}

fn names_the_filesystem_of_each_entry(
    directory: &Directory,
    entries: &[(String, Entry)],
    requirement: &str,
) -> Checked<()> {
    let started_on = directory.identity()?.filesystem();
    assert!(
        entries
            .iter()
            .all(|(_, entry)| entry.identity().filesystem() == started_on),
        "{requirement}: every entry is on the filesystem of its directory"
    );
    assert_ne!(
        Directory::open(Path::new("/proc"))?
            .identity()?
            .filesystem(),
        started_on,
        "{requirement}: another filesystem has another name"
    );
    Ok(())
}

fn refuses_an_entry_opened_as_another_kind(
    directory: &Directory,
    [file, inner, link]: [&Entry; 3],
    requirement: &str,
) {
    let directory_link = directory.open_directory(link);
    assert!(
        matches!(
            directory_link,
            Err(OpenEntryError::NotADirectory {
                kind: EntryKind::Link
            })
        ),
        "{requirement}: a link to a directory was opened"
    );
    let file_as_a_directory = directory.open_directory(file);
    assert!(
        matches!(
            file_as_a_directory,
            Err(OpenEntryError::NotADirectory {
                kind: EntryKind::File
            })
        ),
        "{requirement}: a file was opened as a directory: {:?}",
        file_as_a_directory.as_ref().err()
    );
    let directory_as_a_file = directory.open_file(inner);
    assert!(
        matches!(
            directory_as_a_file,
            Err(OpenEntryError::NotARegularFile {
                kind: EntryKind::Directory
            })
        ),
        "{requirement}: a directory was opened as a file: {directory_as_a_file:?}"
    );
}

fn refuses_what_stands_in_for_a_listed_entry(requirement: &str) -> Checked<()> {
    let swapped = std::env::temp_dir().join(format!("debar-gate-swap-{}", std::process::id()));
    if swapped.exists() {
        std::fs::remove_dir_all(&swapped)?;
    }
    std::fs::create_dir(&swapped)?;
    let files_swapped = ["becomes-a-pipe", "becomes-a-device", "becomes-another-file"];
    for name in files_swapped {
        write_file(&swapped.join(name), DETECTED)?;
    }
    std::fs::create_dir(swapped.join("becomes-another-directory"))?;
    std::fs::create_dir(swapped.join("another-directory"))?;
    std::fs::create_dir(swapped.join("directory-becomes-a-pipe"))?;
    run(Command::new("mkfifo").arg(swapped.join("listed-pipe")))?;
    let directory = Directory::open(&swapped)?;
    let listed = directory.entries()?.collect::<Result<Vec<_>, _>>()?;
    let entry = |name: &str| {
        listed
            .iter()
            .find(|entry| entry.name() == OsStr::new(name))
            .ok_or_else(|| Failure(format!("{requirement}: {name} was not listed")))
    };
    for name in files_swapped {
        assert_eq!(entry(name)?.kind(), EntryKind::File, "{requirement}");
    }
    let listed_pipe = directory.open_file(entry("listed-pipe")?);
    assert!(
        matches!(
            listed_pipe,
            Err(OpenEntryError::NotARegularFile {
                kind: EntryKind::Other
            })
        ),
        "{requirement}: a pipe listed as one was opened as a file: {listed_pipe:?}"
    );

    let replacement = swapped.join("replacement");
    run(Command::new("mkfifo").arg(&replacement))?;
    std::fs::rename(&replacement, swapped.join("becomes-a-pipe"))?;
    run(Command::new("mknod")
        .arg(&replacement)
        .args(["c", "1", "3"]))?;
    std::fs::rename(&replacement, swapped.join("becomes-a-device"))?;
    write_file(&replacement, OTHER)?;
    std::fs::rename(&replacement, swapped.join("becomes-another-file"))?;
    run(Command::new("mkfifo").arg(&replacement))?;
    std::fs::remove_dir(swapped.join("directory-becomes-a-pipe"))?;
    std::fs::rename(&replacement, swapped.join("directory-becomes-a-pipe"))?;
    std::fs::remove_dir(swapped.join("becomes-another-directory"))?;
    std::fs::rename(
        swapped.join("another-directory"),
        swapped.join("becomes-another-directory"),
    )?;

    for name in files_swapped {
        let refused = directory.open_file(entry(name)?);
        assert!(
            matches!(refused, Err(OpenEntryError::NotTheEntryListed)),
            "{requirement}: {name} was opened though it is not the entry listed: {refused:?}"
        );
    }
    for name in ["becomes-another-directory", "directory-becomes-a-pipe"] {
        let refused = directory.open_directory(entry(name)?);
        assert!(
            matches!(refused, Err(OpenEntryError::NotTheEntryListed)),
            "{requirement}: {name} was opened though it is not the directory listed: {:?}",
            refused.as_ref().err()
        );
    }
    std::fs::remove_dir_all(&swapped)?;
    Ok(())
}

fn run(command: &mut Command) -> Checked<()> {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} failed: {status}").into())
    }
}

#[test]
fn every_debar_command_is_built_on_the_library_alone() -> Checked<()> {
    const REQUIREMENT: &str = "Every debar Command Is Built On The Library Alone";
    let manifest_path = workspace_root().join("crates/command-line/Cargo.toml");
    let manifest: toml::Table = std::fs::read_to_string(&manifest_path)?.parse()?;
    let programs: Vec<&str> = manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|program| program.get("name").and_then(toml::Value::as_str))
        .collect();
    assert_eq!(programs, vec!["debar"], "{REQUIREMENT}: {manifest_path:?}");
    let dependencies: Vec<&String> = manifest
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(toml::Table::keys)
        .collect();
    assert_eq!(dependencies, vec!["debar"], "{REQUIREMENT}");
    for elsewhere in ["build-dependencies", "target"] {
        assert!(
            !manifest.contains_key(elsewhere),
            "{REQUIREMENT}: {manifest_path:?} has a [{elsewhere}] table"
        );
    }
    Ok(())
}

#[test]
fn a_scanner_admits_a_scan_only_while_its_peak_fits_what_memory_budget_leaves() -> Checked<()> {
    const REQUIREMENT: &str =
        "A Scanner Admits A Scan Only While Its Peak Fits What memory.budget Leaves";
    let (_scratch, compiled) = image("library-memory-budget")?;
    let opened_image = Image::open(&compiled.image, &settings(&[])?)?;
    let PeakMemory::Bounded(peak) = settings(&[])?.one_scans_peak_memory() else {
        return Err(Failure(format!(
            "{REQUIREMENT}: the default settings give an unbounded peak"
        )));
    };
    let room_for_one_and_a_half = format!("{}B", peak + peak / 2);
    let within_the_budget = Scanner::new(
        &opened_image,
        settings(&[
            ("threads.scans", "4"),
            ("memory.budget", &room_for_one_and_a_half),
        ])?,
    )?;
    let unbounded = Scanner::new(&opened_image, settings(&[("threads.scans", "4")])?)?;

    let (ended, ends) = mpsc::channel::<Ended>();
    let per_scan = within_the_budget.per_scan_settings(&[])?;
    thread::scope(|scope| -> Checked<()> {
        let per_scan = &per_scan;
        let held_stream = |name: &'static str, mut stream: HeldStream| {
            let finished = ended.clone();
            scope.spawn(move || {
                let result = per_scan.scan_stream(&mut stream, PathBuf::from(name));
                let _ = finished.send((name, record(&result)));
            });
        };
        let (stream, first) = gated_stream();
        held_stream("first", stream);
        first.reading.recv_timeout(LONGEST_WAIT)?;
        let (stream, second) = gated_stream();
        held_stream("second", stream);
        until_waiting(&within_the_budget, 1, REQUIREMENT)?;
        assert_eq!(
            within_the_budget.scans_running(),
            1,
            "{REQUIREMENT}: a second scan was admitted past memory.budget with permits free"
        );
        assert!(
            second.reading.try_recv().is_err(),
            "{REQUIREMENT}: a scan whose peak did not fit was read"
        );
        first.release.send(())?;
        second.reading.recv_timeout(LONGEST_WAIT)?;
        assert_eq!(names_ended(&ends, 1)?, ["first"], "{REQUIREMENT}");
        assert_eq!(within_the_budget.scans_waiting(), 0, "{REQUIREMENT}");
        second.release.send(())?;
        assert_eq!(names_ended(&ends, 1)?, ["second"], "{REQUIREMENT}");
        Ok(())
    })?;

    let (ended, ends) = mpsc::channel::<Ended>();
    let per_scan = unbounded.per_scan_settings(&[])?;
    thread::scope(|scope| -> Checked<()> {
        let per_scan = &per_scan;
        let mut gates = Vec::new();
        for name in ["first", "second"] {
            let (mut stream, gate) = gated_stream();
            let finished = ended.clone();
            scope.spawn(move || {
                let result = per_scan.scan_stream(&mut stream, PathBuf::from(name));
                let _ = finished.send((name, record(&result)));
            });
            gate.reading.recv_timeout(LONGEST_WAIT)?;
            gates.push(gate);
        }
        assert_eq!(
            unbounded.scans_running(),
            2,
            "{REQUIREMENT}: at unbounded, threads.scans alone did not admit"
        );
        for gate in gates {
            gate.release.send(())?;
        }
        assert_eq!(names_ended(&ends, 2)?, ["first", "second"], "{REQUIREMENT}");
        Ok(())
    })
}
