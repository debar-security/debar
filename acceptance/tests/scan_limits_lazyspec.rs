#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "builders/costliest_inputs.rs"]
mod costliest_inputs;
#[path = "builders/costs_by_size.rs"]
mod costs_by_size;
#[path = "builders/cpio_archive.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod cpio_archive;
#[path = "builders/egg_archive.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod egg_archive;
#[path = "builders/fsg_packed.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod fsg_packed;
#[path = "builders/lzma_symbols.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod lzma_symbols;
#[path = "builders/mew_packed.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod mew_packed;
#[path = "builders/nspack_packed.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod nspack_packed;
#[path = "builders/upx_packed.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects)]
mod upx_packed;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::largest_file::{LARGEST_FILE, expressions_to_the_end, matched_only_to_the_end};
use acceptance::ole2_document::{
    Node, directory_entry_offset, ole2_document, ole2_document_with_layout,
};
use acceptance::signed_executable::{
    Certificate, CertificateTableHeader, SignedData, certificate_table, name_contents,
    with_certificate_table,
};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::vba_project::{
    CHUNK_BYTES, Module, compressed, compressed_of_repeated_chunks, dir_stream,
    minimal_vba_project_stream,
};
use acceptance::windows_executable::{WindowsExecutable, WindowsSection};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report, comparison_report_objects, comparison_report_with, compile,
    detections, lowercase_hex, peak_heap_bytes_to_scan, release_binaries, run, scratch_directory,
    write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const BODY: &[u8] = b"BCDE";
const DATABASE: &str = "Test.Body:0:0:42434445\n";
const DEFAULT_LARGEST_FILE: usize = 100 * 1024 * 1024;

fn loose_databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn report(directory: &Path, image: &Path, length: usize) -> Value {
    let mut contents = vec![b'.'; length];
    contents[..BODY.len()].copy_from_slice(BODY);
    let input = directory.join("input");
    write_file(&input, &contents).unwrap();
    comparison_report(image, &input, directory).unwrap()
}

#[test]
fn a_file_of_five_bytes_or_less_is_never_scanned() {
    const REQUIREMENT: &str = "A File Of Five Bytes Or Less Is Never Scanned";
    let (directory, compiled) = loose_databases("five-bytes");

    let five = report(&directory, &compiled.image, 5);
    let six = report(&directory, &compiled.image, 6);

    assert_eq!(detections(&five), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(five["type"], Value::Null, "{REQUIREMENT}");
    assert_eq!(five["verdict"], "nothing_found", "{REQUIREMENT}");
    assert_eq!(detections(&six), ["Test.Body.UNOFFICIAL"], "{REQUIREMENT}");
}

#[test]
fn a_file_larger_than_the_file_size_limit_is_not_scanned() {
    const REQUIREMENT: &str = "A File Larger Than The File-Size Limit Is Not Scanned";
    let (directory, compiled) = loose_databases("largest-file");

    let larger = report(&directory, &compiled.image, DEFAULT_LARGEST_FILE + 1);
    let at_the_limit = report(&directory, &compiled.image, DEFAULT_LARGEST_FILE);

    assert_eq!(detections(&larger), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(larger["type"], Value::Null, "{REQUIREMENT}");
    assert_eq!(larger["verdict"], "nothing_found", "{REQUIREMENT}");
    assert_eq!(
        detections(&at_the_limit),
        ["Test.Body.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_file_up_to_the_file_size_limit_is_scanned_to_its_end() {
    const REQUIREMENT: &str = "A File Up To The File-Size Limit Is Scanned To Its End";
    let directory = scratch_directory("scanned-to-its-end").unwrap();
    let compiled = expressions_to_the_end(&directory).unwrap();
    let input = matched_only_to_the_end(&directory, LARGEST_FILE).unwrap();

    let every =
        comparison_report_with(&compiled.image, &["--every-match"], &input, &directory).unwrap();
    let first = comparison_report(&compiled.image, &input, &directory).unwrap();

    let mut every_detection = detections(&every);
    every_detection.sort();
    let reference = [
        "Test.Backreference.UNOFFICIAL",
        "Test.End.UNOFFICIAL",
        "Test.Large.UNOFFICIAL",
        "Test.Span.UNOFFICIAL",
        "Test.Tail.UNOFFICIAL",
    ];
    assert_eq!(every_detection, reference, "{REQUIREMENT}");
    assert_eq!(every["verdict"], "strong_indicator", "{REQUIREMENT}");
    let one = detections(&first);
    assert_eq!(one.len(), 1, "{REQUIREMENT}");
    assert!(reference.contains(&one[0].as_str()), "{REQUIREMENT}");
}

const TRIGGERED_ELSEWHERE: usize = 400;
const TRIGGERED_FILE_LENGTH: usize = 17 * 1024 * 1024;
const MOST_WORK_THE_TRIGGERS_ADD: u64 = 17 * 1024 * 1024;
const LAST_BYTES: &[u8] = b"LASTBYTE";
const LAST_BYTES_BODY: &str = "Test.Last:0:EOF-8:4c41535442595445\n";

fn triggered_only_in_mail(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut in_mail = String::new();
    for index in 0..TRIGGERED_ELSEWHERE {
        writeln!(
            in_mail,
            "Test.InMail{index};Engine:81-255,Container:CL_TYPE_MAIL,Target:0;1;0:504b;0/mail{index}[0-9]+end/"
        )
        .unwrap();
    }
    write_file(&databases.join("local.ldb"), in_mail.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), LAST_BYTES_BODY.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "triggered-only-in-mail").unwrap();
    (directory, compiled)
}

fn triggering_file(directory: &Path, name: &str, ending: &[u8]) -> PathBuf {
    let mut contents = vec![b'.'; TRIGGERED_FILE_LENGTH];
    contents[..2].copy_from_slice(b"PK");
    contents[TRIGGERED_FILE_LENGTH.checked_sub(ending.len()).unwrap()..].copy_from_slice(ending);
    let input = directory.join(name);
    write_file(&input, &contents).unwrap();
    input
}

fn untriggered_file(directory: &Path, name: &str) -> PathBuf {
    let input = directory.join(name);
    write_file(&input, &vec![b'.'; TRIGGERED_FILE_LENGTH]).unwrap();
    input
}

fn work_units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

#[test]
fn a_file_is_scanned_to_its_end_however_many_signatures_it_triggers_that_cannot_report_in_it() {
    const REQUIREMENT: &str =
        "A File Is Scanned To Its End However Many Signatures It Triggers That Cannot Report In It";
    let (directory, compiled) = triggered_only_in_mail("triggered-only-in-mail");
    let ending_detected = triggering_file(&directory, "ending-detected", LAST_BYTES);
    let ending_clean = triggering_file(&directory, "ending-clean", b"........");
    let untriggered = untriggered_file(&directory, "untriggered");

    let every = comparison_report_with(
        &compiled.image,
        &["--every-match"],
        &ending_detected,
        &directory,
    )
    .unwrap();
    let work = work_units_to_scan(&compiled.image, &ending_clean);
    let work_untriggered = work_units_to_scan(&compiled.image, &untriggered);

    assert_eq!(
        detections(&every),
        ["Test.Last.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(every["verdict"], "strong_indicator", "{REQUIREMENT}");
    assert!(
        work < work_untriggered + MOST_WORK_THE_TRIGGERS_ADD,
        "{REQUIREMENT}: {work} work units for {TRIGGERED_FILE_LENGTH} bytes, {work_untriggered} untriggered"
    );
}

const REPORTABLE_EXPRESSIONS: usize = 200;
const DEFAULT_SCAN_TIME_WORK: u64 = 300_000 * 31_590;
const SCAN_MEMORY_BOUND_BYTES: u64 = 32 * 1024 * 1024;

fn reportable_expressions(directory: &Path) -> CompiledImage {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    let mut expressions = String::new();
    for index in 0..REPORTABLE_EXPRESSIONS {
        writeln!(
            expressions,
            "Test.Many{index};Target:0;0&1;4d41524b;0/MANY{index}X[0-9]+END/"
        )
        .unwrap();
    }
    write_file(&databases.join("local.ldb"), expressions.as_bytes()).unwrap();
    compile(&databases, directory, "reportable-expressions").unwrap()
}

fn matching_every_expression_at_its_end(directory: &Path) -> PathBuf {
    let mut contents = vec![b'.'; LARGEST_FILE];
    contents[..4].copy_from_slice(b"MARK");
    let mut ending = Vec::new();
    for index in 0..REPORTABLE_EXPRESSIONS {
        write!(ending, " MANY{index}X1END").unwrap();
    }
    contents[LARGEST_FILE.checked_sub(ending.len()).unwrap()..].copy_from_slice(&ending);
    let input = directory.join("matching-every-expression");
    write_file(&input, &contents).unwrap();
    input
}

#[test]
fn a_file_is_scanned_to_its_end_however_many_regular_expressions_it_triggers() {
    const REQUIREMENT: &str =
        "A File Is Scanned To Its End However Many Regular Expressions It Triggers";
    let directory = scratch_directory("many-regular-expressions").unwrap();
    let compiled = reportable_expressions(&directory);
    let input = matching_every_expression_at_its_end(&directory);
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();

    let every =
        comparison_report_with(&compiled.image, &["--every-match"], &input, &directory).unwrap();
    let work = work_units_to_scan(&compiled.image, &input);
    let scanning = peak_heap_bytes_to_scan(&compiled.image, &input, &directory).unwrap();
    let not_scanning = peak_heap_bytes_to_scan(&compiled.image, &unscanned, &directory).unwrap();

    let mut reported = detections(&every);
    reported.sort();
    let mut expected: Vec<String> = (0..REPORTABLE_EXPRESSIONS)
        .map(|index| format!("Test.Many{index}.UNOFFICIAL"))
        .collect();
    expected.sort();
    assert_eq!(reported, expected, "{REQUIREMENT}");
    assert_eq!(every["verdict"], "strong_indicator", "{REQUIREMENT}");
    assert!(
        work < DEFAULT_SCAN_TIME_WORK / 10,
        "{REQUIREMENT}: {work} work units"
    );
    let held_for_the_scan = scanning.saturating_sub(not_scanning);
    assert!(
        held_for_the_scan <= SCAN_MEMORY_BOUND_BYTES,
        "{REQUIREMENT}: {held_for_the_scan} bytes"
    );
}

const ARCHIVE_MARK: &[u8] = b"ARCHIVEMARK";
const NESTED_FILE_TYPES: &str = "\
0:0:4d5a:DOS/W32 executable:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:415243484956454d41524b:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
";
const TOP_LEVEL_BODY: &str = "Test.Top:0:0:706c61696e2074657874\n";
const INSIDE_BODY: &str =
    "Test.Inside;Engine:51-255,Target:0,Container:CL_TYPE_TEXT_ASCII;0;415243484956454d41524b\n";

fn nested_databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [
        ("types.ftm", NESTED_FILE_TYPES),
        ("local.ndb", TOP_LEVEL_BODY),
        ("local.ldb", INSIDE_BODY),
    ] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "nested").unwrap();
    (directory, compiled)
}

fn holding_archives(count: usize, padding_after_first: usize) -> Vec<u8> {
    let mut contents = b"plain text".to_vec();
    for index in 0..count {
        contents.extend_from_slice(b" .... ");
        contents.extend_from_slice(ARCHIVE_MARK);
        if index == 0 {
            contents.extend(std::iter::repeat_n(b'.', padding_after_first));
        }
    }
    contents.extend_from_slice(b" ....\n");
    contents
}

fn objects_with(directory: &Path, image: &Path, options: &[&str], contents: &[u8]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, options, &input, directory).unwrap()
}

fn sizes(objects: &[Value]) -> Vec<u64> {
    objects
        .iter()
        .map(|object| object["size"].as_u64().unwrap())
        .collect()
}

#[test]
fn an_object_deeper_than_the_recursion_limit_is_not_scanned() {
    const REQUIREMENT: &str = "An Object Deeper Than The Recursion Limit Is Not Scanned";
    let (directory, compiled) = nested_databases("recursion-limit");
    let contents = holding_archives(1, 0);

    let one = objects_with(
        &directory,
        &compiled.image,
        &["--every-match", "--max-recursion", "1"],
        &contents,
    );
    let two = objects_with(
        &directory,
        &compiled.image,
        &["--every-match", "--max-recursion", "2"],
        &contents,
    );

    assert_eq!(one.len(), 1, "{REQUIREMENT}");
    assert_eq!(
        detections(&one[0]),
        ["Test.Top.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(two.len(), 2, "{REQUIREMENT}");
    assert_eq!(two[1]["depth"], 1, "{REQUIREMENT}");
    assert_eq!(
        detections(&two[1]),
        ["Test.Inside.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn the_top_level_file_counts_against_the_file_count_limit() {
    const REQUIREMENT: &str = "The Top-Level File Counts Against The File-Count Limit";
    let (directory, compiled) = nested_databases("file-count-limit");
    let contents = holding_archives(2, 0);

    let counted = |most: &str| {
        objects_with(
            &directory,
            &compiled.image,
            &["--every-match", "--max-files", most],
            &contents,
        )
        .len()
    };

    assert_eq!(counted("1"), 1, "{REQUIREMENT}");
    assert_eq!(counted("2"), 2, "{REQUIREMENT}");
    assert_eq!(counted("3"), 3, "{REQUIREMENT}");
}

#[test]
fn an_object_too_large_for_what_remains_of_the_scan_size_limit_is_skipped_and_later_ones_are_still_scanned()
 {
    const REQUIREMENT: &str = "An Object Too Large For What Remains Of The Scan-Size Limit Is Skipped, And Later Ones Are Still Scanned";
    let (directory, compiled) = nested_databases("scan-size-limit");
    let contents = holding_archives(2, 64);
    let unlimited = objects_with(&directory, &compiled.image, &["--every-match"], &contents);
    let all = sizes(&unlimited);
    assert_eq!(all.len(), 3, "{REQUIREMENT}");
    let room_for_the_second = (all[0] + all[2]).to_string();

    let limited = objects_with(
        &directory,
        &compiled.image,
        &["--every-match", "--max-scan-size", &room_for_the_second],
        &contents,
    );

    assert_eq!(sizes(&limited), [all[0], all[2]], "{REQUIREMENT}");
}

const MANY_TIMES_THE_SCAN_SIZE: usize = 3 * 1024 * 1024;

#[test]
fn a_file_many_times_larger_than_the_scan_size_limit_is_still_reported() {
    const REQUIREMENT: &str = "A File Many Times Larger Than The Scan-Size Limit Is Still Reported";
    let (directory, compiled) = loose_databases("many-times-the-scan-size");
    let mut contents = vec![b'.'; MANY_TIMES_THE_SCAN_SIZE];
    contents[..BODY.len()].copy_from_slice(BODY);
    let input = directory.join("input");
    write_file(&input, &contents).unwrap();

    let reported = comparison_report_with(
        &compiled.image,
        &[
            "--every-match",
            "--max-scan-size",
            "200000",
            "--max-file-size",
            "2000000",
        ],
        &input,
        &directory,
    )
    .unwrap();

    assert_eq!(reported["size"], MANY_TIMES_THE_SCAN_SIZE, "{REQUIREMENT}");
    assert_eq!(
        reported["sha256"],
        lowercase_hex(&Sha256::digest(&contents)),
        "{REQUIREMENT}"
    );
    assert_eq!(detections(&reported), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(reported["type"], Value::Null, "{REQUIREMENT}");
    assert_eq!(reported["verdict"], "nothing_found", "{REQUIREMENT}");
}

#[test]
fn at_most_one_limit_alert_is_reported_and_only_when_asked_for() {
    const REQUIREMENT: &str = "At Most One Limit Alert Is Reported, And Only When Asked For";
    let (directory, compiled) = nested_databases("limit-alert");
    let contents = holding_archives(2, 0);
    let scanned = |options: &[&str]| {
        let objects = objects_with(&directory, &compiled.image, options, &contents);
        detections(&objects[0])
    };

    let files = scanned(&["--every-match", "--max-files", "1", "--alert-exceeds-max"]);
    let deep = scanned(&[
        "--every-match",
        "--max-recursion",
        "1",
        "--alert-exceeds-max",
    ]);
    let quiet = scanned(&["--every-match", "--max-files", "1"]);

    assert_eq!(
        files,
        ["Test.Top.UNOFFICIAL", "Heuristics.Limits.Exceeded.MaxFiles"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        deep,
        [
            "Test.Top.UNOFFICIAL",
            "Heuristics.Limits.Exceeded.MaxRecursion"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(quiet, ["Test.Top.UNOFFICIAL"], "{REQUIREMENT}");
    let quiet_objects = objects_with(
        &directory,
        &compiled.image,
        &["--every-match", "--max-files", "1"],
        &contents,
    );
    assert_eq!(
        quiet_objects[0]["limits"],
        serde_json::json!(["files"]),
        "{REQUIREMENT}: a limit reached without an alert is still named"
    );

    let (ole2_directory, ole2) = ole2_databases("limit-alert-not-raised");
    let cut = |contents: &[u8], options: &[&str]| {
        let mut all = vec![
            "--every-match",
            "--max-vba-module-size",
            "10",
            "--alert-exceeds-max",
        ];
        all.extend_from_slice(options);
        let objects = objects_with(&ole2_directory, &ole2.image, &all, contents);
        let every: Vec<String> = objects.iter().flat_map(detections).collect();
        (every, objects[0]["limits"].clone())
    };
    let (alone, alone_limits) = cut(&project_with_one_module(), &[]);
    assert_eq!(
        alone,
        Vec::<String>::new(),
        "{REQUIREMENT}: a VBA module cut by its size limit, which the reference scanner does not alert on"
    );
    assert_eq!(
        alone_limits,
        serde_json::json!(["vba-module-size"]),
        "{REQUIREMENT}: a limit the reference scanner does not alert on is reported among the limits reached"
    );
    let mut members = vec![Entry::file("document.doc", &project_with_one_module())];
    let small = b"a small member".to_vec();
    members.extend((0..20).map(|_| Entry::file("member.txt", &small)));
    let (then_files, then_files_limits) = cut(&tar_archive(&members), &["--max-files", "8"]);
    assert_eq!(
        (then_files, then_files_limits),
        (
            vec!["Heuristics.Limits.Exceeded.MaxFiles".to_owned()],
            serde_json::json!(["vba-module-size", "files"])
        ),
        "{REQUIREMENT}: a module cut first takes no alert, so the files limit reached after it is the one reported"
    );
}

const OLE2_FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2\n0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR\n";

fn ole2_databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), OLE2_FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "ole2").unwrap();
    (directory, compiled)
}

fn project_with_one_module() -> Vec<u8> {
    let source = b"Sub AutoOpen()\r\n    MsgBox \"a source longer than its limit\"\r\nEnd Sub\r\n";
    let module = Module {
        name: "Module1".to_owned(),
        source: Vec::new(),
    };
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &compressed(&dir_stream("VBAProject", &[module]))),
            Node::stream("Module1", &compressed(source)),
        ],
    )])
}

const FIRST_MARK: &[u8] = b"FIRSTMARK";
const LAST_MARK: &[u8] = b"LASTMARK";
const MARKS_DATABASE: &str = "Test.First:0:0:46495253544d41524b\nTest.Last:0:*:4c4153544d41524b\n";
const MARKED_LENGTH: usize = 16 * 1024 * 1024;
const SCAN_TIME_REACHED_IN_THE_MIDDLE: &str = "100";
const BUSY_THREADS: usize = 8;

fn marked_at_both_ends(test: &str) -> (acceptance::ScratchDirectory, CompiledImage, PathBuf) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), MARKS_DATABASE.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "marks").unwrap();
    let mut contents = vec![b'.'; MARKED_LENGTH];
    contents[..FIRST_MARK.len()].copy_from_slice(FIRST_MARK);
    contents[MARKED_LENGTH.saturating_sub(LAST_MARK.len())..].copy_from_slice(LAST_MARK);
    let input = directory.join("input");
    write_file(&input, &contents).unwrap();
    (directory, compiled, input)
}

fn time_limited_report(image: &Path, input: &Path, into: &Path) -> Value {
    std::fs::create_dir_all(into).unwrap();
    comparison_report_with(
        image,
        &[
            "--every-match",
            "--max-scan-time",
            SCAN_TIME_REACHED_IN_THE_MIDDLE,
            "--alert-exceeds-max",
        ],
        input,
        into,
    )
    .unwrap()
}

#[test]
fn a_scans_time_limit_gives_the_same_verdict_at_any_machine_speed() {
    const REQUIREMENT: &str = "A Scan's Time Limit Gives The Same Verdict At Any Machine Speed";
    let (directory, compiled, input) = marked_at_both_ends("scan-time-any-speed");
    let quiet: Vec<Value> = (0..3)
        .map(|run| {
            time_limited_report(
                &compiled.image,
                &input,
                &directory.join(format!("quiet-{run}")),
            )
        })
        .collect();

    let busy = std::sync::atomic::AtomicBool::new(true);
    let loaded: Vec<Value> = std::thread::scope(|scope| {
        for _ in 0..BUSY_THREADS {
            scope.spawn(|| {
                let mut spun = 0u64;
                while busy.load(std::sync::atomic::Ordering::Relaxed) {
                    spun = std::hint::black_box(spun.wrapping_add(1));
                }
            });
        }
        let scans: Vec<_> = (0..3)
            .map(|run| {
                let into = directory.join(format!("loaded-{run}"));
                let (image, input) = (&compiled.image, &input);
                scope.spawn(move || time_limited_report(image, input, &into))
            })
            .collect();
        let reports = scans.into_iter().map(|scan| scan.join().unwrap()).collect();
        busy.store(false, std::sync::atomic::Ordering::Relaxed);
        reports
    });

    assert_eq!(
        detections(&quiet[0]),
        [
            "Test.First.UNOFFICIAL",
            "Heuristics.Limits.Exceeded.MaxScanTime"
        ],
        "{REQUIREMENT}"
    );
    for report in quiet.iter().chain(&loaded) {
        assert_eq!(report, &quiet[0], "{REQUIREMENT}");
    }
}

#[test]
fn a_scan_that_would_exceed_its_time_limit_stops_keeps_what_it_found_and_alerts_only_when_asked() {
    const REQUIREMENT: &str = "A Scan That Would Exceed Its Time Limit Stops, Keeps What It Found, And Alerts Only When Asked";
    let (directory, compiled, input) = marked_at_both_ends("scan-time-stops");
    let scanned = |options: &[&str]| {
        comparison_report_with(&compiled.image, options, &input, &directory).unwrap()
    };

    let quiet = scanned(&[
        "--every-match",
        "--max-scan-time",
        SCAN_TIME_REACHED_IN_THE_MIDDLE,
    ]);
    let alerted = scanned(&[
        "--every-match",
        "--max-scan-time",
        SCAN_TIME_REACHED_IN_THE_MIDDLE,
        "--alert-exceeds-max",
    ]);
    let switched_off = scanned(&["--every-match", "--max-scan-time", "0"]);

    assert_eq!(
        detections(&quiet),
        ["Test.First.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(quiet["verdict"], "strong_indicator", "{REQUIREMENT}");
    assert_eq!(
        quiet["limits"],
        serde_json::json!(["scan-time"]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        detections(&alerted),
        [
            "Test.First.UNOFFICIAL",
            "Heuristics.Limits.Exceeded.MaxScanTime"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(alerted["verdict"], "strong_indicator", "{REQUIREMENT}");
    assert_eq!(
        detections(&switched_off),
        ["Test.First.UNOFFICIAL", "Test.Last.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    trust_checks_finish_past_the_limit(REQUIREMENT);
    a_limit_met_after_the_detection_that_ends_an_entrys_tests_is_named(REQUIREMENT);
}

const SIGNATURES_AFTER_THE_ONE_THAT_MATCHES: usize = 100;
const LONG_ENTRY_NAME_BYTES: usize = 60_000;

fn a_limit_met_after_the_detection_that_ends_an_entrys_tests_is_named(requirement: &str) {
    let directory = scratch_directory("scan-time-in-an-entry").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let tested_last_first: String = (0..SIGNATURES_AFTER_THE_ONE_THAT_MATCHES)
        .map(|number| format!("Test.Costly{number}:*:*:z{number}[a-z]*q$:*:*:*:*:*:*\n"))
        .chain(["PUA.Test.First:*:*:^parcel:*:*:*:*:*:*\n".to_owned()])
        .collect();
    write_file(&databases.join("local.cdb"), tested_last_first.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let name = format!("parcel{}", "mz".repeat(LONG_ENTRY_NAME_BYTES / 2));
    let input = directory.join("one-entry.zip");
    write_file(&input, &zip_archive(&[Member::stored(&name, b"")])).unwrap();
    let report = comparison_report_with(
        &compiled.image,
        &["--heuristic-precedence", "--max-scan-time", "1"],
        &input,
        &directory,
    )
    .unwrap();
    assert_eq!(
        (&report["verdict"], &report["limits"]),
        (
            &serde_json::json!("strong_indicator"),
            &serde_json::json!(["scan-time"])
        ),
        "{requirement}: {report}"
    );
    assert_eq!(
        detections(&report),
        ["PUA.Test.First.UNOFFICIAL"],
        "{requirement}"
    );
}

const SIGNED_EXECUTABLE_LENGTH: u32 = 64 * 1024 * 1024;
const SCAN_TIME_BEFORE_A_WHOLE_DIGEST: &str = "2";

fn trust_checks_finish_past_the_limit(requirement: &str) {
    let blocked = Certificate::named("Debar Test Blocked", 9);
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![WindowsSection {
            virtual_address: 0x1000,
            virtual_size: SIGNED_EXECUTABLE_LENGTH - 0x400,
            raw_pointer: 0x400,
            raw_size: SIGNED_EXECUTABLE_LENGTH - 0x400,
        }],
        length: usize::try_from(SIGNED_EXECUTABLE_LENGTH).unwrap(),
    }
    .bytes();
    let signed = with_certificate_table(
        executable,
        &certificate_table(
            CertificateTableHeader::default(),
            &SignedData::embedding(&[&blocked]).content_info(),
        ),
    );
    let directory = scratch_directory("scan-time-stops-trust-checks").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        b"0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n",
    )
    .unwrap();
    let block = format!(
        "Test.Block;0;{};;{};010001;1;0;0;;\n",
        lowercase_hex(&sha1::Sha1::digest(name_contents(&blocked.subject))),
        blocked.modulus_hex()
    );
    write_file(&databases.join("local.crb"), block.as_bytes()).unwrap();
    let listed = format!("{}:{}:Test.Listed\n", "0".repeat(32), signed.len());
    write_file(&databases.join("local.fp"), listed.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "trust-checks").unwrap();
    let input = directory.join("input");
    write_file(&input, &signed).unwrap();
    let scanned = |options: &[&str]| {
        comparison_report_with(&compiled.image, options, &input, &directory).unwrap()
    };

    let stopped = scanned(&[
        "--every-match",
        "--max-scan-time",
        SCAN_TIME_BEFORE_A_WHOLE_DIGEST,
    ]);
    assert_eq!(
        detections(&stopped),
        ["Test.Block"],
        "{requirement}: a detection whose trust check runs past the limit: {stopped}"
    );
    assert_eq!(
        stopped["limits"],
        serde_json::json!(["scan-time"]),
        "{requirement}"
    );
    let alerted = scanned(&[
        "--every-match",
        "--max-scan-time",
        SCAN_TIME_BEFORE_A_WHOLE_DIGEST,
        "--alert-exceeds-max",
    ]);
    assert_eq!(
        detections(&alerted),
        ["Test.Block", "Heuristics.Limits.Exceeded.MaxScanTime"],
        "{requirement}: the limit's own alert: {alerted}"
    );
    let switched_off = scanned(&["--every-match", "--max-scan-time", "0"]);
    assert_eq!(detections(&switched_off), ["Test.Block"], "{requirement}");

    let listed_whole = format!(
        "{}:{}:Test.Listed\n",
        lowercase_hex(&md5::Md5::digest(&signed)),
        signed.len()
    );
    write_file(&databases.join("local.fp"), listed_whole.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "trust-checks-listed").unwrap();
    let finished = comparison_report_with(
        &compiled.image,
        &[
            "--every-match",
            "--max-scan-time",
            SCAN_TIME_BEFORE_A_WHOLE_DIGEST,
        ],
        &input,
        &directory,
    )
    .unwrap();
    assert!(
        detections(&finished).is_empty(),
        "{requirement}: a trust check that runs past the limit still finishes and trusts the file its digest lists: {finished}"
    );
    assert_eq!(
        finished["limits"],
        serde_json::json!(["scan-time"]),
        "{requirement}"
    );
}

const EVERY_KIND_FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
";
const DECODED_PAST_THE_FILE_SIZE: usize = 300_000;
const FILE_SIZE_UNDER_THE_DECODED: &str = "200000";
const DECLARED_SIZE_AT: usize = 120;
const DECLARED_BEYOND_EVERY_LIMIT: u32 = 0x7fff_ffff;
const COMPRESSED_STREAM_HEADER: &[u8] = b"\x00\x00\x00\x00";
const BEYOND_THE_HELD_PRODUCED_BYTES: usize = 17 * 1024 * 1024;
const SCAN_SIZE_UNDER_THE_DECODED: &str = "250000";
const VBA_LINES_IN_A_CHUNK: usize = 64;
const VBA_LINE: &[u8; 64] = b"MsgBox \"Hello World\" ' a line of a module, sixty-four bytes...\r\n";
const LARGE_MODULE_BYTES: usize = 64 * 1024 * 1024;
const MAIL_PART_PAST_THE_SCAN_SIZE: usize = 3 * 1024 * 1024;
const SCAN_SIZE_UNDER_THE_MAIL_PART: &str = "5242880";
const TINY_PART: &[u8] = b"x";
const TEXT_DATABASE: &str = "Test.TextAt5:7:5:68656c6c6f\n";
const TEXT_NORMALISED_TO_THREE_BYTES: &[u8] = b"ab      ";
const PART_PAST_THE_TINY: &[u8] = b"xxxxxx";
const TINY_PART_IN_BASE64: &str = "eA==";
const PART_PAST_THE_TINY_IN_BASE64: &str = "eHh4eHh4";
const ZEROS_PAST_THE_SCAN_SIZE: usize = 64 * 1024 * 1024;
const SCAN_SIZE_UNDER_THE_ZEROS: &str = "8388608";
const SCAN_SIZE_LEFT_INSIDE_THE_DROPPED_CHUNK: usize = 202_000;
const INCOMPRESSIBLE_DIR_STREAM: usize = 6 * 1024 * 1024;
const MOST_BLANK_LED_LINES_IN_A_ROW: usize = 256 * 1024;
const MOST_HEADER_BYTES: usize = 256 * 1024;
const MOST_CONTENT_HEADERS: usize = 1024;
const MOST_CONTENT_TYPE_ARGUMENTS: usize = 255;
const MOST_MIME_PARTS_KEPT: usize = 1024;

fn every_kind_databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        EVERY_KIND_FILE_TYPES.as_bytes(),
    )
    .unwrap();
    write_file(&databases.join("local.ndb"), DATABASE.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "every-kind").unwrap();
    (directory, compiled)
}

fn zlib_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn ole2_stream_declaring_beyond_every_limit() -> Vec<u8> {
    let (mut document, layout) =
        ole2_document_with_layout(&[Node::stream("Big", b"a stream declaring more")]);
    let declared = DECLARED_BEYOND_EVERY_LIMIT.to_le_bytes();
    let at = directory_entry_offset(layout, 1).saturating_add(DECLARED_SIZE_AT);
    document[at..at.saturating_add(declared.len())].copy_from_slice(&declared);
    document
}

fn incompressible(length: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn project_whose_text_is_64_mib() -> Vec<u8> {
    let module = compressed_of_repeated_chunks(
        &VBA_LINE.repeat(VBA_LINES_IN_A_CHUNK),
        LARGE_MODULE_BYTES / CHUNK_BYTES,
        VBA_LINE,
    );
    let module_named = Module {
        name: "Module1".to_owned(),
        source: Vec::new(),
    };
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&dir_stream("VBAProject", &[module_named])),
            ),
            Node::stream("Module1", &module),
        ],
    )])
}

fn mail_with_a_base64_part_of(decoded_bytes: usize) -> Vec<u8> {
    let line = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\n";
    let lines = decoded_bytes.div_ceil(54);
    format!(
        "{MAIL_HEAD}Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n{}",
        line.repeat(lines)
    )
    .into_bytes()
}

fn project_whose_dir_stream_fits_beside_the_archives_kept_above_it() -> Vec<u8> {
    let document = ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &incompressible(INCOMPRESSIBLE_DIR_STREAM)),
        ],
    )]);
    let inner = zip_archive(&[Member::deflated("document.doc", &document)]);
    zip_archive(&[Member::deflated("inner.zip", &inner)])
}

const MAIL_HEAD: &str = "From: a@example.com\nTo: b@example.com\nSubject: s\n";
const MAIL_BODY: &str = "\na plain body\n";
const PLAIN_TEXT: &str = "Content-Type: text/plain";
const FOLDED_HEADER_LINE: usize = 900;

fn mail_ending_in_blank_led_lines() -> Vec<u8> {
    format!(
        "{MAIL_HEAD}{PLAIN_TEXT}\nX-Fold: v\n{}{MAIL_BODY}",
        " a\n".repeat(MOST_BLANK_LED_LINES_IN_A_ROW)
    )
    .into_bytes()
}

fn mail_with_a_content_type_over_the_header_bytes() -> Vec<u8> {
    let folded = format!("\t{}\n", "a".repeat(FOLDED_HEADER_LINE - 1));
    let lines = MOST_HEADER_BYTES / FOLDED_HEADER_LINE + 1;
    format!(
        "{MAIL_HEAD}{PLAIN_TEXT}\n{}{MAIL_BODY}",
        folded.repeat(lines)
    )
    .into_bytes()
}

fn mail_with_too_many_content_headers() -> Vec<u8> {
    format!(
        "{MAIL_HEAD}{}{MAIL_BODY}",
        format!("{PLAIN_TEXT}\n").repeat(MOST_CONTENT_HEADERS + 1)
    )
    .into_bytes()
}

fn mail_with_too_many_content_type_arguments() -> Vec<u8> {
    format!(
        "{MAIL_HEAD}{PLAIN_TEXT}{}\n{MAIL_BODY}",
        ";x".repeat(MOST_CONTENT_TYPE_ARGUMENTS + 1)
    )
    .into_bytes()
}

fn mail_keeping_too_many_mime_parts() -> Vec<u8> {
    format!(
        "{MAIL_HEAD}MIME-Version: 1.0\nContent-Type: multipart/parallel; boundary=\"BB\"\n\npre\n{}--BB--\n",
        format!("--BB\n{PLAIN_TEXT}\n\na part\n").repeat(MOST_MIME_PARTS_KEPT)
    )
    .into_bytes()
}

type Scanned<'s> = dyn Fn(&[u8], &[&str]) -> (Vec<String>, Value) + 's;

fn scanned_with_every_match(
    directory: &Path,
    image: &Path,
    contents: &[u8],
    options: &[&str],
) -> (Vec<String>, Value) {
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    let objects = objects_with(directory, image, &all, contents);
    let every: Vec<String> = objects.iter().flat_map(detections).collect();
    (every, objects[0]["limits"].clone())
}

fn the_compressed_ole2_stream_cut_alerts_when_asked(requirement: &str, scanned: &Scanned<'_>) {
    let past_the_file_size = vec![b'A'; DECODED_PAST_THE_FILE_SIZE];
    let compressed_stream = [COMPRESSED_STREAM_HEADER, &zlib_stream(&past_the_file_size)].concat();
    let compressed_document = ole2_document(&[Node::stream("Compressed", &compressed_stream)]);
    let left_inside_the_dropped_chunk = compressed_document
        .len()
        .saturating_add(SCAN_SIZE_LEFT_INSIDE_THE_DROPPED_CHUNK)
        .to_string();
    for (options, name, alert) in [
        (
            vec!["--max-file-size", FILE_SIZE_UNDER_THE_DECODED],
            "file-size",
            "Heuristics.Limits.Exceeded.MaxFileSize",
        ),
        (
            vec!["--max-scan-size", SCAN_SIZE_UNDER_THE_DECODED],
            "scan-size",
            "Heuristics.Limits.Exceeded.MaxScanSize",
        ),
        (
            vec![
                "--max-file-size",
                FILE_SIZE_UNDER_THE_DECODED,
                "--max-scan-size",
                &left_inside_the_dropped_chunk,
            ],
            "scan-size",
            "Heuristics.Limits.Exceeded.MaxScanSize",
        ),
    ] {
        let mut alerting = vec!["--alert-exceeds-max"];
        alerting.extend_from_slice(&options);
        assert_eq!(
            scanned(&compressed_document, &alerting),
            (vec![alert.to_owned()], serde_json::json!([name])),
            "{requirement}: a compressed OLE2 stream cut under {options:?}, alerted when asked"
        );
        assert_eq!(
            scanned(&compressed_document, &options),
            (Vec::new(), serde_json::json!([name])),
            "{requirement}: a compressed OLE2 stream cut under {options:?}, not alerted unasked"
        );
    }
}

fn content_produced_past_a_limit_names_the_limit_it_passes(
    requirement: &str,
    scanned: &Scanned<'_>,
) {
    let limits_reached = |contents: &[u8], options: &[&str]| scanned(contents, options).1;
    assert_eq!(
        limits_reached(
            &project_whose_text_is_64_mib(),
            &[
                "--max-file-size",
                "33554432",
                "--max-scan-size",
                "134217728"
            ]
        ),
        serde_json::json!(["file-size"]),
        "{requirement}: a VBA project whose text passes the file-size limit"
    );
    assert_eq!(
        limits_reached(
            &mail_with_a_base64_part_of(MAIL_PART_PAST_THE_SCAN_SIZE),
            &["--max-scan-size", SCAN_SIZE_UNDER_THE_MAIL_PART]
        ),
        serde_json::json!(["scan-size"]),
        "{requirement}: a mail part decoded past the scan-size limit"
    );
    assert_eq!(
        limits_reached(
            &zip_archive(&[Member::deflated(
                "zeros",
                &vec![0u8; ZEROS_PAST_THE_SCAN_SIZE]
            )]),
            &[
                "--max-file-size",
                "0",
                "--max-scan-size",
                SCAN_SIZE_UNDER_THE_ZEROS
            ],
        ),
        serde_json::json!(["scan-size"]),
        "{requirement}: a ZIP member of zeros decoded past the scan-size limit with no file-size limit"
    );
}

fn a_normalised_view_of_at_most_five_bytes_is_admitted_like_any_other(requirement: &str) {
    let directory = scratch_directory("limits-named-for-a-short-normalised-view").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("text.ndb"), TEXT_DATABASE.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "text").unwrap();
    let its_length = TEXT_NORMALISED_TO_THREE_BYTES.len();
    for (scan_size_left, limits) in [
        (0, serde_json::json!(["scan-size"])),
        (3, serde_json::json!([])),
    ] {
        let scan_size = its_length.saturating_add(scan_size_left);
        assert_eq!(
            scanned_with_every_match(
                &directory,
                &compiled.image,
                TEXT_NORMALISED_TO_THREE_BYTES,
                &["--max-scan-size", &scan_size.to_string()],
            )
            .1,
            limits,
            "{requirement}: text normalised to 3 bytes, with {scan_size_left} bytes of scan size left"
        );
    }
}

fn a_part_of_at_most_five_bytes_reaches_no_size_limit(requirement: &str, scanned: &Scanned<'_>) {
    let limits_at_the_files_own_size = |contents: &[u8]| {
        let its_length = contents.len().to_string();
        scanned(contents, &["--max-scan-size", &its_length]).1
    };
    for (bytes, encoded, limits) in [
        (TINY_PART, TINY_PART_IN_BASE64, serde_json::json!([])),
        (
            PART_PAST_THE_TINY,
            PART_PAST_THE_TINY_IN_BASE64,
            serde_json::json!(["scan-size"]),
        ),
    ] {
        assert_eq!(
            limits_at_the_files_own_size(&zip_archive(&[Member::deflated("member", bytes)])),
            limits,
            "{requirement}: a ZIP member of {} bytes, with the scan size the archive's own",
            bytes.len()
        );
        assert_eq!(
            limits_at_the_files_own_size(&mail_with_a_base64_part_holding(encoded)),
            limits,
            "{requirement}: a mail part of {} bytes, with the scan size the message's own",
            bytes.len()
        );
    }
}

fn mail_with_a_base64_part_holding(encoded: &str) -> Vec<u8> {
    format!(
        "{MAIL_HEAD}Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n{encoded}\n"
    )
    .into_bytes()
}

fn the_mail_limits_are_named_without_an_alert(requirement: &str, scanned: &Scanned<'_>) {
    for (mail, name) in [
        (mail_ending_in_blank_led_lines(), "email-line-folds"),
        (
            mail_with_a_content_type_over_the_header_bytes(),
            "email-header-bytes",
        ),
        (mail_with_too_many_content_headers(), "email-headers"),
        (
            mail_with_too_many_content_type_arguments(),
            "email-mime-arguments",
        ),
        (mail_keeping_too_many_mime_parts(), "email-mime-parts"),
    ] {
        assert_eq!(
            scanned(&mail, &[]),
            (Vec::new(), serde_json::json!([name])),
            "{requirement}: a mail message read up to its {name} limit"
        );
    }
}

#[test]
fn content_a_limit_cuts_or_skips_is_named_among_the_limits_reached() {
    const REQUIREMENT: &str = "Content A Limit Cuts Or Skips Is Named Among The Limits Reached";
    let (directory, compiled) = every_kind_databases("limits-named-when-content-is-cut");
    let scanned = |contents: &[u8], options: &[&str]| {
        scanned_with_every_match(&directory, &compiled.image, contents, options)
    };
    let limits_reached = |contents: &[u8], options: &[&str]| {
        let mut alerting = vec!["--alert-exceeds-max"];
        alerting.extend_from_slice(options);
        let (every, limits) = scanned(contents, &alerting);
        assert_eq!(every, Vec::<String>::new(), "{REQUIREMENT}: no limit alert");
        limits
    };
    let past_the_file_size = vec![b'A'; DECODED_PAST_THE_FILE_SIZE];

    assert_eq!(
        limits_reached(
            &zip_archive(&[Member::deflated("member.txt", &past_the_file_size)]),
            &["--max-file-size", FILE_SIZE_UNDER_THE_DECODED],
        ),
        serde_json::json!(["file-size"]),
        "{REQUIREMENT}: a ZIP member decoded past the file-size limit"
    );
    assert_eq!(
        limits_reached(&ole2_stream_declaring_beyond_every_limit(), &[]),
        serde_json::json!(["file-size"]),
        "{REQUIREMENT}: an OLE2 stream declaring more than every limit"
    );
    content_produced_past_a_limit_names_the_limit_it_passes(REQUIREMENT, &scanned);
    a_part_of_at_most_five_bytes_reaches_no_size_limit(REQUIREMENT, &scanned);
    a_normalised_view_of_at_most_five_bytes_is_admitted_like_any_other(REQUIREMENT);
    let plain_document = ole2_document(&[Node::stream("Plain", b"a plain stream")]);
    let its_length = plain_document.len().to_string();
    assert_eq!(
        limits_reached(&plain_document, &["--max-scan-size", &its_length]),
        serde_json::json!(["scan-size"]),
        "{REQUIREMENT}: an OLE2 document using up the scan-size limit"
    );
    assert_eq!(
        limits_reached(
            b"<html><script>eval(\"x=1;y=2;\");</script></html>",
            &["--max-decoded-script-size", "4"],
        ),
        serde_json::json!(["decoded-script-size"]),
        "{REQUIREMENT}: a page's script cut by the decoded-script limit"
    );
    let project_beyond_the_held_bytes = ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &compressed(&vec![0u8; BEYOND_THE_HELD_PRODUCED_BYTES]),
            ),
        ],
    )]);
    assert_eq!(
        limits_reached(&project_beyond_the_held_bytes, &[]),
        serde_json::json!(["held-bytes"]),
        "{REQUIREMENT}: a VBA project whose dir stream decompresses past the held bytes"
    );
    assert_eq!(
        limits_reached(
            &project_whose_dir_stream_fits_beside_the_archives_kept_above_it(),
            &[]
        ),
        serde_json::json!([]),
        "{REQUIREMENT}: a VBA project inside two ZIP members, whose kept bytes leave its dir stream room, is read and names no limit"
    );

    the_compressed_ole2_stream_cut_alerts_when_asked(REQUIREMENT, &scanned);
    the_mail_limits_are_named_without_an_alert(REQUIREMENT, &scanned);
    a_regular_expression_skipped_for_size_is_named(REQUIREMENT);
}

fn a_regular_expression_skipped_for_size_is_named(requirement: &str) {
    let directory = scratch_directory("limits-named-for-a-regular-expression").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("local.ldb"),
        b"Test.Expression;Target:0;0&1;4d41524b;0/abc/\n",
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "expression").unwrap();
    let contents = b"MARK and no expression";
    let smaller = contents.len().saturating_sub(1).to_string();
    let limits = |options: &[&str]| {
        let mut alerting = options.to_vec();
        alerting.push("--alert-exceeds-max");
        let (every, limits) =
            scanned_with_every_match(&directory, &compiled.image, contents, &alerting);
        assert_eq!(every, Vec::<String>::new(), "{requirement}: no limit alert");
        limits
    };
    assert_eq!(
        limits(&["--largest-regular-expression-object", &smaller]),
        serde_json::json!(["regular-expression-object-size"]),
        "{requirement}: a regular expression whose trigger holds, skipped in a larger file"
    );
    assert_eq!(
        limits(&[]),
        serde_json::json!([]),
        "{requirement}: the same file within the limit"
    );
}

const GZIP_FILE_TYPES: &str = "0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ\n";
const PDF_FILE_TYPES: &str = "0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n";
const READ_TO_DECODE_NOTHING: usize = 8 * 1024 * 1024;
const DECODED_BEYOND_THE_HELD_ROOM: usize = 64 * 1024 * 1024;
const SPILLED_AT_NO_HELD_ROOM: usize = 2 * 1024 * 1024;
const FEWEST_DESCRIPTORS_TRIED: u32 = 4;
const MOST_DESCRIPTORS_TRIED: u32 = 64;
const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
const BYTES_DIGESTED_FOR_A_WORK_UNIT: u64 = 256;
const BYTES_READ_FOR_A_WORK_UNIT: u64 = 1024;
const ONE_MILLISECOND_OF_WORK: &str = "1";

fn gzip_databases(
    test: &str,
    hashes: Option<String>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), GZIP_FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), MARKS_DATABASE.as_bytes()).unwrap();
    if let Some(hashes) = hashes {
        write_file(&databases.join("local.hsb"), hashes.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "gzip").unwrap();
    (directory, compiled)
}

const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];

fn empty_stored_blocks(length: usize) -> Vec<u8> {
    let mut data = vec![0x78, 0x9c];
    while data.len() < length {
        data.extend_from_slice(EMPTY_STORED_BLOCK);
    }
    data
}

fn pdf_with_one_flate_stream(
    test: &str,
    data: &[u8],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), PDF_FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), MARKS_DATABASE.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "pdf").unwrap();
    let mut document = format!(
        "%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    document.extend_from_slice(data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    write_file(&directory.join("input.pdf"), &document).unwrap();
    (directory, compiled)
}

fn gzip_of(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn zeros_ending_in_the_last_mark() -> Vec<u8> {
    let mut contents = vec![0u8; DECODED_BEYOND_THE_HELD_ROOM];
    contents[DECODED_BEYOND_THE_HELD_ROOM.saturating_sub(LAST_MARK.len())..]
        .copy_from_slice(LAST_MARK);
    contents
}

const TINY_STEPS: usize = 20_000;
const BYTES_MATCHED_FOR_A_WORK_UNIT: u64 = 1;
const LEAST_WORK_UNITS_A_TINY_STEP_COUNTS: u64 = 4;
const EMPTY_GZIP_MEMBER: [u8; 20] = [
    0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
];
const FOUR_EMPTY_FIXED_BLOCKS: [u8; 5] = [0x02, 0x08, 0x20, 0x80, 0x00];

fn gzip_of_empty_members(members: usize) -> Vec<u8> {
    EMPTY_GZIP_MEMBER.repeat(members)
}

fn gzip_member_of_empty_fixed_blocks(blocks: usize) -> Vec<u8> {
    let mut member = EMPTY_GZIP_MEMBER[..10].to_vec();
    for _ in 0..blocks.div_ceil(4) {
        member.extend_from_slice(&FOUR_EMPTY_FIXED_BLOCKS);
    }
    member.extend_from_slice(&[0x03, 0x00]);
    member.extend_from_slice(&[0; 8]);
    member
}

fn bytes_as_u64(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap()
}

fn many_tiny_steps_count_and_reach_the_limit(
    image: &Path,
    directory: &Path,
    steps: &str,
    of_steps: fn(usize) -> Vec<u8>,
) {
    const REQUIREMENT: &str =
        "Every Stage That Works On Scanned Content Counts Against The Scan Work Limit";
    let fewer = directory.join(format!("{steps} fewer"));
    let more = directory.join(format!("{steps} more"));
    write_file(&fewer, &of_steps(TINY_STEPS)).unwrap();
    write_file(&more, &of_steps(TINY_STEPS.saturating_mul(2))).unwrap();
    let added_bytes = bytes_as_u64(
        of_steps(TINY_STEPS.saturating_mul(2))
            .len()
            .saturating_sub(of_steps(TINY_STEPS).len()),
    );
    let added_work =
        work_units_to_scan(image, &more).saturating_sub(work_units_to_scan(image, &fewer));
    let at_most_by_their_bytes = added_bytes.div_ceil(BYTES_MATCHED_FOR_A_WORK_UNIT);
    let least_for_the_steps =
        bytes_as_u64(TINY_STEPS).saturating_mul(LEAST_WORK_UNITS_A_TINY_STEP_COUNTS);
    assert!(
        added_work >= at_most_by_their_bytes.saturating_add(least_for_the_steps),
        "{REQUIREMENT}: {TINY_STEPS} more {steps} in {added_bytes} bytes counted {added_work} units"
    );
    let stopped = comparison_report_objects(
        image,
        &["--max-scan-time", ONE_MILLISECOND_OF_WORK],
        &more,
        directory,
    )
    .unwrap();
    assert_eq!(
        stopped[0]["limits"],
        serde_json::json!(["scan-time"]),
        "{REQUIREMENT}: {steps}"
    );
}

#[test]
fn every_stage_that_works_on_scanned_content_counts_against_the_scan_work_limit() {
    const REQUIREMENT: &str =
        "Every Stage That Works On Scanned Content Counts Against The Scan Work Limit";
    let decoded = zeros_ending_in_the_last_mark();
    let decoded_bytes = bytes_as_u64(decoded.len());
    let (directory, compiled) = gzip_databases("every-stage-counts", None);
    let raw = directory.join("raw");
    write_file(&raw, &decoded).unwrap();
    let compressed = directory.join("compressed");
    write_file(&compressed, &gzip_of(&decoded)).unwrap();

    let raw_work = work_units_to_scan(&compiled.image, &raw);
    let compressed_work = work_units_to_scan(&compiled.image, &compressed);
    let one_decode = decoded_bytes / BYTES_DECODED_FOR_A_WORK_UNIT;
    assert!(
        compressed_work >= raw_work + one_decode,
        "{REQUIREMENT}: the member's decoding counts beside matching it: {raw_work} raw, {compressed_work} compressed"
    );

    let digest_line = |size: usize| format!("{}:{size}:Test.Listed\n", "0".repeat(64));
    let (hashed_directory, hashing) = gzip_databases(
        "every-stage-counts-digests",
        Some(digest_line(decoded.len())),
    );
    let (_scratch, not_hashing) = gzip_databases(
        "every-stage-counts-no-digests",
        Some(digest_line(decoded.len() + 1)),
    );
    let hashed_raw = hashed_directory.join("raw");
    write_file(&hashed_raw, &decoded).unwrap();
    let digest_work = work_units_to_scan(&hashing.image, &hashed_raw)
        - work_units_to_scan(&not_hashing.image, &hashed_raw);
    let one_digest = decoded_bytes / BYTES_DIGESTED_FOR_A_WORK_UNIT;
    assert!(
        digest_work >= one_digest
            && digest_work <= one_digest + decoded_bytes / BYTES_READ_FOR_A_WORK_UNIT + 1,
        "{REQUIREMENT}: one SHA-256 of {decoded_bytes} bytes counted {digest_work}"
    );

    let decodes_to_nothing = empty_stored_blocks(READ_TO_DECODE_NOTHING);
    let (pdf_directory, pdf) =
        pdf_with_one_flate_stream("every-stage-counts-pdf-filters", &decodes_to_nothing);
    let input = pdf_directory.join("input.pdf");
    let read_by_the_filter = bytes_as_u64(decodes_to_nothing.len());
    let filter_work = work_units_to_scan(&pdf.image, &input);
    assert!(
        filter_work >= read_by_the_filter / BYTES_DECODED_FOR_A_WORK_UNIT,
        "{REQUIREMENT}: a filter reading {read_by_the_filter} bytes that decode to nothing counted {filter_work}"
    );

    many_tiny_steps_count_and_reach_the_limit(
        &compiled.image,
        &directory,
        "empty members",
        gzip_of_empty_members,
    );
    many_tiny_steps_count_and_reach_the_limit(
        &compiled.image,
        &directory,
        "empty fixed blocks",
        gzip_member_of_empty_fixed_blocks,
    );

    let scanned = |milliseconds: &str| {
        let objects = comparison_report_objects(
            &compiled.image,
            &["--every-match", "--max-scan-time", milliseconds],
            &compressed,
            &directory,
        )
        .unwrap();
        let mut found: Vec<String> = objects.iter().flat_map(detections).collect();
        found.dedup();
        (found, objects[0]["limits"].clone())
    };
    assert_eq!(
        scanned(ONE_MILLISECOND_OF_WORK),
        (Vec::<String>::new(), serde_json::json!(["scan-time"])),
        "{REQUIREMENT}"
    );
    assert_eq!(
        scanned("0"),
        (
            vec!["Test.Last.UNOFFICIAL".to_owned()],
            serde_json::json!([])
        ),
        "{REQUIREMENT}"
    );
}

fn native_report(image: &Path, input: &Path, setting: &str) -> (Value, Value) {
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg(setting)
        .arg(input))
    .unwrap();
    let lines: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut from_the_end = lines.into_iter().rev();
    let ending = from_the_end.next().unwrap();
    let report = from_the_end.next().unwrap();
    (report, ending)
}

fn scan_record_short_of_descriptors(image: &Path, input: &Path) -> Option<Value> {
    (FEWEST_DESCRIPTORS_TRIED..=MOST_DESCRIPTORS_TRIED).find_map(|descriptors| {
        let output = Command::new("sh")
            .env_clear()
            .arg("-c")
            .arg(r#"ulimit -n "$0" && exec "$@""#)
            .arg(descriptors.to_string())
            .arg(&release_binaries().unwrap().debar)
            .arg("scan")
            .arg("--image")
            .arg(image)
            .arg("--memory.produced-bytes=0B")
            .arg("--threads.scans=1")
            .arg(input)
            .output()
            .unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|record| record["error"]["kind"] == "spill-short")
    })
}

#[test]
fn a_scan_that_leaves_content_unscanned_is_never_reported_as_nothing_found() {
    const REQUIREMENT: &str =
        "A Scan That Leaves Content Unscanned Is Never Reported As Nothing Found";
    let (directory, compiled) = gzip_databases("never-nothing-found", None);
    let input = directory.join("zeros");
    write_file(&input, &gzip_of(&vec![0u8; DECODED_BEYOND_THE_HELD_ROOM])).unwrap();

    let (stopped, stopped_ending) =
        native_report(&compiled.image, &input, "--limits.scan-work=1ms");
    assert_eq!(stopped["verdict"], "NotWhollyScanned", "{REQUIREMENT}");
    assert_eq!(
        stopped["limits"],
        serde_json::json!(["ScanTime"]),
        "{REQUIREMENT}"
    );
    assert_eq!(stopped_ending["ending"], "limit-reached", "{REQUIREMENT}");

    let (whole, whole_ending) =
        native_report(&compiled.image, &input, "--limits.scan-work=unbounded");
    assert_eq!(whole["verdict"], "NothingFound", "{REQUIREMENT}");
    assert_eq!(whole_ending["ending"], "complete", "{REQUIREMENT}");

    let five_bytes = directory.join("five-bytes");
    write_file(&five_bytes, b"zeros").unwrap();
    let (never_scanned, never_scanned_ending) =
        native_report(&compiled.image, &five_bytes, "--limits.scan-work=unbounded");
    assert_eq!(never_scanned["verdict"], "NothingFound", "{REQUIREMENT}");
    assert_eq!(never_scanned_ending["ending"], "complete", "{REQUIREMENT}");

    let (too_deep, too_deep_ending) = native_report(&compiled.image, &input, "--limits.depth=0");
    assert_eq!(too_deep["verdict"], "NotWhollyScanned", "{REQUIREMENT}");
    assert_eq!(
        too_deep["limits"],
        serde_json::json!(["DeepestLevel"]),
        "{REQUIREMENT}"
    );
    assert_eq!(too_deep_ending["ending"], "limit-reached", "{REQUIREMENT}");

    let (failed, failed_ending) =
        native_report(&compiled.image, &input, "--limits.reads-per-scanned-byte=0");
    assert_eq!(failed["verdict"], "NotWhollyScanned", "{REQUIREMENT}");
    assert_eq!(failed_ending["ending"], "incomplete", "{REQUIREMENT}");

    let spilled = directory.join("spilled-zeros");
    write_file(&spilled, &gzip_of(&vec![0u8; SPILLED_AT_NO_HELD_ROOM])).unwrap();
    let short = scan_record_short_of_descriptors(&compiled.image, &spilled)
        .unwrap_or_else(|| panic!("{REQUIREMENT}: no descriptor limit left the spill short"));
    assert_eq!(short.get("verdict"), None, "{REQUIREMENT}: {short}");
    assert_eq!(short["error"]["retryable"], true, "{REQUIREMENT}: {short}");

    let reference = comparison_report_with(
        &compiled.image,
        &["--max-scan-time", ONE_MILLISECOND_OF_WORK],
        &input,
        &directory,
    )
    .unwrap();
    assert_eq!(reference["verdict"], "nothing_found", "{REQUIREMENT}");
    assert_eq!(
        reference["limits"],
        serde_json::json!(["scan-time"]),
        "{REQUIREMENT}"
    );
}

const SIGNATURES_SHARING_EVERY_BYTE: usize = 400;
const SHARED_BYTE: u8 = b'A';
const SHARED_BYTES_FILE: usize = 1024 * 1024;
const COUNTED_SHARED_BYTES_FILE: usize = 16 * 1024;
const COUNTED_SCAN_TIME_MILLISECONDS: u64 = 1_000;
const WORK_IN_A_MILLISECOND: u64 = 31_590;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 42;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 24;

fn signatures_sharing_every_byte(directory: &Path) -> CompiledImage {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    let mut signatures = String::new();
    for gap in 1..=SIGNATURES_SHARING_EVERY_BYTE {
        writeln!(
            signatures,
            "Test.Shared{gap}:0:*:{}{}42",
            "41".repeat(16),
            "??".repeat(gap)
        )
        .unwrap();
    }
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    compile(&databases, directory, "signatures-sharing-every-byte").unwrap()
}

fn instructions_to_report(image: &Path, options: &[&str], input: &Path, into: &Path) -> u64 {
    let profile = into.join("callgrind.out");
    run(acceptance::instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .args(options)
        .arg(input)
        .arg(into.join("counted-report.jsonl")))
    .unwrap();
    instructions_in(&profile)
}

fn instructions_in(profile: &Path) -> u64 {
    std::fs::read_to_string(profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn matching_counts_every_signature_candidate_it_checks_against_the_scan_work_limit() {
    const REQUIREMENT: &str =
        "Matching Counts Every Signature Candidate It Checks Against The Scan Work Limit";
    let directory = scratch_directory("signatures-sharing-every-byte").unwrap();
    let compiled = signatures_sharing_every_byte(&directory);
    let shared = directory.join("shared");
    write_file(&shared, &vec![SHARED_BYTE; SHARED_BYTES_FILE]).unwrap();
    let counted = directory.join("counted");
    write_file(&counted, &vec![SHARED_BYTE; COUNTED_SHARED_BYTES_FILE]).unwrap();
    let small = directory.join("small");
    write_file(&small, b"a small clean file to scan\n").unwrap();
    let limit = COUNTED_SCAN_TIME_MILLISECONDS.to_string();
    let limited = ["--max-scan-time", limit.as_str()];

    let at_the_default = comparison_report_with(&compiled.image, &[], &shared, &directory).unwrap();
    let counted_report =
        comparison_report_with(&compiled.image, &limited, &counted, &directory).unwrap();
    let scanning = instructions_to_report(&compiled.image, &limited, &counted, &directory);
    let scanning_small = instructions_to_report(&compiled.image, &limited, &small, &directory);

    assert_eq!(
        at_the_default["limits"],
        serde_json::json!(["scan-time"]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        counted_report["limits"],
        serde_json::json!(["scan-time"]),
        "{REQUIREMENT}"
    );
    let limit_work = COUNTED_SCAN_TIME_MILLISECONDS * WORK_IN_A_MILLISECOND;
    let allowed = limit_work * LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK
        ..=limit_work * MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK;
    let spent = scanning.saturating_sub(scanning_small);
    assert!(
        allowed.contains(&spent),
        "{REQUIREMENT}: {spent} instructions past a small file's {scanning_small}, between {allowed:?}"
    );
}

const ORDINARY_PROGRAM_LENGTH: u32 = 15 * 1024 * 1024;
const ORDINARY_PROGRAM_HEADERS: u32 = 0x400;
const ORDINARY_PROGRAM_FILE_ALIGNMENT: u32 = 0x200;
const ORDINARY_PROGRAM_SECTION_ALIGNMENT: u32 = 0x1000;
const ORDINARY_PROGRAM_SEED: u64 = 0x6f72_6469_6e61_7279;
const CALL_OPCODE: u8 = 0xe8;
const MOVE_IMMEDIATE_OPCODES: [u8; 8] = [0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf];
const MOVE_FROM_FRAME: [u8; 2] = [0x8b, 0x45];
const SHORTEST_PADDING: u64 = 64;
const PADDING_LENGTHS: u64 = 448;
const PADDING_ONE_IN: u64 = 64;
const DEFAULT_SCAN_TIME_WORK_SHARE: u64 = 5;

struct ProgramContent(u64);

impl ProgramContent {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn instructions(&mut self, length: usize) -> Vec<u8> {
        let mut code = Vec::with_capacity(length);
        while code.len() < length {
            let drawn = self.next();
            let [_, low, high, ..] = drawn.to_le_bytes();
            let move_immediate = MOVE_IMMEDIATE_OPCODES[usize::from(high % 8)];
            match drawn % 16 {
                0..=2 => code.extend([CALL_OPCODE, low, high, 0, 0]),
                3 | 4 => code.extend([move_immediate, low, 0, 0, 0]),
                5 => code.extend([MOVE_FROM_FRAME[0], MOVE_FROM_FRAME[1], low]),
                6 if (drawn >> 20).is_multiple_of(PADDING_ONE_IN) => {
                    let padding = SHORTEST_PADDING.saturating_add((drawn >> 8) % PADDING_LENGTHS);
                    code.extend(std::iter::repeat_n(0, usize::try_from(padding).unwrap()));
                }
                _ => code.extend(&drawn.to_le_bytes()[1..5]),
            }
        }
        code.truncate(length);
        code
    }
}

fn ordinary_windows_program() -> Vec<u8> {
    let raw_size = ORDINARY_PROGRAM_LENGTH
        .saturating_sub(ORDINARY_PROGRAM_HEADERS)
        .next_multiple_of(ORDINARY_PROGRAM_FILE_ALIGNMENT);
    let mut program = WindowsExecutable {
        entry_point_address: ORDINARY_PROGRAM_SECTION_ALIGNMENT,
        section_alignment: ORDINARY_PROGRAM_SECTION_ALIGNMENT,
        file_alignment: ORDINARY_PROGRAM_FILE_ALIGNMENT,
        headers_size: ORDINARY_PROGRAM_HEADERS,
        sections: vec![WindowsSection {
            virtual_address: ORDINARY_PROGRAM_SECTION_ALIGNMENT,
            virtual_size: raw_size,
            raw_pointer: ORDINARY_PROGRAM_HEADERS,
            raw_size,
        }],
        length: usize::try_from(ORDINARY_PROGRAM_LENGTH).unwrap(),
    }
    .bytes();
    let headers = usize::try_from(ORDINARY_PROGRAM_HEADERS).unwrap();
    let contents =
        ProgramContent(ORDINARY_PROGRAM_SEED).instructions(program.len().saturating_sub(headers));
    program[headers..].copy_from_slice(&contents);
    program
}

fn measured_scan(image: &Path, input: &Path) -> Value {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    serde_json::from_slice(&measured).unwrap()
}

#[test]
fn an_ordinary_windows_program_of_15_mb_is_scanned_to_its_end_within_a_fifth_of_the_default_scan_work_limit()
 {
    const REQUIREMENT: &str = "An Ordinary Windows Program Of 15 MB Is Scanned To Its End Within A Fifth Of The Default Scan Work Limit";
    let directory = scratch_directory("ordinary-windows-program").unwrap();
    let official = acceptance::official_image().unwrap();
    let program = directory.join("ordinary.exe");
    write_file(&program, &ordinary_windows_program()).unwrap();
    let slices = acceptance::scan_speed::benchmark_slices(&directory.join("slices")).unwrap();
    let corpus_files = slices
        .into_iter()
        .filter(|(kind, _)| kind == "html" || kind == "pe")
        .flat_map(|(_, files)| files);
    let most_work = DEFAULT_SCAN_TIME_WORK / DEFAULT_SCAN_TIME_WORK_SHARE;

    let report = comparison_report(&official.image, &program, &directory).unwrap();
    assert_eq!(report["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}");
    assert_eq!(report["limits"], serde_json::json!([]), "{REQUIREMENT}");
    for input in std::iter::once(program).chain(corpus_files) {
        let measured = measured_scan(&official.image, &input);
        assert_eq!(
            measured["cut_by_the_scan_time_limit"],
            0,
            "{REQUIREMENT}: {}",
            input.display()
        );
        let work = measured["work_units"].as_u64().unwrap();
        assert!(
            work <= most_work,
            "{REQUIREMENT}: {} took {work} units of work, at most {most_work}",
            input.display()
        );
    }
}

mod content_cost {
    use std::path::Path;

    use acceptance::scan_time_envelope::most_instructions_for;
    use acceptance::{compile, instructions_to_measure_scan, scratch_directory, write_file};

    use super::costliest_inputs::{COSTLIEST_INPUTS, FILE_TYPES};
    use super::work_units_to_scan;

    const REQUIREMENT: &str = "No Format's Content Costs More Than Twice What It Is Charged";
    const PATTERN: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
    const SMALL_CLEAN_FILE: &[u8] = b"a small clean file of text\n";

    fn spent_and_charged(image: &Path, input: &Path, directory: &Path) -> (u64, u64) {
        let instructions = instructions_to_measure_scan(
            image,
            std::slice::from_ref(&input.to_path_buf()),
            directory,
        )
        .unwrap();
        (instructions, work_units_to_scan(image, input))
    }

    #[test]
    fn no_formats_content_costs_more_than_twice_what_it_is_charged() {
        let directory = scratch_directory("content-cost").unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
        write_file(&databases.join("local.ndb"), PATTERN.as_bytes()).unwrap();
        let compiled = compile(&databases, &directory, "content-cost").unwrap();
        let small = directory.join("small");
        write_file(&small, SMALL_CLEAN_FILE).unwrap();
        let (small_spent, small_charged) = spent_and_charged(&compiled.image, &small, &directory);
        let mut measured = Vec::new();
        let mut overspent = Vec::new();
        for costly in COSTLIEST_INPUTS {
            eprintln!("measuring {} of {}", costly.format, costly.input);
            let file = (costly.build)();
            let input = directory.join("cost-input");
            write_file(&input, &file).unwrap();
            let (spent, charged) = spent_and_charged(&compiled.image, &input, &directory);
            let spent = spent.saturating_sub(small_spent);
            let charged = charged.saturating_sub(small_charged);
            let line = format!(
                "{} of {}: {spent} instructions spent, {charged} units charged ({} bytes)",
                costly.format,
                costly.input,
                file.len()
            );
            if spent > most_instructions_for(charged) {
                overspent.push(line.clone());
            }
            measured.push(line);
        }
        println!("{}", measured.join("\n"));
        assert_eq!(overspent, Vec::<String>::new(), "{REQUIREMENT}");
    }
}

mod content_cost_by_size {
    #![allow(clippy::arithmetic_side_effects)]

    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use acceptance::scan_time_envelope::INSTRUCTIONS_A_UNIT_STANDS_FOR;
    use acceptance::{compile, instructions_to_measure_scan, scratch_directory, write_file};

    use super::costliest_inputs::FILE_TYPES;
    use super::costs_by_size::{self, Kind, SIZES, Shape};
    use super::work_units_to_scan;

    const MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 70;
    const MOST_INSTRUCTIONS_A_UNIT_OF_AN_ORDINARY_FILE_STANDS_FOR: u64 = 55;
    const FEWEST_INSTRUCTIONS_A_UNIT_OF_ORDINARY_CONTENT_STANDS_FOR: u64 = 20;
    const MOST_INSTRUCTIONS_A_UNIT_GROWS_BY_AS_THE_SIZE_DOUBLES: u64 = 10;
    const FEWEST_INSTRUCTIONS_FOR_A_BYTE_DECODED: u64 = 1;
    const MEASURED_AT_ONCE: usize = 4;
    const SMALL_CLEAN_FILE: &[u8] = b"a small clean file of text\n";
    const NO_MATCH: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";

    const REQUIREMENT: &str =
        "LZMA, PPMd And MSZIP Content Costs No More Than It Is Charged At Any Size";
    #[derive(Clone, Copy)]
    struct Cost {
        instructions: u64,
        units: u64,
    }

    impl Cost {
        const fn above(self, small: Self) -> Self {
            Self {
                instructions: self.instructions.saturating_sub(small.instructions),
                units: self.units.saturating_sub(small.units),
            }
        }

        fn instructions_a_unit(self) -> u64 {
            self.instructions / self.units.max(1)
        }
    }

    fn cost_of_scanning(image: &Path, directory: &Path, file: &[u8]) -> Cost {
        std::fs::create_dir_all(directory).unwrap();
        let input = directory.join("input");
        write_file(&input, file).unwrap();
        let instructions =
            instructions_to_measure_scan(image, std::slice::from_ref(&input), directory).unwrap();
        let units = work_units_to_scan(image, &input);
        std::fs::remove_file(&input).unwrap();
        Cost {
            instructions,
            units,
        }
    }

    fn faults(shape: &Shape, costs: [Cost; SIZES.len()]) -> Vec<String> {
        let [smallest, before_the_largest, largest] = costs;
        let a_unit = costs.map(Cost::instructions_a_unit);
        let most = match shape.kind {
            Kind::Ordinary | Kind::OrdinarySmallFiles => {
                MOST_INSTRUCTIONS_A_UNIT_OF_AN_ORDINARY_FILE_STANDS_FOR
            }
            Kind::Hostile => MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR,
        };
        let fewest = match shape.kind {
            Kind::Ordinary => FEWEST_INSTRUCTIONS_A_UNIT_OF_ORDINARY_CONTENT_STANDS_FOR,
            Kind::OrdinarySmallFiles | Kind::Hostile => 0,
        };
        let added = u64::try_from(SIZES[SIZES.len() - 1] - SIZES[0]).unwrap();
        let least_units =
            added * FEWEST_INSTRUCTIONS_FOR_A_BYTE_DECODED / INSTRUCTIONS_A_UNIT_STANDS_FOR;
        [
            (
                a_unit.iter().any(|instructions| *instructions > most),
                "undercharged",
            ),
            (
                a_unit.iter().any(|instructions| *instructions < fewest),
                "overcharged",
            ),
            (
                largest.instructions_a_unit()
                    > before_the_largest.instructions_a_unit()
                        + MOST_INSTRUCTIONS_A_UNIT_GROWS_BY_AS_THE_SIZE_DOUBLES,
                "charged less and less as it grows",
            ),
            (
                largest.units.saturating_sub(smallest.units) < least_units,
                "not decoded to its end",
            ),
        ]
        .into_iter()
        .filter(|(at_fault, _)| *at_fault)
        .map(|(_, fault)| format!("{}: {fault}: {a_unit:?} instructions a unit", shape.named))
        .collect()
    }

    fn assert_charged_for_what_they_cost(shapes: &[Shape], named: &str) {
        let directory = scratch_directory(named).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
        let image: PathBuf = compile(&databases, &directory, "loose").unwrap().image;
        let small = cost_of_scanning(&image, &directory.join("small"), SMALL_CLEAN_FILE);
        let next = AtomicUsize::new(0);
        let measured_in_turn = |own: PathBuf| {
            let mut found = Vec::new();
            while let Some(shape) = shapes.get(next.fetch_add(1, Ordering::Relaxed)) {
                let costs = SIZES
                    .map(|size| cost_of_scanning(&image, &own, &(shape.build)(size)).above(small));
                found.extend(faults(shape, costs));
            }
            found
        };
        let found: Vec<String> = std::thread::scope(|scope| {
            let measuring: Vec<_> = (0..MEASURED_AT_ONCE)
                .map(|at| {
                    let own = directory.join(at.to_string());
                    scope.spawn(|| measured_in_turn(own))
                })
                .collect();
            measuring
                .into_iter()
                .flat_map(|measured| measured.join().unwrap())
                .collect()
        });
        assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}");
    }

    #[test]
    fn lzma_that_is_kept_is_charged_for_what_it_costs_at_every_size() {
        assert_charged_for_what_they_cost(costs_by_size::LZMA_KEPT, "costs-of-lzma-kept");
    }

    #[test]
    fn lzma_that_is_thrown_away_is_charged_for_what_it_costs_at_every_size() {
        assert_charged_for_what_they_cost(
            costs_by_size::LZMA_THROWN_AWAY,
            "costs-of-lzma-thrown-away",
        );
    }

    #[test]
    fn seven_zip_archives_are_charged_for_what_they_cost_at_every_size() {
        assert_charged_for_what_they_cost(costs_by_size::SEVEN_ZIP, "costs-of-7z");
    }

    #[test]
    fn ppmd_is_charged_for_what_it_costs_at_every_size() {
        assert_charged_for_what_they_cost(costs_by_size::PPMD, "costs-of-ppmd");
    }

    #[test]
    fn programs_packed_by_lzma_are_charged_for_what_they_cost_at_every_size() {
        assert_charged_for_what_they_cost(costs_by_size::PROGRAMS, "costs-of-packed-programs");
    }

    #[test]
    fn mszip_folders_are_charged_for_what_they_cost_at_every_size() {
        assert_charged_for_what_they_cost(costs_by_size::MSZIP, "costs-of-mszip");
    }
}

mod pdf_object_cost {
    #![allow(clippy::arithmetic_side_effects)]

    use std::path::Path;

    use acceptance::scan_time_envelope::INSTRUCTIONS_A_UNIT_STANDS_FOR;
    use acceptance::{compile, instructions_to_measure_scan, scratch_directory, write_file};

    use super::work_units_to_scan;

    const REQUIREMENT: &str =
        "Reading A PDF Of Many Small Objects Never Costs More Than It Is Charged";
    const FILE_TYPES: &str = "0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n";
    const PATTERN: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
    const SMALL_CLEAN_FILE: &[u8] = b"a small clean file of text\n";
    const OBJECTS: u32 = 2000;
    const NAMES_IN_A_LARGE_DICTIONARY: u32 = 40;

    fn many_names() -> String {
        (1..=NAMES_IN_A_LARGE_DICTIONARY)
            .map(|name| format!("/K{name} {name}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn pdf_of(object: impl Fn(u32) -> String) -> Vec<u8> {
        let mut document = String::from("%PDF-1.5\n");
        for number in 10..10 + OBJECTS {
            document.push_str(&object(number));
        }
        document.push_str("trailer\n<< /Root 1 0 R >>\n%%EOF\n");
        document.into_bytes()
    }

    fn cases() -> Vec<(&'static str, Vec<u8>)> {
        let names = many_names();
        vec![
            (
                "PDF of objects with no dictionary",
                pdf_of(|number| format!("{number} 0 obj\n1\nendobj\n")),
            ),
            (
                "PDF of objects with a one-name dictionary",
                pdf_of(|number| format!("{number} 0 obj\n<< /A 1 >>\nendobj\n")),
            ),
            (
                "PDF of objects with a dictionary of 40 names",
                pdf_of(|number| format!("{number} 0 obj\n<< {names} >>\nendobj\n")),
            ),
            (
                "PDF of objects with a one-byte stream",
                pdf_of(|number| {
                    format!("{number} 0 obj\n<< /Length 1 >>\nstream\nX\nendstream\nendobj\n")
                }),
            ),
            (
                "PDF of objects with a one-byte stream after a dictionary of 40 names",
                pdf_of(|number| {
                    format!(
                        "{number} 0 obj\n<< /Length 1 {names} >>\nstream\nX\nendstream\nendobj\n"
                    )
                }),
            ),
        ]
    }

    fn spent_and_charged(image: &Path, input: &Path, directory: &Path) -> (u64, u64) {
        let instructions = instructions_to_measure_scan(
            image,
            std::slice::from_ref(&input.to_path_buf()),
            directory,
        )
        .unwrap();
        (instructions, work_units_to_scan(image, input))
    }

    #[test]
    fn reading_a_pdf_of_many_small_objects_never_costs_more_than_it_is_charged() {
        let directory = scratch_directory("pdf-object-cost").unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
        write_file(&databases.join("local.ndb"), PATTERN.as_bytes()).unwrap();
        let compiled = compile(&databases, &directory, "pdf-object-cost").unwrap();
        let small = directory.join("small");
        write_file(&small, SMALL_CLEAN_FILE).unwrap();
        let (small_spent, small_charged) = spent_and_charged(&compiled.image, &small, &directory);
        let mut overspent = Vec::new();
        for (name, file) in cases() {
            let input = directory.join("cost-input");
            write_file(&input, &file).unwrap();
            let (spent, charged) = spent_and_charged(&compiled.image, &input, &directory);
            let spent = spent.saturating_sub(small_spent);
            let charged = charged.saturating_sub(small_charged);
            if spent > charged * INSTRUCTIONS_A_UNIT_STANDS_FOR {
                overspent.push(format!(
                    "{name}: {spent} instructions spent, {charged} units charged ({} bytes)",
                    file.len()
                ));
            }
        }
        assert_eq!(overspent, Vec::<String>::new(), "{REQUIREMENT}");
    }
}

mod pdf_script_cost {
    #![allow(clippy::arithmetic_side_effects)]

    use std::path::Path;

    use acceptance::{compile, instructions_to_measure_scan, scratch_directory, write_file};

    use super::work_units_to_scan;

    const REQUIREMENT: &str =
        "Finding A PDF's Scripts And References Takes Work In Proportion To The Document";
    const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
    const FILE_TYPES: &str = "0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF\n";
    const PATTERN: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
    const SMALL_CLEAN_FILE: &[u8] = b"a small clean file of text\n";
    const NAMES: usize = 10_000;
    const NAMES_WHOSE_TEXT_IS_ADMITTED: usize = 2_000;
    const ROUNDED_BY_AT_MOST_ONE_PART_IN: u64 = 50;

    type Shape = (&'static str, fn(usize) -> String);

    const A_SCRIPT_BEFORE_THE_REST_OF_ITS_LINE: fn(usize) -> String =
        |names| "/JavaScript/JS<41>%".repeat(names) + "\n1";

    const SHAPES: [Shape; 13] = [
        ("names with no script", |names| "/JavaScript ".repeat(names)),
        ("names before one script", |names| {
            "/JavaScript ".repeat(names) + "/JS (1)"
        }),
        ("literal strings that never close", |names| {
            "/JavaScript/JS(".repeat(names)
        }),
        ("hexadecimal strings that never close", |names| {
            "/JavaScript/JS<41 ".repeat(names)
        }),
        ("scripts with nothing closing after them", |names| {
            "/JavaScript/JS<41>".repeat(names)
        }),
        ("names on one line of comment", |names| {
            "/JavaScript/JS%".repeat(names) + "\n1"
        }),
        ("references on one line of comment", |names| {
            "/Contents %".repeat(names) + "\n1 0 R"
        }),
        ("references sharing a long number", |names| {
            "/Contents %".repeat(names) + "\n" + &"0".repeat(12 * names) + " 0 R"
        }),
        ("references sharing a long generation", |names| {
            "/Contents 1%".repeat(names) + "\n" + &"0".repeat(12 * names) + " R"
        }),
        (
            "references sharing the spaces after a generation",
            |names| "/Contents 1%".repeat(names) + "\n0" + &" ".repeat(12 * names) + "R",
        ),
        ("references sharing a token after a generation", |names| {
            "/Contents 1%".repeat(names) + "\n0 " + &"x".repeat(12 * names)
        }),
        (
            "scripts whose text would be refused",
            A_SCRIPT_BEFORE_THE_REST_OF_ITS_LINE,
        ),
        ("scripts of one character", |names| {
            "/JavaScript/JS(1)".repeat(names)
        }),
    ];

    fn pdf_of(shape: fn(usize) -> String, names: usize) -> Vec<u8> {
        format!(
            "%PDF-1.5\n1 0 obj\n<</S/JavaScript {}>>\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF\n",
            shape(names)
        )
        .into_bytes()
    }

    #[test]
    fn finding_a_pdfs_scripts_and_references_takes_work_in_proportion_to_the_document() {
        let directory = scratch_directory("pdf-script-cost").unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
        write_file(&databases.join("local.ndb"), PATTERN.as_bytes()).unwrap();
        let image = compile(&databases, &directory, "pdf-script-cost")
            .unwrap()
            .image;
        let input = directory.join("cost-input");
        let spent_and_charged = |file: &[u8]| -> (u64, u64) {
            write_file(&input, file).unwrap();
            let instructions = instructions_to_measure_scan(
                &image,
                std::slice::from_ref(&input.clone()),
                Path::new(&*directory),
            )
            .unwrap();
            (instructions, work_units_to_scan(&image, &input))
        };
        let (small_spent, small_charged) = spent_and_charged(SMALL_CLEAN_FILE);
        let mut failures = Vec::new();
        for (name, shape) in SHAPES {
            let [half, whole] = [NAMES / 2, NAMES].map(|names| {
                let (spent, charged) = spent_and_charged(&pdf_of(shape, names));
                (
                    spent.saturating_sub(small_spent),
                    charged.saturating_sub(small_charged),
                )
            });
            println!("{name}: {half:?} then {whole:?} (instructions, units)");
            if whole.0 > whole.1 * INSTRUCTIONS_A_UNIT_STANDS_FOR {
                failures.push(format!(
                    "{name}: {whole:?} instructions spent and units charged"
                ));
            }
            if whole.1 > 2 * half.1 + half.1 / ROUNDED_BY_AT_MOST_ONE_PART_IN {
                failures.push(format!(
                    "{name}: {} units charged, {} for half as many",
                    whole.1, half.1
                ));
            }
        }
        let (spent, charged) = spent_and_charged(&pdf_of(
            A_SCRIPT_BEFORE_THE_REST_OF_ITS_LINE,
            NAMES_WHOSE_TEXT_IS_ADMITTED,
        ));
        println!("scripts whose text is admitted: ({spent}, {charged}) (instructions, units)");
        if spent.saturating_sub(small_spent)
            > charged.saturating_sub(small_charged) * INSTRUCTIONS_A_UNIT_STANDS_FOR
        {
            failures.push(format!(
                "scripts whose text is admitted: {spent} instructions spent, {charged} units charged"
            ));
        }
        assert_eq!(failures, Vec::<String>::new(), "{REQUIREMENT}");
    }
}

mod object_cost {
    #![allow(clippy::arithmetic_side_effects)]

    use std::fmt::Write as _;
    use std::path::Path;

    use acceptance::bzip2_files::bzip2_file;
    use acceptance::cabinet::{self, Compression, cabinet};
    use acceptance::ole2_document::{Node, ole2_document};
    use acceptance::rtf_document::{embedding, hex, ole1_object, package};
    use acceptance::seven_zip_archive::{self as seven_zip, Archive, Method, seven_zip_archive};
    use acceptance::tar_archive::{self, tar_archive};
    use acceptance::windows_executable::{WindowsExecutable, WindowsSection};
    use acceptance::xz_files::{Check, xz_file};
    use acceptance::zip_archive::{Member, deflate, zip_archive};
    use acceptance::{instructions_to_measure_scan, scratch_directory, write_file};
    use base64ct::{Base64, Encoding as _};
    use sha2::{Digest as _, Sha256};

    use super::costliest_inputs::rar_archive::{self, Format, rar_archive};
    use super::cpio_archive::{self, Variant, cpio_archive};
    use super::work_units_to_scan;

    const REQUIREMENT: &str =
        "Taking Up The Objects A File Holds Never Costs More Than Twice What It Is Charged";
    const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
    const MOST_TIMES_WHAT_IS_CHARGED: u64 = 2;
    const SMALL_CLEAN_FILE: &[u8] = b"a small clean file to scan\n";
    const OBJECTS: usize = 200;
    const LARGE_OBJECTS: usize = 20;
    const MARKS: usize = 4_000;
    const LONGEST_NAME: usize = 60_000;

    type Object = fn(usize) -> Vec<u8>;
    type Holder = fn(&[Vec<u8>]) -> Vec<u8>;

    fn random_bytes(seed: usize, length: usize) -> Vec<u8> {
        (0..)
            .flat_map(|block: usize| Sha256::digest(format!("{seed} {block}")).to_vec())
            .take(length)
            .collect()
    }

    fn text(index: usize) -> Vec<u8> {
        format!("a few words of text number {index}\n").into_bytes()
    }

    fn gzip_file(index: usize) -> Vec<u8> {
        let contents = text(index);
        let mut file = b"\x1f\x8b\x08\0\0\0\0\0\0\x03".to_vec();
        file.extend(deflate(&contents));
        file.extend(seven_zip::crc32(&contents).to_le_bytes());
        file.extend(u32::try_from(contents.len()).unwrap().to_le_bytes());
        file
    }

    fn windows_program(index: usize) -> Vec<u8> {
        let mut program = WindowsExecutable {
            entry_point_address: 0x1000,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            headers_size: 0x200,
            sections: vec![WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x200,
                raw_size: 0x200,
            }],
            length: 0x400,
        }
        .bytes();
        program[0x200..0x220].copy_from_slice(&random_bytes(index, 0x20));
        program
    }

    fn mail_message(index: usize) -> Vec<u8> {
        format!(
            "From: a@example.com\nSubject: message {index}\nMIME-Version: 1.0\n\
             Content-Type: text/plain\n\nhello\n"
        )
        .into_bytes()
    }

    fn pdf_of(streams: &[Vec<u8>]) -> Vec<u8> {
        let mut document = b"%PDF-1.4\n".to_vec();
        for (stream, number) in streams.iter().zip(1..) {
            let packed = zlib_stream(stream);
            document.extend(
                format!(
                    "{number} 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
                    packed.len()
                )
                .bytes(),
            );
            document.extend(packed);
            document.extend(b"\nendstream\nendobj\n");
        }
        document.extend(b"trailer\n<< /Size 1 >>\n%%EOF\n");
        document
    }

    fn zlib_stream(contents: &[u8]) -> Vec<u8> {
        let (mut low, mut high) = (1u32, 0u32);
        for byte in contents {
            low = (low + u32::from(*byte)) % 65_521;
            high = (high + low) % 65_521;
        }
        let mut stream = vec![0x78, 0x9c];
        stream.extend(deflate(contents));
        stream.extend((high << 16 | low).to_be_bytes());
        stream
    }

    fn rtf_of(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut document = b"{\\rtf1\\ansi ".to_vec();
        for (object, index) in objects.iter().zip(0..) {
            let packaged = package(&format!("f{index}"), object);
            document.extend(embedding(&hex(&ole1_object(b"Package", &packaged))));
        }
        document.push(b'}');
        document
    }

    fn named(index: usize) -> String {
        format!("f{index}")
    }

    fn zip_of(objects: &[Vec<u8>]) -> Vec<u8> {
        zip_archive(
            &objects
                .iter()
                .enumerate()
                .map(|(index, object)| Member::stored(&named(index), object))
                .collect::<Vec<_>>(),
        )
    }

    fn zip_of_long_names(objects: &[Vec<u8>]) -> Vec<u8> {
        zip_archive(
            &objects
                .iter()
                .take(LARGE_OBJECTS)
                .enumerate()
                .map(|(index, object)| {
                    let name = format!("{index}{}", "name ".repeat(LONGEST_NAME / 5));
                    Member::stored(&name, object)
                })
                .collect::<Vec<_>>(),
        )
    }

    fn mail_of(objects: &[Vec<u8>], headers: &str, encoded: fn(&[u8]) -> String) -> Vec<u8> {
        let mut message = String::from(
            "From: a@example.com\nSubject: many\nMIME-Version: 1.0\n\
             Content-Type: multipart/mixed; boundary=\"b\"\n\n",
        );
        for object in objects {
            write!(message, "--b\n{headers}\n\n{}\n", encoded(object)).unwrap();
        }
        message.push_str("--b--\n");
        message.into_bytes()
    }

    const HOLDERS: [(&str, Holder); 13] = [
        ("ZIP", zip_of),
        ("ZIP of deflated members", |objects| {
            zip_archive(
                &objects
                    .iter()
                    .enumerate()
                    .map(|(index, object)| Member::deflated(&named(index), object))
                    .collect::<Vec<_>>(),
            )
        }),
        ("ZIP of the longest names", zip_of_long_names),
        ("tar", |objects| {
            tar_archive(
                &objects
                    .iter()
                    .enumerate()
                    .map(|(index, object)| tar_archive::Entry::file(&named(index), object))
                    .collect::<Vec<_>>(),
            )
        }),
        ("cpio", |objects| {
            cpio_archive(
                Variant::Newc,
                &objects
                    .iter()
                    .enumerate()
                    .map(|(index, object)| cpio_archive::Entry::file(&named(index), object))
                    .collect::<Vec<_>>(),
            )
        }),
        ("7z", |objects| {
            let entries = objects
                .iter()
                .enumerate()
                .map(|(index, object)| seven_zip::Entry::file(&named(index), object, 0))
                .collect();
            seven_zip_archive(&Archive::new(
                &[seven_zip::Folder::of(Method::Copy)],
                entries,
            ))
            .unwrap()
            .bytes
        }),
        ("CAB", |objects| {
            let files = objects
                .iter()
                .enumerate()
                .map(|(index, object)| cabinet::File::new(&named(index), object))
                .collect();
            cabinet(&[cabinet::Folder::of(Compression::Stored, files)]).unwrap()
        }),
        ("RAR", |objects| {
            rar_archive(
                Format::Rar5,
                &objects
                    .iter()
                    .enumerate()
                    .map(|(index, object)| rar_archive::Entry::file(&named(index), object))
                    .collect::<Vec<_>>(),
            )
        }),
        ("mail with attachments", |objects| {
            mail_of(
                objects,
                "Content-Type: application/octet-stream; name=\"f\"\n\
                 Content-Transfer-Encoding: base64",
                Base64::encode_string,
            )
        }),
        ("PDF", pdf_of),
        ("OLE2 document", |objects| {
            ole2_document(
                &objects
                    .iter()
                    .enumerate()
                    .map(|(index, object)| Node::stream(&named(index), object))
                    .collect::<Vec<_>>(),
            )
        }),
        ("RTF document", rtf_of),
        ("web page", |objects| {
            let mut page = String::from("<html><body>");
            for object in objects {
                writeln!(
                    page,
                    "<img src=\"data:application/octet-stream;base64,{}\">",
                    Base64::encode_string(object)
                )
                .unwrap();
            }
            page.push_str("</body></html>");
            page.into_bytes()
        }),
    ];

    const HELD_BY_EVERY_HOLDER: [(&str, Object); 2] = [
        ("text", text),
        ("random bytes", |index| random_bytes(index, 24)),
    ];

    const HELD_BY_A_ZIP: [(&str, usize, Object); 16] = [
        ("wide text", OBJECTS, |index| {
            let mut wide = vec![0xff, 0xfe];
            wide.extend(acceptance::windows_executable::utf16(&format!(
                "wide words {index}"
            )));
            wide
        }),
        ("web pages", OBJECTS, |index| {
            format!("<html><body>page {index}</body></html>").into_bytes()
        }),
        ("mail messages", OBJECTS, mail_message),
        ("scripts", OBJECTS, |index| {
            format!("#!/bin/sh\necho {index}\n").into_bytes()
        }),
        ("gzip files", OBJECTS, gzip_file),
        ("bzip2 files", OBJECTS, |index| bzip2_file(&text(index))),
        ("xz files", OBJECTS, |index| {
            xz_file(&text(index), Check::Crc32)
        }),
        ("ZIP archives", OBJECTS, |index| zip_of(&[text(index)])),
        ("tar archives", OBJECTS, |index| {
            tar_archive(&[tar_archive::Entry::file("f", &text(index))])
        }),
        ("PDFs", OBJECTS, |index| pdf_of(&[text(index)])),
        ("RTF documents", OBJECTS, |index| rtf_of(&[text(index)])),
        ("PNG pictures", OBJECTS, |index| {
            let mut picture = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
            picture.extend(b"\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0");
            picture.extend(index.to_le_bytes());
            picture
        }),
        ("JPEG pictures", OBJECTS, |index| {
            let mut picture = b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01".to_vec();
            picture.extend(random_bytes(index, 24));
            picture
        }),
        ("Linux programs", OBJECTS, |index| {
            let mut program = b"\x7fELF\x01\x01\x01".to_vec();
            program.extend([0; 60]);
            program.extend(index.to_le_bytes());
            program
        }),
        ("Windows programs", LARGE_OBJECTS, windows_program),
        ("objects of six bytes", OBJECTS, |index| {
            format!("ab{index:04}").into_bytes()
        }),
    ];

    fn mark_of_a_windows_program() -> Vec<u8> {
        let mut mark = vec![0; 90];
        mark[..2].copy_from_slice(b"MZ");
        mark[60] = 64;
        mark[64..68].copy_from_slice(b"PE\0\0");
        mark
    }

    fn marks() -> Vec<(&'static str, usize, Vec<u8>)> {
        vec![
            ("RAR", MARKS, b"Rar!\x1a\x07\0".to_vec()),
            ("ZIP", MARKS, b"PK\x03\x04".to_vec()),
            ("7z", MARKS, b"7z\xbc\xaf\x27\x1c".to_vec()),
            ("CAB", MARKS, b"MSCF\0\0\0\0".to_vec()),
            (
                "ARJ",
                MARKS,
                b"\x60\xea\x2b\0\x22\x0b\x01\x0b\x10\0\x02".to_vec(),
            ),
            (
                "NSIS installer",
                MARKS,
                b"\xef\xbe\xad\xdeNullsoftInst".to_vec(),
            ),
            ("PDF", MARKS, b"%PDF-1.4".to_vec()),
            (
                "Windows program",
                LARGE_OBJECTS,
                mark_of_a_windows_program(),
            ),
        ]
    }

    fn repeated(mark: &[u8], count: usize, apart: usize) -> Vec<u8> {
        let mut file = b"\x01\x02\x03binary\0".to_vec();
        for index in 0..count {
            file.extend(mark);
            file.extend(random_bytes(index, apart));
        }
        file
    }

    fn cases() -> Vec<(String, Vec<u8>)> {
        let held = |count, object: Object| (0..count).map(object).collect::<Vec<_>>();
        let every_holder = HOLDERS.iter().flat_map(|(holder, hold)| {
            HELD_BY_EVERY_HOLDER.iter().map(move |(objects, object)| {
                (
                    format!("{holder} of {objects}"),
                    hold(&held(OBJECTS, *object)),
                )
            })
        });
        let every_object = HELD_BY_A_ZIP.iter().map(|(objects, count, object)| {
            (format!("ZIP of {objects}"), zip_of(&held(*count, *object)))
        });
        let text_parts = (
            "mail of text parts".to_owned(),
            mail_of(&held(OBJECTS, text), "Content-Type: text/plain", |part| {
                String::from_utf8(part.to_vec()).unwrap()
            }),
        );
        let every_mark = marks().into_iter().flat_map(|(mark, count, bytes)| {
            [1, 16].map(|apart| {
                (
                    format!("marks of a {mark} {apart} bytes apart"),
                    repeated(&bytes, count, apart),
                )
            })
        });
        every_holder
            .chain(every_object)
            .chain([text_parts])
            .chain(every_mark)
            .collect()
    }

    fn spent_and_charged(image: &Path, input: &Path, directory: &Path) -> (u64, u64) {
        let instructions =
            instructions_to_measure_scan(image, &[input.to_path_buf()], directory).unwrap();
        (instructions, work_units_to_scan(image, input))
    }

    #[test]
    fn taking_up_the_objects_a_file_holds_never_costs_more_than_twice_what_it_is_charged() {
        let directory = scratch_directory("object-cost").unwrap();
        let official = acceptance::official_image().unwrap();
        let small = directory.join("small");
        write_file(&small, SMALL_CLEAN_FILE).unwrap();
        let (small_spent, small_charged) = spent_and_charged(&official.image, &small, &directory);
        let mut overspent = Vec::new();
        for (name, file) in cases() {
            let input = directory.join("cost-input");
            write_file(&input, &file).unwrap();
            let (spent, charged) = spent_and_charged(&official.image, &input, &directory);
            let spent = spent.saturating_sub(small_spent);
            let charged = charged.saturating_sub(small_charged);
            println!("{name}: {spent} instructions spent, {charged} units charged");
            if spent > charged * INSTRUCTIONS_A_UNIT_STANDS_FOR * MOST_TIMES_WHAT_IS_CHARGED {
                overspent.push(format!(
                    "{name}: {spent} instructions spent, {charged} units charged ({} bytes)",
                    file.len()
                ));
            }
        }
        assert_eq!(overspent, Vec::<String>::new(), "{REQUIREMENT}");
    }
}

mod container_entry_cost {
    #![allow(clippy::arithmetic_side_effects)]

    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};

    use acceptance::zip_archive::{Member, zip_archive};
    use acceptance::{
        cabinet, compile, instruction_counter, release_binaries, run, scratch_directory,
        seven_zip_archive, tar_archive, write_file,
    };

    use serde_json::Value;

    use super::costliest_inputs::rar_archive;
    use super::{cpio_archive, instructions_in};

    const REQUIREMENT: &str = "Testing An Archive's Entries Against Container Signatures Never Costs More Than Twice What It Is Charged";
    const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
    const MOST_TIMES_THE_CHARGE: u64 = 2;
    const ENTRIES: usize = 256;
    const LONG_NAME_BYTES: usize = 4_000;
    const OPERATORS_SIGNATURES: usize = 2_000;
    const LEADING_TEXT: &[u8] = b"text that leads to the archives after it\n";
    const A_FEW_SIGNATURES: &str = "\
Test.Double:*:*:\\.(pdf|doc)\\.(exe|scr)$:*:*:*:*:*:*
Test.Counted:*:*:parcel.{0,50}\\.(exe|scr)$:*:*:*:*:*:*
Test.Sized:*:*:setup[0-9]{1,9}\\.msi$:1000-9000000:*:*:*:*:*
Test.Spread:*:*:([a-m](.?)){40}.{40}z{3}\\.exe$:*:*:*:*:*:*
Test.InZips:CL_TYPE_ZIP:*:^readme[a-z]+\\.js$:*:*:*:*:*:*
";

    fn operators_signatures() -> String {
        (0..OPERATORS_SIGNATURES).fold(String::new(), |mut lines, number| {
            writeln!(
                lines,
                "Test.Own{number}:*:*:order-{number}[a-z]*\\.exe$:*:*:*:*:*:*"
            )
            .unwrap();
            lines
        })
    }

    fn compiled(signatures: &str, into: &Path) -> PathBuf {
        let databases = into.join("databases");
        std::fs::create_dir_all(&databases).unwrap();
        write_file(&databases.join("local.cdb"), signatures.as_bytes()).unwrap();
        compile(&databases, into, "container-entries")
            .unwrap()
            .image
    }

    fn ordinary(number: usize) -> String {
        format!("docs/file{number}.txt")
    }

    fn zip_named(entries: usize, name: fn(usize) -> String) -> Vec<u8> {
        let members: Vec<Member> = (0..entries)
            .map(|number| Member::stored(&name(number), b""))
            .collect();
        zip_archive(&members)
    }

    fn zip(entries: usize) -> Vec<u8> {
        zip_named(entries, ordinary)
    }

    fn seven_zip_named(entries: usize, name: impl Fn(usize) -> String) -> Vec<u8> {
        let entries = (0..entries)
            .map(|number| seven_zip_archive::Entry::file(&name(number), b"x", 0))
            .collect();
        let folder = seven_zip_archive::Folder::of(seven_zip_archive::Method::Copy);
        seven_zip_archive::seven_zip_archive(&seven_zip_archive::Archive::new(&[folder], entries))
            .unwrap()
            .bytes
    }

    fn long_names(entries: usize) -> Vec<u8> {
        seven_zip_named(entries, |number| {
            format!("{number}{}", "parcel".repeat(LONG_NAME_BYTES / 6))
        })
    }

    fn names_searched_with_few_states(entries: usize) -> Vec<u8> {
        seven_zip_named(entries, |number| {
            format!("{number}parcel{}.exe", "x".repeat(4 * LONG_NAME_BYTES))
        })
    }

    fn names_searched_with_most_states(entries: usize) -> Vec<u8> {
        seven_zip_named(entries, |number| {
            let mut drawn = number + 1;
            let mixed: String = (0..200)
                .map(|_| {
                    drawn = (drawn * 75 + 74) % 65_537;
                    if drawn % 2 == 0 { 'm' } else { 'z' }
                })
                .collect();
            format!("{number}{mixed}zzz.exe")
        })
    }

    fn zip_of_nearly_matching_names(entries: usize) -> Vec<u8> {
        zip_named(entries, |number| {
            format!("parcel{number}{}.exe", "x".repeat(60))
        })
    }

    fn zip_of_matching_names(entries: usize) -> Vec<u8> {
        zip_named(entries, |number| format!("parcel{number}.exe"))
    }

    fn zips_inside_another_file(entries: usize) -> Vec<u8> {
        let mut file = LEADING_TEXT.to_vec();
        for number in 0..entries {
            file.extend(zip_archive(&[Member::stored(&ordinary(number), b"")]));
        }
        file
    }

    fn tar(entries: usize) -> Vec<u8> {
        let entries: Vec<_> = (0..entries)
            .map(|number| tar_archive::Entry::file(&ordinary(number), b""))
            .collect();
        tar_archive::tar_archive(&entries)
    }

    fn cpio(entries: usize) -> Vec<u8> {
        let entries: Vec<_> = (0..entries)
            .map(|number| cpio_archive::Entry::file(&ordinary(number), b"x"))
            .chain([cpio_archive::Entry::trailer()])
            .collect();
        cpio_archive::cpio_archive(cpio_archive::Variant::Newc, &entries)
    }

    fn cab(entries: usize) -> Vec<u8> {
        let files = (0..entries)
            .map(|number| cabinet::File::new(&ordinary(number), b"x"))
            .collect();
        cabinet::cabinet(&[cabinet::Folder::of(cabinet::Compression::Stored, files)]).unwrap()
    }

    fn seven_zip(entries: usize) -> Vec<u8> {
        seven_zip_named(entries, ordinary)
    }

    fn rar(format: rar_archive::Format, entries: usize) -> Vec<u8> {
        let entries: Vec<_> = (0..entries)
            .map(|number| rar_archive::Entry::file(&ordinary(number), b""))
            .collect();
        rar_archive::rar_archive(format, &entries)
    }

    fn rar4(entries: usize) -> Vec<u8> {
        rar(rar_archive::Format::Rar4, entries)
    }

    fn rar5(entries: usize) -> Vec<u8> {
        rar(rar_archive::Format::Rar5, entries)
    }

    fn measured(image: &Path, content: &[u8], into: &Path) -> (u64, u64) {
        let input = into.join("content");
        write_file(&input, content).unwrap();
        let profile = into.join("callgrind.out");
        let report = run(instruction_counter("callgrind")
            .arg(format!("--callgrind-out-file={}", profile.display()))
            .arg(&release_binaries().unwrap().debar)
            .arg("measure-scan")
            .arg("--image")
            .arg(image)
            .arg("--every-match")
            .arg(&input))
        .unwrap();
        let report: Value = serde_json::from_slice(&report).unwrap();
        (
            instructions_in(&profile),
            report["work_units"].as_u64().unwrap(),
        )
    }

    type File = (&'static str, fn(usize) -> Vec<u8>);

    fn reading_the_signatures_costs_more_than_it_is_charged(
        image: &Path,
        into: &Path,
    ) -> Option<String> {
        let no_entry = measured(image, LEADING_TEXT, into);
        let one_entry = measured(image, &zip(1), into);
        let instructions = one_entry.0.saturating_sub(no_entry.0);
        let stood_for = one_entry
            .1
            .saturating_sub(no_entry.1)
            .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR);
        println!(
            "an operator's signatures, read once: {instructions} instructions, charged {stood_for}"
        );
        (instructions > MOST_TIMES_THE_CHARGE * stood_for)
            .then(|| format!("signatures read once: {instructions} for {stood_for}"))
    }

    #[test]
    fn testing_an_archives_entries_against_container_signatures_never_costs_more_than_twice_what_it_is_charged()
     {
        let by_a_few: [File; 13] = [
            ("ZIP", zip),
            ("TAR", tar),
            ("cpio", cpio),
            ("CAB", cab),
            ("7z", seven_zip),
            ("RAR 4", rar4),
            ("RAR 5", rar5),
            ("ZIPs inside another file", zips_inside_another_file),
            ("names of 4,000 bytes", long_names),
            (
                "names of 16,000 bytes that keep little of an expression in play",
                names_searched_with_few_states,
            ),
            (
                "names that keep most of an expression in play",
                names_searched_with_most_states,
            ),
            ("names that nearly match", zip_of_nearly_matching_names),
            ("names that match", zip_of_matching_names),
        ];
        let by_an_operators: [File; 2] = [
            ("an operator's signatures", zip),
            ("an operator's signatures, inside", zips_inside_another_file),
        ];
        let directory = scratch_directory("container-entry-cost").unwrap();
        let mut past_the_charge = Vec::new();
        for (set, signatures, files) in [
            ("few", A_FEW_SIGNATURES.to_owned(), by_a_few.as_slice()),
            ("own", operators_signatures(), by_an_operators.as_slice()),
        ] {
            let into = directory.join(set);
            std::fs::create_dir_all(&into).unwrap();
            let image = compiled(&signatures, &into);
            if set == "own" {
                past_the_charge.extend(reading_the_signatures_costs_more_than_it_is_charged(
                    &image, &into,
                ));
            }
            for (described, content) in files {
                let once = measured(&image, &content(ENTRIES), &into);
                let twice = measured(&image, &content(2 * ENTRIES), &into);
                let instructions = twice.0.saturating_sub(once.0);
                let stood_for = twice
                    .1
                    .saturating_sub(once.1)
                    .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR);
                println!(
                    "{described}: {} instructions an entry, charged {}",
                    instructions / 256,
                    stood_for / 256
                );
                if instructions > MOST_TIMES_THE_CHARGE * stood_for {
                    past_the_charge.push(format!("{described}: {instructions} for {stood_for}"));
                }
            }
        }
        assert!(
            past_the_charge.is_empty(),
            "{REQUIREMENT}: {past_the_charge:?}"
        );
    }
}

mod expression_search_cost {
    #![allow(clippy::arithmetic_side_effects)]

    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};

    use acceptance::{compile, instructions_to_measure_scan, scratch_directory, write_file};

    use super::work_units_to_scan;

    const REQUIREMENT: &str = "Searching For A Signature's Regular Expression Never Costs More Than Twice What It Is Charged";
    const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
    const MOST_TIMES_THE_CHARGE: u64 = 2;
    const NO_FILE_TYPES: &[u8] = b"0:0:7e7e7e7e7e7e7e7e:Never there:CL_TYPE_ANY:CL_TYPE_MAIL\n";
    const EXPRESSIONS: usize = 100;
    const FILE_BYTES: usize = 64 * 1024;
    const BYTES_OF_MATCHES: usize = 4 * 1024;

    struct Shape {
        described: &'static str,
        expression: fn(usize) -> String,
        options: &'static str,
        repeated: &'static str,
    }

    const FIRST_BYTES_AND_TEXT: [Shape; 6] = [
        Shape {
            described: "a class of bytes met now and then",
            expression: |number| format!("[0-9]{{3}}[a-f]{{4}}{number}"),
            options: "",
            repeated: "12a ",
        },
        Shape {
            described: "text the file lacks",
            expression: |number| format!("needle{number}[a-z]+x"),
            options: "",
            repeated: "some words ",
        },
        Shape {
            described: "text the file holds throughout",
            expression: |number| format!("some[a-z]+{number}"),
            options: "",
            repeated: "some words ",
        },
        Shape {
            described: "a first byte met at every other byte",
            expression: |number| format!("o[a-z]{number}"),
            options: "",
            repeated: "o.",
        },
        Shape {
            described: "a match at the end only",
            expression: |number| format!("e[0-9]?n{{{number}}}d$"),
            options: "",
            repeated: "ends ",
        },
        Shape {
            described: "every match",
            expression: |number| format!("lo[ a-z]{{{}}}", number % 8 + 1),
            options: "g",
            repeated: "lo and ",
        },
    ];

    const REPEATS_AND_LOOKS_BESIDE: [Shape; 7] = [
        Shape {
            described: "a large repeat never met",
            expression: |number| format!("q{number}[ab]*a[ab]{{15}}Z"),
            options: "",
            repeated: "qab1ab",
        },
        Shape {
            described: "a large repeat nearly met",
            expression: |number| format!("[ab]*a[ab]{{15}}{number}Z"),
            options: "",
            repeated: "abb",
        },
        Shape {
            described: "a large repeat at every match",
            expression: |number| format!("[ab]*a[ab]{{15}}Z[^{number}]"),
            options: "g",
            repeated: "abbaababbbabaabbZ",
        },
        Shape {
            described: "words far apart, too many ways to match to be compiled ahead",
            expression: |number| format!("some.{{0,900}}words.{{0,900}}q{number}?"),
            options: "sg",
            repeated: "some words ",
        },
        Shape {
            described: "a look behind and a look ahead",
            expression: |number| format!("(?<!a)some(?= [a-z]{{1,9}}{number})"),
            options: "",
            repeated: "some words ",
        },
        Shape {
            described: "a word written twice",
            expression: |number| format!(r"([a-z]{{2,9}}) \1{number}"),
            options: "",
            repeated: "some words ",
        },
        Shape {
            described: "a long run before a look ahead",
            expression: |number| format!("s.{{0,60}}[0-9]{number}(?!x)"),
            options: "s",
            repeated: "some words ",
        },
    ];

    const RUNS_AND_GAPS: [Shape; 6] = [
        Shape {
            described: "a short run up to a word written before",
            expression: |number| format!(r"(wo)[a-z ]{{0,40}}?\1{number}"),
            options: "",
            repeated: "some words ",
        },
        Shape {
            described: "a wide gap before text the file holds",
            expression: |number| format!(".{{0,900}}some words(?:{number})?"),
            options: "s",
            repeated: "some words ",
        },
        Shape {
            described: "a class of many scattered bytes",
            expression: |number| {
                format!("(?:[acegikmoqsuwy ]{{0,60}}m[acegikmoqsuwy ]{{60}}|{number})")
            },
            options: "g",
            repeated: "ace gik moq suw ya ",
        },
        Shape {
            described: "a long run broken at its length",
            expression: |number| format!("[a-z]{{33}}[0-9]{number}"),
            options: "",
            repeated: "abcdefghijklmnopqrstuvwxyzabcdef.",
        },
        Shape {
            described: "bytes no match can start with",
            expression: |number| format!("(?:[aceg][ab]{{0,300}}a[ab]{{300}}|{number})"),
            options: "g",
            repeated: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        },
        Shape {
            described: "a run longer than any in the file",
            expression: |number| format!("[a-z]{{{}}}", 500 + number),
            options: "",
            repeated: "abcdefghijklmnopqrstuvwxyz ",
        },
    ];

    struct Signature {
        described: &'static str,
        conditions: &'static str,
        written: fn(usize) -> String,
        repeated: &'static str,
    }

    const SIGNATURES_THAT_SEARCH_NOTHING: [Signature; 7] = [
        Signature {
            described: "an expression waiting for more matches than the file holds",
            conditions: "",
            written: |number| format!("0&1;4d41524b;0>5/needle{number}[a-z]+x/"),
            repeated: "some words ",
        },
        Signature {
            described: "an expression waiting for text the file lacks",
            conditions: "",
            written: |number| format!("0&1&2;4d41524b;ffeeddccbbaa99;0&1/needle{number}[a-z]+x/"),
            repeated: "some words ",
        },
        Signature {
            described: "an expression waiting while every match is counted",
            conditions: "",
            written: |number| format!("0&1;4d41524b;0>50000/needle{number}[a-z]+x/"),
            repeated: "MARK ",
        },
        Signature {
            described: "text counted at every match",
            conditions: "",
            written: |number| format!("0>{};4d41524b", 50_000 + number),
            repeated: "MARK ",
        },
        Signature {
            described: "an expression waiting for many texts the file lacks",
            conditions: "",
            written: |number| {
                let texts = (0..62).fold(String::new(), |texts, text| {
                    texts + &format!(";ffee{number:04x}{text:02x}cc")
                });
                let any = (1..63).map(|text| text.to_string()).collect::<Vec<_>>();
                format!(
                    "(0|({}))&63;4d41524b{texts};0&({})/needle{number}[a-z]+x/",
                    any.join("&"),
                    any.join("|")
                )
            },
            repeated: "some words ",
        },
        Signature {
            described: "bytes compared behind text the file holds",
            conditions: "",
            written: |number| format!("0&1;4d41524b;0(>>{number}#ib2#>70000)"),
            repeated: "some words ",
        },
        Signature {
            described: "a signature that holds with no match, for a file of another size",
            conditions: "Engine:81-255,FileSize:1-2,",
            written: |number| format!("0=0;ffeeddcc{number:04x}bb"),
            repeated: "some words ",
        },
    ];

    fn compiled(
        conditions: &str,
        written: impl Fn(usize) -> String,
        signatures: usize,
        into: &Path,
    ) -> PathBuf {
        let databases = into.join("databases");
        std::fs::create_dir_all(&databases).unwrap();
        let mut lines = String::new();
        for number in 0..signatures {
            writeln!(
                lines,
                "Test.Expression{number};{conditions}Target:0;{}",
                written(number)
            )
            .unwrap();
        }
        write_file(&databases.join("local.ldb"), lines.as_bytes()).unwrap();
        write_file(&databases.join("types.ftm"), NO_FILE_TYPES).unwrap();
        compile(&databases, into, "expression-search")
            .unwrap()
            .image
    }

    fn measured(image: &Path, repeated: &str, bytes: usize, into: &Path) -> (u64, u64) {
        let mut content = b"MARK ".to_vec();
        content.extend(repeated.bytes().cycle().take(bytes));
        let input = into.join("content");
        write_file(&input, &content).unwrap();
        (
            instructions_to_measure_scan(image, std::slice::from_ref(&input), into).unwrap(),
            work_units_to_scan(image, &input),
        )
    }

    fn past_its_charge(described: &str, once: (u64, u64), twice: (u64, u64)) -> Option<String> {
        let instructions = twice.0.saturating_sub(once.0);
        let stood_for = twice
            .1
            .saturating_sub(once.1)
            .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR);
        println!("{described}: {instructions} instructions, charged {stood_for}");
        (instructions > MOST_TIMES_THE_CHARGE * stood_for)
            .then(|| format!("{described}: {instructions} for {stood_for}"))
    }

    #[test]
    fn searching_for_a_signatures_regular_expression_never_costs_more_than_twice_what_it_is_charged()
     {
        searching_never_costs_more_than_twice_what_it_is_charged(&FIRST_BYTES_AND_TEXT, "text");
    }

    #[test]
    fn searching_for_large_repeats_and_what_stands_beside_never_costs_more_than_twice_what_it_is_charged()
     {
        searching_never_costs_more_than_twice_what_it_is_charged(
            &REPEATS_AND_LOOKS_BESIDE,
            "repeats",
        );
    }

    #[test]
    fn searching_for_long_runs_and_wide_gaps_never_costs_more_than_twice_what_it_is_charged() {
        searching_never_costs_more_than_twice_what_it_is_charged(&RUNS_AND_GAPS, "runs");
    }

    fn searching_never_costs_more_than_twice_what_it_is_charged(shapes: &[Shape], named: &str) {
        let directory = scratch_directory(&format!("expression-search-cost-{named}")).unwrap();
        let mut past_the_charge = Vec::new();
        for shape in shapes {
            let written = |number| {
                format!(
                    "0&1;4d41524b;0/{}/{}",
                    (shape.expression)(number),
                    shape.options
                )
            };
            let image = compiled("", written, EXPRESSIONS, &directory);
            let once = measured(&image, shape.repeated, FILE_BYTES, &directory);
            let twice_the_file = measured(&image, shape.repeated, 2 * FILE_BYTES, &directory);
            let image = compiled("", written, 2 * EXPRESSIONS, &directory);
            let twice_the_expressions = measured(&image, shape.repeated, FILE_BYTES, &directory);
            for (doubled, twice) in [
                ("file", twice_the_file),
                ("expressions", twice_the_expressions),
            ] {
                let described = format!("{}, twice the {doubled}", shape.described);
                past_the_charge.extend(past_its_charge(&described, once, twice));
            }
        }
        assert!(
            past_the_charge.is_empty(),
            "{REQUIREMENT}: {past_the_charge:?}"
        );
    }

    #[test]
    fn a_signature_that_searches_nothing_never_costs_more_than_twice_what_it_is_charged() {
        let directory = scratch_directory("signatures-that-search-nothing").unwrap();
        let past_the_charge: Vec<String> = SIGNATURES_THAT_SEARCH_NOTHING
            .iter()
            .filter_map(|signature| {
                let measured_with = |signatures| {
                    let image = compiled(
                        signature.conditions,
                        signature.written,
                        signatures,
                        &directory,
                    );
                    measured(&image, signature.repeated, BYTES_OF_MATCHES, &directory)
                };
                past_its_charge(
                    signature.described,
                    measured_with(EXPRESSIONS),
                    measured_with(2 * EXPRESSIONS),
                )
            })
            .collect();
        assert!(
            past_the_charge.is_empty(),
            "{REQUIREMENT}: {past_the_charge:?}"
        );
    }
}
