#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const RUN_LENGTH: usize = 2048;
const STARTS_ALLOWED: usize = 200_000;
const OBJECT_LENGTH: usize = 256 * 1024;
const SCAN_TIME_MILLISECONDS: u64 = 100;
const WORK_IN_A_MILLISECOND: u64 = 31_590;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 28;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 42;
const SMALL_CLEAN_FILE: &[u8] = b"a small clean file to scan\n";
const PATTERN_DATABASE: &str = "local.ndb";
const TYPE_MARK: &[u8] = b"OWN-T";
const FILE_MAGIC_KEEPING_THE_DEFAULT_TYPES_OUT: &str =
    "0:0:4d41474943:Own:CL_TYPE_ANY:CL_TYPE_BINARY_DATA\n";
const LOGICAL_DATABASE: &str = "local.ldb";
const ARMING_CONTENT: &[u8] = b"~}|{zyxwv";
const ARMED_SUBSIGNATURES: u8 = 4;
const FIRST_LAST_BYTE_ARMED: u8 = b'C';
const MISSING_PATTERN: [u8; 4] = *b"WXZY";
const MISSED_ANCHORS_PER_WINDOW: u32 = 4;
const FOUR_GRAM_SPREAD: u32 = 0x9e37_79b1;
const LOW_HASH_BITS_KEPT_EQUAL: u32 = 20;
const GROUPS_OF_MACROS: u8 = 32;

struct Databases {
    file: &'static str,
    signatures: String,
    group_bodies: Option<String>,
    type_mark: Option<&'static str>,
}

struct WorkShape {
    name: &'static str,
    signatures: fn() -> Databases,
    object: fn() -> Vec<u8>,
}

const SHAPES: [WorkShape; 15] = [
    WorkShape {
        name: "candidates checked in full",
        signatures: || patterns(signatures_sharing_every_byte()),
        object: || vec![b'A'; 2 * 1024],
    },
    WorkShape {
        name: "bytes compared",
        signatures: || patterns(long_run_over_a_range()),
        object: || vec![b'A'; 32 * 1024],
    },
    WorkShape {
        name: "bytes searched",
        signatures: || patterns(absent_bytes_over_a_range()),
        object: || vec![b'A'; OBJECT_LENGTH],
    },
    WorkShape {
        name: "anchors searched by a byte beside them",
        signatures: || patterns(calls_anchored_by_zeros()),
        object: || vec![0; OBJECT_LENGTH],
    },
    WorkShape {
        name: "hits tested beside their anchor",
        signatures: || patterns(long_anchors_failing_beside_them()),
        object: || vec![b'A'; 16 * 1024],
    },
    WorkShape {
        name: "long anchors looked up and missed",
        signatures: long_anchors_sharing_the_windows_hashes,
        object: repeated_missing_pattern,
    },
    WorkShape {
        name: "short anchors looked up",
        signatures: short_anchor_failing_beside_it,
        object: || vec![b'A'; OBJECT_LENGTH],
    },
    WorkShape {
        name: "second-pass anchors looked up",
        signatures: second_pass_anchors_failing_after_their_prefix,
        object: armed_then_a_second_pass_over_every_position,
    },
    WorkShape {
        name: "type marks of one length found over a range",
        signatures: || types_marked_by("4f574e2d54"),
        object: || filled_with_type_marks(OBJECT_LENGTH),
    },
    WorkShape {
        name: "type marks of two lengths found over a range",
        signatures: || types_marked_by("4f574e(2d|2d2d2d2d2d)54"),
        object: || filled_with_type_marks(OBJECT_LENGTH),
    },
    WorkShape {
        name: "matches before a macro that never holds",
        signatures: || matches_before_a_macro("${900-901}7$"),
        object: || vec![b'A'; 8 * 1024],
    },
    WorkShape {
        name: "matches before a macro that always holds",
        signatures: || matches_before_a_macro("${0-65535}7$"),
        object: || vec![b'A'; 8 * 1024],
    },
    WorkShape {
        name: "matches of the body of a macro's group alone",
        signatures: || bodies_of_a_group("Test.Group:0:$7$:414141\n"),
        object: || vec![b'A'; 8 * 1024],
    },
    WorkShape {
        name: "matches of many bodies of a macro's group alone",
        signatures: || bodies_of_a_group(bodies_matching_together()),
        object: || vec![b'A'; 8 * 1024],
    },
    WorkShape {
        name: "matches of one body that every group has",
        signatures: one_body_of_every_group,
        object: || vec![b'A'; 8 * 1024],
    },
];

fn bodies_of_a_group(group_bodies: impl Into<String>) -> Databases {
    Databases {
        file: LOGICAL_DATABASE,
        signatures: "Test.BeforeAMacro;Target:0;0&1;5a5b5c5d;${0-60000}7$\n".to_owned(),
        group_bodies: Some(group_bodies.into()),
        type_mark: None,
    }
}

fn one_body_of_every_group() -> Databases {
    let mut signatures = String::new();
    let mut bodies = String::new();
    for group in 0..GROUPS_OF_MACROS {
        writeln!(
            signatures,
            "Test.BeforeAMacro{group};Target:0;0&1;5a5b5c5d;${{0-60000}}{group}$"
        )
        .unwrap();
        writeln!(bodies, "Test.Group{group}:0:${group}$:414141").unwrap();
    }
    Databases {
        file: LOGICAL_DATABASE,
        signatures,
        group_bodies: Some(bodies),
        type_mark: None,
    }
}

fn bodies_matching_together() -> String {
    let mut bodies = String::new();
    for length in 2..52 {
        writeln!(bodies, "Test.Group{length}:0:$7$:{}", "41".repeat(length)).unwrap();
    }
    bodies
}

fn matches_before_a_macro(subsignature: &str) -> Databases {
    let mut signatures = String::new();
    for index in 0..100 {
        writeln!(
            signatures,
            "Test.BeforeAMacro{index};Target:0;0>9&(1=8|1>9);4141;{subsignature}"
        )
        .unwrap();
    }
    Databases {
        file: LOGICAL_DATABASE,
        signatures,
        group_bodies: Some("Test.Group:0:$7$:414141\n".to_owned()),
        type_mark: None,
    }
}

fn patterns(signatures: String) -> Databases {
    Databases {
        file: PATTERN_DATABASE,
        signatures,
        group_bodies: None,
        type_mark: None,
    }
}

fn types_marked_by(type_mark: &'static str) -> Databases {
    Databases {
        type_mark: Some(type_mark),
        ..patterns("Test.Absent:0:*:5a5a5a5a5a5a5a51\n".to_owned())
    }
}

fn filled_with_type_marks(length: usize) -> Vec<u8> {
    TYPE_MARK.iter().copied().cycle().take(length).collect()
}

fn signatures_sharing_every_byte() -> String {
    let mut signatures = String::new();
    for gap in 1..=400 {
        writeln!(
            signatures,
            "Test.Shared{gap}:0:*:{}{}42",
            "41".repeat(16),
            "??".repeat(gap)
        )
        .unwrap();
    }
    signatures
}

fn long_run_over_a_range() -> String {
    format!(
        "Test.LongRun:0:0,{STARTS_ALLOWED}:{}42\n",
        "41".repeat(RUN_LENGTH - 1)
    )
}

fn absent_bytes_over_a_range() -> String {
    let mut signatures = String::new();
    for index in 0..400u32 {
        writeln!(
            signatures,
            "Test.Searched{index}:0:0,{STARTS_ALLOWED}:42{index:04x}"
        )
        .unwrap();
    }
    signatures
}

fn calls_anchored_by_zeros() -> String {
    let mut signatures = String::new();
    for index in 0..300u32 {
        let opcode = if index.is_multiple_of(2) { "0f" } else { "e8" };
        let last = (index % 255).saturating_add(1);
        writeln!(
            signatures,
            "Test.Call{index}:0:*:{opcode}??0000??{last:02x}"
        )
        .unwrap();
    }
    signatures
}

fn long_anchors_failing_beside_them() -> String {
    let mut signatures = String::new();
    for index in 0..400u32 {
        writeln!(signatures, "Test.Tested{index}:0:*:41414141??42{index:04x}").unwrap();
    }
    signatures
}

fn four_gram_spread_inverse() -> u32 {
    let mut inverse = FOUR_GRAM_SPREAD;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(FOUR_GRAM_SPREAD.wrapping_mul(inverse)));
    }
    assert_eq!(FOUR_GRAM_SPREAD.wrapping_mul(inverse), 1);
    inverse
}

fn long_anchors_sharing_the_windows_hashes() -> Databases {
    let doubled = [MISSING_PATTERN, MISSING_PATTERN].concat();
    let windows: Vec<u32> = doubled
        .windows(4)
        .take(MISSING_PATTERN.len())
        .map(|window| u32::from_le_bytes(window.try_into().unwrap()))
        .collect();
    let inverse = four_gram_spread_inverse();
    let mut signatures = String::new();
    for window in &windows {
        let hashed = window.wrapping_mul(FOUR_GRAM_SPREAD);
        for step in 1..=MISSED_ANCHORS_PER_WINDOW {
            let anchor = window.wrapping_add(step.wrapping_mul(inverse));
            assert_eq!(
                anchor.wrapping_mul(FOUR_GRAM_SPREAD) >> LOW_HASH_BITS_KEPT_EQUAL,
                hashed >> LOW_HASH_BITS_KEPT_EQUAL
            );
            assert!(!windows.contains(&anchor));
            writeln!(
                signatures,
                "Test.Missed{window:08x}{step}:0:*:{}",
                hex(&anchor.to_le_bytes())
            )
            .unwrap();
        }
    }
    patterns(signatures)
}

fn repeated_missing_pattern() -> Vec<u8> {
    MISSING_PATTERN
        .iter()
        .copied()
        .cycle()
        .take(OBJECT_LENGTH)
        .collect()
}

fn short_anchor_failing_beside_it() -> Databases {
    patterns("Test.ShortAnchor:0:*:4141??43\n".to_owned())
}

fn second_pass_anchors_failing_after_their_prefix() -> Databases {
    let expression = (0..=ARMED_SUBSIGNATURES)
        .map(|index| index.to_string())
        .collect::<Vec<_>>()
        .join("&");
    let mut signatures = format!(
        "Test.SecondPass;Target:0;{expression};{}",
        hex(ARMING_CONTENT)
    );
    for last in FIRST_LAST_BYTE_ARMED..FIRST_LAST_BYTE_ARMED.saturating_add(ARMED_SUBSIGNATURES) {
        write!(signatures, ";41414141{last:02x}").unwrap();
    }
    signatures.push('\n');
    Databases {
        file: LOGICAL_DATABASE,
        signatures,
        group_bodies: None,
        type_mark: None,
    }
}

fn armed_then_a_second_pass_over_every_position() -> Vec<u8> {
    let mut object = ARMING_CONTENT.to_vec();
    object.resize(OBJECT_LENGTH, b'A');
    object
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn compiled(directory: &Path, databases_written: &Databases) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join(databases_written.file),
        databases_written.signatures.as_bytes(),
    )
    .unwrap();
    if let Some(bodies) = &databases_written.group_bodies {
        write_file(&databases.join(PATTERN_DATABASE), bodies.as_bytes()).unwrap();
    }
    let mut types = FILE_MAGIC_KEEPING_THE_DEFAULT_TYPES_OUT.to_owned();
    if let Some(mark) = databases_written.type_mark {
        writeln!(
            types,
            "1:0,{OBJECT_LENGTH}:{mark}:Own:CL_TYPE_ANY:CL_TYPE_UDF"
        )
        .unwrap();
    }
    write_file(&databases.join("types.ftm"), types.as_bytes()).unwrap();
    compile(&databases, directory, "matching-work")
        .unwrap()
        .image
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

fn measured(image: &Path, input: &Path, into: &Path) -> (u64, Value) {
    let profile = into.join("callgrind.out");
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    (
        instructions_in(&profile),
        serde_json::from_slice(&output).unwrap(),
    )
}

fn instructions_and_limits(image: &Path, input: &Path, into: &Path) -> (u64, Value) {
    let profile = into.join("callgrind.out");
    let report = into.join("report.jsonl");
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .arg("--max-scan-time")
        .arg(SCAN_TIME_MILLISECONDS.to_string())
        .arg(input)
        .arg(&report))
    .unwrap();
    let first_object: Value = serde_json::from_str(
        std::fs::read_to_string(&report)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    (instructions_in(&profile), first_object["limits"].clone())
}

#[test]
fn each_kind_of_matching_work_is_charged_what_it_costs() {
    let calibrated = LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK;
    let mut mischarged = Vec::new();
    for (index, shape) in SHAPES.iter().enumerate() {
        let directory = scratch_directory(&format!("matching-work-{index}")).unwrap();
        let image = compiled(&directory, &(shape.signatures)());
        let object = directory.join("object");
        write_file(&object, &(shape.object)()).unwrap();
        let small = directory.join("small");
        write_file(&small, SMALL_CLEAN_FILE).unwrap();

        let (scanning, report) = measured(&image, &object, &directory);
        let (scanning_small, small_report) = measured(&image, &small, &directory);

        assert_eq!(report["cut_by_the_scan_time_limit"], 0, "{}", shape.name);
        let units =
            report["work_units"].as_u64().unwrap() - small_report["work_units"].as_u64().unwrap();
        let per_unit = scanning.saturating_sub(scanning_small) / units.max(1);
        println!("{}: {per_unit} instructions a unit of work", shape.name);
        if !calibrated.contains(&per_unit) {
            mischarged.push(format!("{}: {per_unit}", shape.name));
        }
    }
    assert!(
        mischarged.is_empty(),
        "instructions a unit of work outside {calibrated:?}: {mischarged:?}"
    );
}

#[test]
fn a_file_filled_with_type_marks_takes_work_in_step_with_its_length() {
    let directory = scratch_directory("type-marks-work").unwrap();
    let image = compiled(&directory, &types_marked_by("4f574e(2d|2d2d2d2d2d)54"));
    let work_over = |length: usize| {
        let object = directory.join("marks");
        write_file(&object, &filled_with_type_marks(length)).unwrap();
        let output = run(
            std::process::Command::new(&release_binaries().unwrap().debar)
                .arg("measure-scan")
                .arg("--image")
                .arg(&image)
                .arg(&object),
        )
        .unwrap();
        let report: Value = serde_json::from_slice(&output).unwrap();
        report["work_units"].as_u64().unwrap()
    };

    let (a_quarter, whole) = (work_over(OBJECT_LENGTH / 4), work_over(OBJECT_LENGTH));

    assert!(
        whole < 5 * a_quarter,
        "{a_quarter} units for a quarter of the length, {whole} for the whole"
    );
}

#[test]
fn comparing_a_long_run_at_every_start_of_a_range_stops_within_its_scan_time() {
    let directory = scratch_directory("compared-bytes-work").unwrap();
    let image = compiled(&directory, &patterns(long_run_over_a_range()));
    let compared = directory.join("compared");
    write_file(&compared, &vec![b'A'; OBJECT_LENGTH]).unwrap();
    let small = directory.join("small");
    write_file(&small, SMALL_CLEAN_FILE).unwrap();

    let (scanning, limits) = instructions_and_limits(&image, &compared, &directory);
    let (scanning_small, _) = instructions_and_limits(&image, &small, &directory);

    assert_eq!(limits, serde_json::json!(["scan-time"]));
    let allowed =
        SCAN_TIME_MILLISECONDS * WORK_IN_A_MILLISECOND * MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK;
    let spent = scanning.saturating_sub(scanning_small);
    assert!(
        spent <= allowed,
        "{spent} instructions past a small file's {scanning_small}, at most {allowed}"
    );
}

const FEW_BEGINNING_ALIKE: u32 = 100;
const MANY_BEGINNING_ALIKE: u32 = 1_600;
const MOST_INSTRUCTIONS_FOR_A_UNIT_HOWEVER_MANY_SIGNATURES: u64 = 70;

struct SharedBeginning {
    name: &'static str,
    signature: fn(u32) -> String,
    object: fn() -> Vec<u8>,
}

const SHARED_BEGINNINGS: [SharedBeginning; 4] = [
    SharedBeginning {
        name: "a short first part",
        signature: |index| format!("4142??*42{index:04x}4344"),
        object: || b"AB".repeat(OBJECT_LENGTH / 2),
    },
    SharedBeginning {
        name: "a long first part",
        signature: |index| format!("41414141*42{index:04x}4344"),
        object: || vec![b'A'; OBJECT_LENGTH],
    },
    SharedBeginning {
        name: "a first part within reach of the next",
        signature: |index| format!("41414141{{0-400}}42{index:04x}4344"),
        object: || vec![b'A'; OBJECT_LENGTH],
    },
    SharedBeginning {
        name: "a later part",
        signature: |index| format!("{index:08x}42*41414141{index:04x}"),
        object: || vec![b'A'; OBJECT_LENGTH],
    },
];

fn beginning_alike(shared: &SharedBeginning, count: u32) -> Databases {
    let mut signatures = String::new();
    for index in 0..count {
        writeln!(
            signatures,
            "Test.Alike{index}:0:*:{}",
            (shared.signature)(index)
        )
        .unwrap();
    }
    patterns(signatures)
}

#[test]
fn matching_costs_what_it_is_charged_however_many_signatures_begin_alike() {
    let mut mischarged = Vec::new();
    for (index, shared) in SHARED_BEGINNINGS.iter().enumerate() {
        let mut spent = Vec::new();
        for count in [FEW_BEGINNING_ALIKE, MANY_BEGINNING_ALIKE] {
            let directory =
                scratch_directory(&format!("shared-beginning-{index}-{count}")).unwrap();
            let image = compiled(&directory, &beginning_alike(shared, count));
            let object = directory.join("object");
            write_file(&object, &(shared.object)()).unwrap();
            let small = directory.join("small");
            write_file(&small, SMALL_CLEAN_FILE).unwrap();

            let (scanning, report) = measured(&image, &object, &directory);
            let (scanning_small, small_report) = measured(&image, &small, &directory);

            let units = report["work_units"].as_u64().unwrap()
                - small_report["work_units"].as_u64().unwrap();
            let instructions = scanning.saturating_sub(scanning_small);
            let per_unit = instructions / units.max(1);
            println!(
                "{}, {count} signatures: {instructions} instructions, {units} units, {per_unit} a unit",
                shared.name
            );
            if per_unit > MOST_INSTRUCTIONS_FOR_A_UNIT_HOWEVER_MANY_SIGNATURES {
                mischarged.push(format!("{}, {count}: {per_unit}", shared.name));
            }
            spent.push(instructions);
        }
        if spent[1] > spent[0].saturating_mul(2) {
            mischarged.push(format!(
                "{} grows with their number: {spent:?}",
                shared.name
            ));
        }
    }
    assert!(mischarged.is_empty(), "{mischarged:?}");
}
