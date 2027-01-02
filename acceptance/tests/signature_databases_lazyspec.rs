#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "builders/signature_program_text.rs"]
mod signature_program_text;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;

use acceptance::authenticode_signing::{
    CODE_SIGNING, Countersigning, DIGITAL_SIGNATURE, INTERMEDIATE_KEY, KEY_CERTIFICATE_SIGNING,
    LEAF_KEY, ROOT_KEY, STAMPING_KEY, Signing, TIME_STAMPING, TestKey, basic_constraints,
    extended_key_usage, key_usage, signed_certificate,
};
use acceptance::database_container::unsigned_container;
use acceptance::result_schema::result_lines;
use acceptance::security_catalogue::{
    certificate_rule_line, entry_with_a_longer_digest, file_entry, installer_entry, program_entry,
    security_catalogue,
};
use acceptance::signed_executable::{
    Certificate, CertificateTableHeader, SignedData, UTC_TIME, certificate_table,
    executable_signed_by, unsigned_executable, with_certificate_table,
};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    comparison_report, comparison_report_objects, comparison_report_with, compile, detections,
    lowercase_hex, members_of_pinned_databases, official_image, pinned_databases, release_binaries,
    scratch_directory, target_directory, write_file,
};
use flate2::Crc;
use rar_archive::{Checksum, Entry, Format, rar_archive};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use signature_program_text::{
    A_CALL_NO_DEBAR_KNOWS, A_CALL_NOT_BUILT_YET, PLACES_NOT_BUILT_YET, TRIGGERED,
    for_a_later_functionality_level, that_stops_what_runs_it,
    triggerless_pdf_hook_copying_into_one_more_value_in_each_of, using_a_call_no_debar_knows,
    using_a_call_not_built_yet,
};

const HASH_LINE_OUTCOMES: [&str; 5] = [
    "compiled",
    "outside_functionality_level",
    "ignored",
    "comment",
    "shadowed_by_duplicate",
];

fn is_hash_file(kind: &str) -> bool {
    kind.contains("hashes")
}

fn count(outcomes: &Value, outcome: &str) -> u64 {
    outcomes[outcome].as_u64().unwrap()
}

#[test]
fn every_line_of_every_pinned_database_file_is_accounted_for_and_none_is_left_uncompiled() {
    const REQUIREMENT: &str =
        "Every Line Of Every Pinned Database File Is Accounted For And None Is Left Uncompiled";
    let compiled = official_image().unwrap();
    let files = compiled.account["files"].as_array().unwrap();
    let accounted: BTreeMap<(String, String), &Value> = files
        .iter()
        .map(|file| {
            (
                (
                    file["file"].as_str().unwrap().to_owned(),
                    file["member"].as_str().unwrap().to_owned(),
                ),
                file,
            )
        })
        .collect();
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    assert_eq!(
        accounted.len(),
        members.len(),
        "{REQUIREMENT}: one account per file"
    );
    for member in &members {
        let file = accounted
            .get(&(member.container.clone(), member.member.clone()))
            .unwrap_or_else(|| {
                panic!(
                    "{REQUIREMENT}: {} {} is not accounted for",
                    member.container, member.member
                )
            });
        let lines = u64::try_from(member.lines).unwrap();
        assert_eq!(
            file["lines"].as_u64(),
            Some(lines),
            "{REQUIREMENT}: {}",
            member.member
        );
        let outcomes = &file["outcomes"];
        let total: u64 = outcomes
            .as_object()
            .unwrap()
            .values()
            .map(|value| value.as_u64().unwrap())
            .sum();
        assert_eq!(
            total, lines,
            "{REQUIREMENT}: every line of {} has one outcome",
            member.member
        );
        assert_eq!(
            count(outcomes, "not_yet_compiled"),
            0,
            "{REQUIREMENT}: no line of {} is left uncompiled",
            member.member
        );
    }
    assert_eq!(
        compiled.account["line_totals"]["not_yet_compiled"].as_u64(),
        Some(0),
        "{REQUIREMENT}"
    );
}

#[test]
fn every_hash_signature_line_in_the_pinned_databases_is_accounted_for_in_the_image() {
    const REQUIREMENT: &str =
        "Every Hash Signature Line In The Pinned Databases Is Accounted For In The Image";
    let compiled = official_image().unwrap();
    let files = compiled.account["files"].as_array().unwrap();
    let mut compiled_hash_lines = 0u64;
    let mut hash_lines = 0u64;
    for file in files
        .iter()
        .filter(|file| is_hash_file(file["kind"].as_str().unwrap()))
    {
        let lines = file["lines"].as_u64().unwrap();
        let outcomes = &file["outcomes"];
        let hash_outcomes: u64 = HASH_LINE_OUTCOMES
            .iter()
            .map(|outcome| count(outcomes, outcome))
            .sum();
        assert_eq!(
            hash_outcomes, lines,
            "{REQUIREMENT}: no hash line of {} is unsupported",
            file["member"]
        );
        hash_lines += lines;
        compiled_hash_lines += count(outcomes, "compiled");
    }
    let image_entries: u64 = compiled.account["image"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|section| section["kind"] == "hash entries")
        .map(|section| section["items"].as_u64().unwrap())
        .sum();
    assert!(
        hash_lines > 3_000_000,
        "{REQUIREMENT}: the pinned databases were read"
    );
    assert_eq!(
        image_entries, compiled_hash_lines,
        "{REQUIREMENT}: one image entry per compiled line"
    );
}

#[test]
fn the_same_databases_always_compile_to_the_same_image_byte_for_byte() {
    const REQUIREMENT: &str = "The Same Databases Always Compile To The Same Image, Byte For Byte";
    let databases = pinned_databases().unwrap();
    let directory = scratch_directory("same-image").unwrap();

    let first = compile(&databases, &directory, "first").unwrap();
    let second = compile(&databases, &directory, "second").unwrap();

    let first = std::fs::read(first.image).unwrap();
    let second = std::fs::read(second.image).unwrap();
    assert!(first == second, "{REQUIREMENT}");
    std::fs::write(
        target_directory()
            .join("acceptance")
            .join("official-image.sha256"),
        format!("{}\n", lowercase_hex(&Sha256::digest(&first))),
    )
    .unwrap();
}

const EXTENDED_LINE_OUTCOMES: [&str; 6] = [
    "compiled",
    "outside_functionality_level",
    "ignored",
    "comment",
    "target_not_loaded",
    "never_reports",
];

const FILE_TYPE_LINE_OUTCOMES: [&str; 4] = [
    "compiled",
    "outside_functionality_level",
    "comment",
    "not_a_signature",
];

const FILE_TYPE_LINES_THE_REFERENCE_SCANNER_LOADS: u64 = 256;

#[test]
fn every_extended_signature_line_in_the_pinned_databases_is_accounted_for_in_the_image() {
    const REQUIREMENT: &str =
        "Every Extended Signature Line In The Pinned Databases Is Accounted For In The Image";
    let compiled = official_image().unwrap();
    let files = compiled.account["files"].as_array().unwrap();
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    let mut compiled_lines = 0u64;
    let mut extended_files = 0;
    for file in files.iter().filter(|file| {
        file["kind"]
            .as_str()
            .unwrap()
            .starts_with("extended signatures")
    }) {
        extended_files += 1;
        let member = members
            .iter()
            .find(|member| member.member == file["member"].as_str().unwrap())
            .unwrap();
        let outcomes = &file["outcomes"];
        let accounted: u64 = EXTENDED_LINE_OUTCOMES
            .iter()
            .map(|outcome| count(outcomes, outcome))
            .sum();
        assert_eq!(
            accounted,
            u64::try_from(member.lines).unwrap(),
            "{REQUIREMENT}: every line of {} has one outcome",
            member.member
        );
        let left_out: Vec<usize> = file["lines_not_compiled"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| usize::try_from(line["line"].as_u64().unwrap()).unwrap())
            .collect();
        let loaded = member
            .contents
            .split(|byte| *byte == b'\n')
            .zip(1usize..)
            .filter(|(line, number)| !line.is_empty() && !left_out.contains(number))
            .count();
        assert_eq!(
            count(outcomes, "compiled"),
            u64::try_from(loaded).unwrap(),
            "{REQUIREMENT}: every loaded line of {} is compiled",
            member.member
        );
        compiled_lines += count(outcomes, "compiled");
    }
    assert_eq!(
        extended_files, 3,
        "{REQUIREMENT}: main.ndb, daily.ndb and daily.ndu"
    );
    assert!(
        compiled_lines > 30_000,
        "{REQUIREMENT}: the pinned databases were read"
    );
    let image_signatures: u64 = compiled.account["image"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|section| section["kind"] == "pattern signatures")
        .map(|section| section["items"].as_u64().unwrap())
        .sum();
    assert_eq!(
        image_signatures, compiled_lines,
        "{REQUIREMENT}: one image entry per compiled line"
    );
}

#[test]
fn every_file_type_line_in_the_pinned_databases_is_accounted_for_in_the_image() {
    const REQUIREMENT: &str =
        "Every File-Type Line In The Pinned Databases Is Accounted For In The Image";
    let compiled = official_image().unwrap();
    let files = compiled.account["files"].as_array().unwrap();
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    let mut compiled_lines = 0u64;
    for file in files.iter().filter(|file| file["kind"] == "file types") {
        let member = members
            .iter()
            .find(|member| member.member == file["member"].as_str().unwrap())
            .unwrap();
        let outcomes = &file["outcomes"];
        let accounted: u64 = FILE_TYPE_LINE_OUTCOMES
            .iter()
            .map(|outcome| count(outcomes, outcome))
            .sum();
        assert_eq!(
            accounted,
            u64::try_from(member.lines).unwrap(),
            "{REQUIREMENT}: every line of {} has one outcome",
            member.member
        );
        compiled_lines += count(outcomes, "compiled");
    }
    assert_eq!(
        compiled_lines, FILE_TYPE_LINES_THE_REFERENCE_SCANNER_LOADS,
        "{REQUIREMENT}: every loaded line is compiled"
    );
    let items_in = |kind: &str| -> u64 {
        compiled.account["image"]["sections"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|section| section["kind"] == kind)
            .map(|section| section["items"].as_u64().unwrap())
            .sum()
    };
    assert_eq!(
        items_in("type magic") + items_in("type recognition signatures"),
        compiled_lines,
        "{REQUIREMENT}: one image entry per compiled line"
    );
}

#[test]
fn a_file_type_database_none_of_whose_entries_loads_fails_the_compile() {
    const REQUIREMENT: &str = "A File-Type Database None Of Whose Entries Loads Fails The Compile";
    let directory = scratch_directory("file-type-database-loading-nothing").unwrap();
    for (case, file_types) in [
        ("empty", ""),
        ("comments", "#nothing\n"),
        (
            "outside-the-level",
            "0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ:999\n0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ:1:2\n",
        ),
        ("unused-kind", "3:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ\n"),
    ] {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("own.ndb"), b"Own.Marker:0:*:41424344\n").unwrap();
        write_file(&databases.join("own.ftm"), file_types.as_bytes()).unwrap();

        let refused = compile(&databases, &directory, case).err().unwrap().0;

        assert!(
            refused.contains("own.ftm"),
            "{REQUIREMENT}: {case}: {refused}"
        );
        assert!(
            !directory.join(format!("{case}.image")).exists(),
            "{REQUIREMENT}: {case}"
        );
    }
}

const RULES: &[u8] = b"rule Own { strings: $a = \"OWN\" condition: $a }\n";
const OWN_TEXT: &[u8] = b"some text OWN-MARKER and a tail\n";
const OWN_MARKER_SIGNATURE: &str = "Own.Marker:0:*:4f574e2d4d41524b4552\n";

fn folder_of(root: &std::path::Path, name: &str, files: &[(&str, &[u8])]) -> std::path::PathBuf {
    let folder = root.join(name);
    std::fs::create_dir(&folder).unwrap();
    for (file, contents) in files {
        write_file(&folder.join(file), contents).unwrap();
    }
    folder
}

fn native_scan(image: &std::path::Path, file: &std::path::Path) -> std::process::Output {
    let output = std::process::Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg(file)
        .output()
        .unwrap();
    result_lines(&output.stdout).unwrap();
    output
}

#[test]
fn databases_that_hold_no_signature_fail_the_compile() {
    const REQUIREMENT: &str = "Databases That Hold No Signature Fail The Compile";
    let directory = scratch_directory("databases-holding-no-signature").unwrap();
    let inert_program = triggerless_pdf_hook_copying_into_one_more_value_in_each_of(1);
    for (case, files, found) in [
        ("empty", &[][..], "it holds no file"),
        (
            "no-database",
            &[("README.txt", &b"nothing\n"[..])][..],
            "README.txt",
        ),
        ("comments", &[("own.ndb", b"#nothing\n")], "own.ndb"),
        (
            "outside-the-level",
            &[("own.ndb", b"Own.New:0:*:41424344:999\n")],
            "own.ndb",
        ),
        (
            "unknown-target",
            &[("own.ndb", b"Own.Target:99:*:41424344\n")],
            "own.ndb",
        ),
        (
            "ignored",
            &[
                ("own.ndb", OWN_MARKER_SIGNATURE.as_bytes()),
                ("own.ign2", b"Own.Marker\n"),
            ],
            "own.ign2",
        ),
        (
            "false-positives",
            &[("own.fp", b"44d88612fea8a8f36de82e1278abb02f:68:Fine\n")],
            "own.fp",
        ),
        (
            "file-types",
            &[(
                "own.ftm",
                b"0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n1:*:41424344:Own:CL_TYPE_ANY:CL_TYPE_HTML\n",
            )],
            "own.ftm",
        ),
        ("switches", &[("daily.cfg", b"PE:0xfff7f:1:255\n")], "daily.cfg"),
        (
            "cancelled-hash",
            &[
                ("own.hdb", b"44d88612fea8a8f36de82e1278abb02f:68:Own.Hash\n"),
                ("own.fp", b"44d88612fea8a8f36de82e1278abb02f:68:Fine\n"),
            ],
            "own.hdb",
        ),
        ("inert-program", &[("own.cbc", inert_program.as_bytes())], "own.cbc"),
    ] {
        let databases = folder_of(&directory, case, files);

        let refused = compile(&databases, &directory, case).err().unwrap().0;

        assert!(
            refused.contains("holds no signature")
                && refused.contains(&databases.display().to_string())
                && refused.contains(found),
            "{REQUIREMENT}: {case}: {refused}"
        );
        assert!(
            !directory.join(format!("{case}.image")).exists(),
            "{REQUIREMENT}: {case}"
        );
    }

    let unwanted = folder_of(
        &directory,
        "only-unwanted",
        &[
            ("own.ndu", OWN_MARKER_SIGNATURE.as_bytes()),
            ("own.hdb", b"44d88612fea8a8f36de82e1278abb02f:68:Own.Hash\n"),
            ("own.fp", b"44d88612fea8a8f36de82e1278abb02f:68:Fine\n"),
            ("own.cbc", inert_program.as_bytes()),
        ],
    );
    let compiled = compiled_with(&[], &unwanted, &directory, "only-unwanted");
    assert!(compiled.status.success(), "{REQUIREMENT}: {compiled:?}");
    assert!(
        String::from_utf8_lossy(&compiled.stderr).contains("matching.potentially-unwanted"),
        "{REQUIREMENT}: {compiled:?}"
    );
}

const IMAGE_HEADER_LENGTH: usize = 32;
const SECTION_COUNT_FIELD: std::ops::Range<usize> = 24..28;
const DIRECTORY_ENTRY_LENGTH: usize = 64;
const HASH_SECTION_KINDS: std::ops::RangeInclusive<u32> = 2..=4;
const PURPOSE_OF_A_TRUSTED_HASH: u8 = 3;

fn image_whose_one_hash_only_trusts(directory: &std::path::Path) -> Vec<u8> {
    let databases = folder_of(
        directory,
        "one-hash",
        &[("own.hdb", b"44d88612fea8a8f36de82e1278abb02f:68:Own.Hash\n")],
    );
    let mut image =
        std::fs::read(compile(&databases, directory, "one-hash").unwrap().image).unwrap();
    let number = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
    let sections = usize::try_from(number(&image[SECTION_COUNT_FIELD])).unwrap();
    let directory_length = sections.checked_mul(DIRECTORY_ENTRY_LENGTH).unwrap();
    let directory_end = IMAGE_HEADER_LENGTH.checked_add(directory_length).unwrap();
    for entry in image[IMAGE_HEADER_LENGTH..directory_end].chunks_mut(DIRECTORY_ENTRY_LENGTH) {
        if HASH_SECTION_KINDS.contains(&number(&entry[..4])) {
            entry[6] = PURPOSE_OF_A_TRUSTED_HASH;
        }
    }
    let checksum = Sha256::digest(&image[..directory_end]);
    image[directory_end..][..checksum.len()].copy_from_slice(&checksum);
    image
}

#[test]
fn a_folder_of_databases_holding_anything_but_files_fails_the_compile() {
    const REQUIREMENT: &str = "A Folder Of Databases Holding Anything But Files Fails The Compile";
    let directory = scratch_directory("databases-beside-other-entries").unwrap();
    let elsewhere = folder_of(
        &directory,
        "elsewhere",
        &[("own.ndb", OWN_MARKER_SIGNATURE.as_bytes())],
    );
    for (case, files) in [
        ("alone", &[][..]),
        (
            "beside-a-file",
            &[("good.ndb", OWN_MARKER_SIGNATURE.as_bytes())][..],
        ),
    ] {
        for entry in ["linked.ndb", "nested"] {
            let case = format!("{case}-{entry}");
            let databases = folder_of(&directory, &case, files);
            let named = if entry == "nested" {
                folder_of(
                    &databases,
                    entry,
                    &[("own.ndb", OWN_MARKER_SIGNATURE.as_bytes())],
                );
                "nested (a folder)"
            } else {
                std::os::unix::fs::symlink(elsewhere.join("own.ndb"), databases.join(entry))
                    .unwrap();
                "linked.ndb (a symbolic link)"
            };

            let refused = compile(&databases, &directory, &case).err().unwrap().0;

            assert!(refused.contains(named), "{REQUIREMENT}: {case}: {refused}");
            assert!(
                !directory.join(format!("{case}.image")).exists(),
                "{REQUIREMENT}: {case}"
            );
        }
    }
}

#[test]
fn a_file_named_almost_like_a_database_fails_the_compile_and_any_other_left_unread_is_named() {
    const REQUIREMENT: &str =
        "A File Named Almost Like A Database Fails The Compile, And Any Other Left Unread Is Named";
    let directory = scratch_directory("misnamed-databases").unwrap();
    let own = ("own.ndb", OWN_MARKER_SIGNATURE.as_bytes());
    for (index, name) in ["own.ndb.txt", "own.ndb.gz", "other.ndb ", "other.NDB.bak"]
        .into_iter()
        .enumerate()
    {
        let case = format!("misnamed-{index}");
        let databases = folder_of(&directory, &case, &[own, (name, own.1)]);

        let refused = compile(&databases, &directory, &case).err().unwrap().0;

        assert!(
            refused.contains(&format!("{name:?}")),
            "{REQUIREMENT}: {name:?}: {refused}"
        );
        assert!(
            !directory.join(format!("{case}.image")).exists(),
            "{REQUIREMENT}: {name:?}"
        );
    }

    let databases = folder_of(
        &directory,
        "beside-others",
        &[
            own,
            ("README.txt", b"notes\n"),
            ("signatures", b"notes\n"),
            ("own-1.cvd.sign", b"a signature\n"),
        ],
    );
    let compiled = compiled_with(&[], &databases, &directory, "beside-others");
    let said = String::from_utf8_lossy(&compiled.stderr);
    assert!(compiled.status.success(), "{REQUIREMENT}: {said}");
    assert!(
        said.contains("not read, since their names are no database's: README.txt, signatures\n"),
        "{REQUIREMENT}: {said}"
    );
}

#[test]
fn an_image_that_holds_no_signature_is_refused() {
    const REQUIREMENT: &str = "An Image That Holds No Signature Is Refused";
    let directory = scratch_directory("image-holding-no-signature").unwrap();
    let image = directory.join("no-signature.image");
    write_file(&image, &image_whose_one_hash_only_trusts(&directory)).unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o444)).unwrap();
    let file = directory.join("file.txt");
    write_file(&file, OWN_TEXT).unwrap();

    let output = native_scan(&image, &file);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(4), "{REQUIREMENT}: {said}");
    assert!(output.stdout.is_empty(), "{REQUIREMENT}: {output:?}");
    assert!(
        said.contains("holds no signature") && said.contains(&image.display().to_string()),
        "{REQUIREMENT}: {said}"
    );
}

#[test]
fn an_operators_own_signature_that_debar_does_not_support_fails_the_compile() {
    const REQUIREMENT: &str =
        "An Operator's Own Signature That Debar Does Not Support Fails The Compile";
    const CONDITIONAL: &[u8] =
        b"Own.Good;Engine:81-255,Target:0;0;41424344\nOwn.Regex;Engine:81-255,Target:0;0&1;4f574e;0/(a)?(?(1)bc|x)/\n";
    const PLAIN: &[u8] = b"Own.Plain:0:*:41424344\n";
    let directory = scratch_directory("unsupported-own-signatures").unwrap();
    let detected = directory.join("detected.txt");
    write_file(&detected, OWN_TEXT).unwrap();
    let clean = directory.join("clean.txt");
    write_file(&clean, b"nothing any signature looks for\n").unwrap();
    for (case, file, contents, holds, lines) in [
        ("yara", "own.yara", RULES, "YARA rules", 1),
        ("yar", "own.yar", RULES, "YARA rules", 1),
        (
            "encoding",
            "own.ioc",
            b"<?xml version='1.0' encoding='KOI-7'?><ioc/>\n",
            "indicators of compromise in an encoding Debar does not read",
            1,
        ),
        ("pwdb", "own.pwdb", PLAIN, "archive passwords", 1),
        ("construct", "own.ldb", CONDITIONAL, "logical signatures", 1),
    ] {
        let good = ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes());
        let databases = folder_of(&directory, case, &[good, (file, contents)]);

        let refused = compile(&databases, &directory, case).err().unwrap().0;

        assert!(
            refused.contains(&format!("{file} ({holds}, {lines} line)")),
            "{REQUIREMENT}: {case}: {refused}"
        );
        let image = directory.join(format!("{case}.image"));
        assert!(!image.exists(), "{REQUIREMENT}: {case}");

        let accepted = compiled_skipping_the_unsupported(&databases, &directory, case);
        assert!(
            accepted.status.success(),
            "{REQUIREMENT}: {case}: {accepted:?}"
        );
        for (scanned, verdict) in [(&detected, "detected"), (&clean, "clean")] {
            let output = native_scan(&image, scanned);
            let record: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                record["verdict"], verdict,
                "{REQUIREMENT}: {case}: {record}"
            );
            assert_eq!(
                record["signatures_left_out"],
                serde_json::json!({
                    "files": 1,
                    "lines": lines,
                    "first": [{
                        "file": file,
                        "holds": holds,
                        "lines": lines,
                        "cause": "not-supported"
                    }],
                    "every_file_is_listed_in": "the account written when the image was compiled",
                }),
                "{REQUIREMENT}: {case}: {record}"
            );
        }
    }

    let nothing_else = folder_of(&directory, "nothing-else", &[("own.yara", RULES)]);
    let refused = compiled_skipping_the_unsupported(&nothing_else, &directory, "nothing-else");
    assert!(!refused.status.success(), "{REQUIREMENT}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("holds no signature"),
        "{REQUIREMENT}: {refused:?}"
    );
}

#[test]
fn a_result_bounds_the_files_left_out_it_names_and_the_account_lists_them_all() {
    const REQUIREMENT: &str =
        "An Operator's Own Signature That Debar Does Not Support Fails The Compile";
    let directory = scratch_directory("many-unsupported-own-signatures").unwrap();
    let clean = directory.join("clean.txt");
    write_file(&clean, b"nothing any signature looks for\n").unwrap();
    let names: Vec<String> = (0..50).map(|file| format!("own{file:02}.yara")).collect();
    let many: Vec<(&str, &[u8])> = names
        .iter()
        .map(|name| (name.as_str(), RULES))
        .chain([("good.ndb", OWN_MARKER_SIGNATURE.as_bytes())])
        .collect();
    let many = folder_of(&directory, "many", &many);
    let accepted = compiled_skipping_the_unsupported(&many, &directory, "many");
    assert!(accepted.status.success(), "{REQUIREMENT}: {accepted:?}");
    let said = String::from_utf8_lossy(&accepted.stderr);
    assert!(
        said.contains("compiled without the signatures of own00.yara (YARA rules, 1 line), own01")
            && said.contains(" and 40 more; every scan result says so"),
        "{REQUIREMENT}: {said}"
    );
    let output = native_scan(&directory.join("many.image"), &clean);
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let left_out = &record["signatures_left_out"];
    assert_eq!(left_out["files"], 50, "{REQUIREMENT}: {record}");
    assert_eq!(left_out["lines"], 50, "{REQUIREMENT}: {record}");
    assert_eq!(
        left_out["first"].as_array().unwrap().len(),
        3,
        "{REQUIREMENT}: {record}"
    );
    let account: Value =
        serde_json::from_slice(&std::fs::read(directory.join("many.account.json")).unwrap())
            .unwrap();
    let listed: Vec<&str> = account["signatures_left_out"]
        .as_array()
        .unwrap()
        .iter()
        .map(|left_out| left_out["file"].as_str().unwrap())
        .collect();
    assert_eq!(listed, names, "{REQUIREMENT}");

    let comments = folder_of(
        &directory,
        "comments-only",
        &[
            ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes()),
            ("own.yara", b"// no rule yet\n/* none */\n"),
        ],
    );
    let image = compile(&comments, &directory, "comments-only")
        .unwrap()
        .image;
    let output = native_scan(&image, &clean);
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        record.get("signatures_left_out").is_none(),
        "{REQUIREMENT}: {record}"
    );
}

const PROGRAM_TRIGGER: &str = "Own.Program;Engine:51-255,Target:0;0;50524f4752414d";
const TRIGGER_WITH_A_CONDITIONAL: &str =
    "Own.Program;Engine:51-255,Target:0;0&1;50524f4752414d;0/(?(?=a)b|c)/";

#[test]
fn a_signature_program_of_an_operators_own_that_debar_cannot_run_fails_the_compile() {
    const REQUIREMENT: &str =
        "An Operator's Own Signature That Debar Does Not Support Fails The Compile";
    let directory = scratch_directory("unsupported-own-programs").unwrap();
    let good = ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes());
    let call = A_CALL_NOT_BUILT_YET.needs;
    let mut cases = vec![
        (
            "call".to_owned(),
            using_a_call_not_built_yet(PROGRAM_TRIGGER),
            vec![call],
        ),
        (
            "unknown-call".to_owned(),
            using_a_call_no_debar_knows(PROGRAM_TRIGGER),
            vec![A_CALL_NO_DEBAR_KNOWS.needs],
        ),
        (
            "trigger".to_owned(),
            that_stops_what_runs_it(TRIGGERED, TRIGGER_WITH_A_CONDITIONAL, None),
            vec!["a trigger of this form"],
        ),
    ];
    for place in &PLACES_NOT_BUILT_YET {
        let kind = place.number;
        cases.extend([
            (
                format!("place-{kind}"),
                that_stops_what_runs_it(kind, "", None),
                vec![place.needs],
            ),
            (
                format!("place-{kind}-and-call"),
                that_stops_what_runs_it(kind, "", Some(&A_CALL_NOT_BUILT_YET)),
                vec![place.needs, call],
            ),
        ]);
    }
    for (case, program, needs) in cases {
        let contained = unsigned_container("own", 1, &[("own.cbc", program.as_bytes())], 0);
        for (form, file, contents, named) in [
            ("file", "own.cbc", program.as_bytes(), "own.cbc"),
            ("container", "own.cud", &contained, "own.cbc in own.cud"),
        ] {
            let case = format!("{case}-{form}");
            let databases = folder_of(&directory, &case, &[good, (file, contents)]);

            let refused = compile(&databases, &directory, &case).err().unwrap().0;

            let expected = format!(
                "{named} (signature programs, 8 lines, not built yet: {})",
                needs.join(", ")
            );
            assert!(
                refused.contains(&expected),
                "{REQUIREMENT}: {case}: {refused}"
            );
            assert!(
                !directory.join(format!("{case}.image")).exists(),
                "{REQUIREMENT}: {case}"
            );

            let accepted = compiled_skipping_the_unsupported(&databases, &directory, &case);
            assert!(
                accepted.status.success()
                    && String::from_utf8_lossy(&accepted.stderr).contains(&expected),
                "{REQUIREMENT}: {case}: {accepted:?}"
            );
            let account: Value = serde_json::from_slice(
                &std::fs::read(directory.join(format!("{case}.account.json"))).unwrap(),
            )
            .unwrap();
            let left_out = account["signatures_left_out"].as_array().unwrap();
            assert_eq!(left_out.len(), 1, "{REQUIREMENT}: {case}: {left_out:?}");
            assert_eq!(left_out[0]["file"], file, "{REQUIREMENT}: {case}");
            assert_eq!(
                left_out[0]["needs"],
                serde_json::json!(needs),
                "{REQUIREMENT}: {case}"
            );
            let programs = &account["signature_programs"];
            assert_eq!(programs["not_yet_runnable"], 1, "{REQUIREMENT}: {case}");
            let listed = &programs["programs"][0];
            assert_eq!(listed["container"], file, "{REQUIREMENT}: {case}");
            assert_eq!(listed["identifier"], "own.cbc", "{REQUIREMENT}: {case}");
            assert_eq!(
                listed["awaits"].as_array().unwrap().len(),
                needs.len(),
                "{REQUIREMENT}: {case}: {listed}"
            );
        }

        let alone = folder_of(
            &directory,
            &format!("{case}-alone"),
            &[("own.cbc", program.as_bytes())],
        );
        let refused = compiled_skipping_the_unsupported(&alone, &directory, &case);
        assert!(!refused.status.success(), "{REQUIREMENT}: {case}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("holds no signature"),
            "{REQUIREMENT}: {case}: {refused:?}"
        );
    }
}

#[test]
fn a_program_left_out_is_said_by_every_result_and_named_where_its_trigger_matches() {
    const REQUIREMENT: &str =
        "An Operator's Own Signature That Debar Does Not Support Fails The Compile";
    let directory = scratch_directory("own-program-left-out").unwrap();
    let program = using_a_call_not_built_yet(PROGRAM_TRIGGER);
    let databases = folder_of(
        &directory,
        "databases",
        &[
            ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes()),
            ("own.cbc", program.as_bytes()),
        ],
    );
    let accepted = compiled_skipping_the_unsupported(&databases, &directory, "left-out");
    assert!(accepted.status.success(), "{REQUIREMENT}: {accepted:?}");
    let image = directory.join("left-out.image");
    for (contents, unsigned, verdict, named) in [
        (OWN_TEXT, true, "detected", None),
        (b"nothing any signature looks for\n", true, "clean", None),
        (
            b"a PROGRAM is asked for\n",
            true,
            "incomplete",
            Some("not-built"),
        ),
        (
            b"a PROGRAM is asked for\n",
            false,
            "incomplete",
            Some("setting"),
        ),
    ] {
        let file = directory.join("scanned.txt");
        write_file(&file, contents).unwrap();
        let output = std::process::Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(&image)
            .arg(format!("--matching.unsigned-programs={unsigned}"))
            .arg(&file)
            .output()
            .unwrap();
        let record: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(record["verdict"], verdict, "{REQUIREMENT}: {record}");
        assert_eq!(
            record["signatures_left_out"]["first"],
            serde_json::json!([{
                "file": "own.cbc",
                "holds": "signature programs",
                "lines": 8,
                "cause": "not-supported"
            }]),
            "{REQUIREMENT}: {record}"
        );
        let causes: Vec<&str> = record["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding["program"] == "own.cbc")
            .map(|finding| finding["cause"].as_str().unwrap())
            .collect();
        assert_eq!(
            causes,
            named.into_iter().collect::<Vec<&str>>(),
            "{REQUIREMENT}: {record}"
        );
    }
}

#[test]
fn a_program_debar_runs_or_that_does_nothing_does_not_fail_the_compile() {
    const REQUIREMENT: &str =
        "An Operator's Own Signature That Debar Does Not Support Fails The Compile";
    let directory = scratch_directory("own-programs-kept").unwrap();
    let runnable = that_stops_what_runs_it(TRIGGERED, PROGRAM_TRIGGER, None);
    let inert = triggerless_pdf_hook_copying_into_one_more_value_in_each_of(1);
    let past_the_level = for_a_later_functionality_level(PROGRAM_TRIGGER);
    for (case, program) in [
        ("runnable", runnable),
        ("inert", inert),
        ("past-the-functionality-level", past_the_level),
    ] {
        let databases = folder_of(
            &directory,
            case,
            &[
                ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes()),
                ("own.cbc", program.as_bytes()),
            ],
        );
        let compiled = compile(&databases, &directory, case).unwrap();
        assert_eq!(
            compiled.account["signatures_left_out"],
            serde_json::json!([]),
            "{REQUIREMENT}: {case}"
        );
    }
}

fn compiled_skipping_the_unsupported(
    databases: &std::path::Path,
    directory: &std::path::Path,
    name: &str,
) -> std::process::Output {
    compiled_with(
        &["--skip-unsupported-signatures"],
        databases,
        directory,
        name,
    )
}

fn compiled_with(
    options: &[&str],
    databases: &std::path::Path,
    directory: &std::path::Path,
    name: &str,
) -> std::process::Output {
    std::process::Command::new(&release_binaries().unwrap().compiler)
        .args(options)
        .arg("--databases")
        .arg(databases)
        .arg("--image")
        .arg(directory.join(format!("{name}.image")))
        .arg("--account")
        .arg(directory.join(format!("{name}.account.json")))
        .output()
        .unwrap()
}

#[test]
fn a_signature_the_signature_format_loads_but_never_reports_does_not_fail_the_compile() {
    const REQUIREMENT: &str =
        "A Signature The Signature Format Loads But Never Reports Does Not Fail The Compile";
    let directory = scratch_directory("signatures-never-reported").unwrap();
    let hash = lowercase_hex(&Sha256::digest(OWN_TEXT));
    let hashes = [
        format!("{hash}:{}:Own.N", OWN_TEXT.len()).as_bytes(),
        b"\xe4me\n",
    ]
    .concat();
    let databases = folder_of(
        &directory,
        "databases",
        &[
            ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes()),
            ("names.hsb", &hashes),
            (
                "names.ndb",
                b"Own.N\xe4me:0:*:4f574e2d\nOwn.Target:99:*:4f574e2d\n",
            ),
            (
                "names.ldb",
                b"Own.N\xe4me;Engine:81-255,Target:0;0;4f574e2d\nOwn.Attribute;Engine:81-255,Colour:3,Target:0;0;4f574e2d\n",
            ),
            (
                "names.cdb",
                b"Own.N\xe4me:CL_TYPE_ZIP:*:a.txt:*:*:*:*:*:*\nOwn.Encrypted:CL_TYPE_MAIL:*:*:*:*:1:*:*:*\nOwn.Later:CL_TYPE_MAIL:*:*:*:*:*:2:*:*\nOwn.Sizes:CL_TYPE_MHTML:*:*:5:6:*:*:*:*\n",
            ),
        ],
    );

    let compiled = compile(&databases, &directory, "never-reported").unwrap();

    let file = directory.join("file.txt");
    write_file(&file, OWN_TEXT).unwrap();
    let report =
        comparison_report_with(&compiled.image, &["--every-match"], &file, &directory).unwrap();
    assert_eq!(
        detections(&report),
        ["Own.Marker.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let totals = &compiled.account["line_totals"];
    for (outcome, lines) in [
        ("never_reports", 7),
        ("target_not_loaded", 1),
        ("not_loaded", 1),
        ("compiled", 1),
        ("not_yet_compiled", 0),
    ] {
        assert_eq!(
            totals[outcome].as_u64(),
            Some(lines),
            "{REQUIREMENT}: {outcome}"
        );
    }
    let containers = compiled.account["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["file"] == "names.cdb")
        .unwrap();
    let listed: Vec<_> = containers["lines_not_compiled"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| (line["line"].as_u64(), line["outcome"].as_str()))
        .collect();
    assert_eq!(
        listed,
        [1, 2, 3, 4].map(|line| (Some(line), Some("never_reports"))),
        "{REQUIREMENT}"
    );
}

const CONTENT_FOR_NUMBERS: &[u8] = b"0123456789OWN-MARKER and a tail\n";
const NUMBER_FIELDS: [(&str, &str, u64); 9] = [
    ("own.ndb", "Own.Number:{target}:*:4f574e2d4d41524b4552", 0),
    ("own.ndb", "Own.Number:0:{offset}:4f574e2d4d41524b4552", 10),
    ("own.ndb", "Own.Number:0:5,{shift}:4f574e2d4d41524b4552", 5),
    (
        "own.ndb",
        "Own.Number:0:EOF-{before the end}:4f574e2d4d41524b4552",
        22,
    ),
    (
        "own.ndb",
        "Own.Number:0:*:4f574e2d4d41524b4552:{lowest level}",
        100,
    ),
    (
        "own.ndb",
        "Own.Number:0:*:4f574e2d4d41524b4552:1:{highest level}",
        250,
    ),
    (
        "own.ftm",
        "{mode}:0:3031:Own:CL_TYPE_ANY:CL_TYPE_GRAPHICS",
        0,
    ),
    (
        "own.ftm",
        "0:{offset}:4f574e:Own:CL_TYPE_ANY:CL_TYPE_GRAPHICS",
        10,
    ),
    (
        "own.ftm",
        "0:0:3031:Own:CL_TYPE_ANY:CL_TYPE_GRAPHICS:{lowest level}",
        100,
    ),
];

const NUMBERS_READ_AS_ONES_THAT_DETECT: [(&str, &str); 10] = [
    ("own.ndb", "Own.Number:0:4294967295:4f574e2d4d41524b4552"),
    (
        "own.ndb",
        "Own.Number:0:99999999999999999999:4f574e2d4d41524b4552",
    ),
    (
        "own.ndb",
        "Own.Number:0:9223372036854775815:4f574e2d4d41524b4552",
    ),
    (
        "own.ldb",
        "Own.Number;Engine:81-255,Target:0;0>9223372036854775808;4f574e2d4d41524b4552",
    ),
    ("own.ndb", "Own.Number:0:*:4f574e2d{+3}4b4552"),
    (
        "own.ldb",
        "Own.Number;Engine:81-255,Target:0;0> 0;4f574e2d4d41524b4552",
    ),
    (
        "own.ldb",
        "Own.Number;Engine:81-255,Target:0;0=+1;4f574e2d4d41524b4552",
    ),
    (
        "own.ldb",
        "Own.Number;Engine:81-255,Target:0;0 1&2;4f574e2d4d41524b4552;7a7a7a7a;7461696c",
    ),
    (
        "own.ldb",
        "Own.Number;Engine:81-255,Target:0;0 7>0;4f574e2d4d41524b4552",
    ),
    (
        "own.ldb",
        "Own.Number;Engine:81-255,Target:0;0&1;4f574e2d4d41524b4552;0 1/MARKER/",
    ),
];

fn names_detected_with(
    directory: &std::path::Path,
    file: &str,
    line: &str,
) -> Result<BTreeSet<String>, String> {
    static FOLDERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let case = format!(
        "case-{}",
        FOLDERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let databases = directory.join(&case);
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("other.ndb"),
        b"Own.Tail:0:*:616e642061207461696c\nOwn.Picture:5:*:616e642061207461696c\n",
    )
    .unwrap();
    write_file(&databases.join(file), format!("{line}\n").as_bytes()).unwrap();
    let input = directory.join("input");
    write_file(&input, CONTENT_FOR_NUMBERS).unwrap();
    compile(&databases, directory, &case)
        .map(|compiled| {
            let options = ["--every-match"];
            let report =
                comparison_report_with(&compiled.image, &options, &input, directory).unwrap();
            detections(&report).into_iter().collect()
        })
        .map_err(|failure| failure.0)
}

#[test]
fn a_number_in_a_database_line_is_read_as_the_signature_format_reads_it() {
    const REQUIREMENT: &str =
        "A Number In A Database Line Is Read As The Signature Format Reads It";
    let directory = scratch_directory("numbers-in-database-lines").unwrap();
    let names = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    for (file, line, number) in NUMBER_FIELDS {
        let (before, rest) = line.split_once('{').unwrap();
        let (_, after) = rest.split_once('}').unwrap();
        let with = |written: &str| {
            names_detected_with(&directory, file, &format!("{before}{written}{after}"))
        };
        let expected = Ok(if file == "own.ftm" {
            names(&["Own.Picture.UNOFFICIAL", "Own.Tail.UNOFFICIAL"])
        } else {
            names(&["Own.Number.UNOFFICIAL", "Own.Tail.UNOFFICIAL"])
        });
        let mut same = vec![
            number.to_string(),
            format!("00{number}"),
            (number + (1 << 32)).to_string(),
        ];
        if number == 0 {
            same.push(String::new());
        }
        for written in same {
            assert_eq!(
                with(&written),
                expected,
                "{REQUIREMENT}: {line} as {written:?}"
            );
        }
        for written in ["+", "-", " "].map(|sign| format!("{sign}{number}")) {
            let refused = with(&written).unwrap_err();
            assert!(
                refused.contains(&format!("{file} line 1")),
                "{REQUIREMENT}: {line} as {written:?}: {refused}"
            );
        }
        assert!(
            with(&format!("{number}x")).is_err(),
            "{REQUIREMENT}: {line} with a letter after the number"
        );
    }

    for (file, line) in NUMBERS_READ_AS_ONES_THAT_DETECT {
        assert_eq!(
            names_detected_with(&directory, file, line),
            Ok(names(&["Own.Number.UNOFFICIAL", "Own.Tail.UNOFFICIAL"])),
            "{REQUIREMENT}: {line}"
        );
    }

    let past_64_bits =
        "Own.Number;Engine:81-255,Target:0;0>18446744073709551616;4f574e2d4d41524b4552";
    assert_eq!(
        names_detected_with(&directory, "own.ldb", past_64_bits),
        Ok(names(&["Own.Tail.UNOFFICIAL"])),
        "{REQUIREMENT}: {past_64_bits}"
    );

    let magic = |offset: &str| {
        let line = format!("0:{offset}:4f574e:Own:CL_TYPE_ANY:CL_TYPE_GRAPHICS");
        names_detected_with(&directory, "own.ftm", &line)
    };
    assert_eq!(
        magic("10"),
        Ok(names(&["Own.Picture.UNOFFICIAL", "Own.Tail.UNOFFICIAL"])),
        "{REQUIREMENT}"
    );
    assert_eq!(
        magic("4294967295"),
        Ok(names(&["Own.Tail.UNOFFICIAL"])),
        "{REQUIREMENT}: a file magic at the offset that stands for any elsewhere"
    );

    for value in ["0x0", "0x+0", "0x 0", "0x-41"] {
        assert_eq!(
            names_detected_with(&directory, "daily.cfg", &format!("OTHER:{value}")),
            Ok(names(&["Own.Tail.UNOFFICIAL"])),
            "{REQUIREMENT}: a switch of {value}"
        );
    }
    let refused = names_detected_with(&directory, "daily.cfg", "OTHER:1").unwrap_err();
    assert!(refused.contains("daily.cfg"), "{REQUIREMENT}: {refused}");
}

#[test]
fn a_malformed_extended_signature_line_fails_the_compile() {
    const REQUIREMENT: &str = "A Malformed Extended Signature Line Fails The Compile";
    let directory = scratch_directory("malformed-extended").unwrap();
    for (case, line) in [
        ("fields", "Test.Few:0:*\n"),
        ("name", ":0:*:41424344\n"),
        ("level", "Test.Level:0:*:41424344:x\n"),
        ("target", "Test.Target:x:*:41424344\n"),
        ("offset", "Test.Offset:0:EOF+3:41424344\n"),
        ("body", "Test.Body:0:*:4142zz\n"),
    ] {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        write_file(
            &databases.join("local.ndb"),
            format!("Test.Good:0:*:41424344\n{line}").as_bytes(),
        )
        .unwrap();
        let image = directory.join(format!("{case}.image"));
        let output = std::process::Command::new(&release_binaries().unwrap().compiler)
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(directory.join(format!("{case}.json")))
            .output()
            .unwrap();
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{REQUIREMENT}: {case}");
        assert!(
            message.contains("local.ndb line 2"),
            "{REQUIREMENT}: {case}: {message}"
        );
        assert!(!image.exists(), "{REQUIREMENT}: {case}");
    }
}

#[test]
fn an_extended_signature_for_one_kind_of_file_may_be_two_plain_bytes() {
    const REQUIREMENT: &str = "An Extended Signature For One Kind Of File May Be Two Plain Bytes";
    let directory = scratch_directory("extended-of-two-bytes").unwrap();
    let page = b"<html><body>words</body></html>\n";
    for (case, file, line) in [
        ("anywhere", "own.ndb", "Own.Short:3:*:3c68\n"),
        ("start", "own.ndb", "Own.Short:3:0:3c68\n"),
        ("range", "own.sdb", "Own.Short:3:0,5:3c68\n"),
    ] {
        let databases: [(&str, &[u8]); 1] = [(file, line.as_bytes())];
        assert_eq!(
            names_found_by(&directory, case, &databases, page),
            ["Own.Short.UNOFFICIAL"],
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            names_found_by(
                &directory,
                &format!("{case}-elsewhere"),
                &databases,
                b"no page, but <h all the same"
            ),
            Vec::<String>::new(),
            "{REQUIREMENT}: {case}"
        );
    }
    for (case, offset) in [("anywhere", "*"), ("range", "0,5"), ("version", "VI")] {
        let databases = folder_of(
            &directory,
            &format!("executable-{case}"),
            &[("own.ndb", format!("Own.Short:1:{offset}:4d5a\n").as_bytes())],
        );
        compile(&databases, &directory, &format!("executable-{case}")).unwrap();
    }
    for (case, target, offset) in [
        ("any-target", 0, "*"),
        ("any-target-range", 0, "0,5"),
        ("executable-start", 1, "0"),
        ("executable-entry", 1, "EP+0"),
    ] {
        let databases = folder_of(
            &directory,
            case,
            &[(
                "own.ndb",
                format!("Own.Good:0:*:41424344\nOwn.Short:{target}:{offset}:4d5a\n").as_bytes(),
            )],
        );
        let message = refused(&databases, &directory, case);
        assert!(
            message.contains("own.ndb line 2"),
            "{REQUIREMENT}: {case}: {message}"
        );
    }
}

const LOGICAL_LINE_OUTCOMES: [&str; 6] = [
    "compiled",
    "outside_functionality_level",
    "ignored",
    "comment",
    "target_not_loaded",
    "not_loaded",
];

#[test]
fn every_logical_signature_line_in_the_pinned_databases_is_accounted_for_in_the_image() {
    const REQUIREMENT: &str =
        "Every Logical Signature Line In The Pinned Databases Is Accounted For In The Image";
    let compiled = official_image().unwrap();
    let files = compiled.account["files"].as_array().unwrap();
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    let mut compiled_lines = 0u64;
    let mut logical_files = 0;
    for file in files.iter().filter(|file| {
        file["kind"]
            .as_str()
            .unwrap()
            .starts_with("logical signatures")
    }) {
        logical_files += 1;
        let member = members
            .iter()
            .find(|member| member.member == file["member"].as_str().unwrap())
            .unwrap();
        let outcomes = &file["outcomes"];
        let accounted: u64 = LOGICAL_LINE_OUTCOMES
            .iter()
            .map(|outcome| count(outcomes, outcome))
            .sum();
        assert_eq!(
            accounted,
            u64::try_from(member.lines).unwrap(),
            "{REQUIREMENT}: every line of {} has one outcome",
            member.member
        );
        let left_out: Vec<usize> = file["lines_not_compiled"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| usize::try_from(line["line"].as_u64().unwrap()).unwrap())
            .collect();
        let loaded: Vec<String> = String::from_utf8_lossy(&member.contents)
            .split('\n')
            .zip(1usize..)
            .filter(|(line, number)| !line.is_empty() && !left_out.contains(number))
            .map(|(line, _)| line.to_owned())
            .collect();
        assert_eq!(
            count(outcomes, "compiled"),
            u64::try_from(loaded.len()).unwrap(),
            "{REQUIREMENT}: every other loaded line of {} is compiled",
            member.member
        );
        compiled_lines += count(outcomes, "compiled");
    }
    assert_eq!(
        logical_files, 3,
        "{REQUIREMENT}: main.ldb, daily.ldb and daily.ldu"
    );
    assert!(
        compiled_lines > 300_000,
        "{REQUIREMENT}: the pinned databases were read"
    );
    let image_signatures: u64 = compiled.account["image"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|section| section["kind"] == "logical signatures")
        .map(|section| section["items"].as_u64().unwrap())
        .sum();
    let triggers: u64 = compiled.account["image"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|section| section["triggered_programs"].as_u64())
        .sum();
    assert_eq!(
        image_signatures,
        compiled_lines + triggers,
        "{REQUIREMENT}: one image entry per compiled line, beside the programs' triggers"
    );
}

#[test]
fn a_malformed_logical_signature_line_fails_the_compile() {
    const REQUIREMENT: &str = "A Malformed Logical Signature Line Fails The Compile";
    let directory = scratch_directory("malformed-logical").unwrap();
    for (case, line) in [
        ("fields", "Test.Few;Target:0;0\n"),
        (
            "expression",
            "Test.Expression;Target:0;(0&1;41424344;45464748\n",
        ),
        ("count", "Test.Count;Target:0;0&1;41424344\n"),
        (
            "attribute",
            "Test.Attribute;Engine:51-255,Target:0,FileSize:9;0;41424344\n",
        ),
        ("target", "Test.Target;Engine:51-255;0;41424344\n"),
        ("subsignature", "Test.Body;Target:0;0;4142zz\n"),
        ("negated", "Test.Negated;Target:0;0;4142!(43|44)4142::i\n"),
    ] {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        write_file(
            &databases.join("local.ldb"),
            format!("Test.Good;Target:0;0;41424344\n{line}").as_bytes(),
        )
        .unwrap();
        let image = directory.join(format!("{case}.image"));
        let output = std::process::Command::new(&release_binaries().unwrap().compiler)
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(directory.join(format!("{case}.json")))
            .output()
            .unwrap();
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{REQUIREMENT}: {case}");
        assert!(
            message.contains("local.ldb line 2"),
            "{REQUIREMENT}: {case}: {message}"
        );
        assert!(!image.exists(), "{REQUIREMENT}: {case}");
    }
}

const CONTAINER_LINE_OUTCOMES: [&str; 4] = [
    "compiled",
    "outside_functionality_level",
    "ignored",
    "comment",
];

#[test]
fn every_container_signature_line_in_the_pinned_databases_is_accounted_for_in_the_image() {
    const REQUIREMENT: &str =
        "Every Container Signature Line In The Pinned Databases Is Accounted For In The Image";
    let compiled = official_image().unwrap();
    let files = compiled.account["files"].as_array().unwrap();
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    let mut compiled_lines = 0u64;
    let mut container_files = 0;
    for file in files
        .iter()
        .filter(|file| file["kind"] == "container signatures")
    {
        container_files += 1;
        let member = members
            .iter()
            .find(|member| member.member == file["member"].as_str().unwrap())
            .unwrap();
        let outcomes = &file["outcomes"];
        let accounted: u64 = CONTAINER_LINE_OUTCOMES
            .iter()
            .map(|outcome| count(outcomes, outcome))
            .sum();
        assert_eq!(
            accounted,
            u64::try_from(member.lines).unwrap(),
            "{REQUIREMENT}: every line of {} has one outcome",
            member.member
        );
        let comments = String::from_utf8_lossy(&member.contents)
            .split('\n')
            .filter(|line| line.starts_with('#'))
            .count();
        let left_out = file["lines_not_compiled"].as_array().unwrap().len();
        assert_eq!(
            count(outcomes, "compiled"),
            u64::try_from(member.lines - comments - left_out).unwrap(),
            "{REQUIREMENT}: every loaded line of {} is compiled",
            member.member
        );
        compiled_lines += count(outcomes, "compiled");
    }
    assert_eq!(container_files, 2, "{REQUIREMENT}: main.cdb and daily.cdb");
    assert!(
        compiled_lines > 100,
        "{REQUIREMENT}: the pinned databases were read"
    );
    let image_signatures: u64 = compiled.account["image"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|section| section["kind"] == "container signatures")
        .map(|section| section["items"].as_u64().unwrap())
        .sum();
    assert_eq!(
        image_signatures, compiled_lines,
        "{REQUIREMENT}: one image entry per compiled line"
    );
}

#[test]
fn a_malformed_container_signature_line_fails_the_compile() {
    const REQUIREMENT: &str = "A Malformed Container Signature Line Fails The Compile";
    let directory = scratch_directory("malformed-container").unwrap();
    for (case, line) in [
        ("few", "C.Few:CL_TYPE_ZIP:*:*:*:*:*:*:*\n"),
        ("many", "C.Many:CL_TYPE_ZIP:*:*:*:*:*:*:*:*:0:255:1\n"),
        ("type", "C.Type:ZIP:*:*:*:*:*:*:*:*\n"),
        ("size", "C.Size:CL_TYPE_ZIP:*:*:10-:*:*:*:*:*\n"),
        ("position", "C.Position:CL_TYPE_ZIP:*:*:*:*:*:2x:*:*\n"),
        ("encrypted", "C.Encrypted:CL_TYPE_ZIP:*:*:*:*:2:*:*:*\n"),
        ("level", "C.Level:CL_TYPE_ZIP:*:*:*:*:*:*:*:*:x\n"),
        ("name", "C.Name:CL_TYPE_ZIP:*:a(b:*:*:*:*:*:*\n"),
    ] {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        write_file(
            &databases.join("local.cdb"),
            format!("C.Good:CL_TYPE_ZIP:*:*:*:*:*:*:*:*\n{line}").as_bytes(),
        )
        .unwrap();
        let image = directory.join(format!("{case}.image"));
        let output = std::process::Command::new(&release_binaries().unwrap().compiler)
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(directory.join(format!("{case}.json")))
            .output()
            .unwrap();
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{REQUIREMENT}: {case}");
        assert!(
            message.contains("local.cdb line 2"),
            "{REQUIREMENT}: {case}: {message}"
        );
        assert!(!image.exists(), "{REQUIREMENT}: {case}");
    }
}

fn names_found_by(
    directory: &std::path::Path,
    case: &str,
    databases: &[(&str, &[u8])],
    scanned: &[u8],
) -> Vec<String> {
    let databases = folder_of(directory, case, databases);
    let compiled = compile(&databases, directory, case).unwrap();
    let file = directory.join(format!("{case}.scanned"));
    write_file(&file, scanned).unwrap();
    let found: BTreeSet<String> =
        comparison_report_objects(&compiled.image, &["--every-match"], &file, directory)
            .unwrap()
            .iter()
            .flat_map(detections)
            .collect();
    found.into_iter().collect()
}

#[test]
fn a_basic_signature_detects_its_body_anywhere_in_an_object_of_any_kind() {
    const REQUIREMENT: &str =
        "A Basic Signature Detects Its Body Anywhere In An Object Of Any Kind";
    let directory = scratch_directory("basic-signatures").unwrap();
    let basic: &[u8] = b"\
#Own.Comment=4f574e2d4d41524b4552
Own:Name of 3=4f574e2d4d41524b4552
Own.Gap=4f574e{1-3}4152??(45|46)52
Own.Trailer (Clam)=4d41524b4552
Own.Absent=6162736e74
Own.Twice==4f574e2d4d41524b4552
";
    let databases: [(&str, &[u8]); 1] = [("own.db", basic)];
    let expected = [
        "Own.Gap.UNOFFICIAL",
        "Own.Trailer.UNOFFICIAL",
        "Own:Name of 3.UNOFFICIAL",
    ];
    let text = [&[b'.'; 9][..], b"OWN-MARKER"].concat();

    for (case, scanned) in [
        ("text", text.clone()),
        ("binary", [&[0u8, 0xff, 7][..], &text].concat()),
        (
            "in-an-archive",
            zip_archive(&[Member::deflated("a", &text)]),
        ),
    ] {
        assert_eq!(
            names_found_by(&directory, case, &databases, &scanned),
            expected,
            "{REQUIREMENT}: {case}"
        );
    }
    let compiled = compile(&directory.join("text"), &directory, "accounted").unwrap();
    assert_eq!(
        compiled.account["files"][0]["kind"], "basic signatures",
        "{REQUIREMENT}"
    );
    for (outcome, lines) in [("comment", 1), ("compiled", 4), ("not_loaded", 1)] {
        assert_eq!(
            compiled.account["line_totals"][outcome], lines,
            "{REQUIREMENT}: {outcome}"
        );
    }
}

#[test]
fn the_signatures_of_an_sdb_file_are_extended_signatures_and_beside_one_web_pages_are_matched_as_they_are_written_too()
 {
    const REQUIREMENT: &str = "The Signatures Of An .sdb File Are Extended Signatures And Beside One Web Pages Are Matched As They Are Written Too";
    const VIEWS: &[u8] = b"\
Own.Written:0:*:4c6f6f6b2d4d61726b6572
Own.WrittenPage:3:*:4c6f6f6b2d4d61726b6572
Own.NormalisedText:7:*:6c61746520776f726473
";
    let directory = scratch_directory("extended-signatures-of-an-sdb-file").unwrap();
    let page = b"<html><!-- Look-Marker --><body>words</body></html>\n";
    let late_page = [
        "plain words. ".repeat(100).as_bytes(),
        b"<html><title>Late Words</title></html>\n",
    ]
    .concat();
    let own: &[u8] = b"Own.Sdb:0:0,2:3c68746d6c3e\n";
    let nothing_loaded: &[u8] = b"# a comment\nOwn.Later:0:*:41424344:255\n";
    let written = ["Own.Written.UNOFFICIAL", "Own.WrittenPage.UNOFFICIAL"];

    for (case, sdb, scanned, expected) in [
        (
            "page",
            Some(own),
            &page[..],
            [&["Own.Sdb.UNOFFICIAL"], &written[..]].concat(),
        ),
        (
            "page-nothing-loaded",
            Some(nothing_loaded),
            &page[..],
            vec![],
        ),
        ("page-alone", None, &page[..], vec![]),
        (
            "late",
            Some(own),
            &late_page,
            vec!["Own.NormalisedText.UNOFFICIAL"],
        ),
        ("late-alone", None, &late_page, vec![]),
    ] {
        let mut databases = vec![("views.ndb", VIEWS)];
        databases.extend(sdb.map(|lines| ("own.sdb", lines)));
        assert_eq!(
            names_found_by(&directory, case, &databases, scanned),
            expected,
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn beside_an_sdb_file_what_is_found_inside_another_file_is_still_scanned() {
    const REQUIREMENT: &str =
        "Beside An .sdb File What Is Found Inside Another File Is Still Scanned";
    let directory = scratch_directory("found-inside-beside-an-sdb-file").unwrap();
    let marker = OWN_MARKER_SIGNATURE.as_bytes();
    let archive = zip_archive(&[Member::deflated("a.txt", OWN_TEXT)]);
    let scanned = ["plain words. ".repeat(4).as_bytes(), &archive].concat();
    for (case, databases) in [
        ("without", vec![("own.ndb", marker)]),
        (
            "beside",
            vec![("own.ndb", marker), ("own.sdb", b"Own.Sdb:0:*:41424344\n")],
        ),
    ] {
        assert_eq!(
            names_found_by(&directory, case, &databases, &scanned),
            ["Own.Marker.UNOFFICIAL"],
            "{REQUIREMENT}: {case}"
        );
    }
}

fn hash_of(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn indicators(items: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<ioc xmlns=\"http://schemas.mandiant.com/2010/ioc\"><definition><Indicator operator=\"OR\">{items}</Indicator></definition></ioc>\n"
    )
}

fn indicator(search: &str, kind: &str, content: &str) -> String {
    format!(
        "\n<IndicatorItem condition=\"is\"><Context document=\"FileItem\" search=\"FileItem/{search}\" type=\"mir\"/><Content type=\"{kind}\">{content}</Content></IndicatorItem>"
    )
}

#[test]
fn the_hashes_in_an_ioc_file_detect_the_files_they_name() {
    const REQUIREMENT: &str = "The Hashes In An .ioc File Detect The Files They Name";
    const OTHER_FILE: &[u8] = b"another file an indicator names\n";
    let directory = scratch_directory("indicators-of-compromise").unwrap();
    let written = format!(" {} ", hash_of(OWN_TEXT).to_uppercase());
    let document = indicators(
        &[
            indicator("Sha256sum", "string", &written),
            indicator("FileName", "string", "calc.exe"),
            indicator("FileName", "string", &hash_of(OTHER_FILE)),
        ]
        .concat(),
    );
    let name = format!("own_list.ioc.{}.UNOFFICIAL", written.trim());
    let ignored = format!("{name}\n");
    for (case, databases) in [
        ("alone", vec![("own list.ioc", document.as_bytes())]),
        (
            "ignored",
            vec![
                ("own list.ioc", document.as_bytes()),
                ("own.ign2", ignored.as_bytes()),
            ],
        ),
    ] {
        assert_eq!(
            names_found_by(&directory, case, &databases, OWN_TEXT),
            [name.as_str()],
            "{REQUIREMENT}: {case}"
        );
        assert!(
            names_found_by(
                &directory,
                &format!("{case}-another-file"),
                &databases,
                OTHER_FILE
            )
            .is_empty(),
            "{REQUIREMENT}: {case}"
        );
    }

    let without = indicators(&indicator("FileName", "string", "calc.exe"));
    let good = ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes());
    let databases = folder_of(
        &directory,
        "without-a-hash",
        &[good, ("own.ioc", without.as_bytes())],
    );
    let accepted = compiled_with(&[], &databases, &directory, "without-a-hash");
    let said = String::from_utf8_lossy(&accepted.stderr);
    assert!(
        accepted.status.success()
            && said.contains("no hash of a file is read from own.ioc, so nothing there detects"),
        "{REQUIREMENT}: {accepted:?}"
    );
    let alone = folder_of(&directory, "no-hash", &[("own.ioc", without.as_bytes())]);
    let refused = compile(&alone, &directory, "no-hash").err().unwrap().0;
    assert!(
        refused.contains("own.ioc (indicators of compromise, none that detects)"),
        "{REQUIREMENT}: {refused}"
    );
}

fn detects_own_text(directory: &std::path::Path, case: &str, document: &[u8]) -> bool {
    !names_found_by(directory, case, &[("own.ioc", document)], OWN_TEXT).is_empty()
}

fn in_code_page_037(character: u8) -> u8 {
    const RUNS: [(&[u8], u8); 15] = [
        (b"abcdefghi", 0x81),
        (b"jklmnopqr", 0x91),
        (b"stuvwxyz", 0xa2),
        (b"ABCDEFGHI", 0xc1),
        (b"JKLMNOPQR", 0xd1),
        (b"STUVWXYZ", 0xe2),
        (b"0123456789", 0xf0),
        (b"\n", 0x25),
        (b" ", 0x40),
        (b".", 0x4b),
        (b"<", 0x4c),
        (b"-/", 0x60),
        (b">?", 0x6e),
        (b":", 0x7a),
        (b"=\"", 0x7e),
    ];
    RUNS.iter()
        .find_map(|(run, first)| {
            let place = run.iter().position(|held| *held == character)?;
            Some(first + u8::try_from(place).unwrap())
        })
        .unwrap()
}

#[test]
fn an_ioc_file_is_read_in_every_encoding_such_a_file_may_declare() {
    const REQUIREMENT: &str = "An .ioc File Is Read In The Encoding It Declares";
    let directory = scratch_directory("indicators-in-other-encodings").unwrap();
    let stated = indicators(&indicator("Sha256sum", "string", &hash_of(OWN_TEXT)));
    let declaring = |encoding: &str, before: &[u8]| -> Vec<u8> {
        let document = stated.replace("utf-8", encoding);
        let (start, end) = document.split_once("<definition>").unwrap();
        [start.as_bytes(), before, b"<definition>", end.as_bytes()].concat()
    };
    let units: Vec<u8> = stated
        .replace("utf-8", "utf-16")
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    assert!(
        detects_own_text(&directory, "utf-16", &units),
        "{REQUIREMENT}"
    );
    for (case, encoding, before) in [
        ("code-page", "ibm437", b"<x>\x80</x>".as_slice()),
        ("other-name", "csIsoLatin1", b"<x a='\xe9'/>"),
        ("shift-jis", "Shift_JIS", b"<x>\x83\x5c</x>"),
        ("big5", "Big5", b"<x>\xa4\x5c</x>"),
        ("gbk", "GBK", b"<x>\x81\x5c</x>"),
        ("gb-18030", "GB18030", b"<x>\x81\x30\x81\x30</x>"),
        ("unified-hangul", "UHC", b"<x>\x81\x41</x>"),
        ("johab", "JOHAB", b"<x a='\xd9<'>\xd9<</x>"),
        ("utf-7", "UTF-7", b"<x>+AOk-</x>"),
        ("iso-2022", "ISO-2022-JP", b"<x>\x1b$B<<\x1b(B</x>"),
    ] {
        assert!(
            detects_own_text(&directory, case, &declaring(encoding, before)),
            "{REQUIREMENT}: {case}"
        );
    }
    let in_ebcdic: Vec<u8> = declaring("IBM037", b"")
        .into_iter()
        .map(in_code_page_037)
        .collect();
    assert!(
        detects_own_text(&directory, "ebcdic", &in_ebcdic),
        "{REQUIREMENT}: ebcdic"
    );
    for (case, before) in [
        ("unknown", b"".as_slice()),
        ("marked-unknown", b"\xef\xbb\xbf"),
    ] {
        let document = [before, &declaring("KOI-7", b"")].concat();
        let databases = folder_of(&directory, case, &[("own.ioc", &document)]);
        let refused = compile(&databases, &directory, case).err().unwrap().0;
        assert!(
            refused
                .contains("own.ioc (indicators of compromise in an encoding Debar does not read"),
            "{REQUIREMENT}: {refused}"
        );
    }
}

fn defined(definition: &str, attributes: &str) -> String {
    indicators(&format!(
        "<IndicatorItem><Content{attributes}>{}</Content></IndicatorItem>",
        hash_of(OWN_TEXT)
    ))
    .replace("<ioc ", &format!("<!DOCTYPE ioc [{definition}]><ioc "))
}

#[test]
fn what_an_ioc_file_declares_in_its_document_type_definition_counts_and_nothing_outside_it_is_fetched()
 {
    const REQUIREMENT: &str = "What An .ioc File Declares In Its Document Type Definition Counts And Nothing Outside It Is Fetched";
    let directory = scratch_directory("indicators-with-definitions").unwrap();
    let outside = directory.join("outside.dtd");
    std::fs::write(&outside, "<!ENTITY kind 'sha256'>").unwrap();
    let passed_over = format!(
        "<!ENTITY % outside SYSTEM 'file://{}'> %outside;",
        outside.display()
    );
    let kind = "<!ENTITY kind 'sha256'>";
    for (case, document, detects) in [
        ("entity", defined(kind, " type='&kind;'"), true),
        (
            "default",
            defined("<!ATTLIST Content type CDATA 'sha256'>", ""),
            true,
        ),
        (
            "prefix",
            defined("<!ATTLIST ioc xmlns:p CDATA 'u'>", " type='sha256'")
                .replace("Content", "p:Content"),
            true,
        ),
        (
            "within",
            defined(&format!("<!ENTITY % p \"{kind}\"> %p;"), " type='&kind;'"),
            true,
        ),
        ("outside", defined(&passed_over, " type='&kind;'"), false),
        (
            "may-be-outside",
            defined("", " type='sha&kind;256'").replace("ioc []", "ioc SYSTEM 'openioc.dtd'"),
            true,
        ),
        (
            "may-be-in-a-parameter-entity",
            defined("<!ENTITY % p ''> %p;", " type='sha&kind;256'"),
            true,
        ),
        (
            "standalone",
            defined("", " type='sha&kind;256'")
                .replace("ioc []", "ioc SYSTEM 'openioc.dtd'")
                .replace("\"?>", "\" standalone='yes'?>"),
            false,
        ),
        (
            "behind",
            defined(&format!("{passed_over} {kind}"), " type='&kind;'"),
            true,
        ),
    ] {
        let other = indicator("Sha256sum", "string", &hash_of(b""));
        let document = document.replacen("<IndicatorItem", &format!("{other}<IndicatorItem"), 1);
        assert_eq!(
            detects_own_text(&directory, case, document.as_bytes()),
            detects,
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn entities_in_an_ioc_file_are_expanded_within_fixed_bounds() {
    const REQUIREMENT: &str = "Entities In An .ioc File Are Expanded Within Fixed Bounds";
    let directory = scratch_directory("indicators-with-entities").unwrap();
    let good = ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes());
    let within_one_another = |count: usize, start: &str, reference: &str, last: &str| -> String {
        let declared: Vec<String> = (1..count)
            .map(|entity| format!("<!ENTITY {start}e{entity} '{reference}e{};'>", entity + 1))
            .collect();
        format!("{}<!ENTITY {start}e{count} \"{last}\">", declared.concat())
    };
    let kind = "<!ENTITY kind 'sha256'>";
    let twice = |bytes: usize| format!("<!ENTITY % s '{}'> %s; %s; {kind}", " ".repeat(bytes));
    let spaces = "&#32;".repeat(300);
    let token = "<!ATTLIST Content type NMTOKEN #IMPLIED>";
    for (case, definition, attributes, detects, damage) in [
        (
            "40",
            within_one_another(40, "", "&", "sha256"),
            " type='&e1;'",
            true,
            None,
        ),
        (
            "41",
            within_one_another(41, "", "&", "sha256"),
            " type='&e1;'",
            false,
            Some("an entity more than 40 deep"),
        ),
        (
            "parameter-40",
            within_one_another(40, "% ", "&#37;", kind) + "%e1;",
            " type='&kind;'",
            true,
            None,
        ),
        (
            "parameter-41",
            within_one_another(41, "% ", "&#37;", kind) + "%e1;",
            " type='&kind;'",
            false,
            Some("own.ioc line 2: an entity more than 40 deep"),
        ),
        (
            "64-kibibytes",
            twice(32 * 1024),
            " type='&kind;'",
            true,
            None,
        ),
        (
            "more",
            twice(32 * 1024 + 1).replacen("%s;", "%s; %s;", 1),
            " type='&kind;'",
            false,
            Some("parameter entities that add more text"),
        ),
        (
            "spaces",
            token.to_owned(),
            &format!(" type='{spaces}sha256{spaces}'"),
            true,
            None,
        ),
        (
            "long",
            token.to_owned(),
            &format!(" type='sha256{}'", "x".repeat(300)),
            false,
            None,
        ),
    ] {
        let document = defined(&definition, attributes);
        let databases = [good, ("own.ioc", document.as_bytes())];
        let folder = folder_of(&directory, case, &databases);
        let accepted = compiled_with(&[], &folder, &directory, case);
        let said = String::from_utf8_lossy(&accepted.stderr);

        assert!(accepted.status.success(), "{REQUIREMENT}: {case}: {said}");
        assert_eq!(
            names_found_by(&directory, &format!("{case}-scanned"), &databases, OWN_TEXT)
                .iter()
                .any(|name| name.starts_with("own.ioc.")),
            detects,
            "{REQUIREMENT}: {case}: {said}"
        );
        match damage {
            Some(damage) => assert!(said.contains(damage), "{REQUIREMENT}: {case}: {said}"),
            None => assert!(!said.contains(" line "), "{REQUIREMENT}: {case}: {said}"),
        }
    }
}

fn assert_an_entity_in_a_hash_is_no_damage(directory: &std::path::Path, requirement: &str) {
    for (case, content, detects) in [
        (
            "behind-the-hash",
            format!("{}&kind;", hash_of(OWN_TEXT)),
            true,
        ),
        (
            "before-the-hash",
            format!("&kind;{}", hash_of(OWN_TEXT)),
            false,
        ),
    ] {
        let named = indicator("Sha256sum", "string", &content);
        let other = indicator("Sha256sum", "string", &hash_of(b""));
        let document = indicators(&[named.as_str(), &other].concat()).replace(
            "<ioc ",
            "<!DOCTYPE ioc [<!ENTITY kind SYSTEM 'kind'>]><ioc ",
        );
        let folder = folder_of(directory, case, &[("own.ioc", document.as_bytes())]);
        let accepted = compiled_with(&[], &folder, directory, case);
        assert!(
            accepted.status.success()
                && !String::from_utf8_lossy(&accepted.stderr).contains("is not read"),
            "{requirement}: {case}: {accepted:?}"
        );
        let scanned = format!("{case}-scanned");
        assert_eq!(
            detects_own_text(directory, &scanned, document.as_bytes()),
            detects,
            "{requirement}: {case}"
        );
    }
}

#[test]
fn a_damaged_ioc_file_is_read_up_to_the_damage_and_every_result_says_so() {
    const REQUIREMENT: &str =
        "A Damaged .ioc File Is Read Up To The Damage And Every Result Says So";
    let directory = scratch_directory("damaged-indicators").unwrap();
    let whole = indicators(
        &[
            indicator("Sha256sum", "string", &hash_of(OWN_TEXT)),
            indicator("Sha256sum", "string", &hash_of(b"")),
        ]
        .concat(),
    );
    let (before, _) = whole.rsplit_once("</Content>").unwrap();
    let databases = folder_of(&directory, "cut", &[("own.ioc", before.as_bytes())]);
    let accepted = compiled_with(&[], &databases, &directory, "cut");
    let said = String::from_utf8_lossy(&accepted.stderr);
    assert!(
        accepted.status.success()
            && said.contains(
                "own.ioc line 4: the document ends within an element; what follows is not read"
            ),
        "{REQUIREMENT}: {accepted:?}"
    );

    let deep = whole.replace(
        "</definition>",
        &format!("{}{}</definition>", "<a>".repeat(256), "</a>".repeat(256)),
    );
    let databases = folder_of(&directory, "deep", &[("own.ioc", deep.as_bytes())]);
    let accepted = compiled_with(&[], &databases, &directory, "deep");
    assert!(
        accepted.status.success()
            && String::from_utf8_lossy(&accepted.stderr)
                .contains("an element more than 257 deep; what follows is not read"),
        "{REQUIREMENT}: {accepted:?}"
    );

    let first = indicator("Sha256sum", "string", &hash_of(OWN_TEXT));
    for (case, kind, damage) in [
        (
            "outside",
            "&kind;",
            "own.ioc line 4: an attribute whose value stands outside the document",
        ),
        (
            "undeclared",
            "sha256&other;",
            "own.ioc line 4: an entity that nothing in the document declares",
        ),
        (
            "sign",
            "sha256&",
            "own.ioc line 4: a & that starts no reference",
        ),
    ] {
        let next = indicator("Other", kind, &hash_of(b""));
        let document = indicators(&[first.as_str(), &next].concat()).replace(
            "<ioc ",
            "<!DOCTYPE ioc [<!ENTITY kind SYSTEM 'kind'>]><ioc ",
        );
        let folder = folder_of(&directory, case, &[("own.ioc", document.as_bytes())]);
        let accepted = compiled_with(&[], &folder, &directory, case);
        assert!(
            accepted.status.success() && String::from_utf8_lossy(&accepted.stderr).contains(damage),
            "{REQUIREMENT}: {case}: {accepted:?}"
        );
        assert!(
            detects_own_text(&directory, &format!("{case}-before"), document.as_bytes()),
            "{REQUIREMENT}: {case}"
        );
    }
    assert_an_entity_in_a_hash_is_no_damage(&directory, REQUIREMENT);
    let image = directory.join("cut.image");
    let clean = directory.join("clean.txt");
    write_file(&clean, b"nothing any indicator names\n").unwrap();
    let named = directory.join("named.txt");
    write_file(&named, OWN_TEXT).unwrap();
    for (scanned, verdict) in [(&named, "detected"), (&clean, "clean")] {
        let output = native_scan(&image, scanned);
        let record: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(record["verdict"], verdict, "{REQUIREMENT}: {record}");
        assert_eq!(
            record["signatures_left_out"]["first"],
            serde_json::json!([{
                "file": "own.ioc",
                "holds": "indicators of compromise",
                "lines": 1,
                "cause": "damaged"
            }]),
            "{REQUIREMENT}: {record}"
        );
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[test]
fn an_archive_entry_signature_detects_a_zip_or_rar_entry_by_what_its_header_states() {
    const REQUIREMENT: &str =
        "An Archive Entry Signature Detects A ZIP Or RAR Entry By What Its Header States";
    const FIRST: &[u8] = b"the first of the two entries\n";
    const SECOND: &[u8] = b"and the second\n";
    let directory = scratch_directory("archive-entry-signatures").unwrap();
    let (first, second) = (crc32(FIRST), crc32(SECOND));
    let size = FIRST.len();
    let lines = format!(
        "\
# name:encrypted:entry name:original size:compressed size:crc32:method:position:depth
Own.Any:*:*:*:*:*:*:*:*
Own.Check:0:^first\\.txt$:{size}:{size}:{first:08X}:*:1:*
Own.CheckTurned:*:*:*:*:{:08x}:*:*:*
Own.Encrypted:1:*:*:*:*:*:*:*
Own.EncryptedOrNot:2:*:*:*:*:*:*:*
Own.EncryptedNoEntryIs:3:*:*:*:*:*:*:*
Own.MethodAndDepth:*:*:*:*:*:77:*:0
Own.Name:*:SECOND:*:*:*:*:*:*
Own.Position:*:^second:*:*:{second:08x}:*:2:*
Own.PositionTwoIsNotFirst:*:^first:*:*:*:*:2:*
Own.Size:*:*:{}:*:*:*:*:*
Own.SizeNoEntryHas:*:*:4294967295:*:*:*:*:*
",
        first.swap_bytes(),
        size + 1,
    );
    let expected = [
        "Own.Any.UNOFFICIAL",
        "Own.Check.UNOFFICIAL",
        "Own.EncryptedOrNot.UNOFFICIAL",
        "Own.MethodAndDepth.UNOFFICIAL",
        "Own.Position.UNOFFICIAL",
    ];
    let zip = zip_archive(&[
        Member::stored("first.txt", FIRST),
        Member::stored("second.txt", SECOND),
    ]);
    let entries = [
        Entry::file("first.txt", FIRST),
        Entry::file("second.txt", SECOND),
    ];
    for (case, database, archive) in [
        ("zip", "own.zmd", &zip),
        ("rar4", "own.rmd", &rar_archive(Format::Rar4, &entries)),
        ("rar5", "own.rmd", &rar_archive(Format::Rar5, &entries)),
    ] {
        assert_eq!(
            names_found_by(&directory, case, &[(database, lines.as_bytes())], archive),
            expected,
            "{REQUIREMENT}: {case}"
        );
    }
    assert_eq!(
        names_found_by(
            &directory,
            "zip-by-rmd",
            &[("own.rmd", lines.as_bytes())],
            &zip
        ),
        Vec::<String>::new(),
        "{REQUIREMENT}: a ZIP under signatures for RAR entries"
    );
    let compiled = compile(&directory.join("zip"), &directory, "accounted").unwrap();
    assert_eq!(
        compiled.account["line_totals"]["never_reports"], 2,
        "{REQUIREMENT}"
    );

    let digest: [u8; 32] = std::array::from_fn(|at| u8::try_from(at + 1).unwrap());
    let checked_otherwise = rar_archive(
        Format::Rar5,
        &[
            Entry::file("first.txt", FIRST),
            Entry {
                checksum: Checksum::Absent,
                ..Entry::file("unchecked.txt", SECOND)
            },
            Entry {
                checksum: Checksum::Blake2sp(digest),
                ..Entry::file("digested.txt", SECOND)
            },
        ],
    );
    let lines = format!(
        "Own.Before:*:^unchecked:*:*:{first:08x}:*:*:*\nOwn.Digest:*:^digested:*:*:04030201:*:*:*\nOwn.Itself:*:^unchecked:*:*:{second:08x}:*:*:*\n"
    );
    assert_eq!(
        names_found_by(
            &directory,
            "checked-otherwise",
            &[("own.rmd", lines.as_bytes())],
            &checked_otherwise
        ),
        ["Own.Before.UNOFFICIAL", "Own.Digest.UNOFFICIAL"],
        "{REQUIREMENT}: entries that state no CRC-32"
    );
}

#[test]
fn a_malformed_basic_or_archive_entry_signature_line_fails_the_compile() {
    const REQUIREMENT: &str = "A Malformed Basic Or Archive Entry Signature Line Fails The Compile";
    let directory = scratch_directory("malformed-basic-and-archive-entry").unwrap();
    let basic = [
        ("no-equals-sign", "Own.Line"),
        ("no-name", "=41424344"),
        ("no-body", "Own.Line="),
        ("body", "Own.Line=4142zz"),
    ]
    .map(|(case, line)| ("own.db", case, "Own.Good=41424344", line));
    let entries = [
        ("few", "Own.Line:*:*:*:*:*:*:*"),
        ("many", "Own.Line:*:*:*:*:*:*:*:*:1"),
        ("nameless", ":*:*:*:*:*:*:*:*"),
        ("size", "Own.Line:*:*:1-2:*:*:*:*:*"),
        ("position", "Own.Line:*:*:*:*:*:*:-1:*"),
        ("encrypted", "Own.Line:x:*:*:*:*:*:*:*"),
        ("method", "Own.Line:*:*:*:*:*:x:*:*"),
        ("depth", "Own.Line:*:*:*:*:*:*:*:x"),
        ("check", "Own.Line:*:*:*:*:123:*:*:*"),
        ("expression", "Own.Line:*:a(b:*:*:*:*:*:*"),
    ];
    let good = "Own.Good:*:*:*:*:*:*:*:*";
    let cases = basic.into_iter().chain(
        ["own.zmd", "own.rmd"]
            .into_iter()
            .flat_map(|file| entries.map(|(case, line)| (file, case, good, line))),
    );
    for (file, case, good, line) in cases {
        let case = format!("{file}-{case}");
        let databases = folder_of(
            &directory,
            &case,
            &[(file, format!("{good}\n{line}\n").as_bytes())],
        );
        let refused = compile(&databases, &directory, &case).err().unwrap().0;
        assert!(
            refused.contains(&format!("{file} line 2")),
            "{REQUIREMENT}: {case}: {refused}"
        );
        assert!(
            !directory.join(format!("{case}.image")).exists(),
            "{REQUIREMENT}: {case}"
        );
    }
    for file in ["own.db", "own.sdb", "own.zmd", "own.rmd"] {
        let case = format!("{file}-empty");
        let good = ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes());
        let databases = folder_of(&directory, &case, &[good, (file, b"")]);
        let refused = compile(&databases, &directory, &case).err().unwrap().0;
        assert!(refused.contains(file), "{REQUIREMENT}: {case}: {refused}");
    }
}

#[test]
fn a_line_of_an_import_table_hash_file_holds_a_hash_a_length_and_a_name() {
    const REQUIREMENT: &str =
        "A Line Of An Import Table Hash File Holds A Hash, A Length And A Name";
    const MD5: &str = "00112233445566778899aabbccddeeff";
    let directory = scratch_directory("import-table-hash-lines").unwrap();
    let good = format!("{MD5}:*:Own.Good");
    let lines = format!(
        "# hashes of import tables\n{good}\n{MD5}:4294967294:Own.Longest\n{}:1:Own.Sha1:81\n{}:*:Own.Sha256:1:300\n{MD5}:5:Own.Later:255\n",
        lowercase_hex(&[7; 20]),
        lowercase_hex(&[7; 32]),
    );
    let databases = folder_of(&directory, "good", &[("own.imp", lines.as_bytes())]);
    let compiled = compile(&databases, &directory, "good").unwrap();
    assert_eq!(
        compiled.account["files"][0]["kind"], "import table hashes",
        "{REQUIREMENT}"
    );
    for (outcome, lines) in [
        ("comment", 1),
        ("compiled", 4),
        ("outside_functionality_level", 1),
    ] {
        assert_eq!(
            compiled.account["line_totals"][outcome], lines,
            "{REQUIREMENT}: {outcome}"
        );
    }

    for (case, line) in [
        ("few", format!("{MD5}:5")),
        ("many", format!("{MD5}:5:Own.Line:1:255:1")),
        (
            "short",
            format!("{}:5:Own.Line", MD5.trim_start_matches("00")),
        ),
        (
            "not-hexadecimal",
            format!("{}zz:5:Own.Line", MD5.trim_start_matches("00")),
        ),
        ("nothing-long", format!("{MD5}:0:Own.Line")),
        ("too-long", format!("{MD5}:4294967295:Own.Line")),
        ("no-length", format!("{MD5}::Own.Line")),
        ("nameless", format!("{MD5}:5:")),
    ] {
        let contents = format!("{good}\n{line}\n");
        let databases = folder_of(&directory, case, &[("own.imp", contents.as_bytes())]);
        let refused = compile(&databases, &directory, case).err().unwrap().0;
        assert!(
            refused.contains("own.imp line 2"),
            "{REQUIREMENT}: {case}: {refused}"
        );
        assert!(
            !directory.join(format!("{case}.image")).exists(),
            "{REQUIREMENT}: {case}"
        );
    }
    let marker = ("good.ndb", OWN_MARKER_SIGNATURE.as_bytes());
    let databases = folder_of(&directory, "empty", &[marker, ("own.imp", b"")]);
    let refused = compile(&databases, &directory, "empty").err().unwrap().0;
    assert!(refused.contains("own.imp"), "{REQUIREMENT}: {refused}");
}

#[test]
fn the_last_entry_of_an_ignore_list_for_a_name_says_which_of_its_signatures_are_left_out() {
    const REQUIREMENT: &str =
        "The Last Entry Of An Ignore List For A Name Says Which Of Its Signatures Are Left Out";
    const FIRST: &str = "Own.Twice:0:*:4649525354";
    const SECOND: &str = "Own.Twice:0:*:5345434f4e44";
    let directory = scratch_directory("ignore-list-entries").unwrap();
    let signatures = format!("{FIRST}\n{SECOND}\nOwn.Other:0:*:4f54484552\n");
    let by_digest = |line: &str| {
        format!(
            "Own.Twice:{}\n",
            lowercase_hex(&md5::Md5::digest(line.as_bytes()))
        )
    };
    let name = || "Own.Twice\n".to_owned();
    for (case, lists, first_found, second_found) in [
        ("name", vec![name()], false, false),
        (
            "old-form",
            vec!["own.ndb:1:Own.Twice\n".to_owned()],
            false,
            false,
        ),
        ("digest", vec![by_digest(FIRST)], false, true),
        (
            "name-then-digest",
            vec![name() + &by_digest(SECOND)],
            true,
            false,
        ),
        (
            "two-digests",
            vec![by_digest(FIRST) + &by_digest(SECOND)],
            true,
            false,
        ),
        (
            "name-then-digest-in-two-files",
            vec![name(), by_digest(FIRST)],
            false,
            true,
        ),
        (
            "digest-then-name-in-two-files",
            vec![by_digest(FIRST), name()],
            false,
            false,
        ),
    ] {
        let mut databases: Vec<(&str, &[u8])> = vec![("own.ndb", signatures.as_bytes())];
        databases.extend(
            ["a.ign2", "b.ign"]
                .into_iter()
                .zip(lists.iter().map(String::as_bytes)),
        );
        for (word, found) in [
            (&b"FIRST"[..], first_found),
            (b"SECOND", second_found),
            (b"OTHER", true),
        ] {
            let folder = format!("{case}-{}", String::from_utf8_lossy(word));
            let scanned = [b"a file that holds ", word].concat();
            assert_eq!(
                !names_found_by(&directory, &folder, &databases, &scanned).is_empty(),
                found,
                "{REQUIREMENT}: {folder}"
            );
        }
    }

    let sha256 = format!("Own.Twice:{}\n", "0".repeat(64));
    for (case, list) in [
        ("sha256", sha256),
        ("no-digest", "Own.Twice:\n".to_owned()),
        ("cut-digest", "Own.Twice:0123456789abcdef\n".to_owned()),
        ("name-after-digest", "Own.Other\n".to_owned()),
    ] {
        let list = by_digest(FIRST) + &list;
        let databases = folder_of(
            &directory,
            case,
            &[
                ("own.ndb", signatures.as_bytes()),
                ("own.ign2", list.as_bytes()),
            ],
        );
        let message = refused(&databases, &directory, case);
        assert!(
            message.contains("own.ign2 line 2"),
            "{REQUIREMENT}: {case}: {message}"
        );
    }
}

#[test]
fn an_unsigned_container_loads_whole_whether_a_plain_tar_or_any_number_of_gzip_streams() {
    const REQUIREMENT: &str =
        "An Unsigned Container Loads Whole Whether A Plain Tar Or Any Number Of Gzip Streams";
    let directory = scratch_directory("unsigned-container-forms").unwrap();
    let container = unsigned_container(
        "own",
        42,
        &[
            ("a.ndb", b"Own.First:0:*:4649525354\n"),
            ("b.ndb", b"Own.Second:0:*:5345434f4e44\n"),
        ],
        1_700_000_000,
    );
    let (header, tar) = container.split_at(512);
    let after_its_licence = &tar[1024..];
    assert!(after_its_licence.starts_with(b"own.info"), "{REQUIREMENT}");
    let streams = |length: usize| {
        tar.chunks(length)
            .flat_map(gzip_stream)
            .collect::<Vec<u8>>()
    };
    let halves = streams(tar.len() / 2);
    for (case, payload) in [
        ("tar", tar.to_vec()),
        ("tar-without-a-licence", after_its_licence.to_vec()),
        ("one-stream", streams(tar.len())),
        ("two-streams", halves.clone()),
        ("many-streams", streams(100)),
    ] {
        let contents = [header, &payload].concat();
        assert_eq!(
            names_found_by(&directory, case, &[("own.cud", &contents)], b"FIRST SECOND"),
            ["Own.First.UNOFFICIAL", "Own.Second.UNOFFICIAL"],
            "{REQUIREMENT}: {case}"
        );
    }
    let cut = [header, &halves[..halves.len() - 20]].concat();
    let databases = folder_of(&directory, "cut", &[("own.cud", &cut)]);
    let message = refused(&databases, &directory, "cut");
    assert!(message.contains("own.cud"), "{REQUIREMENT}: {message}");
}

fn gzip_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn files_of_kind<'a>(account: &'a Value, kind: &str) -> Vec<&'a Value> {
    account["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|file| file["kind"] == kind)
        .collect()
}

fn compiled_lines_of_kind(account: &Value, kind: &str) -> u64 {
    files_of_kind(account, kind)
        .iter()
        .map(|file| count(&file["outcomes"], "compiled"))
        .sum()
}

fn section_items(account: &Value, kind: &str) -> u64 {
    account["image"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|section| section["kind"] == kind)
        .map(|section| section["items"].as_u64().unwrap())
        .sum()
}

#[test]
fn every_certificate_rule_icon_signature_and_url_rule_in_the_pinned_databases_is_compiled_into_the_image()
 {
    const REQUIREMENT: &str = "Every Certificate Rule, Icon Signature And URL Rule In The Pinned Databases Is Compiled Into The Image";
    let compiled = official_image().unwrap();
    let account = &compiled.account;
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    let field_counts = |member: &str, separator: char, field: usize| -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        let found = members
            .iter()
            .find(|candidate| candidate.member == member)
            .unwrap();
        for line in String::from_utf8_lossy(&found.contents).lines() {
            if !line.starts_with('#') && !line.is_empty() {
                *counts
                    .entry(
                        line.split(separator)
                            .nth(field)
                            .unwrap_or_default()
                            .to_owned(),
                    )
                    .or_insert(0) += 1;
            }
        }
        counts
    };
    assert_eq!(
        compiled_lines_of_kind(account, "certificate rules"),
        30,
        "{REQUIREMENT}"
    );
    let trust = field_counts("daily.crb", ';', 1);
    assert_eq!((trust["1"], trust["0"]), (8, 22), "{REQUIREMENT}");
    assert_eq!(
        section_items(account, "certificate rules"),
        30,
        "{REQUIREMENT}"
    );
    assert_eq!(
        compiled_lines_of_kind(account, "icon signatures"),
        222,
        "{REQUIREMENT}"
    );
    assert_eq!(field_counts("daily.idb", ':', 1).len(), 22, "{REQUIREMENT}");
    assert_eq!(field_counts("daily.idb", ':', 2).len(), 19, "{REQUIREMENT}");
    assert_eq!(
        section_items(account, "icon signatures"),
        222,
        "{REQUIREMENT}"
    );
    assert_eq!(
        compiled_lines_of_kind(account, "monitored URL rules"),
        263,
        "{REQUIREMENT}"
    );
    assert_eq!(
        compiled_lines_of_kind(account, "allowed URL rules"),
        185,
        "{REQUIREMENT}"
    );
    assert_eq!(
        section_items(account, "URL rules"),
        263 + 185,
        "{REQUIREMENT}"
    );
}

#[test]
fn every_engine_switch_in_the_pinned_databases_is_evaluated_at_the_functionality_level() {
    const REQUIREMENT: &str =
        "Every Engine Switch In The Pinned Databases Is Evaluated At The Functionality Level";
    let compiled = official_image().unwrap();
    let switches = files_of_kind(&compiled.account, "engine switches");
    assert_eq!(switches.len(), 1, "{REQUIREMENT}: daily.cfg");
    let outcomes = &switches[0]["outcomes"];
    assert_eq!(
        count(outcomes, "outside_functionality_level"),
        21,
        "{REQUIREMENT}"
    );
    assert_eq!(count(outcomes, "compiled"), 0, "{REQUIREMENT}");
    let directory = scratch_directory("engine-switches").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("daily.cfg"),
        b"PE:0x0:51:51\nPHISHING:0x2\n",
    )
    .unwrap();
    write_file(&databases.join("local.pdb"), b"H:example.com\n").unwrap();
    write_file(&databases.join("own.ndb"), OWN_MARKER_SIGNATURE.as_bytes()).unwrap();
    let turned_off = compile(&databases, &directory, "switched").unwrap();
    let outcomes = &files_of_kind(&turned_off.account, "engine switches")[0]["outcomes"];
    assert_eq!(
        (
            count(outcomes, "outside_functionality_level"),
            count(outcomes, "compiled")
        ),
        (1, 1),
        "{REQUIREMENT}: a switch takes effect only within its range"
    );
    assert_eq!(
        count(
            &files_of_kind(&turned_off.account, "monitored URL rules")[0]["outcomes"],
            "switched_off"
        ),
        1,
        "{REQUIREMENT}: a switch that takes effect turns its feature off"
    );
    let defaults = section_items(&compiled.account, "engine features");
    assert_eq!(
        defaults, 86,
        "{REQUIREMENT}: every engine feature at its default"
    );
    assert_eq!(
        section_items(&turned_off.account, "engine features"),
        defaults - 1,
        "{REQUIREMENT}"
    );
}

#[test]
fn every_signature_program_in_the_pinned_databases_is_verified_and_compiled_into_the_image() {
    const REQUIREMENT: &str =
        "Every Signature Program In The Pinned Databases Is Verified And Compiled Into The Image";
    let compiled = official_image().unwrap();
    let programs = files_of_kind(&compiled.account, "signature programs");
    assert_eq!(programs.len(), 85, "{REQUIREMENT}");
    let left_out: Vec<&str> = programs
        .iter()
        .filter(|file| count(&file["outcomes"], "outside_functionality_level") > 0)
        .map(|file| file["member"].as_str().unwrap())
        .collect();
    assert_eq!(
        left_out,
        ["4510302.cbc", "4553522.cbc", "7086472.cbc"],
        "{REQUIREMENT}"
    );
    for file in &programs {
        let outcomes = &file["outcomes"];
        assert!(
            count(outcomes, "compiled") == file["lines"].as_u64().unwrap()
                || left_out.contains(&file["member"].as_str().unwrap()),
            "{REQUIREMENT}: {}",
            file["member"]
        );
    }
    assert_eq!(
        section_items(&compiled.account, "signature programs"),
        82,
        "{REQUIREMENT}"
    );
    let directory = scratch_directory("program-triggers").unwrap();
    let input = directory.join("input");
    write_file(
        &input,
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    )
    .unwrap();
    let report =
        comparison_report_with(&compiled.image, &["--every-match"], &input, &directory).unwrap();
    let mut reported = detections(&report);
    reported.sort();
    assert_eq!(
        reported,
        [
            "Eicar-Signature",
            "Eicar-Test-Signature",
            "Eicar-Test-Signature"
        ],
        "{REQUIREMENT}: the compiled program 6327695.cbc runs where its trigger matches and names what it finds, beside the two hash entries"
    );
}

#[test]
fn the_compilers_account_names_every_compiled_signature_program_runnable_inert_or_says_what_it_waits_for()
 {
    const REQUIREMENT: &str = "The Compiler's Account Names Every Compiled Signature Program Runnable, Inert, Or Says What It Waits For";
    let compiled = official_image().unwrap();
    let report = &compiled.account["signature_programs"];
    assert_eq!(report["runnable"], 80, "{REQUIREMENT}");
    assert_eq!(report["not_yet_runnable"], 0, "{REQUIREMENT}");
    assert_eq!(
        compiled.account["signatures_left_out"],
        serde_json::json!([]),
        "{REQUIREMENT}"
    );
    assert_eq!(report["inert"], 2, "{REQUIREMENT}");
    let programs = report["programs"].as_array().unwrap();
    assert_eq!(programs.len(), 82, "{REQUIREMENT}");
    let state_of = |identifier: &str| {
        programs
            .iter()
            .find(|program| program["identifier"] == identifier)
            .unwrap()
    };
    assert_eq!(
        state_of("6327695.cbc")["state"],
        "runnable",
        "{REQUIREMENT}"
    );
    for pdf_hook in ["3986206.cbc", "3986212.cbc"] {
        assert_eq!(state_of(pdf_hook)["state"], "inert", "{REQUIREMENT}");
    }
    for program in programs {
        assert_eq!(
            program["code_in_image"].as_bool(),
            Some(program["state"] == "runnable"),
            "{REQUIREMENT}: the image carries the code of exactly the runnable programs, {}",
            program["identifier"]
        );
    }
    for runnable in [
        "3986188.cbc",
        "3986249.cbc",
        "3986321.cbc",
        "4306157.cbc",
        "4526683.cbc",
        "5044126.cbc",
        "5588995.cbc",
        "5999914.cbc",
        "5999936.cbc",
        "6300337.cbc",
        "6428556.cbc",
        "6539706.cbc",
        "6754169.cbc",
        "6754171.cbc",
        "7001009.cbc",
    ] {
        assert_eq!(
            state_of(runnable)["state"],
            "runnable",
            "{REQUIREMENT}: {runnable}"
        );
    }
    let directory = scratch_directory("a-program-that-waits").unwrap();
    let waiting = CompiledWithAHookProgram::of(&directory, "waiting", 400, &[]).unwrap();
    let report = &waiting.account["signature_programs"];
    assert_eq!(report["not_yet_runnable"], 1, "{REQUIREMENT}");
    let program = &report["programs"][0];
    assert_eq!(program["state"], "not yet runnable", "{REQUIREMENT}");
    assert_eq!(program["code_in_image"], false, "{REQUIREMENT}");
    assert_eq!(
        program["awaits"],
        serde_json::json!([{ "kind": "place", "name": "pdf" }]),
        "{REQUIREMENT}"
    );
}

struct CompiledWithAHookProgram {
    image: std::path::PathBuf,
    account: Value,
}

impl CompiledWithAHookProgram {
    const PROGRAM: &str = "local.cbc";

    fn of(
        directory: &std::path::Path,
        case: &str,
        blocks: u64,
        options: &[&str],
    ) -> std::io::Result<Self> {
        let databases = directory.join(case);
        std::fs::create_dir(&databases)?;
        write_file(&databases.join("own.ndb"), OWN_MARKER_SIGNATURE.as_bytes())?;
        write_file(
            &databases.join("local.ftm"),
            b"0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF:55\n",
        )?;
        write_file(
            &databases.join(Self::PROGRAM),
            triggerless_pdf_hook_copying_into_one_more_value_in_each_of(blocks).as_bytes(),
        )?;
        let image = directory.join(format!("{case}.image"));
        let account = directory.join(format!("{case}.account.json"));
        let output = std::process::Command::new(&release_binaries().unwrap().compiler)
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(&account)
            .arg("--skip-unsupported-signatures")
            .args(options)
            .output()?;
        assert!(
            output.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let account = serde_json::from_slice(&std::fs::read(&account)?)?;
        Ok(Self { image, account })
    }
}

#[test]
fn a_signature_program_whose_proof_of_inertness_would_pass_its_bound_is_not_proven_inert() {
    const REQUIREMENT: &str =
        "A Signature Program Whose Proof Of Inertness Would Pass Its Bound Is Not Proven Inert";
    const HOOK: &str = CompiledWithAHookProgram::PROGRAM;
    let settings = std::process::Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    let listing = String::from_utf8(settings.stdout).unwrap();
    assert!(
        listing
            .lines()
            .any(|line| line.starts_with("update.program-proof-database-steps = 67108864 #")),
        "{REQUIREMENT}: the default: {listing}"
    );
    let directory = scratch_directory("proof-past-its-bound").unwrap();
    for (case, blocks, options, inert) in [
        ("within", 8, &[][..], true),
        ("past the default", 400, &[][..], false),
        (
            "past a lowered bound",
            8,
            &["--program-proof-database-steps", "4096"][..],
            false,
        ),
    ] {
        let compiled = CompiledWithAHookProgram::of(&directory, case, blocks, options).unwrap();
        let (image, account) = (compiled.image, compiled.account);
        let programs = account["signature_programs"]["programs"]
            .as_array()
            .unwrap();
        assert_eq!(programs.len(), 1, "{REQUIREMENT}: {case}");
        assert_eq!(
            programs[0]["state"] == "inert",
            inert,
            "{REQUIREMENT}: {case}: {}",
            programs[0]
        );

        let pdf = directory.join(format!("{case}.pdf"));
        write_file(&pdf, b"%PDF-1.4\nnothing any signature looks for\n%%EOF\n").unwrap();
        let output = std::process::Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(&image)
            .arg("--matching.unsigned-programs=true")
            .arg(&pdf)
            .output()
            .unwrap();
        let record: Value = serde_json::from_slice(&output.stdout).unwrap();
        let named = record["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["what"] == "signature-program" && finding["program"] == HOOK);
        assert_eq!(named, !inert, "{REQUIREMENT}: {case}: {record}");
        let verdict = if inert { "clean" } else { "incomplete" };
        assert_eq!(
            record["verdict"], verdict,
            "{REQUIREMENT}: {case}: {record}"
        );
    }
}

#[test]
fn every_pinned_database_is_verified_by_its_digital_signature() {
    const REQUIREMENT: &str = "Every Pinned Database Is Verified By Its Digital Signature";
    let compiled = official_image().unwrap();
    let databases = compiled.account["databases"].as_array().unwrap();
    assert_eq!(databases.len(), 3, "{REQUIREMENT}");
    for database in databases {
        assert_eq!(
            database["provenance"], "signed container, detached signature verified",
            "{REQUIREMENT}: {}",
            database["name"]
        );
    }
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    assert!(
        members
            .iter()
            .all(|member| std::path::Path::new(&member.container)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("cvd"))),
        "{REQUIREMENT}: every member was loaded from its verified container"
    );
}

fn refused(databases: &std::path::Path, directory: &std::path::Path, case: &str) -> String {
    let image = directory.join(format!("{case}.image"));
    let output = std::process::Command::new(&release_binaries().unwrap().compiler)
        .arg("--databases")
        .arg(databases)
        .arg("--image")
        .arg(&image)
        .arg("--account")
        .arg(directory.join(format!("{case}.json")))
        .output()
        .unwrap();
    assert!(!output.status.success(), "{case} compiled");
    assert!(!image.exists(), "{case} wrote an image");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_database_whose_digital_signature_does_not_verify_is_refused() {
    const REQUIREMENT: &str = "A Database Whose Digital Signature Does Not Verify Is Refused";
    let pinned = pinned_databases().unwrap();
    let directory = scratch_directory("refused-signature").unwrap();
    let mut changed = std::fs::read(pinned.join("bytecode.cvd")).unwrap();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    for (case, with_detached) in [("with-detached", true), ("header-only", false)] {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("bytecode.cvd"), &changed).unwrap();
        if with_detached {
            std::fs::copy(
                pinned.join("bytecode-339.cvd.sign"),
                databases.join("bytecode-339.cvd.sign"),
            )
            .unwrap();
        }
        let message = refused(&databases, &directory, case);
        assert!(
            message.contains("bytecode.cvd"),
            "{REQUIREMENT}: {case}: {message}"
        );
    }
}

const EXPIRED: &str = "4102444800";
const NOT_VALID_YET: &str = "1750000000";
const WHILE_VALID: &str = "1800000000";
const CERTIFICATE_DATES: &str =
    "valid from 2025-07-24T16:12:00Z until 2099-01-24T18:45:23Z, while this machine's clock says ";

fn compiled_at(moment: &str, databases: &std::path::Path, expired: &str) -> (bool, String) {
    let output =
        std::process::Command::new(&release_binaries().unwrap().compile_at_a_stated_moment)
            .arg(moment)
            .arg(databases)
            .arg(expired)
            .output()
            .unwrap();
    let said = if output.status.success() {
        output.stdout
    } else {
        output.stderr
    };
    (output.status.success(), String::from_utf8(said).unwrap())
}

#[test]
fn a_database_signed_with_an_expired_certificate_fails_the_compile_unless_the_option_is_given() {
    const REQUIREMENT: &str = "A Database Signed With An Expired Certificate Fails The Compile Unless --allow-expired-database-certificates Is Given";
    let pinned = pinned_databases().unwrap();
    let directory = scratch_directory("expired-certificate").unwrap();
    let folder = |case: &str, files: &[&str]| {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        for file in files {
            std::fs::copy(pinned.join(file), databases.join(file)).unwrap();
        }
        databases
    };
    let with_certificate = folder("signed", &["bytecode.cvd", "bytecode-339.cvd.sign"]);
    let header_only = folder("header-only", &["bytecode.cvd"]);
    let changed = folder("changed", &["bytecode-339.cvd.sign"]);
    let mut contents = std::fs::read(pinned.join("bytecode.cvd")).unwrap();
    *contents.last_mut().unwrap() ^= 1;
    write_file(&changed.join("bytecode.cvd"), &contents).unwrap();
    let (compiled, account) = compiled_at(WHILE_VALID, &with_certificate, "refuse");
    assert!(compiled, "{REQUIREMENT}: {account}");
    let valid: serde_json::Value = serde_json::from_str(&account).unwrap();
    assert_eq!(
        valid["allowed_with_an_expired_certificate"],
        serde_json::json!([]),
        "{REQUIREMENT}"
    );

    for (moment, because, clock) in [
        (EXPIRED, "has expired", "2100-01-01T00:00:00Z"),
        (NOT_VALID_YET, "is not valid yet", "2025-06-15T15:06:40Z"),
    ] {
        let (compiled, message) = compiled_at(moment, &with_certificate, "refuse");
        assert!(!compiled, "{REQUIREMENT}: {message}");
        for named in [
            "bytecode.cvd",
            because,
            CERTIFICATE_DATES,
            clock,
            "--allow-expired-database-certificates",
            "update.allow-expired-database-certificates",
        ] {
            assert!(message.contains(named), "{REQUIREMENT}: {message}");
        }

        let (compiled, account) = compiled_at(moment, &with_certificate, "allow");
        assert!(compiled, "{REQUIREMENT}: {account}");
        let account: serde_json::Value = serde_json::from_str(&account).unwrap();
        let allowed = account["allowed_with_an_expired_certificate"]
            .as_array()
            .unwrap();
        assert_eq!(allowed.len(), 1, "{REQUIREMENT}: {allowed:?}");
        assert_eq!(allowed[0]["file"], "bytecode.cvd", "{REQUIREMENT}");
        let why = allowed[0]["why"].as_str().unwrap();
        assert!(
            why.contains(because) && why.contains(&format!("{CERTIFICATE_DATES}{clock}")),
            "{REQUIREMENT}: {why}"
        );
        assert_eq!(
            account["image"], valid["image"],
            "{REQUIREMENT}: the image differs from the one compiled while the certificates were valid"
        );

        let (compiled, message) = compiled_at(moment, &changed, "allow");
        assert!(!compiled, "{REQUIREMENT}: {message}");

        let (compiled, message) = compiled_at(moment, &header_only, "refuse");
        assert!(compiled, "{REQUIREMENT}: {message}");
    }

    let output = std::process::Command::new(&release_binaries().unwrap().compiler)
        .arg("--allow-expired-database-certificates")
        .arg("--databases")
        .arg(&with_certificate)
        .arg("--image")
        .arg(directory.join("by-the-compiler.image"))
        .arg("--account")
        .arg(directory.join("by-the-compiler.json"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{REQUIREMENT}: {output:?}");
}

#[test]
fn a_malformed_certificate_icon_url_rule_or_switch_line_or_a_malformed_signature_program_fails_the_compile()
 {
    const REQUIREMENT: &str = "A Malformed Certificate, Icon, URL-Rule Or Switch Line, Or A Malformed Signature Program, Fails The Compile";
    let directory = scratch_directory("malformed-carried").unwrap();
    for (case, file, contents, named) in [
        (
            "certificate",
            "local.crb",
            "# comment\na;0;b\n",
            "local.crb line 2",
        ),
        (
            "icon",
            "local.idb",
            "# comment\nIcon:MS:IE:00\n",
            "local.idb line 2",
        ),
        (
            "url",
            "local.pdb",
            "H:example.com\nQ:example.com\n",
            "local.pdb line 2",
        ),
        (
            "switch",
            "daily.cfg",
            "# comment\nPE:zz\n",
            "daily.cfg line 2",
        ),
        ("program", "local.cbc", "ClamBX\n", "local.cbc"),
    ] {
        let databases = directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join(file), contents.as_bytes()).unwrap();
        let message = refused(&databases, &directory, case);
        assert!(message.contains(named), "{REQUIREMENT}: {case}: {message}");
    }
}

const ANOTHER_USER: u32 = 54_321;

#[test]
fn a_compiled_image_is_written_so_that_no_one_may_change_it_in_place() {
    const REQUIREMENT: &str = "A Compiled Image Is Written So That No One May Change It In Place";
    let compiled = official_image().unwrap();
    let directory = compiled.image.parent().unwrap();

    let permissions = std::fs::metadata(&compiled.image)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(permissions & 0o777, 0o444, "{REQUIREMENT}");
    let left_beside: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".partial"))
        .collect();
    assert_eq!(left_beside, Vec::<String>::new(), "{REQUIREMENT}");

    let refused_directory = scratch_directory("refused-compile").unwrap();
    let refused = std::process::Command::new(&release_binaries().unwrap().compiler)
        .arg("--databases")
        .arg(refused_directory.join("absent"))
        .arg("--image")
        .arg(refused_directory.join("image"))
        .arg("--account")
        .arg(refused_directory.join("account.json"))
        .output()
        .unwrap();
    assert!(!refused.status.success(), "{REQUIREMENT}: {refused:?}");
    let left_by_the_refusal: Vec<String> = std::fs::read_dir(&refused_directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left_by_the_refusal, Vec::<String>::new(), "{REQUIREMENT}");

    let in_the_way = scratch_directory("image-path-in-the-way").unwrap();
    let databases = in_the_way.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("one.hdb"),
        b"44d88612fea8a8f36de82e1278abb02f:68:Debar.Test.InTheWay\n",
    )
    .unwrap();
    let image = in_the_way.join("image");
    std::fs::create_dir(&image).unwrap();
    write_file(&image.join("kept"), b"").unwrap();
    let refused = std::process::Command::new(&release_binaries().unwrap().compiler)
        .arg("--databases")
        .arg(&databases)
        .arg("--image")
        .arg(&image)
        .arg("--account")
        .arg(in_the_way.join("account.json"))
        .output()
        .unwrap();
    assert!(!refused.status.success(), "{REQUIREMENT}: {refused:?}");
    let mut left_by_the_refusal: Vec<String> = std::fs::read_dir(&in_the_way)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left_by_the_refusal.sort();
    assert_eq!(left_by_the_refusal, ["databases", "image"], "{REQUIREMENT}");

    a_compile_that_ends_without_an_image_accounts_for_its_unfinished_files(REQUIREMENT);
}

fn a_compile_that_ends_without_an_image_accounts_for_its_unfinished_files(requirement: &str) {
    let malformed = scratch_directory("malformed-database").unwrap();
    let databases = malformed.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("one.hdb"),
        b"not a hash:68:Debar.Test.Malformed\n",
    )
    .unwrap();
    let compile_of_the_malformed = || {
        let mut command = std::process::Command::new(&release_binaries().unwrap().compiler);
        command
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(malformed.join("image"))
            .arg("--account")
            .arg(malformed.join("account.json"));
        command
    };
    let refused = compile_of_the_malformed().output().unwrap();
    assert!(!refused.status.success(), "{requirement}: {refused:?}");
    let left: Vec<_> = std::fs::read_dir(&malformed)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["databases"], "{requirement}");

    let refused = compile_of_the_malformed()
        .arg("--confine")
        .output()
        .unwrap();
    assert!(
        refused.status.code().is_some_and(|code| code != 0),
        "{requirement}: ends, not killed: {refused:?}"
    );
    let message = String::from_utf8_lossy(&refused.stderr).into_owned();
    let unfinished: Vec<String> = std::fs::read_dir(&malformed)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".partial"))
        .collect();
    if message.contains("unconfined, missing") && message.contains("a system call filter") {
        assert_eq!(unfinished, Vec::<String>::new(), "{requirement}: {message}");
    } else {
        assert!(
            message.contains("left for whoever ran it to remove"),
            "{requirement}: {message}"
        );
        assert_eq!(unfinished.len(), 2, "{requirement}: {unfinished:?}");
        for name in unfinished {
            assert!(
                message.contains(&name),
                "{requirement}: {name} named in {message}"
            );
        }
    }
}

#[test]
fn an_image_someone_else_could_change_while_debar_uses_it_is_refused() {
    const REQUIREMENT: &str = "An Image Someone Else Could Change While Debar Uses It Is Refused";
    let compiled = official_image().unwrap();
    let directory = scratch_directory("changeable-image").unwrap();
    let input = directory.join("clean.txt");
    write_file(&input, b"a small clean file to scan\n").unwrap();

    let writable = directory.join("writable.image");
    std::fs::copy(&compiled.image, &writable).unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
    let refused = comparison_report(&writable, &input, &directory);
    assert!(
        refused
            .as_ref()
            .is_err_and(|failure| failure.0.contains("writable.image")),
        "{REQUIREMENT}"
    );
    assert!(!directory.join("report.jsonl").exists(), "{REQUIREMENT}");

    let foreign_directory =
        std::env::temp_dir().join(format!("debar-foreign-image-{}", std::process::id()));
    std::fs::create_dir_all(&foreign_directory).unwrap();
    let foreign = foreign_directory.join("foreign.image");
    std::fs::copy(&compiled.image, &foreign).unwrap();
    std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::os::unix::fs::chown(&foreign, Some(ANOTHER_USER), None).unwrap();
    let refused = comparison_report(&foreign, &input, &directory);
    let refused_though_declared_shared =
        std::process::Command::new(&acceptance::release_binaries().unwrap().debar)
            .env_clear()
            .env("DEBAR_IMAGE__SHARED_FOLDER_WRITTEN_ONLY_BY_UPDATER", "true")
            .arg("comparison-report")
            .arg("--image")
            .arg(&foreign)
            .arg(&input)
            .arg(directory.join("report.jsonl"))
            .output()
            .unwrap();
    std::fs::remove_dir_all(&foreign_directory).unwrap();
    assert!(
        !refused_though_declared_shared.status.success()
            && String::from_utf8_lossy(&refused_though_declared_shared.stderr)
                .contains("foreign.image"),
        "{REQUIREMENT}: an image on a local filesystem is refused with a shared folder declared: {refused_though_declared_shared:?}"
    );
    assert!(
        refused
            .as_ref()
            .is_err_and(|failure| failure.0.contains("foreign.image")),
        "{REQUIREMENT}"
    );
    assert!(!directory.join("report.jsonl").exists(), "{REQUIREMENT}");
}

const CATALOGUE_ROOT: &str = "Debar Test Catalogue Root";
const STRANGER: &str = "Debar Test Stranger";
const PROGRAM_MARKER: &[u8] = b"Test.Marker:0:*:50450000\n";
const FILE_MARKER: &[u8] = b"4f574e2d4d41524b4552";

struct CatalogueSigners {
    root: Certificate,
    leaf: Certificate,
    stranger: Certificate,
}

impl CatalogueSigners {
    fn new() -> Self {
        Self {
            root: signed_certificate(
                CATALOGUE_ROOT,
                CATALOGUE_ROOT,
                ROOT_KEY,
                ROOT_KEY,
                vec![basic_constraints(true), key_usage(KEY_CERTIFICATE_SIGNING)],
            ),
            leaf: signer_named("Debar Test Catalogue Signer", CATALOGUE_ROOT, ROOT_KEY),
            stranger: signer_named(STRANGER, STRANGER, INTERMEDIATE_KEY),
        }
    }

    fn rule(&self) -> String {
        certificate_rule_line("Test.Trust.Root", true, &self.root)
    }

    fn catalogue(&self, entries: &[Vec<u8>]) -> Vec<u8> {
        security_catalogue(entries, &[&self.leaf], &Signing::by(&self.leaf, LEAF_KEY))
    }
}

fn signer_named(name: &str, issuer: &str, issuer_key: TestKey) -> Certificate {
    signed_certificate(
        name,
        issuer,
        if issuer == name { issuer_key } else { LEAF_KEY },
        issuer_key,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[CODE_SIGNING]),
        ],
    )
}

fn executable_of_a_stranger(stranger: &Certificate) -> Vec<u8> {
    executable_signed_by(
        SignedData::embedding(&[stranger]),
        &Signing::by(stranger, INTERMEDIATE_KEY),
        unsigned_executable(),
    )
}

struct WithCatalogues {
    directory: acceptance::ScratchDirectory,
}

impl WithCatalogues {
    fn compiled(
        &self,
        case: &str,
        options: &[&str],
        files: &[(&str, &[u8])],
    ) -> std::process::Output {
        let marker = [b"Own.File=".as_slice(), FILE_MARKER, b"\n"].concat();
        let mut whole: Vec<(&str, &[u8])> = vec![
            ("types.ftm", b"0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n"),
            ("local.ndb", PROGRAM_MARKER),
            ("local.db", &marker),
        ];
        whole.extend_from_slice(files);
        let databases = folder_of(&self.directory, case, &whole);
        let output = compiled_with(options, &databases, &self.directory, case);
        assert!(output.status.success(), "{case}: {output:?}");
        output
    }

    fn verdict(&self, case: &str, options: &[&str], scanned: &[u8]) -> String {
        self.record(case, options, scanned)["verdict"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn record(&self, case: &str, options: &[&str], scanned: &[u8]) -> Value {
        let file = self.directory.join(format!("{case}.scanned"));
        write_file(&file, scanned).unwrap();
        let output = std::process::Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(self.directory.join(format!("{case}.image")))
            .args(options)
            .arg(&file)
            .output()
            .unwrap();
        result_lines(&output.stdout).unwrap();
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn not_trusted(&self, case: &str) -> Value {
        let account = self.directory.join(format!("{case}.account.json"));
        let account: Value = serde_json::from_slice(&std::fs::read(account).unwrap()).unwrap();
        account["security_catalogues_not_trusted"].clone()
    }
}

fn a_catalogues_signer_is_judged_as_an_executables_is(
    run: &WithCatalogues,
    signers: &CatalogueSigners,
    program: &[u8],
    requirement: &str,
) {
    const INTERMEDIATE: &str = "Debar Test Catalogue Intermediate";
    let entries = [program_entry(program)];
    let for_any_purpose = signed_certificate(
        "Debar Test Catalogue Signer For Any Purpose",
        CATALOGUE_ROOT,
        LEAF_KEY,
        ROOT_KEY,
        vec![basic_constraints(false), key_usage(DIGITAL_SIGNATURE)],
    );
    let below_an_intermediate =
        signer_named("Debar Test Signer Below", INTERMEDIATE, INTERMEDIATE_KEY);
    let intermediate = |extensions| {
        signed_certificate(
            INTERMEDIATE,
            CATALOGUE_ROOT,
            INTERMEDIATE_KEY,
            ROOT_KEY,
            extensions,
        )
    };
    let authority = intermediate(vec![
        basic_constraints(true),
        key_usage(KEY_CERTIFICATE_SIGNING),
    ]);
    let of_unstated_authority = intermediate(vec![extended_key_usage(&[CODE_SIGNING])]);
    let for_uses = |uses| signers.rule().replace(";1;1;1;", &format!(";{uses};"));
    let (code, time, every) = (for_uses("1;0;1"), for_uses("0;1;1"), for_uses("1;1;1"));
    for (case, rules, signer, beside, verdict) in [
        ("code", code.clone(), &for_any_purpose, None, "clean"),
        ("time", time.clone(), &for_any_purpose, None, "detected"),
        (
            "code then time",
            [code.as_str(), &time].concat(),
            &for_any_purpose,
            None,
            "detected",
        ),
        (
            "time then code",
            [time.as_str(), &code].concat(),
            &for_any_purpose,
            None,
            "detected",
        ),
        (
            "code then every use",
            [code.as_str(), &every].concat(),
            &for_any_purpose,
            None,
            "clean",
        ),
        (
            "authority",
            every.clone(),
            &below_an_intermediate,
            Some(&authority),
            "clean",
        ),
        (
            "unstated",
            every.clone(),
            &below_an_intermediate,
            Some(&of_unstated_authority),
            "detected",
        ),
    ] {
        let certificates: Vec<&Certificate> = [signer].into_iter().chain(beside).collect();
        let catalogue = security_catalogue(&entries, &certificates, &Signing::by(signer, LEAF_KEY));
        run.compiled(
            case,
            &[],
            &[("own.crb", rules.as_bytes()), ("own.cat", &catalogue)],
        );
        assert_eq!(
            run.verdict(case, &[], program),
            verdict,
            "{requirement}: {case}"
        );
    }
}

fn a_catalogue_alone_is_no_database(
    run: &WithCatalogues,
    rule: &str,
    catalogue: &[u8],
    requirement: &str,
) {
    let alone = folder_of(
        &run.directory,
        "alone",
        &[("a.crb", rule.as_bytes()), ("b.cat", catalogue)],
    );
    assert!(
        refused(&alone, &run.directory, "alone").contains("holds no signature"),
        "{requirement}"
    );
}

#[test]
fn a_security_catalogue_makes_the_programs_and_files_it_lists_trusted() {
    const REQUIREMENT: &str = "A Security Catalogue Makes The Programs And Files It Lists Trusted";
    let run = WithCatalogues {
        directory: scratch_directory("catalogues-trusting").unwrap(),
    };
    let signers = CatalogueSigners::new();
    let program = unsigned_executable();
    let signed_by_a_stranger = executable_of_a_stranger(&signers.stranger);
    let signed_with_the_catalogues_own = executable_signed_by(
        SignedData::embedding(&[]),
        &Signing::by(&signers.leaf, LEAF_KEY),
        [unsigned_executable(), vec![7; 8]].concat(),
    );
    let archive = zip_archive(&[Member::stored("inner.txt", b"OWN-MARKER inside")]);
    let rule = signers.rule();
    let catalogue = signers.catalogue(&[program_entry(&program), file_entry(&archive)]);
    let in_a_container = unsigned_container("own", 1, &[("own.crb", rule.as_bytes())], 1);
    let blocking = certificate_rule_line("Test.Block.Leaf", false, &signers.leaf);
    let blocking_in_a_container =
        unsigned_container("own", 1, &[("own.crb", blocking.as_bytes())], 1);
    for (case, files, trusted) in [
        ("none", &[("a.crb", rule.as_bytes())][..], false),
        (
            "after its rule",
            &[("a.crb", rule.as_bytes()), ("b.cat", &catalogue)],
            true,
        ),
        (
            "before its rule",
            &[("a.CAT", catalogue.as_slice()), ("b.crb", rule.as_bytes())],
            true,
        ),
        (
            "after a container with its rule",
            &[("a.cud", &in_a_container), ("b.cat", &catalogue)],
            false,
        ),
        (
            "before a container with its rule",
            &[("a.cat", &catalogue), ("b.cud", &in_a_container)],
            false,
        ),
        (
            "before a container that blocks its signer",
            &[
                ("a.crb", rule.as_bytes()),
                ("b.cat", &catalogue),
                ("c.cud", &blocking_in_a_container),
            ],
            false,
        ),
        ("without a rule", &[("a.cat", &catalogue)], false),
    ] {
        run.compiled(case, &[], files);
        let expected = if trusted { "clean" } else { "detected" };
        for (what, scanned) in [
            ("an executable", &program),
            ("an executable signed by a stranger", &signed_by_a_stranger),
            ("a file", &archive),
        ] {
            assert_eq!(
                run.verdict(case, &[], scanned),
                expected,
                "{REQUIREMENT}: {case}: {what}"
            );
        }
        for (what, scanned) in [
            ("another executable", [program.clone(), vec![0]].concat()),
            (
                "an executable signed with the catalogue's certificate alone",
                signed_with_the_catalogues_own.clone(),
            ),
            ("another file", b"OWN-MARKER".to_vec()),
        ] {
            assert_eq!(
                run.verdict(case, &[], &scanned),
                "detected",
                "{REQUIREMENT}: {case}: {what}"
            );
        }
    }
    a_catalogue_alone_is_no_database(&run, &rule, &catalogue, REQUIREMENT);
    a_catalogues_signer_is_judged_as_an_executables_is(&run, &signers, &program, REQUIREMENT);
}

#[test]
fn an_executable_a_security_catalogue_lists_is_trusted_within_the_limits_of_trust_by_signature() {
    const REQUIREMENT: &str = "An Executable A Security Catalogue Lists Is Trusted Within The Limits Of Trust By Signature";
    let run = WithCatalogues {
        directory: scratch_directory("catalogues-within-trust").unwrap(),
    };
    let signers = CatalogueSigners::new();
    let program = unsigned_executable();
    let signed_by_a_stranger = executable_of_a_stranger(&signers.stranger);
    let archive = zip_archive(&[Member::stored("inner.txt", b"OWN-MARKER inside")]);
    let large = unsigned_executable_of(64 << 20);
    let catalogue = signers.catalogue(&[
        program_entry(&program),
        file_entry(&archive),
        program_entry(&large),
    ]);
    let rule = signers.rule();
    let blocking = certificate_rule_line("Test.Block.Stranger", false, &signers.stranger);
    let in_the_table = format!("Test.Table:0:*:{}\n", lowercase_hex(STRANGER.as_bytes()));
    let both: [(&str, &[u8]); 2] = [("a.crb", rule.as_bytes()), ("b.cat", &catalogue)];
    run.compiled("trusting", &[], &both);
    for (what, options, scanned, verdict) in [
        ("within the limits", &[][..], &program, "clean"),
        (
            "within the limits, signed",
            &[],
            &signed_by_a_stranger,
            "clean",
        ),
        (
            "trust off",
            &["--matching.certificate-trust=false"],
            &program,
            "detected",
        ),
        (
            "trust off, signed",
            &["--matching.certificate-trust=false"],
            &signed_by_a_stranger,
            "detected",
        ),
        (
            "trust off, a file",
            &["--matching.certificate-trust=false"],
            &archive,
            "detected",
        ),
        ("enough work", &[], &large, "clean"),
        (
            "too little work",
            &["--limits.certificate-trust-work=1ms"],
            &large,
            "detected",
        ),
    ] {
        assert_eq!(
            run.verdict("trusting", options, scanned),
            verdict,
            "{REQUIREMENT}: {what}"
        );
    }
    let mut more_than_the_signature = SignedData::embedding(&[&signers.stranger]).content_info();
    more_than_the_signature.extend([1; 64]);
    let more_than_the_signature = with_certificate_table(
        program.clone(),
        &certificate_table(CertificateTableHeader::default(), &more_than_the_signature),
    );
    assert_eq!(
        run.verdict("trusting", &[], &more_than_the_signature),
        "detected",
        "{REQUIREMENT}: more than the signature in the table"
    );
    for (case, beside) in [
        (
            "a signature in the table",
            ("c.ndb", in_the_table.as_bytes()),
        ),
        ("a certificate blocked", ("c.crb", blocking.as_bytes())),
    ] {
        run.compiled(case, &[], &[both.as_slice(), &[beside]].concat());
        assert_eq!(
            run.verdict(case, &[], &signed_by_a_stranger),
            "detected",
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            run.verdict(case, &[], &program),
            "clean",
            "{REQUIREMENT}: {case}: the same program without its signature"
        );
    }
}

fn unsigned_executable_of(length: usize) -> Vec<u8> {
    let mut executable = unsigned_executable();
    executable.resize(length, 0);
    executable
}

fn catalogue_signed_by(
    entries: &[Vec<u8>],
    certificate: &Certificate,
    stamped_at: Option<&'static str>,
) -> Vec<u8> {
    let stamper = signed_certificate(
        "Debar Test Stamper",
        CATALOGUE_ROOT,
        STAMPING_KEY,
        ROOT_KEY,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[TIME_STAMPING]),
        ],
    );
    let countersigning =
        stamped_at.map(|moment| Countersigning::by(&stamper, STAMPING_KEY, (UTC_TIME, moment)));
    security_catalogue(
        entries,
        &[certificate, &stamper],
        &Signing {
            countersigning,
            ..Signing::by(certificate, LEAF_KEY)
        },
    )
}

fn a_catalogue_whose_rule_is_in_a_container_trusts_nothing(
    run: &WithCatalogues,
    rule: &str,
    good: &[u8],
    program: &[u8],
    requirement: &str,
) {
    let container = unsigned_container("own", 1, &[("own.crb", rule.as_bytes())], 1);
    let said = run.compiled(
        "rule in a container",
        &[],
        &[("own.cat", good), ("own.cud", &container)],
    );
    assert!(
        String::from_utf8_lossy(&said.stderr).contains(
            "own.cat trusts nothing: the certificate rule that trusts its signer stands in a container; put that rule into a .crb file of the folder itself\n"
        ),
        "{requirement}: {said:?}"
    );
    assert_eq!(
        run.verdict("rule in a container", &[], program),
        "detected",
        "{requirement}"
    );
}

fn with_the_listed_digest_changed(catalogue: &[u8], program: &[u8]) -> Vec<u8> {
    let listed = acceptance::signed_executable::authenticode_sha256(program);
    let at = catalogue
        .windows(listed.len())
        .rposition(|bytes| bytes == listed)
        .unwrap();
    let mut changed = catalogue.to_vec();
    changed[at] ^= 1;
    changed
}

fn a_catalogue_or_its_rule_in_a_container_trusts_nothing(
    run: &WithCatalogues,
    rule: &str,
    good: &[u8],
    program: &[u8],
    requirement: &str,
) {
    a_catalogue_in_a_container_trusts_nothing(run, rule, good, program, requirement);
    a_catalogue_whose_rule_is_in_a_container_trusts_nothing(run, rule, good, program, requirement);
}

fn a_catalogue_in_a_container_trusts_nothing(
    run: &WithCatalogues,
    rule: &str,
    good: &[u8],
    program: &[u8],
    requirement: &str,
) {
    let container = unsigned_container("own", 1, &[("own.cat", good)], 1);
    let said = run.compiled(
        "container",
        &[],
        &[("own.crb", rule.as_bytes()), ("own.cud", &container)],
    );
    assert!(
        String::from_utf8_lossy(&said.stderr).contains(
            "own.cat in own.cud trusts nothing: a security catalogue inside a container is not read"
        ),
        "{requirement}: {said:?}"
    );
    assert_eq!(
        run.verdict("container", &[], program),
        "detected",
        "{requirement}"
    );
}

fn line_naming_the_catalogue(said: &str) -> Option<&str> {
    said.lines()
        .find_map(|line| line.strip_prefix("debar-compiler: security catalogue: own.cat "))
}

#[test]
fn a_security_catalogue_that_does_not_verify_trusts_nothing_and_is_named() {
    const REQUIREMENT: &str =
        "A Security Catalogue That Does Not Verify Trusts Nothing And Is Named";
    const NOT_ONE: &str = "it is not a signed security catalogue, or is damaged";
    const INVALID: &str = "its signature does not hold for what it lists";
    const NOBODY: &str = "no certificate rule trusts its signer to sign programs";
    const OUT_OF_DATE: &str = "its signer's certificate has expired or is not valid yet, and no trusted time stamp stands for it";
    let run = WithCatalogues {
        directory: scratch_directory("catalogues-not-verifying").unwrap(),
    };
    let signers = CatalogueSigners::new();
    let program = unsigned_executable();
    let entries = [program_entry(&program)];
    let good = signers.catalogue(&entries);
    let changed = with_the_listed_digest_changed(&good, &program);
    let mut expired = signers.leaf.clone();
    expired.not_after = (UTC_TIME, "210101000000Z");
    let mut not_yet = signers.leaf.clone();
    not_yet.not_before = (UTC_TIME, "290101000000Z");
    let signed_by = |certificate: &Certificate, stamped_at: Option<&'static str>| {
        catalogue_signed_by(&entries, certificate, stamped_at)
    };
    let (rule, no_rule) = (signers.rule(), String::new());
    let blocking = [
        rule.as_str(),
        &certificate_rule_line("Test.Block.Leaf", false, &signers.leaf),
    ]
    .concat();
    for (case, rules, catalogue, why) in [
        ("good", &rule, good.clone(), None),
        ("text", &rule, b"own words\n".to_vec(), Some(NOT_ONE)),
        ("empty", &rule, Vec::new(), Some(NOT_ONE)),
        ("cut", &rule, good[..good.len() - 1].to_vec(), Some(NOT_ONE)),
        ("changed", &rule, changed, Some(INVALID)),
        ("nobody", &no_rule, good.clone(), Some(NOBODY)),
        (
            "blocked",
            &blocking,
            good.clone(),
            Some("a certificate rule blocks a certificate inside it"),
        ),
        (
            "expired",
            &rule,
            signed_by(&expired, None),
            Some(OUT_OF_DATE),
        ),
        (
            "not yet",
            &rule,
            signed_by(&not_yet, None),
            Some(OUT_OF_DATE),
        ),
        (
            "stamped",
            &rule,
            signed_by(&expired, Some("200601000000Z")),
            None,
        ),
        (
            "stamped late",
            &rule,
            signed_by(&expired, Some("220601000000Z")),
            Some(INVALID),
        ),
    ] {
        let files: [(&str, &[u8]); 2] = [("own.crb", rules.as_bytes()), ("own.cat", &catalogue)];
        let said = run.compiled(case, &["--allow-expired-database-certificates"], &files);
        let said = String::from_utf8_lossy(&said.stderr).into_owned();
        let named = why.map(|why| format!("trusts nothing: {why}"));
        assert_eq!(
            line_naming_the_catalogue(&said),
            named.as_deref(),
            "{REQUIREMENT}: {case}: {said}"
        );
        let listed: Vec<Value> = named
            .iter()
            .map(|why| serde_json::json!({"file": "own.cat", "member": null, "why": why}))
            .collect();
        assert_eq!(
            run.not_trusted(case),
            Value::Array(listed),
            "{REQUIREMENT}: {case}"
        );
        let record = run.record(case, &[], &program);
        let verdict = if why.is_some() { "detected" } else { "clean" };
        assert_eq!(record["verdict"], verdict, "{REQUIREMENT}: {case}");
        assert_eq!(
            record["signatures_left_out"]["first"],
            Value::Null,
            "{REQUIREMENT}: {case}: {record}"
        );
    }
    a_catalogue_or_its_rule_in_a_container_trusts_nothing(
        &run,
        &rule,
        &good,
        &program,
        REQUIREMENT,
    );
}

#[test]
fn an_entry_a_security_catalogue_lists_in_a_form_debar_does_not_read_ends_what_it_trusts() {
    const REQUIREMENT: &str =
        "An Entry A Security Catalogue Lists In A Form Debar Does Not Read Ends What It Trusts";
    let run = WithCatalogues {
        directory: scratch_directory("catalogue-entries").unwrap(),
    };
    let signers = CatalogueSigners::new();
    let program = unsigned_executable();
    let later = unsigned_executable_of(4096);
    let mut damaged = program_entry(&program);
    damaged[0] ^= 1;
    for (case, entry, why) in [
        (
            "installer",
            installer_entry(b"package"),
            "names neither a program nor a cabinet",
        ),
        (
            "longer digest",
            entry_with_a_longer_digest(b"program"),
            "has a digest that is neither SHA-1 nor SHA-256",
        ),
        ("damaged", damaged, "is damaged"),
    ] {
        let catalogue = signers.catalogue(&[program_entry(&program), entry, program_entry(&later)]);
        let said = run.compiled(
            case,
            &[],
            &[
                ("own.crb", signers.rule().as_bytes()),
                ("own.cat", &catalogue),
            ],
        );
        let named = format!("trusts only what it lists before entry 2, which {why}");
        assert!(
            String::from_utf8_lossy(&said.stderr).contains(&format!("own.cat {named}\n")),
            "{REQUIREMENT}: {case}: {said:?}"
        );
        assert_eq!(
            run.not_trusted(case),
            serde_json::json!([{"file": "own.cat", "member": null, "why": named}]),
            "{REQUIREMENT}: {case}"
        );
        for (scanned, verdict) in [(&program, "clean"), (&later, "detected")] {
            assert_eq!(
                run.verdict(case, &[], scanned),
                verdict,
                "{REQUIREMENT}: {case}"
            );
        }
    }
}

#[test]
fn verifying_a_security_catalogue_is_bounded_by_its_setting() {
    const REQUIREMENT: &str =
        "Verifying A Security Catalogue Is Bounded By update.security-catalogue-steps";
    let run = WithCatalogues {
        directory: scratch_directory("catalogue-steps").unwrap(),
    };
    let settings = std::process::Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    let listing = String::from_utf8(settings.stdout).unwrap();
    assert!(
        listing
            .lines()
            .any(|line| line.starts_with("update.security-catalogue-steps = 67108864 #")),
        "{REQUIREMENT}: the default: {listing}"
    );
    let signers = CatalogueSigners::new();
    let program = unsigned_executable();
    let catalogue = signers.catalogue(&[program_entry(&program)]);
    for (case, options, verdict) in [
        ("within", &[][..], "clean"),
        ("past", &["--security-catalogue-steps", "1000"], "detected"),
    ] {
        let said = run.compiled(
            case,
            options,
            &[
                ("own.crb", signers.rule().as_bytes()),
                ("own.cat", &catalogue),
            ],
        );
        assert_eq!(
            String::from_utf8_lossy(&said.stderr)
                .contains("own.cat trusts nothing: verifying it takes more work than is allowed"),
            verdict == "detected",
            "{REQUIREMENT}: {case}: {said:?}"
        );
        assert_eq!(
            run.verdict(case, &[], &program),
            verdict,
            "{REQUIREMENT}: {case}"
        );
    }
}
