#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha1::{Digest as _, Sha1};

use acceptance::signed_executable::{
    Certificate, CertificateTableHeader, EC_PUBLIC_KEY, FIRST_CONTEXT, GENERALIZED_TIME,
    INDIRECT_DATA, INTEGER, MD2_WITH_RSA, OBJECT_ID, SEQUENCE, SET, SHA1_WITH_RSA, SIGNED_DATA,
    SignedData, UTC_TIME, algorithm, certificate_table, element, element_with_four_length_bytes,
    name_contents, set_security_directory, signed_executable,
    signed_executable_whose_digest_matches, unsigned_executable, with_certificate_table,
};
use acceptance::windows_executable::{WindowsExecutable, WindowsSection};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    peak_heap_bytes_to_scan, release_binaries, run, scratch_directory, write_file,
};

const FILE_TYPES: &str = "\
0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";

const UNRELATED_SIGNATURE: &str = "Test.Unrelated:0:*:6e6f742d696e2d616e792d66696c65\n";

const UNNAMED_RULE: &str = "(unnamed CRB rule)";
const TAMPERED_AT: usize = 0x410;
const DAMAGED: &[u8] = b"a damaged certificate";

#[derive(Clone, Copy)]
enum Serial {
    Compared,
    Ignored,
}

struct Rule<'c> {
    name: &'c str,
    certificate: &'c Certificate,
    serial: Serial,
}

fn subject_identifier(certificate: &Certificate) -> String {
    lowercase_hex(&Sha1::digest(name_contents(&certificate.subject)))
}

fn serial_identifier(serial: &[u8]) -> String {
    lowercase_hex(&Sha1::digest(serial))
}

fn blocking_line(rule: &Rule<'_>) -> String {
    let serial = match rule.serial {
        Serial::Compared => serial_identifier(&rule.certificate.serial),
        Serial::Ignored => String::new(),
    };
    format!(
        "{};0;{};{};{};010001;1;0;0;;\n",
        rule.name,
        subject_identifier(rule.certificate),
        serial,
        rule.certificate.modulus_hex()
    )
}

fn databases(test: &str, rules: &[Rule<'_>]) -> (PathBuf, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), UNRELATED_SIGNATURE.as_bytes()).unwrap();
    let lines: String = rules.iter().map(blocking_line).collect();
    write_file(&databases.join("local.crb"), lines.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn reports(directory: &Path, image: &Path, options: &[&str], contents: &[u8]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let objects = comparison_report_objects(image, options, &input, directory).unwrap();
    assert!(!objects.is_empty(), "the report is empty");
    objects
}

fn detected(directory: &Path, image: &Path, contents: &[u8]) -> Vec<String> {
    let mut names: Vec<String> = reports(directory, image, &["--every-match"], contents)
        .iter()
        .flat_map(detections)
        .collect();
    names.sort();
    names
}

fn sorted(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    names.sort();
    names
}

fn once_per_rule_and_when_tampered(
    requirement: &str,
    directory: &Path,
    image: &Path,
    leaf_and_any_serial_each_twice: &[&Certificate],
) {
    let repeated = signed_executable(&SignedData::embedding(leaf_and_any_serial_each_twice));
    assert_eq!(
        detected(directory, image, &repeated),
        sorted(&["Test.Block.Leaf", "Test.Block.AnySerial"]),
        "{requirement}: each matching rule is reported once"
    );

    let mut tampered = signed_executable_whose_digest_matches(&SignedData::embedding(
        leaf_and_any_serial_each_twice,
    ));
    tampered[TAMPERED_AT] ^= 0xff;
    assert_eq!(
        detected(directory, image, &tampered),
        sorted(&["Test.Block.Leaf", "Test.Block.AnySerial"]),
        "{requirement}: an executable changed after it was signed"
    );
    let first_match = reports(directory, image, &[], &tampered);
    assert_eq!(
        first_match[0]["verdict"], "strong_indicator",
        "{requirement}: an executable changed after it was signed, without every match"
    );
}

fn overlapping_rules(requirement: &str, leaf: &Certificate) {
    let compared = Rule {
        name: "Test.Block.Compared",
        certificate: leaf,
        serial: Serial::Compared,
    };
    let any_serial = Rule {
        name: "Test.Block.AnySerial",
        certificate: leaf,
        serial: Serial::Ignored,
    };
    let embedded_twice = signed_executable(&SignedData::embedding(&[leaf, leaf]));
    for (test, rules) in [
        (
            "executable-signatures-overlap-compared-first",
            [&compared, &any_serial],
        ),
        (
            "executable-signatures-overlap-any-serial-first",
            [&any_serial, &compared],
        ),
    ] {
        let rules: Vec<Rule<'_>> = rules
            .into_iter()
            .map(|rule| Rule {
                name: rule.name,
                certificate: rule.certificate,
                serial: rule.serial,
            })
            .collect();
        let (directory, compiled) = databases(test, &rules);
        assert_eq!(
            detected(&directory, &compiled.image, &embedded_twice),
            ["Test.Block.AnySerial"],
            "{requirement}: {test}: one name, the last rule kept; a later rule repeating a kept one is dropped at load"
        );
    }
}

fn class_and_exponent(
    requirement: &str,
    directory: &Path,
    image: &Path,
    unwanted: &Certificate,
    leaf: &Certificate,
) {
    let unwanted_only = signed_executable(&SignedData::embedding(&[unwanted]));

    for settings in [
        &[][..],
        &["--potentially-unwanted"][..],
        &[
            "--potentially-unwanted",
            "--unwanted-category-not-containing",
            "Test",
        ][..],
    ] {
        let unwanted_report = reports(directory, image, settings, &unwanted_only);
        assert_eq!(
            unwanted_report[0]["verdict"], "potentially_unwanted",
            "{requirement}: whatever the potentially-unwanted settings say, {settings:?}"
        );
        assert_eq!(
            detections(&unwanted_report[0]),
            ["PUA.Test.Block.Unwanted"],
            "{requirement}: {settings:?}"
        );
    }

    let mut other_exponent = leaf.clone();
    other_exponent.exponent = vec![0x03];
    assert_eq!(
        detected(
            directory,
            image,
            &signed_executable(&SignedData::embedding(&[&other_exponent]))
        ),
        sorted(&["Test.Block.Leaf"]),
        "{requirement}: the key's exponent is not compared"
    );
}

#[test]
fn a_windows_executable_whose_signature_embeds_a_blocked_certificate_is_detected_under_the_rules_name()
 {
    const REQUIREMENT: &str = "A Windows Executable Whose Signature Embeds A Blocked Certificate Is Detected Under The Rule's Name";
    let leaf = Certificate::named("Debar Test Leaf", 1);
    let any_serial = Certificate::named("Debar Test Any Serial", 2);
    let mut any_serial_reissued = any_serial.clone();
    any_serial_reissued.serial = vec![0x7f, 0x01];
    let unnamed = Certificate::named("Debar Test Unnamed", 3);
    let unwanted = Certificate::named("Debar Test Unwanted", 4);
    let wrong_serial = Certificate::named("Debar Test Wrong Serial", 5);
    let mut wrong_serial_rule = wrong_serial.clone();
    wrong_serial_rule.serial = vec![0x66];
    let root = Certificate::named("Debar Test Root", 9);
    let (directory, compiled) = databases(
        "executable-signatures-blocked",
        &[
            Rule {
                name: "Test.Block.Leaf",
                certificate: &leaf,
                serial: Serial::Compared,
            },
            Rule {
                name: "Test.Block.WrongSerial",
                certificate: &wrong_serial_rule,
                serial: Serial::Compared,
            },
            Rule {
                name: "",
                certificate: &unnamed,
                serial: Serial::Compared,
            },
            Rule {
                name: "Test.Block.Root",
                certificate: &root,
                serial: Serial::Compared,
            },
            Rule {
                name: "Test.Block.AnySerial",
                certificate: &any_serial,
                serial: Serial::Ignored,
            },
            Rule {
                name: "PUA.Test.Block.Unwanted",
                certificate: &unwanted,
                serial: Serial::Ignored,
            },
        ],
    );
    let image = &compiled.image;

    let blocked = signed_executable(&SignedData::embedding(&[
        &leaf,
        &any_serial_reissued,
        &unnamed,
        &wrong_serial,
    ]));
    assert_eq!(
        detected(&directory, image, &blocked),
        sorted(&["Test.Block.Leaf", "Test.Block.AnySerial", UNNAMED_RULE]),
        "{REQUIREMENT}: each blocked certificate under its rule's name, serials compared where the rule compares them"
    );

    let first_match = reports(&directory, image, &[], &blocked);
    let first: Vec<String> = first_match.iter().flat_map(detections).collect();
    assert_eq!(
        first.len(),
        1,
        "{REQUIREMENT}: one name without every match"
    );
    assert!(
        ["Test.Block.Leaf", "Test.Block.AnySerial", UNNAMED_RULE].contains(&first[0].as_str()),
        "{REQUIREMENT}: {first:?}"
    );
    assert_eq!(
        first_match[0]["verdict"], "strong_indicator",
        "{REQUIREMENT}"
    );

    class_and_exponent(REQUIREMENT, &directory, image, &unwanted, &leaf);

    let issued_by_a_blocked_root = signed_executable(&SignedData::embedding(&[&wrong_serial]));
    assert!(
        detected(&directory, image, &issued_by_a_blocked_root).is_empty(),
        "{REQUIREMENT}: a rule for a certificate the signature does not embed detects nothing"
    );

    once_per_rule_and_when_tampered(
        REQUIREMENT,
        &directory,
        image,
        &[&leaf, &any_serial, &leaf, &any_serial_reissued],
    );

    overlapping_rules(REQUIREMENT, &leaf);

    let archived = zip_archive(&[Member::stored("signed.exe", &blocked)]);
    assert_eq!(
        detected(&directory, image, &archived),
        sorted(&["Test.Block.Leaf", "Test.Block.AnySerial", UNNAMED_RULE]),
        "{REQUIREMENT}: an executable inside an archive is detected as it is alone"
    );

    assert!(
        detected(&directory, image, &unsigned_executable()).is_empty(),
        "{REQUIREMENT}: an unsigned executable detects nothing"
    );
}

fn leaf_databases(test: &str, leaf: &Certificate) -> (PathBuf, CompiledImage) {
    databases(
        test,
        &[Rule {
            name: "Test.Block.Leaf",
            certificate: leaf,
            serial: Serial::Compared,
        }],
    )
}

fn content_info_with_indefinite_length(signed_data: &SignedData) -> Vec<u8> {
    let definite = signed_data.content_info();
    let contents = &definite[definite.len() - content_length(&definite)..];
    let mut indefinite = vec![SEQUENCE, 0x80];
    indefinite.extend_from_slice(contents);
    indefinite.extend_from_slice(&[0, 0]);
    indefinite
}

fn content_length(element_bytes: &[u8]) -> usize {
    let first = usize::from(element_bytes[1]);
    if first < 0x80 {
        return first;
    }
    element_bytes[2..2 + (first & 0x7f)]
        .iter()
        .fold(0usize, |length, byte| (length << 8) | usize::from(*byte))
}

fn table_of(signature: &[u8]) -> Vec<u8> {
    with_certificate_table(
        unsigned_executable(),
        &certificate_table(CertificateTableHeader::default(), signature),
    )
}

fn the_table_is_framed(
    requirement: &str,
    blocked: &dyn Fn(&[u8]) -> bool,
    signed: &[u8],
    embedding_the_leaf: &SignedData,
) {
    let mut header_unparsed = signed.to_vec();
    header_unparsed[0x80..0x84].copy_from_slice(b"PX\0\0");
    assert!(
        !blocked(&header_unparsed),
        "{requirement}: header does not parse"
    );

    let mut appended = signed.to_vec();
    appended.push(0);
    assert!(
        !blocked(&appended),
        "{requirement}: the table must end the file"
    );

    let mut overlapping = signed.to_vec();
    let length = u32::try_from(overlapping.len()).unwrap();
    set_security_directory(&mut overlapping, 0x100, length - 0x100);
    assert!(
        !blocked(&overlapping),
        "{requirement}: the table overlaps the headers"
    );

    let headers_wrapping_to_nothing = with_certificate_table(
        WindowsExecutable {
            entry_point_address: 0x1010,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            headers_size: 0xffff_f001,
            sections: vec![WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x400,
                raw_size: 0x200,
            }],
            length: 0x600,
        }
        .bytes(),
        &certificate_table(
            CertificateTableHeader::default(),
            &embedding_the_leaf.content_info(),
        ),
    );
    assert!(
        !blocked(&headers_wrapping_to_nothing),
        "{requirement}: the security directory entry lies beyond the headers"
    );

    for header in [
        CertificateTableHeader {
            revision: 0x0100,
            ..CertificateTableHeader::default()
        },
        CertificateTableHeader {
            kind: 1,
            ..CertificateTableHeader::default()
        },
    ] {
        let wrong_header = with_certificate_table(
            unsigned_executable(),
            &certificate_table(header, &embedding_the_leaf.content_info()),
        );
        assert!(!blocked(&wrong_header), "{requirement}: {header:?}");
    }
}

fn broken_structure_recorded_at(image: &Path, directory: &Path, contents: &[u8]) -> Option<usize> {
    let at = contents
        .windows(DAMAGED.len())
        .position(|window| window == DAMAGED)?
        .checked_sub(2)?;
    let input = directory.join("damaged");
    write_file(&input, contents).unwrap();
    let lines = run(Command::new(&release_binaries().unwrap().debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg(&input))
    .unwrap();
    String::from_utf8_lossy(&lines)
        .contains(&format!("BrokenStructure {{ at: {at} }}"))
        .then_some(at)
}

fn damaged_lists(requirement: &str, directory: &Path, image: &Path, leaf: &Certificate) {
    let damaged = element(SET, DAMAGED);
    for (certificates, what) in [
        (
            vec![leaf.bytes(), damaged.clone()],
            "damage after the blocked certificate",
        ),
        (
            vec![damaged.clone(), leaf.bytes()],
            "damage before the blocked certificate",
        ),
    ] {
        let mut signed_data = SignedData::embedding(&[]);
        signed_data.certificates = certificates;
        let contents = signed_executable(&signed_data);
        assert!(
            detected(directory, image, &contents).is_empty(),
            "{requirement}: {what} blocks nothing"
        );
        assert!(
            broken_structure_recorded_at(image, directory, &contents).is_some(),
            "{requirement}: {what} is recorded as a broken-structure fact"
        );
    }
    let mut not_a_certificate = SignedData::embedding(&[]);
    not_a_certificate.certificates = vec![leaf.bytes(), element(SEQUENCE, DAMAGED)];
    assert_eq!(
        detected(directory, image, &signed_executable(&not_a_certificate)),
        sorted(&["Test.Block.Leaf"]),
        "{requirement}: a certificate that does not parse is skipped, and the list is still read"
    );
}

#[test]
fn no_certificate_is_blocked_where_the_reference_scanner_does_not_reach_the_certificates() {
    const REQUIREMENT: &str =
        "No Certificate Is Blocked Where The Reference Scanner Does Not Reach The Certificates";
    let leaf = Certificate::named("Debar Test Leaf", 1);
    let (directory, compiled) = leaf_databases("executable-signatures-unreached", &leaf);
    let image = &compiled.image;
    let blocked = |contents: &[u8]| !detected(&directory, image, contents).is_empty();
    let embedding_the_leaf = SignedData::embedding(&[&leaf]);
    let signed = signed_executable(&embedding_the_leaf);
    assert!(
        blocked(&signed),
        "{REQUIREMENT}: the unchanged file is blocked"
    );

    the_table_is_framed(REQUIREMENT, &blocked, &signed, &embedding_the_leaf);

    let mut version_two = embedding_the_leaf.clone();
    version_two.version = 2;
    let mut two_digests = embedding_the_leaf.clone();
    two_digests
        .digest_algorithms
        .push(algorithm(acceptance::signed_executable::SHA256));
    let mut not_authenticode = embedding_the_leaf.clone();
    not_authenticode.content_type = SIGNED_DATA;
    let mut no_certificate_list = embedding_the_leaf.clone();
    no_certificate_list.certificates_tag = FIRST_CONTEXT + 1;
    for (malformed, what) in [
        (version_two, "version 2"),
        (two_digests, "two digest algorithms"),
        (not_authenticode, "not Authenticode content"),
        (no_certificate_list, "no certificate list"),
    ] {
        assert!(
            !blocked(&signed_executable(&malformed)),
            "{REQUIREMENT}: {what}"
        );
    }

    let mut long_lengths = embedding_the_leaf.clone();
    let certificate = leaf.bytes();
    long_lengths.certificates = vec![element_with_four_length_bytes(
        SEQUENCE,
        &certificate[certificate.len() - content_length(&certificate)..],
    )];
    assert!(
        blocked(&signed_executable(&long_lengths)),
        "{REQUIREMENT}: a length written with more bytes than it needs is read"
    );
    assert!(
        !blocked(&table_of(&content_info_with_indefinite_length(
            &embedding_the_leaf
        ))),
        "{REQUIREMENT}: an indefinite length is not read"
    );

    damaged_lists(REQUIREMENT, &directory, image, &leaf);

    let mut followed = embedding_the_leaf.content_info();
    followed.extend_from_slice(&element(SEQUENCE, b"after the first signature"));
    assert!(
        blocked(&table_of(&followed)),
        "{REQUIREMENT}: bytes after the first signature are ignored"
    );
}

#[test]
fn a_certificate_the_reference_scanner_skips_is_never_blocked() {
    const REQUIREMENT: &str = "A Certificate The Reference Scanner Skips Is Never Blocked";
    let leaf = Certificate::named("Debar Test Leaf", 1);
    let skipped = |subject: &str, seed: u8, change: &dyn Fn(&mut Certificate)| {
        let mut certificate = Certificate::named(subject, seed);
        change(&mut certificate);
        certificate
    };
    let ends_in_2051 = skipped("Debar Test Ends 2051", 2, &|certificate| {
        certificate.not_after = (GENERALIZED_TIME, "20510101000000Z");
    });
    let ends_in_2150 = Certificate {
        not_after: (GENERALIZED_TIME, "21500101000000Z"),
        ..Certificate::named("Debar Test Ends 2150", 3)
    };
    let starts_in_2019_ends_in_2051 = Certificate {
        not_before: (UTC_TIME, "190101000000Z"),
        not_after: (GENERALIZED_TIME, "20510101000000Z"),
        ..Certificate::named("Debar Test From 2019 To 2051", 4)
    };
    let elliptic = skipped("Debar Test Elliptic", 5, &|certificate| {
        certificate.key_algorithm = EC_PUBLIC_KEY;
    });
    let short_key = skipped("Debar Test Short Key", 6, &|certificate| {
        certificate.modulus.truncate(127);
    });
    let version_two = skipped("Debar Test Version Two", 7, &|certificate| {
        certificate.version = Some(1);
    });
    let md2 = skipped("Debar Test MD2", 8, &|certificate| {
        certificate.inner_algorithm = MD2_WITH_RSA;
        certificate.outer_algorithm = MD2_WITH_RSA;
    });
    let differing = skipped("Debar Test Differing", 10, &|certificate| {
        certificate.outer_algorithm = SHA1_WITH_RSA;
    });
    let every = [
        ("Test.Block.Leaf", &leaf),
        ("Test.Block.Ends2051", &ends_in_2051),
        ("Test.Block.Ends2150", &ends_in_2150),
        ("Test.Block.From2019To2051", &starts_in_2019_ends_in_2051),
        ("Test.Block.Elliptic", &elliptic),
        ("Test.Block.ShortKey", &short_key),
        ("Test.Block.VersionTwo", &version_two),
        ("Test.Block.Md2", &md2),
        ("Test.Block.Differing", &differing),
    ];
    let rules: Vec<Rule<'_>> = every
        .iter()
        .map(|(name, certificate)| Rule {
            name,
            certificate,
            serial: Serial::Compared,
        })
        .collect();
    let (directory, compiled) = databases("executable-signatures-skipped", &rules);
    let certificates: Vec<&Certificate> =
        every.iter().map(|(_, certificate)| *certificate).collect();

    let found = detected(
        &directory,
        &compiled.image,
        &signed_executable(&SignedData::embedding(&certificates)),
    );

    assert_eq!(
        found,
        sorted(&[
            "Test.Block.Leaf",
            "Test.Block.Ends2150",
            "Test.Block.From2019To2051"
        ]),
        "{REQUIREMENT}: a four-digit year 2051 reads as 2020, so a certificate from 2020 to 2051 ends as it starts and is skipped; \
         keys other than RSA of 1,024 to 4,096 bits, version 2, MD2 and differing algorithms are skipped; the others are still tested"
    );
}

#[test]
fn a_blocked_certificate_stays_detected_when_every_match_is_asked_for_even_where_the_files_digest_matches()
 {
    const REQUIREMENT: &str = "A Blocked Certificate Stays Detected When Every Match Is Asked For, Even Where The File's Digest Matches";
    let leaf = Certificate::named("Debar Test Leaf", 1);
    let (directory, compiled) = leaf_databases("executable-signatures-digest-matches", &leaf);

    let reports = reports(
        &directory,
        &compiled.image,
        &["--every-match"],
        &signed_executable_whose_digest_matches(&SignedData::embedding(&[&leaf])),
    );

    let names: Vec<String> = reports.iter().flat_map(detections).collect();
    assert_eq!(names, ["Test.Block.Leaf"], "{REQUIREMENT}");
    assert_eq!(reports[0]["verdict"], "strong_indicator", "{REQUIREMENT}");
}

const MOST_HEAP_FOR_A_SIGNATURE: u64 = 1024 * 1024;
const LONG_ALGORITHM_IDENTIFIER: usize = 16 * 1024 * 1024;
const MANY_CERTIFICATES: usize = 20_000;

fn with_table_header(signature: &[u8], header: CertificateTableHeader) -> Vec<u8> {
    with_certificate_table(unsigned_executable(), &certificate_table(header, signature))
}

fn heap_held_reading(directory: &Path, image: &Path, signature: &[u8], what: &str) -> u64 {
    let read = directory.join(format!("{what}-read"));
    let unread = directory.join(format!("{what}-unread"));
    write_file(
        &read,
        &with_table_header(signature, CertificateTableHeader::default()),
    )
    .unwrap();
    write_file(
        &unread,
        &with_table_header(
            signature,
            CertificateTableHeader {
                revision: 0x0100,
                ..CertificateTableHeader::default()
            },
        ),
    )
    .unwrap();
    let reading = peak_heap_bytes_to_scan(image, &read, directory).unwrap();
    let not_reading = peak_heap_bytes_to_scan(image, &unread, directory).unwrap();
    reading.saturating_sub(not_reading)
}

fn signature_with_a_long_algorithm_identifier() -> Vec<u8> {
    let long_identifier = element(
        SEQUENCE,
        &element(OBJECT_ID, &vec![0x2a; LONG_ALGORITHM_IDENTIFIER]),
    );
    let signed_data = element(
        SEQUENCE,
        &[
            element(INTEGER, &[1]),
            element(SET, &long_identifier),
            element(SEQUENCE, &element(OBJECT_ID, INDIRECT_DATA)),
        ]
        .concat(),
    );
    element(
        SEQUENCE,
        &[
            element(OBJECT_ID, SIGNED_DATA),
            element(FIRST_CONTEXT, &signed_data),
        ]
        .concat(),
    )
}

#[test]
fn reading_an_executables_signature_holds_memory_that_does_not_grow_with_the_signature() {
    const REQUIREMENT: &str =
        "Reading An Executable's Signature Holds Memory That Does Not Grow With The Signature";
    let leaf = Certificate::named("Debar Test Leaf", 1);
    let (directory, compiled) = leaf_databases("executable-signatures-heap", &leaf);
    let many: Vec<&Certificate> = std::iter::repeat_n(&leaf, MANY_CERTIFICATES).collect();

    let long_identifier = heap_held_reading(
        &directory,
        &compiled.image,
        &signature_with_a_long_algorithm_identifier(),
        "long-identifier",
    );
    let many_certificates = heap_held_reading(
        &directory,
        &compiled.image,
        &SignedData::embedding(&many).content_info(),
        "many-certificates",
    );

    println!(
        "heap held reading a long identifier: {long_identifier}, many certificates: {many_certificates}"
    );
    assert!(
        long_identifier < MOST_HEAP_FOR_A_SIGNATURE,
        "{REQUIREMENT}: {long_identifier} bytes"
    );
    assert!(
        many_certificates < MOST_HEAP_FOR_A_SIGNATURE,
        "{REQUIREMENT}: {many_certificates} bytes"
    );
}
