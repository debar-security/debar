#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use num_bigint::BigUint;
use serde_json::Value;
use sha1::{Digest as _, Sha1};

use acceptance::authenticode_signing::{
    CODE_SIGNING, Countersigning, DIGITAL_SIGNATURE, INTERMEDIATE_KEY, KEY_CERTIFICATE_SIGNING,
    LEAF_KEY, ROOT_KEY, SHA512, STAMPING_KEY, SignerDigest, Signing, TIME_STAMPING,
    TIMESTAMP_TOKEN_ATTRIBUTE, TestKey, attribute, basic_constraints, extended_key_usage,
    extension, indirect_data_contents, indirect_data_with_digest_field, key_usage,
    signed_certificate,
};
use acceptance::database_container::unsigned_container;
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::read_ahead_memory::{DEFAULT_READ_AHEAD_BYTES, pages_and_bookkeeping_kept_open};
use acceptance::signed_executable::{
    Certificate, CertificateTableHeader, EC_PUBLIC_KEY, FIRST_CONTEXT, GENERALIZED_TIME,
    INDIRECT_DATA, INTEGER, MD2_WITH_RSA, MD5_WITH_RSA, OBJECT_ID, OCTET_STRING, RSA_ENCRYPTION,
    SEQUENCE, SET, SHA1_WITH_RSA, SHA512_WITH_RSA, SIGNED_DATA, SignedData,
    UNKNOWN_SIGNATURE_ALGORITHM, UTC_TIME, algorithm, authenticode_sha256, certificate_table,
    element, element_with_four_length_bytes, executable_signed_by, name_contents,
    set_security_directory, signed_executable, signed_executable_whose_digest_matches,
    unsigned_executable, with_certificate_table,
};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::windows_executable::{WindowsExecutable, WindowsSection};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    peak_heap_bytes_to_scan, peak_heap_bytes_to_scan_judged_at, pinned_databases, release_binaries,
    run, scratch_directory, write_file,
};

const FILE_TYPES: &str = "\
0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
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

fn databases(test: &str, rules: &[Rule<'_>]) -> (acceptance::ScratchDirectory, CompiledImage) {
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

const VALIDITY_MOMENT_OPTION: &str = "--certificate-validity-time";
const AT_THE_DATABASES_BUILD_TIME: &str = "databases";

const RECORDED_BUILD_TIME: &str = "recorded-build-time";

fn recorded_moment(directory: &Path) -> String {
    std::fs::read_to_string(directory.join(RECORDED_BUILD_TIME))
        .unwrap_or_else(|_| AT_THE_DATABASES_BUILD_TIME.to_owned())
}

fn reports(directory: &Path, image: &Path, options: &[&str], contents: &[u8]) -> Vec<Value> {
    if options.contains(&VALIDITY_MOMENT_OPTION) {
        return reports_at_the_moment_given(directory, image, options, contents);
    }
    let moment = recorded_moment(directory);
    let pinned = [&[VALIDITY_MOMENT_OPTION, moment.as_str()][..], options].concat();
    reports_at_the_moment_given(directory, image, &pinned, contents)
}

fn reports_at_the_moment_given(
    directory: &Path,
    image: &Path,
    options: &[&str],
    contents: &[u8],
) -> Vec<Value> {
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

fn leaf_databases(test: &str, leaf: &Certificate) -> (acceptance::ScratchDirectory, CompiledImage) {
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
        for options in [
            &[][..],
            &["--every-match"][..],
            &["--alert-exceeds-max"][..],
            &["--every-match", "--alert-exceeds-max"][..],
        ] {
            let report = &reports(directory, image, options, &contents)[0];
            assert_eq!(
                (&report["verdict"], &report["limits"]),
                (&serde_json::json!("nothing_found"), &serde_json::json!([])),
                "{requirement}: {what}, with {options:?}, is wholly scanned and alerts nothing: {report}"
            );
        }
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
    let unknown_beside_sha512 = skipped("Debar Test Unknown Beside SHA-512", 11, &|certificate| {
        certificate.inner_algorithm = UNKNOWN_SIGNATURE_ALGORITHM;
        certificate.outer_algorithm = SHA512_WITH_RSA;
    });
    let unknown_beside_sha256 = skipped("Debar Test Unknown Beside SHA-256", 12, &|certificate| {
        certificate.inner_algorithm = UNKNOWN_SIGNATURE_ALGORITHM;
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
        ("Test.Block.UnknownBesideSha512", &unknown_beside_sha512),
        ("Test.Block.UnknownBesideSha256", &unknown_beside_sha256),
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
            "Test.Block.From2019To2051",
            "Test.Block.UnknownBesideSha512"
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

fn with_no_security_directory(mut executable: Vec<u8>) -> Vec<u8> {
    set_security_directory(&mut executable, 0, 0);
    executable
}

fn heap_held_reading(directory: &Path, image: &Path, signature: &[u8], what: &str) -> u64 {
    let read = directory.join(format!("{what}-read"));
    let unread = directory.join(format!("{what}-unread"));
    let with_the_table = with_table_header(signature, CertificateTableHeader::default());
    write_file(&read, &with_the_table).unwrap();
    write_file(&unread, &with_no_security_directory(with_the_table)).unwrap();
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
    let many_trusted = heap_held_trusting_many_copies();
    let most_heap_judging_trust =
        MOST_HEAP_FOR_A_SIGNATURE + pages_and_bookkeeping_kept_open(DEFAULT_READ_AHEAD_BYTES);
    assert!(
        many_trusted < most_heap_judging_trust,
        "{REQUIREMENT}: trusting through {MANY_CERTIFICATES} copies, {many_trusted} bytes"
    );
    trust_beyond_the_held_room(REQUIREMENT);
}

fn heap_held_trusting_many_copies() -> u64 {
    let chain = chain();
    let (directory, compiled) = root_trusted(
        "executable-signatures-heap-trusted",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    let executable = unsigned_executable();
    let mut many: Vec<&Certificate> = std::iter::repeat_n(&chain.leaf, MANY_CERTIFICATES).collect();
    many.push(&chain.intermediate);
    let mut signed_data = SignedData::embedding(&many);
    signed_data.file_digest = authenticode_sha256(&executable);
    signed_data.signer_info =
        Some(by_the_leaf(&chain).signer_info(&indirect_data_contents(&signed_data.file_digest)));
    let signature = signed_data.content_info();
    let read = with_certificate_table(
        executable,
        &certificate_table(CertificateTableHeader::default(), &signature),
    );
    let unread = with_no_security_directory(read.clone());
    assert!(
        trusted(&directory, &compiled.image, &read),
        "the measured scan grants trust"
    );
    let peak = |contents: &[u8], what: &str| {
        let input = directory.join(what);
        write_file(&input, contents).unwrap();
        let peak = peak_heap_bytes_to_scan_judged_at(
            &compiled.image,
            Some(&recorded_moment(&directory)),
            &input,
            &directory,
        )
        .unwrap();
        let profiled = std::fs::read_to_string(directory.join("report.jsonl")).unwrap();
        let top_level: Value = serde_json::from_str(profiled.lines().next().unwrap()).unwrap();
        (peak, top_level["verdict"].clone())
    };
    let (read_peak, read_verdict) = peak(&read, "trusted-read");
    assert_eq!(
        read_verdict, "trusted",
        "the profiled scan of the many copies grants trust"
    );
    let (unread_peak, _) = peak(&unread, "trusted-unread");
    read_peak.saturating_sub(unread_peak)
}

fn trust_beyond_the_held_room(requirement: &str) {
    let chain = chain();
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(&chain));
    let (directory, compiled) = root_trusted("executable-signatures-held-room", &chain, None);
    let moment = validity_time_setting(WHILE_VALID);
    let holding_no_produced_bytes = native_scan(
        &compiled.image,
        &directory,
        &[moment, "--memory.produced-bytes=0B".to_owned()],
        &signed,
    );
    assert_eq!(
        holding_no_produced_bytes["verdict"], "clean",
        "{requirement}: trust is judged outside memory.produced-bytes: {holding_no_produced_bytes}"
    );
    for room in [
        "0B".to_owned(),
        format!("{}B", ROOM_FOR_FOUR_HELD_CERTIFICATES + 1),
    ] {
        let settings = [
            validity_time_setting(WHILE_VALID),
            format!("--memory.certificate-trust={room}"),
        ];
        let cramped = native_scan(&compiled.image, &directory, &settings, &signed);
        assert_eq!(
            (&cramped["verdict"], &cramped["detections"][0]["name"]),
            (&serde_json::json!("detected"), &serde_json::json!(MARKER)),
            "{requirement}: an executable whose judgement does not fit {room} is scanned as any other: {cramped}"
        );
        alike_but_for_a_trust_note(
            requirement,
            &format!("an executable whose judgement does not fit {room}"),
            TRUST_MEMORY_NAMED,
            (&compiled.image, &directory),
            &settings,
            &signed,
        );
    }
    clean_beside_a_trust_memory_note(requirement, &chain, &signed);
    a_later_executable_is_judged_in_its_own_room(requirement, &chain, &signed);
}

const FILLER_CERTIFICATES: u8 = 40;
const ROOM_FOR_ONE_CHAIN_BUT_NOT_THE_FILLERS: &str = "4KiB";
const FITTING_DETECTION: &str = "Test.Fitting.UNOFFICIAL";

fn a_later_executable_is_judged_in_its_own_room(requirement: &str, chain: &Chain, signed: &[u8]) {
    let fillers: Vec<Certificate> = (0..FILLER_CERTIFICATES)
        .map(|seed| Certificate::named(&format!("Debar Test Filler {seed}"), seed))
        .collect();
    let mut held: Vec<&Certificate> = vec![&chain.leaf, &chain.intermediate];
    held.extend(fillers.iter());
    let overflowing = signed_with(&held, &by_the_leaf(chain));
    let (directory, _) = root_trusted("executable-signatures-own-room", chain, None);
    let databases = directory.join("databases");
    let fitting_whole = format!(
        "{}:{}:{}\n",
        lowercase_hex(&md5::Md5::digest(signed)),
        signed.len(),
        FITTING_DETECTION.trim_end_matches(".UNOFFICIAL")
    );
    write_file(&databases.join("fitting.hdb"), fitting_whole.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "own-room").unwrap();
    let settings = [
        validity_time_setting(WHILE_VALID),
        format!("--memory.certificate-trust={ROOM_FOR_ONE_CHAIN_BUT_NOT_THE_FILLERS}"),
        "--matching.every-match=true".to_owned(),
    ];
    let scanned = |contents: &[u8]| native_scan(&compiled.image, &directory, &settings, contents);
    let (overflowing_alone, fitting_alone) = (scanned(&overflowing), scanned(signed));
    assert!(
        overflowing_alone["verdict"] == "detected" && fitting_alone["verdict"] == "clean",
        "{requirement}: on its own, the executable with {FILLER_CERTIFICATES} more certificates does not fit {ROOM_FOR_ONE_CHAIN_BUT_NOT_THE_FILLERS} and the other does: {overflowing_alone} and {fitting_alone}"
    );

    let archive = zip_archive(&[
        Member::stored("overflowing.exe", &overflowing),
        Member::stored("fitting.exe", signed),
    ]);
    let both = scanned(&archive);
    assert_eq!(
        both["detections"],
        serde_json::json!([{ "name": MARKER }]),
        "{requirement}: an executable that does not fit memory.certificate-trust leaves the next one in the archive trusted: {both}"
    );
}

fn clean_beside_a_trust_memory_note(requirement: &str, chain: &Chain, signed: &[u8]) {
    let (directory, compiled) = trust_databases_matching(
        "executable-signatures-clean-held-room",
        &trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
        None,
        SIGNATURE_MATCHING_NO_EXECUTABLE,
    );
    let scanned = |trust: &str| {
        native_scan(
            &compiled.image,
            &directory,
            &[
                validity_time_setting(WHILE_VALID),
                "--memory.certificate-trust=0B".to_owned(),
                format!("--matching.certificate-trust={trust}"),
            ],
            signed,
        )
    };
    let (on, off) = (scanned("true"), scanned("false"));
    let trust_memory_named = serde_json::json!([{
        "kind": "not-scanned",
        "limit": "certificate-trust",
        "setting": "memory.certificate-trust",
    }]);
    assert!(
        on["verdict"] == "clean"
            && off["verdict"] == "clean"
            && on["findings"] == trust_memory_named
            && off["findings"] == serde_json::json!([]),
        "{requirement}: a clean executable whose judgement does not fit memory.certificate-trust is clean with trust on and off, naming the limit only with trust on: {on} and {off}"
    );
}

const TRUST_MEMORY_NAMED: (&str, &str) = ("certificate-trust", "memory.certificate-trust");
const SPILL_SPACE_NAMED: (&str, &str) = ("spill-space", "spill.space");

fn alike_but_for_a_trust_note(
    requirement: &str,
    case: &str,
    (limit, setting): (&str, &str),
    (image, directory): (&Path, &Path),
    settings: &[String],
    input: &[u8],
) {
    let scanned = |trust: &str| {
        let mut with_trust = settings.to_vec();
        with_trust.push(format!("--matching.certificate-trust={trust}"));
        native_scan(image, directory, &with_trust, input)
    };
    let (on, off) = (scanned("true"), scanned("false"));
    let trust_note = serde_json::json!({
        "kind": "not-scanned",
        "limit": limit,
        "setting": setting,
    });
    let findings_of = |scanned: &serde_json::Value| {
        assert!(
            scanned["findings"].is_array(),
            "{requirement}: {case}: a scanned file's findings are an array: {scanned}"
        );
        scanned["findings"].as_array().cloned().unwrap()
    };
    let mut findings_with_trust_off = findings_of(&off);
    findings_with_trust_off.push(trust_note);
    let mut findings_with_trust_on = findings_of(&on);
    let sorted = |findings: &mut Vec<serde_json::Value>| {
        findings.sort_by_key(ToString::to_string);
    };
    sorted(&mut findings_with_trust_off);
    sorted(&mut findings_with_trust_on);
    let mut detections = (native_detections(&on), native_detections(&off));
    detections.0.sort();
    detections.1.sort();
    assert!(
        on["verdict"] == off["verdict"]
            && detections.0 == detections.1
            && on["error"] == off["error"]
            && findings_with_trust_on == findings_with_trust_off,
        "{requirement}: {case} gives the same verdict, detections, limits reached and completion with trust on and off, but for {setting} named with it on: {on} and {off}"
    );
}

fn alike_with_trust_on_and_off(
    requirement: &str,
    case: &str,
    (image, directory): (&Path, &Path),
    settings: &[String],
    input: &[u8],
) {
    let scanned = |trust: &str| {
        let mut with_trust = settings.to_vec();
        with_trust.push(format!("--matching.certificate-trust={trust}"));
        let scanned = native_scan(image, directory, &with_trust, input);
        let mut detections = native_detections(&scanned);
        detections.sort();
        (
            scanned["verdict"].clone(),
            detections,
            scanned["findings"].clone(),
            scanned["error"].clone(),
        )
    };
    assert_eq!(
        scanned("true"),
        scanned("false"),
        "{requirement}: {case} gives the same verdict, detections and limits reached with trust on and off"
    );
}

const ROOM_FOR_FOUR_HELD_CERTIFICATES: usize = 4 * 128;
const MARKER_SIGNATURE: &str = "Test.Marker:0:*:50450000\n";
const SIGNATURE_MATCHING_NO_EXECUTABLE: &str = "Test.Absent:0:*:deadbeefcafef00d\n";
const MARKER: &str = "Test.Marker.UNOFFICIAL";
const BUILT_WHILE_VALID: u64 = 1_780_272_000;
const BUILT_AFTER_EXPIRY: u64 = 1_924_992_000;
const BUILT_IN_2001: u64 = 978_307_200;
const WHILE_VALID: &str = "2026-06-01T00:00:00Z";
const AFTER_EXPIRY: &str = "2031-01-01T00:00:00Z";
const SIGNED_WHILE_VALID: (u8, &str) = (UTC_TIME, "250101000000Z");
const SIGNED_AFTER_EXPIRY: (u8, &str) = (UTC_TIME, "310101000000Z");
const STAMPER_VALID_UNTIL: (u8, &str) = (UTC_TIME, "320101000000Z");
const STAMPER_EXPIRED_BEFORE_SIGNING: (u8, &str) = (UTC_TIME, "240101000000Z");
const STAMPER_VALID_ONLY_AFTER_SIGNING: (u8, &str) = (UTC_TIME, "250601000000Z");
const LATER_THAN_THE_LEAF: &str = "1609459200";
const AUTHORITY_KEY_IDENTIFIER_OF_1996: &[u8] = &[0x55, 0x1d, 0x01];
const ANOTHER_SERIAL: [u8; 2] = [0x7a, 0x11];
const PE_IMAGE_DATA_OID: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f,
];

struct Chain {
    root: Certificate,
    intermediate: Certificate,
    leaf: Certificate,
    stamper: Certificate,
}

fn chain() -> Chain {
    let authority = || vec![basic_constraints(true), key_usage(KEY_CERTIFICATE_SIGNING)];
    let mut intermediate = signed_certificate(
        "Debar Test Intermediate",
        "Debar Test Root CA",
        INTERMEDIATE_KEY,
        ROOT_KEY,
        authority(),
    );
    intermediate.inner_algorithm = SHA1_WITH_RSA;
    intermediate.outer_algorithm = SHA1_WITH_RSA;
    Chain {
        root: signed_certificate(
            "Debar Test Root CA",
            "Debar Test Root CA",
            ROOT_KEY,
            ROOT_KEY,
            authority(),
        ),
        intermediate,
        leaf: signed_certificate(
            "Debar Test Signer",
            "Debar Test Intermediate",
            LEAF_KEY,
            INTERMEDIATE_KEY,
            vec![
                basic_constraints(false),
                key_usage(DIGITAL_SIGNATURE),
                extended_key_usage(&[CODE_SIGNING]),
            ],
        ),
        stamper: Certificate {
            not_after: STAMPER_VALID_UNTIL,
            ..signed_certificate(
                "Debar Test Stamper",
                "Debar Test Root CA",
                STAMPING_KEY,
                ROOT_KEY,
                vec![
                    basic_constraints(false),
                    key_usage(DIGITAL_SIGNATURE),
                    extended_key_usage(&[TIME_STAMPING]),
                ],
            )
        },
    }
}

fn trusting_line(name: &str, certificate: &Certificate, uses: &str) -> String {
    format!(
        "{name};1;{};{};{};010001;{uses};;\n",
        subject_identifier(certificate),
        serial_identifier(&certificate.serial),
        certificate.modulus_hex()
    )
}

fn trust_databases(
    test: &str,
    rules: &str,
    built: Option<u64>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    trust_databases_matching(test, rules, built, MARKER_SIGNATURE)
}

fn trust_databases_matching(
    test: &str,
    rules: &str,
    built: Option<u64>,
    signatures: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    write_file(&databases.join("local.crb"), rules.as_bytes()).unwrap();
    if let Some(built) = built {
        write_file(
            &directory.join(RECORDED_BUILD_TIME),
            built.to_string().as_bytes(),
        )
        .unwrap();
    }
    let compiled = compile(&databases, &directory, "trust").unwrap();
    (directory, compiled)
}

fn root_trusted(
    test: &str,
    chain: &Chain,
    built: Option<u64>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    trust_databases(
        test,
        &trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
        built,
    )
}

fn signed_with(certificates: &[&Certificate], signing: &Signing<'_>) -> Vec<u8> {
    executable_signed_by(
        SignedData::embedding(certificates),
        signing,
        unsigned_executable(),
    )
}

fn by_the_leaf(chain: &Chain) -> Signing<'_> {
    Signing::by(&chain.leaf, LEAF_KEY)
}

fn verdict_and_detections(
    directory: &Path,
    image: &Path,
    contents: &[u8],
) -> (String, Vec<String>) {
    let reported = reports(directory, image, &["--every-match"], contents);
    let mut names = detections(&reported[0]);
    names.sort();
    (reported[0]["verdict"].as_str().unwrap().to_owned(), names)
}

fn trusted(directory: &Path, image: &Path, contents: &[u8]) -> bool {
    let (verdict, names) = verdict_and_detections(directory, image, contents);
    if verdict == "trusted" {
        assert!(names.is_empty(), "a trusted file reported {names:?}");
        true
    } else {
        assert_eq!(names, [MARKER], "an untrusted file is scanned as any other");
        assert_eq!(
            verdict, "strong_indicator",
            "an untrusted file is scanned as any other"
        );
        false
    }
}

fn native_scan(image: &Path, directory: &Path, settings: &[String], contents: &[u8]) -> Value {
    let pinned = validity_time_setting(&recorded_moment(directory));
    let mut settings = settings.to_vec();
    if !settings
        .iter()
        .any(|setting| setting.starts_with("--matching.certificate-validity-time="))
    {
        settings.insert(0, pinned);
    }
    native_scan_as_set(image, directory, &settings, contents)
}

fn native_scan_as_set(
    image: &Path,
    directory: &Path,
    settings: &[String],
    contents: &[u8],
) -> Value {
    let input = directory.join("native-input");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        matches!(output.status.code(), Some(0..=2)),
        "debar scan: {output:?}"
    );
    serde_json::from_slice(output.stdout.split(|byte| *byte == b'\n').next().unwrap()).unwrap()
}

fn validity_time_setting(moment: &str) -> String {
    format!("--matching.certificate-validity-time={moment}")
}

#[test]
fn a_windows_executable_whose_signature_verifies_through_a_trusting_rule_is_trusted_and_not_scanned()
 {
    const REQUIREMENT: &str = "A Windows Executable Whose Signature Verifies Through A Trusting Rule Is Trusted And Not Scanned";
    let chain = chain();
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(&chain));
    let (directory, compiled) = root_trusted(
        "executable-signatures-trust",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        trusted(&directory, &compiled.image, &signed),
        "{REQUIREMENT}: through a chain to a trusting rule that is not embedded"
    );
    let with_the_root = signed_with(
        &[&chain.root, &chain.leaf, &chain.intermediate],
        &by_the_leaf(&chain),
    );
    assert!(
        trusted(&directory, &compiled.image, &with_the_root),
        "{REQUIREMENT}: through a chain that embeds the root"
    );

    let (leaf_directory, leaf_trusted) = trust_databases(
        "executable-signatures-trust-leaf",
        &trusting_line("Test.Trust.Leaf", &chain.leaf, "1;0;0"),
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        trusted(&leaf_directory, &leaf_trusted.image, &signed),
        "{REQUIREMENT}: directly by a rule for the signer"
    );
    let (narrow_directory, narrow) = trust_databases(
        "executable-signatures-trust-narrow",
        &trusting_line("Test.Trust.Root", &chain.root, "0;1;1"),
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        !trusted(&narrow_directory, &narrow.image, &signed),
        "{REQUIREMENT}: a rule that may not sign code passes that on down the chain"
    );
    let (none_directory, none) = trust_databases(
        "executable-signatures-trust-none",
        "",
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        !trusted(&none_directory, &none.image, &signed),
        "{REQUIREMENT}: without a trusting rule"
    );

    untrusted_when_broken(REQUIREMENT, &directory, &compiled.image, &chain);
    countersignatures_only_under_known_algorithms(REQUIREMENT, &chain);
    issued_only_by_an_authority(REQUIREMENT, &directory, &compiled.image, &chain);
    issued_while_the_issuer_was_valid(REQUIREMENT, &directory, &compiled.image, &chain);
    issued_by_a_rule_only_as_its_embedded_certificate_may(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &chain,
    );
    issued_by_a_rule_beside_an_embedded_certificate_of_its_subject(REQUIREMENT, &chain);
    issued_by_a_rule_for_a_signer_that_signed_its_own_certificate(REQUIREMENT);
    judged_by_the_narrower_of_two_rules(REQUIREMENT, &chain);
    narrowed_by_an_issuer_refused_for_its_dates(REQUIREMENT, &chain);
    narrowed_by_an_issuer_granted_less_after_its_signer_asked(REQUIREMENT, &chain);
    signed_within_the_validity_of_each_certificate_of_the_signer(REQUIREMENT, &chain);
    rules_that_do_not_trust_the_signer(REQUIREMENT, &chain);
    fifty_seconds_of_trust_work_by_default(REQUIREMENT);
    judged_within_its_own_trust_time(REQUIREMENT, &chain);
    many_programs_of_one_signer_are_trusted_in_one_archive(REQUIREMENT, &chain);
    a_table_arming_a_costly_expression_leaves_a_later_member_detected(REQUIREMENT, &chain);
    untrusted_files_alike_with_trust_on_and_off(REQUIREMENT, &chain);
    untrusted_beside_a_spill_space_note(REQUIREMENT, &chain);
    a_trusted_executable_spends_none_of_the_file_limit(REQUIREMENT, &chain);
    an_executable_in_a_pdf_stream_is_judged_for_trust_held_or_kept_in_the_spill(
        REQUIREMENT,
        &chain,
    );
    an_executable_in_an_ole2_stream_produced_again_is_scanned_as_with_trust_off(
        REQUIREMENT,
        &chain,
    );
    blocked_with_trust_on_wherever_it_is_with_trust_off(REQUIREMENT, &chain);
    held_and_blocked(REQUIREMENT, &chain);
    uses_follow_the_extensions_in_order(REQUIREMENT, &directory, &compiled.image, &chain);
    trusted_directly_only_when_certificate_signing_reads_alike_in_every_order(REQUIREMENT, &chain);
    only_the_whole_digest_trusts(REQUIREMENT, &directory, &compiled.image, &chain);
}

fn only_the_whole_digest_trusts(requirement: &str, directory: &Path, image: &Path, chain: &Chain) {
    let executable = unsigned_executable();
    let digest = authenticode_sha256(&executable);
    let signed_over = |digest_field: Vec<u8>| {
        let mut signed_data = SignedData::embedding(&[&chain.leaf, &chain.intermediate]);
        signed_data.indirect_data = Some(indirect_data_with_digest_field(&digest_field));
        executable_signed_by(signed_data, &by_the_leaf(chain), executable.clone())
    };
    let longer = [&digest[..], &[0]].concat();
    for (digest_field, trusts, case) in [
        (element(OCTET_STRING, &digest), true, "the whole digest"),
        (
            element(OCTET_STRING, &digest[..digest.len() - 1]),
            false,
            "the digest without its last byte",
        ),
        (element(OCTET_STRING, &[]), false, "an empty digest"),
        (
            element(OCTET_STRING, &longer),
            false,
            "the digest with a byte after it",
        ),
        (
            [element(OCTET_STRING, &digest), element(OCTET_STRING, &[])].concat(),
            false,
            "the digest followed by another field",
        ),
    ] {
        assert_eq!(
            trusted(directory, image, &signed_over(digest_field)),
            trusts,
            "{requirement}: signed content giving {case}"
        );
    }
}

fn trusted_directly_only_when_certificate_signing_reads_alike_in_every_order(
    requirement: &str,
    chain: &Chain,
) {
    let signs_code = || extended_key_usage(&[CODE_SIGNING]);
    for (extensions, trusts, case) in [
        (
            vec![
                key_usage(DIGITAL_SIGNATURE),
                basic_constraints(false),
                signs_code(),
            ],
            true,
            "key usage and basic constraints agree it signs no certificates",
        ),
        (
            vec![
                key_usage(KEY_CERTIFICATE_SIGNING),
                basic_constraints(false),
                signs_code(),
            ],
            false,
            "key usage signs certificates and later basic constraints say it is no authority",
        ),
        (
            vec![
                basic_constraints(false),
                key_usage(KEY_CERTIFICATE_SIGNING),
                signs_code(),
            ],
            false,
            "basic constraints say it is no authority and later key usage signs certificates",
        ),
    ] {
        let leaf = Certificate {
            extensions: Some(extensions),
            ..chain.leaf.clone()
        };
        let (directory, compiled) = trust_databases(
            "executable-signatures-trust-leaf-in-every-order",
            &trusting_line("Test.Trust.Leaf", &leaf, "1;0;0"),
            Some(BUILT_WHILE_VALID),
        );
        let signed = signed_with(&[&leaf, &chain.intermediate], &by_the_leaf(chain));
        assert_eq!(
            trusted(&directory, &compiled.image, &signed),
            trusts,
            "{requirement}: a signer trusted directly by a rule, whose {case}"
        );
    }
}

fn uses_follow_the_extensions_in_order(
    requirement: &str,
    directory: &Path,
    image: &Path,
    chain: &Chain,
) {
    let signs_certificates = key_usage(KEY_CERTIFICATE_SIGNING);
    let signs_no_certificates = key_usage(DIGITAL_SIGNATURE);
    for (extensions, signs, case) in [
        (
            vec![signs_certificates.clone(), basic_constraints(true)],
            true,
            "basic constraints naming an authority after key usage that signs certificates",
        ),
        (
            vec![basic_constraints(true), signs_certificates.clone()],
            true,
            "key usage that signs certificates after basic constraints naming an authority",
        ),
        (
            vec![signs_certificates.clone(), basic_constraints(false)],
            false,
            "basic constraints after key usage",
        ),
        (
            vec![basic_constraints(false), signs_certificates.clone()],
            false,
            "key usage after basic constraints that say it is not an authority",
        ),
        (
            vec![signs_certificates.clone(), signs_no_certificates.clone()],
            false,
            "key usage repeated, the later without certificate signing",
        ),
        (
            vec![
                basic_constraints(true),
                signs_no_certificates,
                signs_certificates,
            ],
            false,
            "key usage repeated, only the later with certificate signing",
        ),
    ] {
        let intermediate = Certificate {
            extensions: Some(extensions),
            ..chain.intermediate.clone()
        };
        let signed = signed_with(&[&chain.leaf, &intermediate], &by_the_leaf(chain));
        assert_eq!(
            trusted(directory, image, &signed),
            signs,
            "{requirement}: an intermediate whose {case}"
        );
    }
    for (purposes, signs_code, case) in [
        (
            vec![
                extended_key_usage(&[CODE_SIGNING]),
                extended_key_usage(&[TIME_STAMPING]),
            ],
            true,
            "code signing, then time stamping",
        ),
        (
            vec![
                extended_key_usage(&[TIME_STAMPING]),
                extended_key_usage(&[CODE_SIGNING]),
            ],
            true,
            "time stamping, then code signing",
        ),
        (
            vec![extended_key_usage(&[TIME_STAMPING])],
            false,
            "time stamping alone",
        ),
    ] {
        let mut extensions = vec![basic_constraints(false), key_usage(DIGITAL_SIGNATURE)];
        extensions.extend(purposes);
        let leaf = Certificate {
            extensions: Some(extensions),
            ..chain.leaf.clone()
        };
        let signed = signed_with(
            &[&leaf, &chain.intermediate],
            &by_the_leaf_certificate(&leaf),
        );
        assert_eq!(
            trusted(directory, image, &signed),
            signs_code,
            "{requirement}: a signer whose extended key usages list {case}"
        );
    }
}

fn issued_only_by_an_authority(requirement: &str, directory: &Path, image: &Path, chain: &Chain) {
    for (extensions, trusts, case) in [
        (vec![basic_constraints(true)], true, "names it an authority"),
        (
            vec![basic_constraints(true), key_usage(KEY_CERTIFICATE_SIGNING)],
            true,
            "names it an authority that may sign certificates",
        ),
        (vec![], false, "are absent"),
        (
            vec![extension(AUTHORITY_KEY_IDENTIFIER_OF_1996, &[])],
            false,
            "are absent beside another extension",
        ),
        (
            vec![basic_constraints(false)],
            false,
            "say it is not an authority",
        ),
        (
            vec![basic_constraints(true), key_usage(DIGITAL_SIGNATURE)],
            false,
            "name it an authority whose key usage does not sign certificates",
        ),
        (
            vec![key_usage(KEY_CERTIFICATE_SIGNING)],
            false,
            "allow signing certificates without naming it an authority",
        ),
    ] {
        let issuer = signed_certificate(
            "Debar Test Intermediate",
            "Debar Test Root CA",
            INTERMEDIATE_KEY,
            ROOT_KEY,
            extensions,
        );
        assert_eq!(
            trusted(
                directory,
                image,
                &signed_with(&[&chain.leaf, &issuer], &by_the_leaf(chain))
            ),
            trusts,
            "{requirement}: a signer issued by a certificate whose constraints {case}"
        );
    }
    a_root_the_rule_names_need_not_name_itself_an_authority(requirement, directory, image, chain);
    a_root_signs_only_as_the_rule_that_names_it_allows(requirement, chain);
    signed_as_the_programs_of_2007_are(requirement, chain);
    a_certificate_of_version_one_issues_only_where_a_rule_names_it(requirement, chain);
}

fn root_as_embedded(extensions: Vec<Vec<u8>>, key: TestKey) -> Certificate {
    signed_certificate(
        "Debar Test Root CA",
        "Debar Test Root CA",
        key,
        ROOT_KEY,
        extensions,
    )
}

fn of_unstated_authority() -> Vec<Vec<u8>> {
    vec![extension(AUTHORITY_KEY_IDENTIFIER_OF_1996, &[])]
}

fn trusted_with_its_root_embedded(
    directory: &Path,
    image: &Path,
    chain: &Chain,
    root: &Certificate,
) -> bool {
    trusted(
        directory,
        image,
        &signed_with(
            &[&chain.leaf, &chain.intermediate, root],
            &by_the_leaf(chain),
        ),
    )
}

fn a_root_the_rule_names_need_not_name_itself_an_authority(
    requirement: &str,
    directory: &Path,
    image: &Path,
    chain: &Chain,
) {
    let named = |extensions| root_as_embedded(extensions, ROOT_KEY);
    let of_another_serial = |extensions| Certificate {
        serial: ANOTHER_SERIAL.to_vec(),
        ..named(extensions)
    };
    let denying = || vec![basic_constraints(false)];
    let naming_an_authority = || vec![basic_constraints(true)];
    for (roots, trusts, case) in [
        (
            vec![named(of_unstated_authority())],
            true,
            "the root the rule names, which says nothing of what it may sign",
        ),
        (
            vec![named(vec![key_usage(KEY_CERTIFICATE_SIGNING)])],
            true,
            "the root the rule names, which may sign certificates and has no basic constraints",
        ),
        (
            vec![Certificate {
                version: None,
                ..named(vec![])
            }],
            true,
            "the root the rule names, of version 1",
        ),
        (
            vec![named(vec![])],
            false,
            "the root the rule names, which has no extension at all",
        ),
        (
            vec![named(denying())],
            false,
            "the root the rule names, which says it is not an authority",
        ),
        (
            vec![named(vec![key_usage(DIGITAL_SIGNATURE)])],
            false,
            "the root the rule names, whose key usage does not sign certificates",
        ),
        (
            vec![Certificate {
                not_before: (UTC_TIME, "100101000000Z"),
                not_after: (UTC_TIME, "191231000000Z"),
                ..named(of_unstated_authority())
            }],
            false,
            "the root the rule names, which ended before the certificate it signs starts",
        ),
        (
            vec![root_as_embedded(denying(), STAMPING_KEY)],
            true,
            "only a root of another key that says it is not an authority",
        ),
        (
            vec![
                named(denying()),
                root_as_embedded(naming_an_authority(), STAMPING_KEY),
            ],
            false,
            "the root the rule names, which says it is not an authority, and one of another key that is",
        ),
        (
            vec![of_another_serial(denying())],
            true,
            "only a root of another serial that says it is not an authority",
        ),
        (
            vec![named(denying()), of_another_serial(of_unstated_authority())],
            false,
            "the root the rule names, which says it is not an authority, and one of another serial that says nothing of it",
        ),
        (
            vec![named(denying()), of_another_serial(naming_an_authority())],
            true,
            "the root the rule names, which says it is not an authority, and one of another serial that is",
        ),
    ] {
        let embedded: Vec<&Certificate> = [&chain.leaf, &chain.intermediate]
            .into_iter()
            .chain(&roots)
            .collect();
        assert_eq!(
            trusted(
                directory,
                image,
                &signed_with(&embedded, &by_the_leaf(chain))
            ),
            trusts,
            "{requirement}: a chain that embeds {case}"
        );
    }
}

fn signed_as_the_programs_of_2007_are(requirement: &str, chain: &Chain) {
    let valid = |certificate: Certificate, not_before, not_after| Certificate {
        not_before: (UTC_TIME, not_before),
        not_after: (UTC_TIME, not_after),
        inner_algorithm: SHA1_WITH_RSA,
        outer_algorithm: SHA1_WITH_RSA,
        ..certificate
    };
    let root = Certificate {
        inner_algorithm: MD5_WITH_RSA,
        outer_algorithm: MD5_WITH_RSA,
        ..valid(
            root_as_embedded(of_unstated_authority(), ROOT_KEY),
            "970110070000Z",
            "201231070000Z",
        )
    };
    let authority_for = |purpose, subject| {
        signed_certificate(
            subject,
            "Debar Test Root CA",
            INTERMEDIATE_KEY,
            ROOT_KEY,
            vec![
                extended_key_usage(&[purpose]),
                extension(AUTHORITY_KEY_IDENTIFIER_OF_1996, &[]),
                basic_constraints(true),
                key_usage(KEY_CERTIFICATE_SIGNING),
            ],
        )
    };
    let signing_authority = valid(
        authority_for(CODE_SIGNING, "Debar Test Intermediate"),
        "070822223102Z",
        "120825070000Z",
    );
    let stamping_authority = valid(
        authority_for(TIME_STAMPING, "Debar Test Stamping Authority"),
        "060916010447Z",
        "190915070000Z",
    );
    let signer = valid(chain.leaf.clone(), "070823002313Z", "090223003313Z");
    let stamper = valid(
        signed_certificate(
            "Debar Test Stamper",
            "Debar Test Stamping Authority",
            STAMPING_KEY,
            INTERMEDIATE_KEY,
            vec![
                extended_key_usage(&[TIME_STAMPING]),
                key_usage(DIGITAL_SIGNATURE),
            ],
        ),
        "070612235451Z",
        "120613000451Z",
    );
    let signed_beside = |root: &Certificate| {
        signed_with(
            &[
                root,
                root,
                &signing_authority,
                &signer,
                &stamper,
                &stamper,
                &stamping_authority,
            ],
            &Signing {
                countersigning: Some(Countersigning::by(
                    &stamper,
                    STAMPING_KEY,
                    (UTC_TIME, "071107160125Z"),
                )),
                ..Signing::by(&signer, LEAF_KEY)
            },
        )
    };
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-signed-in-2007",
        &trusting_line("Test.Trust.Root", &root, "1;1;1"),
        Some(BUILT_WHILE_VALID),
    );
    for (root, trusts, case) in [
        (root.clone(), true, "the root the rule names"),
        (
            Certificate {
                extensions: Some(vec![basic_constraints(false)]),
                ..root
            },
            false,
            "that root saying it is not an authority",
        ),
    ] {
        assert_eq!(
            trusted(&directory, &compiled.image, &signed_beside(&root)),
            trusts,
            "{requirement}: a program signed and countersigned in 2007, its certificates since expired, that embeds {case} twice"
        );
    }
}

fn a_certificate_of_version_one_issues_only_where_a_rule_names_it(
    requirement: &str,
    chain: &Chain,
) {
    let of_version_one = |certificate| Certificate {
        version: None,
        ..certificate
    };
    let root = root_as_embedded(vec![], ROOT_KEY);
    let authority_no_rule_names = of_version_one(signed_certificate(
        "Debar Test Stamping Authority",
        "Debar Test Root CA",
        INTERMEDIATE_KEY,
        ROOT_KEY,
        vec![],
    ));
    let stamper_of_that_authority = signed_certificate(
        "Debar Test Stamper",
        "Debar Test Stamping Authority",
        STAMPING_KEY,
        INTERMEDIATE_KEY,
        vec![extended_key_usage(&[TIME_STAMPING])],
    );
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-version-one",
        &[
            trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
            trusting_line("Test.Trust.Intermediate", &chain.intermediate, "1;1;1"),
        ]
        .concat(),
        Some(BUILT_WHILE_VALID),
    );
    for (issuers, stamper, trusts, case) in [
        (
            vec![&chain.intermediate, &of_version_one(root)],
            &chain.stamper,
            true,
            "a root of version 1 that a rule names",
        ),
        (
            vec![&chain.intermediate, &chain.root, &authority_no_rule_names],
            &stamper_of_that_authority,
            false,
            "a certificate of version 1 that no rule names",
        ),
    ] {
        let signing = Signing {
            countersigning: Some(Countersigning::by(
                stamper,
                STAMPING_KEY,
                SIGNED_WHILE_VALID,
            )),
            ..by_the_leaf(chain)
        };
        let certificates = [vec![&chain.leaf, stamper], issuers].concat();
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&certificates, &signing)
            ),
            trusts,
            "{requirement}: countersigned by a certificate issued by {case}"
        );
    }
}

fn a_root_signs_only_as_the_rule_that_names_it_allows(requirement: &str, chain: &Chain) {
    let of_another_serial = Certificate {
        serial: ANOTHER_SERIAL.to_vec(),
        ..root_as_embedded(of_unstated_authority(), ROOT_KEY)
    };
    let comparing_no_serial = format!(
        "Test.Trust.Root;1;{};;{};010001;1;1;1;;\n",
        subject_identifier(&chain.root),
        chain.root.modulus_hex()
    );
    for (name, line, root, trusts, case) in [
        (
            "any-serial",
            comparing_no_serial,
            of_another_serial,
            true,
            "a rule that compares no serial names a root of any serial",
        ),
        (
            "signing-no-certificates",
            trusting_line("Test.Trust.Root", &chain.root, "1;1;0"),
            root_as_embedded(of_unstated_authority(), ROOT_KEY),
            false,
            "a rule that may not sign certificates lets no embedded copy of its root sign one",
        ),
    ] {
        let (directory, compiled) = trust_databases(
            &format!("executable-signatures-trust-root-as-named-{name}"),
            &line,
            Some(BUILT_WHILE_VALID),
        );
        assert_eq!(
            trusted_with_its_root_embedded(&directory, &compiled.image, chain, &root),
            trusts,
            "{requirement}: {case}"
        );
    }
}

fn issued_while_the_issuer_was_valid(
    requirement: &str,
    directory: &Path,
    image: &Path,
    chain: &Chain,
) {
    for (not_before, not_after, trusts, case) in [
        (
            "150101000000Z",
            "350101000000Z",
            true,
            "valid from before the signer's validity starts",
        ),
        (
            "100101000000Z",
            "191231000000Z",
            false,
            "whose validity ended before the signer's starts",
        ),
        (
            "210101000000Z",
            "350101000000Z",
            false,
            "whose validity starts after the signer's",
        ),
    ] {
        let issuer = Certificate {
            not_before: (UTC_TIME, not_before),
            not_after: (UTC_TIME, not_after),
            ..chain.intermediate.clone()
        };
        assert_eq!(
            trusted(
                directory,
                image,
                &signed_with(&[&chain.leaf, &issuer], &by_the_leaf(chain))
            ),
            trusts,
            "{requirement}: a signer issued by an embedded certificate {case}"
        );
    }
}

fn issued_by_a_rule_only_as_its_embedded_certificate_may(
    requirement: &str,
    directory: &Path,
    image: &Path,
    chain: &Chain,
) {
    let root_ended_before_the_intermediate_started = Certificate {
        not_before: (UTC_TIME, "100101000000Z"),
        not_after: (UTC_TIME, "191231000000Z"),
        ..chain.root.clone()
    };
    for (embedded, trusts, case) in [
        (
            vec![&chain.leaf, &chain.intermediate],
            true,
            "a chain whose root only the rule stands for",
        ),
        (
            vec![&chain.leaf, &chain.intermediate, &chain.root],
            true,
            "a chain that embeds a root valid when the intermediate starts",
        ),
        (
            vec![
                &chain.leaf,
                &chain.intermediate,
                &root_ended_before_the_intermediate_started,
            ],
            false,
            "a chain that embeds its root, ended before the intermediate starts, which the rule does not stand in for",
        ),
    ] {
        assert_eq!(
            trusted(
                directory,
                image,
                &signed_with(&embedded, &by_the_leaf(chain))
            ),
            trusts,
            "{requirement}: {case}"
        );
    }

    let (later_directory, later) = trust_databases(
        "executable-signatures-trust-embedded-root-rule-later",
        &format!(
            "Test.Trust.Root;1;{};{};{};010001;1;1;1;{LATER_THAN_THE_LEAF};;\n",
            subject_identifier(&chain.root),
            serial_identifier(&chain.root.serial),
            chain.root.modulus_hex()
        ),
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        !trusted(
            &later_directory,
            &later.image,
            &signed_with(
                &[&chain.leaf, &chain.intermediate, &chain.root],
                &by_the_leaf(chain)
            )
        ),
        "{requirement}: an embedded root valid before a rule's start, whose intermediate starts before it too, issues nothing"
    );
}

fn issued_by_a_rule_beside_an_embedded_certificate_of_its_subject(
    requirement: &str,
    chain: &Chain,
) {
    let renewed = Certificate {
        serial: vec![0x7E],
        not_before: (UTC_TIME, "250101000000Z"),
        ..chain.root.clone()
    };
    let of_another_key = signed_certificate(
        "Debar Test Root CA",
        "Debar Test Root CA",
        STAMPING_KEY,
        STAMPING_KEY,
        chain.root.extensions.clone().unwrap(),
    );
    let without_extensions = root_as_embedded(vec![], ROOT_KEY);
    let of_unstated_authority = root_as_embedded(of_unstated_authority(), ROOT_KEY);
    let denying_authority = root_as_embedded(vec![basic_constraints(false)], ROOT_KEY);
    let ended_before_the_intermediate_started = Certificate {
        not_before: (UTC_TIME, "100101000000Z"),
        not_after: (UTC_TIME, "191231000000Z"),
        ..chain.root.clone()
    };
    for (uses, root, trusts, case) in [
        (
            "1;0;1",
            &chain.root,
            true,
            "for no time stamps, beside its own certificate that states no purposes",
        ),
        (
            "1;1;1",
            &renewed,
            true,
            "beside its authority's certificate renewed under another serial after the intermediate started",
        ),
        (
            "1;0;1",
            &of_another_key,
            true,
            "beside a certificate of its subject under another key",
        ),
        (
            "0;1;1",
            &chain.root,
            false,
            "for time stamps only, beside its own certificate",
        ),
        (
            "1;1;0",
            &chain.root,
            false,
            "that may sign no certificates, beside its own certificate",
        ),
        (
            "1;0;1",
            &of_unstated_authority,
            true,
            "for no time stamps, beside its own certificate that states neither purposes nor authority",
        ),
        (
            "1;0;1",
            &denying_authority,
            false,
            "beside its own certificate that says it is no authority",
        ),
        (
            "1;0;1",
            &without_extensions,
            false,
            "beside its own certificate that has no extensions",
        ),
        (
            "1;0;1",
            &ended_before_the_intermediate_started,
            false,
            "beside its own certificate that ended before the intermediate started",
        ),
    ] {
        let (directory, compiled) = trust_databases(
            "executable-signatures-trust-rule-beside-its-subject",
            &trusting_line("Test.Trust.Root", &chain.root, uses),
            Some(BUILT_WHILE_VALID),
        );
        for (embedded, order) in [
            ([&chain.leaf, &chain.intermediate, root], "last"),
            ([root, &chain.leaf, &chain.intermediate], "first"),
        ] {
            assert_eq!(
                trusted(
                    &directory,
                    &compiled.image,
                    &signed_with(&embedded, &by_the_leaf(chain))
                ),
                trusts,
                "{requirement}: a chain issued by a rule {case}, embedded {order}"
            );
        }
    }
}

fn issued_by_a_rule_for_a_signer_that_signed_its_own_certificate(requirement: &str) {
    let signing_itself = |extensions| {
        signed_certificate(
            "Debar Test Own Signer",
            "Debar Test Own Signer",
            LEAF_KEY,
            LEAF_KEY,
            extensions,
        )
    };
    let its_own_signer = signing_itself(vec![extended_key_usage(&[CODE_SIGNING])]);
    let renewed_signer = Certificate {
        serial: vec![0x7E],
        ..its_own_signer.clone()
    };
    let for_any_purpose_but_no_authority =
        signing_itself(vec![basic_constraints(false), key_usage(DIGITAL_SIGNATURE)]);
    for (uses, signer, trusts, case) in [
        (
            "1;1;1",
            &renewed_signer,
            true,
            "renewed under another serial",
        ),
        (
            "0;1;1",
            &renewed_signer,
            false,
            "renewed under another serial",
        ),
        (
            "1;0;1",
            &for_any_purpose_but_no_authority,
            true,
            "that states no purposes and says it is no authority",
        ),
        (
            "1;0;0",
            &for_any_purpose_but_no_authority,
            false,
            "that states no purposes and says it is no authority",
        ),
    ] {
        let (directory, compiled) = trust_databases(
            "executable-signatures-trust-rule-for-its-own-signer",
            &trusting_line("Test.Trust.Signer", &its_own_signer, uses),
            Some(BUILT_WHILE_VALID),
        );
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&[signer], &Signing::by(signer, LEAF_KEY))
            ),
            trusts,
            "{requirement}: a signer that signed its own certificate, {case}, beside a rule for {uses}"
        );
    }
}

fn judged_by_the_narrower_of_two_rules(requirement: &str, chain: &Chain) {
    let stamper = signed_certificate(
        "Debar Test Stamper",
        "Debar Test Intermediate",
        STAMPING_KEY,
        INTERMEDIATE_KEY,
        vec![extended_key_usage(&[CODE_SIGNING, TIME_STAMPING])],
    );
    let signing = Signing {
        countersigning: Some(Countersigning::by(
            &stamper,
            STAMPING_KEY,
            SIGNED_WHILE_VALID,
        )),
        ..by_the_leaf(chain)
    };
    let root = trusting_line("Test.Trust.Root", &chain.root, "1;1;1");
    for (uses, trusts) in [("1;0;1", false), ("1;1;1", true)] {
        let intermediate = trusting_line("Test.Trust.Intermediate", &chain.intermediate, uses);
        for lines in [
            [intermediate.as_str(), &root].concat(),
            [root.as_str(), &intermediate].concat(),
        ] {
            let (directory, compiled) = trust_databases(
                "executable-signatures-trust-narrower-rule",
                &lines,
                Some(BUILT_WHILE_VALID),
            );
            for embedded in [
                vec![&chain.leaf, &chain.intermediate, &stamper],
                vec![&stamper, &chain.intermediate, &chain.leaf],
                vec![&chain.leaf, &chain.intermediate, &stamper, &chain.root],
                vec![&chain.root, &stamper, &chain.intermediate, &chain.leaf],
            ] {
                assert_eq!(
                    trusted(
                        &directory,
                        &compiled.image,
                        &signed_with(&embedded, &signing)
                    ),
                    trusts,
                    "{requirement}: countersigned below an intermediate whose rule allows {uses}, beside a rule for its root that allows every use"
                );
            }
        }
    }
}

fn narrowed_by_an_issuer_refused_for_its_dates(requirement: &str, chain: &Chain) {
    let signed_for = |purposes: &[&[u8]]| {
        signed_certificate(
            "Debar Test Leaf",
            "Debar Test Root CA",
            LEAF_KEY,
            ROOT_KEY,
            vec![extended_key_usage(purposes)],
        )
    };
    let for_code = signed_for(&[CODE_SIGNING]);
    let for_both = signed_for(&[CODE_SIGNING, TIME_STAMPING]);
    let root_for_time_stamps_begun_later = Certificate {
        serial: ANOTHER_SERIAL.to_vec(),
        not_before: (UTC_TIME, "250101000000Z"),
        ..root_as_embedded(
            vec![
                basic_constraints(true),
                extended_key_usage(&[TIME_STAMPING]),
            ],
            ROOT_KEY,
        )
    };
    let code = trusting_line("Test.Trust.Code", &chain.root, "1;0;1");
    let time = trusting_line("Test.Trust.Time", &chain.root, "0;1;1");
    for (lines, signer, beside, trusts, case) in [
        (
            code.clone(),
            &for_both,
            None,
            true,
            "for both uses, under a rule for code",
        ),
        (
            [code.as_str(), &time].concat(),
            &for_code,
            Some(&root_for_time_stamps_begun_later),
            true,
            "for code, under rules for code and for time stamps",
        ),
        (
            [code.as_str(), &time].concat(),
            &for_both,
            None,
            false,
            "for both uses, under rules for code and then for time stamps",
        ),
        (
            [time.as_str(), &code].concat(),
            &for_both,
            None,
            false,
            "for both uses, under rules for time stamps and then for code",
        ),
        (
            [time.as_str(), &code].concat(),
            &for_both,
            Some(&root_for_time_stamps_begun_later),
            false,
            "for both uses, beside its authority's certificate for time stamps, begun later",
        ),
    ] {
        let (directory, compiled) = trust_databases(
            "executable-signatures-trust-narrowed-by-a-refused-issuer",
            &lines,
            Some(BUILT_WHILE_VALID),
        );
        let embedded: Vec<&Certificate> = [signer].into_iter().chain(beside).collect();
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&embedded, &Signing::by(signer, LEAF_KEY))
            ),
            trusts,
            "{requirement}: a signer {case}"
        );
    }
}

fn narrowed_by_an_issuer_granted_less_after_its_signer_asked(requirement: &str, chain: &Chain) {
    const TWICE_CERTIFIED: &str = "Debar Test Authority Certified Twice";
    const FOR_TIME_STAMPS: &str = "Debar Test Authority For Time Stamps";
    let authority = || vec![basic_constraints(true), key_usage(KEY_CERTIFICATE_SIGNING)];
    let signer = signed_certificate(
        "Debar Test Leaf",
        TWICE_CERTIFIED,
        LEAF_KEY,
        INTERMEDIATE_KEY,
        vec![extended_key_usage(&[CODE_SIGNING, TIME_STAMPING])],
    );
    let certified_by_the_root = signed_certificate(
        TWICE_CERTIFIED,
        "Debar Test Root CA",
        INTERMEDIATE_KEY,
        ROOT_KEY,
        authority(),
    );
    let certified_for_time_stamps = Certificate {
        serial: ANOTHER_SERIAL.to_vec(),
        issuer: FOR_TIME_STAMPS.to_owned(),
        signed_with: Some(STAMPING_KEY),
        ..certified_by_the_root.clone()
    };
    let for_time_stamps = signed_certificate(
        FOR_TIME_STAMPS,
        "Debar Test Root CA",
        STAMPING_KEY,
        ROOT_KEY,
        [authority(), vec![extended_key_usage(&[TIME_STAMPING])]].concat(),
    );
    let (directory, compiled) = root_trusted(
        "executable-signatures-trust-narrowed-later",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let (first, second, above) = (
        &certified_by_the_root,
        &certified_for_time_stamps,
        &for_time_stamps,
    );
    for (embedded, trusts) in [
        (vec![&signer, first], true),
        (vec![&signer, first, second], true),
        (vec![&signer, first, second, above], false),
        (vec![above, second, first, &signer], false),
    ] {
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&embedded, &Signing::by(&signer, LEAF_KEY))
            ),
            trusts,
            "{requirement}: a signer for both uses, its authority embedded with {} certificates in all",
            embedded.len()
        );
    }
}

fn signed_within_the_validity_of_each_certificate_of_the_signer(requirement: &str, chain: &Chain) {
    let ended = Certificate {
        not_before: (UTC_TIME, "150101000000Z"),
        not_after: (UTC_TIME, "210101000000Z"),
        ..chain.leaf.clone()
    };
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-signer-embedded-twice",
        &trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
        Some(BUILT_WHILE_VALID),
    );
    for (signers, trusts) in [
        ([&chain.leaf, &chain.leaf], true),
        ([&chain.leaf, &ended], false),
        ([&ended, &chain.leaf], false),
    ] {
        let embedded = [&signers[..], &[&chain.intermediate]].concat();
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&embedded, &by_the_leaf(chain))
            ),
            trusts,
            "{requirement}: a signer embedded under one serial and key as valid, or as valid and ended"
        );
    }
}

fn untrusted_when_broken(requirement: &str, directory: &Path, image: &Path, chain: &Chain) {
    let mut tampered = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    tampered[TAMPERED_AT] ^= 0xff;
    assert!(
        !trusted(directory, image, &tampered),
        "{requirement}: an executable changed after it was signed"
    );
    let wrong_key = signed_with(
        &[&chain.leaf, &chain.intermediate],
        &Signing::by(&chain.leaf, ROOT_KEY),
    );
    assert!(
        !trusted(directory, image, &wrong_key),
        "{requirement}: a signature over the attributes that does not verify"
    );
    let mut forged = chain.intermediate.clone();
    forged.signed_with = Some(LEAF_KEY);
    let broken_chain = signed_with(&[&chain.leaf, &forged], &by_the_leaf(chain));
    assert!(
        !trusted(directory, image, &broken_chain),
        "{requirement}: a chain that does not verify"
    );
    let only_the_leaf = signed_with(&[&chain.leaf], &by_the_leaf(chain));
    assert!(
        !trusted(directory, image, &only_the_leaf),
        "{requirement}: a chain missing a link"
    );
    let mut other_content = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let image_data = other_content
        .windows(PE_IMAGE_DATA_OID.len())
        .position(|window| window == PE_IMAGE_DATA_OID)
        .unwrap();
    let empty_value = image_data + PE_IMAGE_DATA_OID.len();
    assert_eq!(other_content[empty_value..empty_value + 2], [0x30, 0x00]);
    other_content[empty_value] = 0x31;
    assert!(
        !trusted(directory, image, &other_content),
        "{requirement}: signed content whose digest the signed attributes do not give"
    );
    let executable = unsigned_executable();
    let mut signed_data = SignedData::embedding(&[&chain.leaf, &chain.intermediate]);
    signed_data.file_digest = authenticode_sha256(&executable);
    let signer_info =
        by_the_leaf(chain).signer_info(&indirect_data_contents(&signed_data.file_digest));
    signed_data.signer_info = Some(with_the_modulus_added(&signer_info, LEAF_KEY));
    let beyond_the_modulus = with_certificate_table(
        executable,
        &certificate_table(
            CertificateTableHeader::default(),
            &signed_data.content_info(),
        ),
    );
    assert!(
        !trusted(directory, image, &beyond_the_modulus),
        "{requirement}: a signature whose value is not below the modulus"
    );
    let leading_zero =
        signed_by_the_leaf_where(chain, |signature| signature[0] == 0, <[u8]>::to_vec);
    assert!(
        trusted(directory, image, &leading_zero),
        "{requirement}: a signature written with a leading zero byte"
    );
    let at_the_modulus_width = signed_by_the_leaf_where(
        chain,
        |signature| {
            BigUint::from_bytes_be(signature) + BigUint::from_bytes_be(&LEAF_KEY.modulus_integer())
                < BigUint::from(1u8) << (8 * LEAF_MODULUS_BYTES)
        },
        |signer_info| {
            let (fields, signature) = signer_info.split_at(signer_info.len() - LEAF_MODULUS_BYTES);
            let beyond = (BigUint::from_bytes_be(signature)
                + BigUint::from_bytes_be(&LEAF_KEY.modulus_integer()))
            .to_bytes_be();
            [fields, &beyond].concat()
        },
    );
    assert!(
        !trusted(directory, image, &at_the_modulus_width),
        "{requirement}: a signature whose value is not below the modulus, written at the modulus's width"
    );
    for (written_as, trusts, case) in [
        (SHA512, true, "a signature over SHA-512"),
        (
            UNKNOWN_DIGEST,
            false,
            "a signature naming an unknown digest algorithm",
        ),
    ] {
        let mut signed_data = SignedData::embedding(&[&chain.leaf, &chain.intermediate]);
        signed_data.digest_algorithms = vec![algorithm(written_as)];
        let signing = Signing {
            digest: SignerDigest::Sha512 { written_as },
            ..by_the_leaf(chain)
        };
        let signed = executable_signed_by(signed_data, &signing, unsigned_executable());
        assert_eq!(
            trusted(directory, image, &signed),
            trusts,
            "{requirement}: {case}"
        );
    }
}

fn with_the_modulus_added(signer_info: &[u8], key: TestKey) -> Vec<u8> {
    let contents = &signer_info[signer_info.len() - content_length(signer_info)..];
    let modulus_length = key.modulus.len() / 2;
    let (fields, signature) = contents.split_at(contents.len() - modulus_length);
    let fields = &fields[..fields.len() - 3];
    let beyond = BigUint::from_bytes_be(signature) + BigUint::from_bytes_be(&key.modulus_integer());
    let mut beyond = beyond.to_bytes_be();
    while beyond.len() <= modulus_length {
        beyond.insert(0, 0);
    }
    element(
        SEQUENCE,
        &[fields.to_vec(), element(OCTET_STRING, &beyond)].concat(),
    )
}

const LEAF_MODULUS_BYTES: usize = 128;
const VARIED_AT: usize = 0x500;
const UNKNOWN_DIGEST: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x7f];

fn signed_by_the_leaf_where(
    chain: &Chain,
    wanted: impl Fn(&[u8]) -> bool,
    rewritten: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    (0u16..4096)
        .find_map(|variant| {
            let mut executable = unsigned_executable();
            executable[VARIED_AT..VARIED_AT + 2].copy_from_slice(&variant.to_le_bytes());
            let mut signed_data = SignedData::embedding(&[&chain.leaf, &chain.intermediate]);
            signed_data.file_digest = authenticode_sha256(&executable);
            let signer_info =
                by_the_leaf(chain).signer_info(&indirect_data_contents(&signed_data.file_digest));
            let signature = &signer_info[signer_info.len() - LEAF_MODULUS_BYTES..];
            wanted(signature).then(|| {
                signed_data.signer_info = Some(rewritten(&signer_info));
                with_certificate_table(
                    executable,
                    &certificate_table(
                        CertificateTableHeader::default(),
                        &signed_data.content_info(),
                    ),
                )
            })
        })
        .unwrap()
}

fn rules_that_do_not_trust_the_signer(requirement: &str, chain: &Chain) {
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let leaf_rule = |serial: &str, not_before: &str| {
        format!(
            "Test.Trust.Leaf;1;{};{serial};{};010001;1;0;0;{not_before};;\n",
            subject_identifier(&chain.leaf),
            chain.leaf.modulus_hex()
        )
    };
    for (test, rule, case) in [
        (
            "executable-signatures-trust-later-rule",
            leaf_rule(&serial_identifier(&chain.leaf.serial), LATER_THAN_THE_LEAF),
            "a rule whose validity starts after the certificate's",
        ),
        (
            "executable-signatures-trust-other-serial",
            leaf_rule(&serial_identifier(b"another serial"), ""),
            "a rule for another serial",
        ),
    ] {
        let (directory, compiled) = trust_databases(test, &rule, Some(BUILT_WHILE_VALID));
        assert!(
            !trusted(&directory, &compiled.image, &signed),
            "{requirement}: {case}"
        );
    }
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-any-serial",
        &leaf_rule("", ""),
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        trusted(&directory, &compiled.image, &signed),
        "{requirement}: a rule that does not compare serials"
    );
    let mut unknown_algorithm = chain.leaf.clone();
    unknown_algorithm.inner_algorithm = UNKNOWN_SIGNATURE_ALGORITHM;
    unknown_algorithm.outer_algorithm = UNKNOWN_SIGNATURE_ALGORITHM;
    let signed_under_an_unknown_algorithm = signed_with(
        &[&unknown_algorithm, &chain.intermediate],
        &Signing::by(&unknown_algorithm, LEAF_KEY),
    );
    assert!(
        !trusted(
            &directory,
            &compiled.image,
            &signed_under_an_unknown_algorithm
        ),
        "{requirement}: a certificate a rule trusts directly, signed under an algorithm Debar does not know"
    );
    let root_rule_from_later = format!(
        "Test.Trust.Root;1;{};{};{};010001;1;1;1;{LATER_THAN_THE_LEAF};;\n",
        subject_identifier(&chain.root),
        serial_identifier(&chain.root.serial),
        chain.root.modulus_hex()
    );
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-issuer-rule-later",
        &root_rule_from_later,
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        !trusted(&directory, &compiled.image, &signed),
        "{requirement}: a rule signing a certificate whose validity starts before the rule's"
    );
}

const COSTLY_EXPONENT_BYTES: usize = 128;
const COSTLY_ISSUERS: u8 = 20;
const HASH_DETECTION: &str = "Test.WholeFile.UNOFFICIAL";

const PROGRAMS_OF_ONE_SIGNER: usize = 400;
const COSTLY_ISSUERS_THEY_SHARE: u8 = 4;
const LONGEST_EXPONENT_VERIFIED: [u8; 5] = [0x00, 0xff, 0xff, 0xff, 0xff];
const TRUST_WORK_FOR_HALF_OF_THEM_JUDGED_APART: &str = "1s";
const TRUST_MEMORY_FOR_FEW_OF_THEIR_SIGNATURES: &str = "12KiB";

fn fifty_seconds_of_trust_work_by_default(requirement: &str) {
    let listed = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    assert!(listed.status.success(), "{requirement}: {listed:?}");
    let listing = String::from_utf8(listed.stdout).unwrap();
    assert!(
        listing
            .lines()
            .any(|line| line.starts_with("limits.certificate-trust-work = \"50s\"")),
        "{requirement}: {listing}"
    );
}

fn many_programs_of_one_signer_are_trusted_in_one_archive(requirement: &str, chain: &Chain) {
    let mut issuers = issuers_of_the_signer_under_another_exponent(
        chain,
        COSTLY_ISSUERS_THEY_SHARE,
        &LONGEST_EXPONENT_VERIFIED,
    );
    for (number, issuer) in issuers.iter_mut().enumerate() {
        issuer.modulus[2 + number] ^= 0x01;
    }
    issuers.push(chain.intermediate.clone());
    let mut embedded: Vec<&Certificate> = vec![&chain.leaf];
    embedded.extend(issuers.iter());
    let signed_data = SignedData::embedding(&embedded);
    let programs: Vec<Vec<u8>> = (0..PROGRAMS_OF_ONE_SIGNER)
        .map(|number| {
            let mut program = unsigned_executable();
            program[TAMPERED_AT..TAMPERED_AT + size_of::<usize>()]
                .copy_from_slice(&number.to_be_bytes());
            executable_signed_by(signed_data.clone(), &by_the_leaf(chain), program)
        })
        .collect();
    let members: Vec<Member> = programs
        .iter()
        .map(|program| Member::deflated("signed.exe", program))
        .collect();
    let archive = zip_archive(&members);
    let (directory, compiled) = root_trusted(
        "executable-signatures-many-programs",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    for memory in ["256KiB", TRUST_MEMORY_FOR_FEW_OF_THEIR_SIGNATURES] {
        let scanned = native_scan(
            &compiled.image,
            &directory,
            &[
                format!(
                    "--limits.certificate-trust-work={TRUST_WORK_FOR_HALF_OF_THEM_JUDGED_APART}"
                ),
                format!("--memory.certificate-trust={memory}"),
            ],
            &archive,
        );
        assert!(
            scanned["verdict"] == "clean" && scanned["findings"] == serde_json::json!([]),
            "{requirement}: every one of {PROGRAMS_OF_ONE_SIGNER} programs by one signer is trusted in {TRUST_WORK_FOR_HALF_OF_THEM_JUDGED_APART} of trust work and {memory} of trust memory: {scanned}"
        );
    }
}

fn costly_to_judge_yet_valid(chain: &Chain) -> Vec<u8> {
    let costly_issuers = issuers_of_the_signer_under_another_exponent(
        chain,
        COSTLY_ISSUERS,
        &[0xff; COSTLY_EXPONENT_BYTES],
    );
    let mut embedded: Vec<&Certificate> = vec![&chain.leaf];
    embedded.extend(costly_issuers.iter());
    embedded.push(&chain.intermediate);
    signed_with(&embedded, &by_the_leaf(chain))
}

fn issuers_of_the_signer_under_another_exponent(
    chain: &Chain,
    count: u8,
    exponent: &[u8],
) -> Vec<Certificate> {
    (0..count)
        .map(|serial| {
            let mut issuer = chain.intermediate.clone();
            issuer.serial = vec![0x40 + serial];
            issuer.exponent = exponent.to_vec();
            issuer
        })
        .collect()
}

const TRUST_TIME_TOO_SHORT_FOR_A_COSTLY_JUDGEMENT: &str = "1ms";
const EXPRESSION_DETECTION: &str = "Test.Expression.UNOFFICIAL";
const EXPRESSION_AT_THE_START: &str = "Test.Expression;Target:1;0&1;0:4d5a;0/^MZ/\n";

fn judged_within_its_own_trust_time(requirement: &str, chain: &Chain) {
    let executable = costly_to_judge_yet_valid(chain);
    let archive = tar_archive(&[Entry::file("signed.exe", &executable)]);
    let (directory, _) = root_trusted(
        "executable-signatures-trust-time",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let databases = directory.join("databases");
    let whole_file = format!(
        "{}:{}:{}\n",
        lowercase_hex(&md5::Md5::digest(&executable)),
        executable.len(),
        HASH_DETECTION.trim_end_matches(".UNOFFICIAL")
    );
    write_file(&databases.join("local.hdb"), whole_file.as_bytes()).unwrap();
    write_file(
        &databases.join("expression.ldb"),
        EXPRESSION_AT_THE_START.as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "trust-time").unwrap();
    for (input, case) in [(&executable, "an executable"), (&archive, "a TAR member")] {
        let scanned = |trust: &str, trust_time: &str, scan_time: &str| {
            let scanned = native_scan(
                &compiled.image,
                &directory,
                &[
                    format!("--matching.certificate-trust={trust}"),
                    format!("--limits.certificate-trust-work={trust_time}"),
                    format!("--limits.scan-work={scan_time}"),
                    "--matching.every-match=true".to_owned(),
                ],
                input,
            );
            let mut detections = native_detections(&scanned);
            detections.sort();
            detections
        };
        let its_own = [EXPRESSION_DETECTION, HASH_DETECTION, MARKER].map(str::to_owned);
        let trusted = scanned("true", "unbounded", "unbounded");
        assert!(
            !trusted.contains(&its_own[0]) && !trusted.contains(&its_own[1]),
            "{requirement}: {case} costly to judge is trusted when its trust time allows the judgement: {trusted:?}"
        );
        let untrusted = scanned("false", "unbounded", "unbounded");
        assert!(
            its_own.iter().all(|name| untrusted.contains(name)),
            "{requirement}: {case} scanned with trust off: {untrusted:?}"
        );
        for scan_time in SCAN_TIMES_FROM_TIGHT_TO_UNBOUNDED {
            assert_eq!(
                scanned(
                    "true",
                    TRUST_TIME_TOO_SHORT_FOR_A_COSTLY_JUDGEMENT,
                    scan_time
                ),
                scanned(
                    "false",
                    TRUST_TIME_TOO_SHORT_FOR_A_COSTLY_JUDGEMENT,
                    scan_time
                ),
                "{requirement}: {case} whose judgement outlasts its trust time is scanned as with trust off, at a scan time of {scan_time}"
            );
        }
    }
}

const PADDING_COPIES: usize = 2_000;
const TIGHTEST_REGULAR_EXPRESSION_STEPS: &str = "1";
const READS_PER_SCANNED_BYTE_FROM_TIGHT: [u32; 3] = [1, 2, 3];

fn padded_with_a_wrong_file_digest(chain: &Chain) -> Vec<u8> {
    let executable = unsigned_executable();
    let mut padded: Vec<&Certificate> = std::iter::repeat_n(&chain.leaf, PADDING_COPIES).collect();
    padded.push(&chain.intermediate);
    let mut signed_data = SignedData::embedding(&padded);
    let mut wrong_digest = authenticode_sha256(&executable);
    wrong_digest[0] ^= 0xff;
    signed_data.file_digest = wrong_digest;
    signed_data.signer_info =
        Some(by_the_leaf(chain).signer_info(&indirect_data_contents(&signed_data.file_digest)));
    with_certificate_table(
        executable,
        &certificate_table(
            CertificateTableHeader::default(),
            &signed_data.content_info(),
        ),
    )
}

const COPIES_PAST_THE_TOP_OF_THE_STORE: usize = 2_000;

fn untrusted_beside_a_spill_space_note(requirement: &str, chain: &Chain) {
    let (directory, compiled) = root_trusted(
        "executable-signatures-trust-spill-space-note",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let mut copies: Vec<&Certificate> =
        std::iter::repeat_n(&chain.leaf, COPIES_PAST_THE_TOP_OF_THE_STORE).collect();
    copies.push(&chain.intermediate);
    let signed = signed_with(&copies, &by_the_leaf(chain));
    let settings = [
        "--memory.produced-bytes=0B".to_owned(),
        "--spill.space=0B".to_owned(),
    ];
    alike_but_for_a_trust_note(
        requirement,
        "an executable whose certificate table the spill cannot keep a copy of",
        SPILL_SPACE_NAMED,
        (&compiled.image, &directory),
        &settings,
        &signed,
    );
}

fn untrusted_files_alike_with_trust_on_and_off(requirement: &str, chain: &Chain) {
    let (directory, _) = root_trusted(
        "executable-signatures-trust-leaves-no-trace",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let databases = directory.join("databases");
    let member = format!(
        "{}:{}:{}\n",
        lowercase_hex(&md5::Md5::digest(MEMBER)),
        MEMBER.len(),
        MEMBER_DETECTION.trim_end_matches(".UNOFFICIAL")
    );
    write_file(&databases.join("member.hdb"), member.as_bytes()).unwrap();
    write_file(
        &databases.join("exhausting.ldb"),
        COSTLY_EXPRESSION_ARMED_BY_A_TABLE.as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "no-trace").unwrap();
    let mut not_embedded = chain.leaf.clone();
    not_embedded.serial = vec![0x55];
    let (blocking_directory, with_a_blocking_rule) = databases_beside(
        &directory,
        "with-a-blocking-rule",
        &[(
            "blocking.crb",
            blocking_line(&Rule {
                name: "Test.Block.NotEmbedded",
                certificate: &not_embedded,
                serial: Serial::Compared,
            }),
        )],
    );

    let cases = cases_trust_must_leave_no_trace_on(chain);
    for (image, image_directory, loaded) in [
        (compiled.image.as_path(), &*directory, "no blocking rule"),
        (
            with_a_blocking_rule.as_path(),
            blocking_directory.as_path(),
            "a blocking rule",
        ),
    ] {
        for (case, settings, input) in &cases {
            alike_with_trust_on_and_off(
                requirement,
                &format!("{case}, with {loaded} loaded"),
                (image, image_directory),
                settings,
                input,
            );
        }
    }
}

const OBJECTS_BUT_FOR_THE_TABLE: usize = 3;

fn a_trusted_executable_spends_none_of_the_file_limit(requirement: &str, chain: &Chain) {
    let (directory, _) = root_trusted(
        "executable-signatures-trust-spends-no-file-count",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let databases = directory.join("databases");
    let member = format!(
        "{}:{}:{}\n",
        lowercase_hex(&md5::Md5::digest(MEMBER)),
        MEMBER.len(),
        MEMBER_DETECTION.trim_end_matches(".UNOFFICIAL")
    );
    write_file(&databases.join("member.hdb"), member.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "no-file-count").unwrap();
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let archive = tar_archive(&[
        Entry::file("signed.exe", &signed),
        Entry::file("member", MEMBER),
    ]);
    let at_the_file_limit = [
        format!("--limits.objects={OBJECTS_BUT_FOR_THE_TABLE}"),
        "--matching.every-match=true".to_owned(),
    ];
    for trust in ["true", "false"] {
        let mut settings = at_the_file_limit.to_vec();
        settings.push(format!("--matching.certificate-trust={trust}"));
        let scanned = native_scan(&compiled.image, &directory, &settings, &archive);
        assert!(
            native_detections(&scanned).contains(&MEMBER_DETECTION.to_owned()),
            "{requirement}: a member after a trusted executable, at a file limit with no room for its certificate table, is detected with trust {trust}: {scanned}"
        );
    }
    let trusting = native_scan(&compiled.image, &directory, &at_the_file_limit, &signed);
    assert!(
        native_detections(&trusting).is_empty(),
        "{requirement}: the executable alone is trusted: {trusting}"
    );
}

type UntrustedCase = (String, Vec<String>, Vec<u8>);

fn cases_trust_must_leave_no_trace_on(chain: &Chain) -> Vec<UntrustedCase> {
    let padded_executable = padded_with_a_wrong_file_digest(chain);
    let padded = tar_archive(&[
        Entry::file("padded.exe", &padded_executable),
        Entry::file("member", MEMBER),
    ]);
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let mut signing = by_the_leaf(chain);
    signing.unauthenticated = vec![attribute(
        UNKNOWN_ATTRIBUTE,
        &element(OCTET_STRING, &what_the_costly_expression_backtracks_over()),
    )];
    let armed = signed_with(&[&chain.leaf, &chain.intermediate], &signing);
    let mut cases: Vec<UntrustedCase> = SCAN_TIMES_FROM_TIGHT_TO_UNBOUNDED
        .iter()
        .map(|scan_time| {
            (
                format!("a TAR whose padded certificate set comes before a detected member, at a scan time of {scan_time}"),
                vec![format!("--limits.scan-work={scan_time}")],
                padded.clone(),
            )
        })
        .collect();
    cases.push((
        "a signed executable at limits.objects=1, whose table may not be pushed".to_owned(),
        vec!["--limits.objects=1".to_owned()],
        signed,
    ));
    cases.push((
        "a signed executable whose table trips a regular expression's step bound".to_owned(),
        vec![format!(
            "--limits.regular-expression-steps={TIGHTEST_REGULAR_EXPRESSION_STEPS}"
        )],
        armed,
    ));
    for reads in READS_PER_SCANNED_BYTE_FROM_TIGHT {
        cases.push((
            format!("a padded executable read at most {reads} times its own size"),
            vec![
                format!("--limits.scan-size={}B", padded_executable.len()),
                format!("--limits.reads-per-scanned-byte={reads}"),
            ],
            padded_executable.clone(),
        ));
    }
    cases
}

const NOTHING_PRODUCED_IS_HELD: &str = "--memory.produced-bytes=0B";

fn pdf_with_a_flated_stream_of(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    let flated = encoder.finish().unwrap();
    let mut document = b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length ".to_vec();
    document.extend_from_slice(format!("{} >>\nstream\n", flated.len()).as_bytes());
    document.extend_from_slice(&flated);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

fn an_executable_in_a_pdf_stream_is_judged_for_trust_held_or_kept_in_the_spill(
    requirement: &str,
    chain: &Chain,
) {
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let document = pdf_with_a_flated_stream_of(&signed);
    let (directory, compiled) = root_trusted(
        "executable-signatures-trust-pdf-stream",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let not_trusting = native_scan(
        &compiled.image,
        &directory,
        &["--matching.certificate-trust=false".to_owned()],
        &document,
    );
    assert!(
        native_detections(&not_trusting).contains(&MARKER.to_owned()),
        "{requirement}: an executable in a stream is reached and detected with trust off: {not_trusting}"
    );
    for (held_or_kept, settings) in [
        ("held whole", Vec::new()),
        (
            "kept in the spill",
            vec![NOTHING_PRODUCED_IS_HELD.to_owned()],
        ),
    ] {
        let trusting = native_scan(&compiled.image, &directory, &settings, &document);
        assert!(
            native_detections(&trusting).is_empty(),
            "{requirement}: an executable in a stream {held_or_kept} is trusted: {trusting}"
        );
        assert_eq!(
            trusting["verdict"], "clean",
            "{requirement}: an executable in a stream {held_or_kept} is trusted: {trusting}"
        );
    }
}

fn an_executable_in_an_ole2_stream_produced_again_is_scanned_as_with_trust_off(
    requirement: &str,
    chain: &Chain,
) {
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let document = ole2_document(&[Node::stream("Signed", &signed)]);
    let (directory, compiled) = root_trusted(
        "executable-signatures-trust-produced-again",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let produced_again = native_scan(&compiled.image, &directory, &[], &document);
    assert!(
        native_detections(&produced_again).contains(&MARKER.to_owned()),
        "{requirement}: an executable whose bytes would be produced again is not judged for trust and is scanned: {produced_again}"
    );
    for scan_time in SCAN_TIMES_FROM_TIGHT_TO_UNBOUNDED {
        alike_with_trust_on_and_off(
            requirement,
            &format!(
                "an executable in an OLE2 stream produced again, at a scan time of {scan_time}"
            ),
            (&compiled.image, &directory),
            &[format!("--limits.scan-work={scan_time}")],
            &document,
        );
    }
}

const COSTLY_EXPRESSION_ARMED_BY_A_TABLE: &str =
    "Test.Exhausting;Target:0;0&1;4:00020200;0/(a+)+\\1b/\n";
const RUN_THE_EXPRESSION_BACKTRACKS_OVER: usize = 4096;

fn what_the_costly_expression_backtracks_over() -> Vec<u8> {
    [
        vec![b'a'; RUN_THE_EXPRESSION_BACKTRACKS_OVER],
        b"-b".to_vec(),
    ]
    .concat()
}

const MEMBER_DETECTION: &str = "Test.Member.UNOFFICIAL";
const MEMBER: &[u8] = b"a member scanned after the signed executable";
const SCAN_TIME_FOR_BOTH_MEMBERS: &str = "200ms";
const TRUST_TIME_THE_TABLE_OUTLASTS: &str = "50ms";

fn a_table_arming_a_costly_expression_leaves_a_later_member_detected(
    requirement: &str,
    chain: &Chain,
) {
    let mut signing = by_the_leaf(chain);
    signing.unauthenticated = vec![attribute(
        UNKNOWN_ATTRIBUTE,
        &element(OCTET_STRING, &what_the_costly_expression_backtracks_over()),
    )];
    let armed = signed_with(&[&chain.leaf, &chain.intermediate], &signing);
    let later = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let archive = tar_archive(&[
        Entry::file("signed.exe", &armed),
        Entry::file("member", MEMBER),
        Entry::file("later.exe", &later),
    ]);
    let (directory, _) = root_trusted(
        "executable-signatures-trust-costly-table",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let databases = directory.join("databases");
    let member = format!(
        "{}:{}:{}\n",
        lowercase_hex(&md5::Md5::digest(MEMBER)),
        MEMBER.len(),
        MEMBER_DETECTION.trim_end_matches(".UNOFFICIAL")
    );
    let later_scanned = format!(
        "{}:{}:{}\n",
        lowercase_hex(&md5::Md5::digest(&later)),
        later.len(),
        LATER_DETECTION.trim_end_matches(".UNOFFICIAL")
    );
    write_file(
        &databases.join("member.hdb"),
        format!("{member}{later_scanned}").as_bytes(),
    )
    .unwrap();
    write_file(
        &databases.join("exhausting.ldb"),
        COSTLY_EXPRESSION_ARMED_BY_A_TABLE.as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "costly-table").unwrap();
    let detected_with_trust = |trust: &str, input: &[u8]| {
        let scanned = native_scan(
            &compiled.image,
            &directory,
            &[
                format!("--matching.certificate-trust={trust}"),
                format!("--limits.certificate-trust-work={TRUST_TIME_THE_TABLE_OUTLASTS}"),
                format!("--limits.scan-work={SCAN_TIME_FOR_BOTH_MEMBERS}"),
                "--limits.regular-expression-steps=unbounded".to_owned(),
                "--matching.every-match=true".to_owned(),
            ],
            input,
        );
        native_detections(&scanned)
    };
    assert!(
        detected_with_trust("false", &archive).contains(&MEMBER_DETECTION.to_owned()),
        "{requirement}: the later member is detected with trust off"
    );
    let with_trust = detected_with_trust("true", &archive);
    assert!(
        with_trust.contains(&MEMBER_DETECTION.to_owned()),
        "{requirement}: a certificate table arming a costly expression spends only the trust time, and the later member is still detected: {with_trust:?}"
    );
    assert!(
        !detected_with_trust("true", &later).contains(&LATER_DETECTION.to_owned()),
        "{requirement}: the later signed executable alone is trusted"
    );
    assert!(
        with_trust.contains(&LATER_DETECTION.to_owned()),
        "{requirement}: once the first table has spent the scan's trust time, a later signed executable is not trusted and is scanned: {with_trust:?}"
    );
}

const LATER_DETECTION: &str = "Test.Later.UNOFFICIAL";

const SCAN_TIMES_FROM_TIGHT_TO_UNBOUNDED: [&str; 7] =
    ["1ms", "2ms", "3ms", "5ms", "10ms", "50ms", "unbounded"];

fn blocked_with_trust_on_wherever_it_is_with_trust_off(requirement: &str, chain: &Chain) {
    let mut blocked_leaf = chain.leaf.clone();
    blocked_leaf.serial = vec![0x77];
    let block = Rule {
        name: "Test.Block.Leaf",
        certificate: &blocked_leaf,
        serial: Serial::Compared,
    };
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-blocked-alike",
        &format!(
            "{}{}",
            trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
            blocking_line(&block)
        ),
        Some(BUILT_WHILE_VALID),
    );
    let costly = costly_to_judge_yet_valid(chain);
    let blocked = signed_with(
        &[&blocked_leaf, &chain.intermediate],
        &by_the_leaf_certificate(&blocked_leaf),
    );
    let (trusting_directory, trusting) = root_trusted(
        "executable-signatures-trust-blocked-alike-unblocked",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    assert!(
        trusted(&trusting_directory, &trusting.image, &blocked),
        "{requirement}: the executable whose leaf is blocked is trusted with only the trusting rule"
    );
    let archive = tar_archive(&[
        Entry::file("costly.exe", &costly),
        Entry::file("blocked.exe", &blocked),
    ]);
    let costlier_archive = tar_archive(&[
        Entry::file("first.exe", &costly),
        Entry::file("second.exe", &costly),
        Entry::file("third.exe", &costly),
        Entry::file("fourth.exe", &costly),
        Entry::file("blocked.exe", &blocked),
    ]);
    for (input, case) in [
        (&blocked, "an executable"),
        (
            &archive,
            "a TAR whose blocked member follows one costly to judge",
        ),
        (
            &costlier_archive,
            "a TAR whose blocked member follows four costly to judge",
        ),
    ] {
        for scan_time in SCAN_TIMES_FROM_TIGHT_TO_UNBOUNDED {
            let blocked_with_trust = |trust: &str| {
                let scanned = native_scan(
                    &compiled.image,
                    &directory,
                    &[
                        format!("--matching.certificate-trust={trust}"),
                        "--matching.every-match=true".to_owned(),
                        format!("--limits.scan-work={scan_time}"),
                    ],
                    input,
                );
                native_detections(&scanned).contains(&block.name.to_owned())
            };
            let (with_trust, without_trust) =
                (blocked_with_trust("true"), blocked_with_trust("false"));
            assert!(
                with_trust || !without_trust,
                "{requirement}: {case} blocked with trust off is blocked with trust on at a scan time of {scan_time}"
            );
            if input == &blocked || scan_time == "unbounded" {
                assert!(
                    with_trust && without_trust,
                    "{requirement}: {case} is blocked with trust on and off at a scan time of {scan_time}"
                );
            }
        }
    }
}

fn held_and_blocked(requirement: &str, chain: &Chain) {
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(chain));
    let block = Rule {
        name: "Test.Block.Intermediate",
        certificate: &chain.intermediate,
        serial: Serial::Compared,
    };
    let rules = format!(
        "{}{}",
        trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
        blocking_line(&block)
    );
    let (directory, compiled) = trust_databases(
        "executable-signatures-trust-blocked",
        &rules,
        Some(BUILT_WHILE_VALID),
    );
    let (verdict, names) = verdict_and_detections(&directory, &compiled.image, &signed);
    assert_eq!(verdict, "strong_indicator", "{requirement}: blocked");
    assert_eq!(
        names,
        sorted(&["Test.Block.Intermediate", MARKER]),
        "{requirement}: an executable that embeds a blocked certificate"
    );

    let (directory, compiled) = root_trusted(
        "executable-signatures-trust-held",
        chain,
        Some(BUILT_WHILE_VALID),
    );
    let archive = zip_archive(&[
        Member::deflated("signed.exe", &signed),
        Member::deflated("other.bin", b"PE\0\0 is not trusted here"),
    ]);
    let objects = reports(&directory, &compiled.image, &["--every-match"], &archive);
    let names: Vec<String> = objects.iter().flat_map(detections).collect();
    assert!(
        !names.is_empty() && names.iter().all(|name| name == MARKER),
        "{requirement}: the archive holding a trusted executable is scanned as usual: {names:?}"
    );
    let executable = objects
        .iter()
        .find(|object| object["type"] == "CL_TYPE_MSEXE")
        .unwrap();
    assert!(
        detections(executable).is_empty(),
        "{requirement}: the executable in the archive is trusted"
    );
}

fn judged_at_the_scan_time_by_default(chain: &Chain) {
    const REQUIREMENT: &str = "An Executable's Signer Must Be Valid At The Validity Moment";
    let (directory, built_before_either_leaf_changed) = root_trusted(
        "executable-signatures-moment-scan-time",
        chain,
        Some(BUILT_IN_2001),
    );
    let valid_now = Certificate {
        not_before: (UTC_TIME, "200101000000Z"),
        not_after: (GENERALIZED_TIME, "21500101000000Z"),
        ..chain.leaf.clone()
    };
    let expired_now = Certificate {
        not_before: (UTC_TIME, "000101000000Z"),
        not_after: (UTC_TIME, "100101000000Z"),
        ..chain.leaf.clone()
    };
    let issuer_valid_for_both = Certificate {
        not_before: (UTC_TIME, "990101000000Z"),
        not_after: (GENERALIZED_TIME, "21500101000000Z"),
        ..chain.intermediate.clone()
    };
    let before_and_after_2010 = ["2005-01-01T00:00:00Z", "2011-01-01T00:00:00Z"];
    for (leaf, verdict, at_the_build_time, at_the_fixed_moments, case) in [
        (
            &valid_now,
            "clean",
            "detected",
            ["detected", "detected"],
            "valid at the scan time",
        ),
        (
            &expired_now,
            "detected",
            "clean",
            ["clean", "detected"],
            "expired at the scan time",
        ),
    ] {
        let signed = signed_with(
            &[leaf, &issuer_valid_for_both],
            &by_the_leaf_certificate(leaf),
        );
        let image = &built_before_either_leaf_changed.image;
        assert_eq!(
            native_scan_as_set(image, &directory, &[], &signed)["verdict"],
            verdict,
            "{REQUIREMENT}: by default, a signer {case}"
        );
        assert_eq!(
            native_scan(image, &directory, &[], &signed)["verdict"],
            at_the_build_time,
            "{REQUIREMENT}: set to the databases' recorded build time, the same signer judged in 2001"
        );
        for (moment, at_the_moment) in before_and_after_2010.into_iter().zip(at_the_fixed_moments) {
            let verdicts: Vec<Value> = (0..2)
                .map(|_| {
                    native_scan_as_set(image, &directory, &[validity_time_setting(moment)], &signed)
                        ["verdict"]
                        .clone()
                })
                .collect();
            assert_eq!(
                verdicts, [at_the_moment; 2],
                "{REQUIREMENT}: set to {moment}, a signer {case} gets the verdict of that moment on every run"
            );
        }
        let reported = reports_at_the_moment_given(&directory, image, &["--every-match"], &signed);
        assert_eq!(
            reported[0]["verdict"],
            if verdict == "clean" {
                "trusted"
            } else {
                "strong_indicator"
            },
            "{REQUIREMENT}: the comparison report, by default, a signer {case}"
        );
    }
}

#[test]
fn an_executables_signer_must_be_valid_at_the_validity_moment() {
    const REQUIREMENT: &str = "An Executable's Signer Must Be Valid At The Validity Moment";
    let chain = chain();
    judged_at_the_scan_time_by_default(&chain);
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(&chain));
    let (expired_directory, built_after_expiry) = root_trusted(
        "executable-signatures-moment-after",
        &chain,
        Some(BUILT_AFTER_EXPIRY),
    );
    judged_at_the_signed_databases_build_time(REQUIREMENT, &chain, &signed);
    let (loose_directory, loose) = root_trusted("executable-signatures-moment-none", &chain, None);
    assert!(
        !trusted(&loose_directory, &loose.image, &signed),
        "{REQUIREMENT}: with no moment"
    );

    let (valid_directory, built_while_valid) = root_trusted(
        "executable-signatures-moment-valid",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    for (moment, verdict) in [(WHILE_VALID, "clean"), (AFTER_EXPIRY, "detected")] {
        for (image, directory) in [
            (&loose.image, &loose_directory),
            (&built_after_expiry.image, &expired_directory),
            (&built_while_valid.image, &valid_directory),
        ] {
            let scanned = native_scan(image, directory, &[validity_time_setting(moment)], &signed);
            assert_eq!(
                scanned["verdict"], verdict,
                "{REQUIREMENT}: the moment set, {moment}"
            );
        }
    }

    for (moment, verdict) in [(WHILE_VALID, "trusted"), (AFTER_EXPIRY, "strong_indicator")] {
        let reported = reports(
            &loose_directory,
            &loose.image,
            &["--certificate-validity-time", moment, "--every-match"],
            &signed,
        );
        assert_eq!(
            reported[0]["verdict"], verdict,
            "{REQUIREMENT}: the moment given to the comparison report, {moment}"
        );
    }

    countersigned(REQUIREMENT, &chain);
    signing_times_read_within_their_field(REQUIREMENT, &chain);
    valid_only_where_every_reading_of_the_validity_holds(REQUIREMENT, &chain);
    valid_only_where_it_holds_in_every_time_zone(REQUIREMENT, &chain);
}

const LEAF_VALID_FROM_2020_AT_MIDNIGHT: i64 = 1_577_836_800;
const HOURS_AHEAD_OF_UTC_OF_THE_ZONE_FIRST_TO_REACH_A_TIME: i64 = 14;

fn valid_only_where_it_holds_in_every_time_zone(requirement: &str, chain: &Chain) {
    let leaf = Certificate {
        not_before: (UTC_TIME, "200101000000Z"),
        not_after: (UTC_TIME, "201231000000Z"),
        ..chain.leaf.clone()
    };
    let issuer = Certificate {
        not_before: (UTC_TIME, "990101000000Z"),
        not_after: (GENERALIZED_TIME, "21500101000000Z"),
        ..chain.intermediate.clone()
    };
    let signed = signed_with(&[&leaf, &issuer], &by_the_leaf_certificate(&leaf));
    let (directory, compiled) = root_trusted("executable-signatures-validity-zones", chain, None);
    for (moment, verdict, case) in [
        (
            "2020-01-01T11:59:59Z",
            "strong_indicator",
            "a second before its start has passed in every time zone",
        ),
        (
            "2020-01-01T12:00:00Z",
            "trusted",
            "once its start has passed in every time zone",
        ),
        (
            "2020-12-30T10:00:00Z",
            "trusted",
            "until its end is reached in the first time zone",
        ),
        (
            "2020-12-30T10:00:01Z",
            "strong_indicator",
            "a second after its end is reached in the first time zone",
        ),
    ] {
        let reported = reports(
            &directory,
            &compiled.image,
            &["--certificate-validity-time", moment, "--every-match"],
            &signed,
        );
        assert_eq!(
            reported[0]["verdict"], verdict,
            "{requirement}: a signer valid from 2020-01-01 to 2020-12-31 at midnight, at {moment}, {case}"
        );
    }

    let directly_trusted = signed_with(&[&leaf], &by_the_leaf_certificate(&leaf));
    let starts_in_every_zone_no_earlier_than = LEAF_VALID_FROM_2020_AT_MIDNIGHT
        - HOURS_AHEAD_OF_UTC_OF_THE_ZONE_FIRST_TO_REACH_A_TIME * 60 * 60;
    for (rule_starts, trusts, case) in [
        (
            starts_in_every_zone_no_earlier_than,
            true,
            "as early as the certificate's start in the first time zone",
        ),
        (
            starts_in_every_zone_no_earlier_than + 1,
            false,
            "a second later than the certificate's start in the first time zone",
        ),
    ] {
        let rule = format!(
            "Test.Trust.Leaf;1;{};;{};010001;1;0;0;{rule_starts};;\n",
            subject_identifier(&leaf),
            leaf.modulus_hex()
        );
        let (directory, compiled) = trust_databases(
            &format!("executable-signatures-validity-zones-rule-{rule_starts}"),
            &rule,
            None,
        );
        let reported = reports(
            &directory,
            &compiled.image,
            &[
                "--certificate-validity-time",
                "2020-06-01T00:00:00Z",
                "--every-match",
            ],
            &directly_trusted,
        );
        if trusts {
            assert_eq!(
                reported[0]["verdict"], "trusted",
                "{requirement}: a rule starting {case}"
            );
        } else {
            assert_eq!(
                (reported[0]["verdict"].as_str(), detections(&reported[0])),
                (Some("strong_indicator"), vec![MARKER.to_owned()]),
                "{requirement}: a rule starting {case} leaves the executable scanned as any other"
            );
        }
    }
}

fn valid_only_where_every_reading_of_the_validity_holds(requirement: &str, chain: &Chain) {
    let (directory, compiled) =
        root_trusted("executable-signatures-validity-readings", chain, None);
    let issuer_valid_throughout = Certificate {
        not_before: (UTC_TIME, "990101000000Z"),
        not_after: (GENERALIZED_TIME, "21500101000000Z"),
        ..chain.intermediate.clone()
    };
    let issuer_ended_in_2005_as_written = Certificate {
        not_before: (UTC_TIME, "990101000000Z"),
        not_after: (GENERALIZED_TIME, "20051231000000Z"),
        ..chain.intermediate.clone()
    };
    for (issuer, not_before, not_after, moment, verdict, case) in [
        (
            &issuer_valid_throughout,
            (GENERALIZED_TIME, "20200101000000Z"),
            (GENERALIZED_TIME, "21500101000000Z"),
            "2026-06-01T00:00:00Z",
            "trusted",
            "a signer valid at the moment however its years are read",
        ),
        (
            &issuer_valid_throughout,
            (GENERALIZED_TIME, "20990101000000Z"),
            (GENERALIZED_TIME, "21500101000000Z"),
            "2026-06-01T00:00:00Z",
            "strong_indicator",
            "a signer whose validity starts in 2099 as written and in 2020 with its year read from its first two digits twice",
        ),
        (
            &issuer_valid_throughout,
            (UTC_TIME, "190101000000Z"),
            (GENERALIZED_TIME, "20201231000000Z"),
            "2020-06-01T00:00:00Z",
            "trusted",
            "a signer whose validity ends at the end of 2020 however its year is read",
        ),
        (
            &issuer_valid_throughout,
            (UTC_TIME, "190101000000Z"),
            (GENERALIZED_TIME, "20051231000000Z"),
            "2020-06-01T00:00:00Z",
            "strong_indicator",
            "a signer whose validity ends in 2005 as written and at the end of 2020 with its year read from its first two digits twice",
        ),
        (
            &issuer_ended_in_2005_as_written,
            (UTC_TIME, "190101000000Z"),
            (UTC_TIME, "301231000000Z"),
            "2020-06-01T00:00:00Z",
            "strong_indicator",
            "a signer issued in 2019 by a certificate whose validity ends in 2005 as written and at the end of 2020 with its year read from its first two digits twice",
        ),
        (
            &issuer_valid_throughout,
            (UTC_TIME, "1901010000Z"),
            (UTC_TIME, "301231000000Z"),
            "2020-06-01T00:00:00Z",
            "strong_indicator",
            "a signer whose validity starts at a UTCTime written without seconds",
        ),
        (
            &issuer_valid_throughout,
            (UTC_TIME, "190101000000Z"),
            (GENERALIZED_TIME, "203012310000Z"),
            "2020-06-01T00:00:00Z",
            "strong_indicator",
            "a signer whose validity ends at a GeneralizedTime written without seconds",
        ),
    ] {
        let leaf = Certificate {
            not_before,
            not_after,
            ..chain.leaf.clone()
        };
        let signed = signed_with(&[&leaf, issuer], &by_the_leaf_certificate(&leaf));
        let reported = reports(
            &directory,
            &compiled.image,
            &["--certificate-validity-time", moment, "--every-match"],
            &signed,
        );
        assert_eq!(
            reported[0]["verdict"], verdict,
            "{requirement}: at {moment}, {case}"
        );
    }
}

const PINNED_BYTECODE_DATABASE: [&str; 2] = ["bytecode.cvd", "bytecode-339.cvd.sign"];
const PINNED_DAILY_DATABASE: [&str; 2] = ["daily.cvd", "daily-28165.cvd.sign"];
const ENDS_BETWEEN_THE_PINNED_BUILD_TIMES: (u8, &str) = (UTC_TIME, "260101000000Z");

fn with_databases(
    test: &str,
    chain: &Chain,
    pinned: &[[&str; 2]],
    unsigned_built: Option<u64>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), MARKER_SIGNATURE.as_bytes()).unwrap();
    write_file(
        &databases.join("local.crb"),
        trusting_line("Test.Trust.Root", &chain.root, "1;1;1").as_bytes(),
    )
    .unwrap();
    let source = pinned_databases().unwrap();
    for name in pinned.iter().flatten() {
        std::fs::copy(source.join(name), databases.join(name)).unwrap();
    }
    if let Some(built) = unsigned_built {
        let container = unsigned_container(
            "unofficial",
            42,
            &[("unofficial.ndb", UNRELATED_SIGNATURE.as_bytes())],
            built,
        );
        write_file(&databases.join("unofficial.cud"), &container).unwrap();
    }
    let compiled = compile(&databases, &directory, "signed-build-time").unwrap();
    if unsigned_built.is_some() {
        let loaded = compiled.account["databases"].as_array().unwrap();
        assert!(
            loaded
                .iter()
                .any(|database| database["name"] == "unofficial"
                    && database["provenance"] == "unsigned container"),
            "the unsigned database is compiled in: {loaded:?}"
        );
    }
    (directory, compiled)
}

fn trusted_at_the_databases_build_time(directory: &Path, image: &Path, contents: &[u8]) -> bool {
    let reported = reports(
        directory,
        image,
        &[
            VALIDITY_MOMENT_OPTION,
            AT_THE_DATABASES_BUILD_TIME,
            "--every-match",
        ],
        contents,
    );
    reported[0]["verdict"] == "trusted"
}

fn judged_at_the_signed_databases_build_time(requirement: &str, chain: &Chain, signed: &[u8]) {
    let ends_in_2026 = Certificate {
        not_after: ENDS_BETWEEN_THE_PINNED_BUILD_TIMES,
        ..chain.leaf.clone()
    };
    let signed_until_2026 = signed_with(
        &[&ends_in_2026, &chain.intermediate],
        &by_the_leaf_certificate(&ends_in_2026),
    );
    let countersigned = signed_with(
        &[&chain.leaf, &chain.intermediate, &chain.stamper],
        &Signing {
            countersigning: Some(Countersigning::by(
                &chain.stamper,
                STAMPING_KEY,
                SIGNED_WHILE_VALID,
            )),
            ..by_the_leaf(chain)
        },
    );
    for (test, pinned, unsigned_built, contents, trusts, case) in [
        (
            "executable-signatures-moment-signed",
            &[PINNED_BYTECODE_DATABASE][..],
            None,
            signed,
            true,
            "a signer valid at the signed database's build time",
        ),
        (
            "executable-signatures-moment-signed-newest",
            &[PINNED_BYTECODE_DATABASE, PINNED_DAILY_DATABASE][..],
            None,
            &signed_until_2026[..],
            false,
            "a signer expired at the newest signed database's build time, though valid at an older one's",
        ),
        (
            "executable-signatures-moment-unsigned-only",
            &[][..],
            Some(BUILT_WHILE_VALID),
            signed,
            false,
            "an unsigned database's build time, with no signed database, never counts",
        ),
        (
            "executable-signatures-moment-unsigned-only-countersigned",
            &[][..],
            Some(BUILT_WHILE_VALID),
            &countersigned[..],
            true,
            "a legacy countersignature that verifies trusts at any moment, with no signed build time recorded",
        ),
        (
            "executable-signatures-moment-unsigned-later",
            &[PINNED_BYTECODE_DATABASE][..],
            Some(BUILT_AFTER_EXPIRY),
            signed,
            true,
            "a later build time in an unsigned database does not move the moment",
        ),
    ] {
        let (directory, compiled) = with_databases(test, chain, pinned, unsigned_built);
        assert_eq!(
            trusted_at_the_databases_build_time(&directory, &compiled.image, contents),
            trusts,
            "{requirement}: {case}"
        );
    }
}

const SIGNING_TIMES_AND_WHETHER_THEY_TRUST: [((u8, &str), bool, &str); 18] = [
    ((UTC_TIME, "250101000000Z"), true, "a whole signing time"),
    (
        (UTC_TIME, "2501010000Z"),
        false,
        "a signing time without seconds",
    ),
    (
        (UTC_TIME, "250101000000Z0"),
        false,
        "a signing time with a byte after it",
    ),
    (
        (UTC_TIME, "250101000000"),
        false,
        "a signing time without its Z",
    ),
    ((UTC_TIME, "2501010000"), false, "a signing time cut short"),
    ((UTC_TIME, ""), false, "an empty signing time"),
    (
        (GENERALIZED_TIME, "20250101120000Z"),
        true,
        "a generalized signing time within the signer's validity",
    ),
    (
        (GENERALIZED_TIME, "202501011200Z"),
        false,
        "a generalized signing time without seconds",
    ),
    (
        (GENERALIZED_TIME, "20350101120000Z"),
        false,
        "a generalized signing time after the signer's validity, in the same century",
    ),
    (
        (GENERALIZED_TIME, "20AB0101120000Z"),
        false,
        "a generalized signing time whose year is not digits",
    ),
    (
        (UTC_TIME, "240229120000Z"),
        true,
        "a signing time on 29 February of a leap year",
    ),
    (
        (UTC_TIME, "250228235959Z"),
        true,
        "a signing time on the last moment of February",
    ),
    (
        (UTC_TIME, "250229120000Z"),
        false,
        "a signing time on 29 February of a common year",
    ),
    (
        (UTC_TIME, "250230120000Z"),
        false,
        "a signing time on 30 February",
    ),
    (
        (UTC_TIME, "250431120000Z"),
        false,
        "a signing time on 31 April",
    ),
    (
        (UTC_TIME, "251301120000Z"),
        false,
        "a signing time in a thirteenth month",
    ),
    (
        (UTC_TIME, "250101240000Z"),
        false,
        "a signing time at hour 24",
    ),
    (
        (GENERALIZED_TIME, "20250230120000Z"),
        false,
        "a generalized signing time on 30 February",
    ),
];

fn signing_times_read_within_their_field(requirement: &str, chain: &Chain) {
    let (directory, compiled) = root_trusted(
        "executable-signatures-signing-time-field",
        chain,
        Some(BUILT_AFTER_EXPIRY),
    );
    let certificates = [&chain.leaf, &chain.intermediate, &chain.stamper];
    for (signed_at, trusts, case) in SIGNING_TIMES_AND_WHETHER_THEY_TRUST {
        let signing = Signing {
            countersigning: Some(Countersigning::by(&chain.stamper, STAMPING_KEY, signed_at)),
            ..by_the_leaf(chain)
        };
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&certificates, &signing)
            ),
            trusts,
            "{requirement}: a countersignature with {case}"
        );
    }
    let mut valid_from_2021 = chain.leaf.clone();
    valid_from_2021.not_before = (UTC_TIME, "210101000000Z");
    for (signed_at, trusts, case) in [
        (
            (UTC_TIME, "260101120000Z"),
            true,
            "2026, written as UTCTime",
        ),
        (
            (GENERALIZED_TIME, "20260101120000Z"),
            false,
            "2026, written as GeneralizedTime, whose first two digits twice give 2020",
        ),
    ] {
        let signing = Signing {
            countersigning: Some(Countersigning::by(&chain.stamper, STAMPING_KEY, signed_at)),
            ..by_the_leaf_certificate(&valid_from_2021)
        };
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(
                    &[&valid_from_2021, &chain.intermediate, &chain.stamper],
                    &signing
                )
            ),
            trusts,
            "{requirement}: a signer valid from 2021 countersigned in {case}"
        );
    }
}

fn countersignatures_only_under_known_algorithms(requirement: &str, chain: &Chain) {
    let (directory, compiled) = root_trusted(
        "executable-signatures-countersignature-algorithm",
        chain,
        Some(BUILT_AFTER_EXPIRY),
    );
    let certificates = [&chain.leaf, &chain.intermediate, &chain.stamper];
    for (signature_algorithm, trusts, case) in [
        (RSA_ENCRYPTION, true, "RSA"),
        (
            UNKNOWN_SIGNATURE_ALGORITHM,
            false,
            "an algorithm Debar does not know",
        ),
    ] {
        let signing = Signing {
            countersigning: Some(Countersigning {
                digest: SignerDigest::Sha512 { written_as: SHA512 },
                signature_algorithm,
                ..Countersigning::by(&chain.stamper, STAMPING_KEY, SIGNED_WHILE_VALID)
            }),
            ..by_the_leaf(chain)
        };
        assert_eq!(
            trusted(
                &directory,
                &compiled.image,
                &signed_with(&certificates, &signing)
            ),
            trusts,
            "{requirement}: a SHA-512 countersignature signed under {case}"
        );
    }
}

fn countersigned(requirement: &str, chain: &Chain) {
    let stamped_at = |signed_at| Signing {
        countersigning: Some(Countersigning::by(&chain.stamper, STAMPING_KEY, signed_at)),
        ..by_the_leaf(chain)
    };
    let certificates = [&chain.leaf, &chain.intermediate, &chain.stamper];
    let stamped = signed_with(&certificates, &stamped_at(SIGNED_WHILE_VALID));
    let stamped_late = signed_with(&certificates, &stamped_at(SIGNED_AFTER_EXPIRY));
    let stamped_unverified = signed_with(
        &certificates,
        &Signing {
            countersigning: Some(Countersigning::by(
                &chain.stamper,
                LEAF_KEY,
                SIGNED_WHILE_VALID,
            )),
            ..by_the_leaf(chain)
        },
    );
    let mut timestamp_token = by_the_leaf(chain);
    timestamp_token.unauthenticated = vec![attribute(
        TIMESTAMP_TOKEN_ATTRIBUTE,
        &element(SEQUENCE, &[]),
    )];
    let with_a_token = signed_with(&certificates, &timestamp_token);
    let expired_stamper = Certificate {
        not_after: STAMPER_EXPIRED_BEFORE_SIGNING,
        ..chain.stamper.clone()
    };
    let stamped_by_an_expired_stamper = signed_with(
        &[&chain.leaf, &chain.intermediate, &expired_stamper],
        &Signing {
            countersigning: Some(Countersigning::by(
                &expired_stamper,
                STAMPING_KEY,
                SIGNED_WHILE_VALID,
            )),
            ..by_the_leaf(chain)
        },
    );
    let stamper_not_yet_valid = Certificate {
        not_before: STAMPER_VALID_ONLY_AFTER_SIGNING,
        ..chain.stamper.clone()
    };
    let stamped_before_the_stamper_was_valid = signed_with(
        &[&chain.leaf, &chain.intermediate, &stamper_not_yet_valid],
        &Signing {
            countersigning: Some(Countersigning::by(
                &stamper_not_yet_valid,
                STAMPING_KEY,
                SIGNED_WHILE_VALID,
            )),
            ..by_the_leaf(chain)
        },
    );
    for (built, test) in [
        (
            Some(BUILT_AFTER_EXPIRY),
            "executable-signatures-stamped-after",
        ),
        (None, "executable-signatures-stamped-none"),
        (
            Some(BUILT_WHILE_VALID),
            "executable-signatures-stamped-valid",
        ),
    ] {
        let (directory, compiled) = root_trusted(test, chain, built);
        assert!(
            trusted(&directory, &compiled.image, &stamped),
            "{requirement}: countersigned, databases built at {built:?}"
        );
        assert!(
            !trusted(&directory, &compiled.image, &stamped_late),
            "{requirement}: countersigned outside the signer's validity, built at {built:?}"
        );
        assert!(
            !trusted(&directory, &compiled.image, &stamped_unverified),
            "{requirement}: a countersignature that does not verify, built at {built:?}"
        );
        assert!(
            !trusted(&directory, &compiled.image, &stamped_by_an_expired_stamper),
            "{requirement}: countersigned after the stamper's own validity ended, built at {built:?}"
        );
        assert!(
            !trusted(
                &directory,
                &compiled.image,
                &stamped_before_the_stamper_was_valid
            ),
            "{requirement}: countersigned before the stamper's own validity began, built at {built:?}"
        );
        assert_eq!(
            trusted(&directory, &compiled.image, &with_a_token),
            built == Some(BUILT_WHILE_VALID),
            "{requirement}: an RFC 3161 timestamp, built at {built:?}"
        );
    }
}

#[test]
fn a_certificate_embedded_again_counts_only_as_its_earlier_copy() {
    const REQUIREMENT: &str = "A Certificate Embedded Again Counts Only As Its Earlier Copy";
    let chain = chain();
    let mut forged = chain.intermediate.clone();
    forged.signed_with = Some(LEAF_KEY);
    let (directory, compiled) = root_trusted(
        "executable-signatures-copies",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    let good_first = signed_with(
        &[&chain.leaf, &chain.intermediate, &forged],
        &by_the_leaf(&chain),
    );
    let forged_first = signed_with(
        &[&chain.leaf, &forged, &chain.intermediate],
        &by_the_leaf(&chain),
    );
    assert!(
        trusted(&directory, &compiled.image, &good_first),
        "{REQUIREMENT}: a later copy that does not verify"
    );
    assert!(
        !trusted(&directory, &compiled.image, &forged_first),
        "{REQUIREMENT}: an earlier copy that does not verify"
    );
}

fn root_key_with_exponent(exponent: u64) -> Option<TestKey> {
    let private = BigUint::parse_bytes(ROOT_KEY.private_exponent.as_bytes(), 16)?;
    let multiple_of_the_order = BigUint::from(0x0001_0001u32) * private - 1u32;
    let inverse = BigUint::from(exponent).modinv(&multiple_of_the_order)?;
    Some(TestKey {
        modulus: ROOT_KEY.modulus,
        private_exponent: Box::leak(lowercase_hex(&inverse.to_bytes_be()).into_boxed_str()),
    })
}

fn root_with_exponent(chain: &Chain, exponent: &[u8], key: TestKey) -> Certificate {
    let mut root = chain.root.clone();
    root.exponent = exponent.to_vec();
    root.extensions = Some(vec![basic_constraints(true)]);
    root.signed_with = Some(key);
    root
}

fn signed_by_itself(certificate: &Certificate, key: TestKey) -> Vec<u8> {
    signed_with(&[certificate], &Signing::by(certificate, key))
}

fn another_exponent(requirement: &str, directory: &Path, image: &Path, chain: &Chain) {
    let (exponent, key) = [3u64, 5, 7, 11, 13, 17]
        .into_iter()
        .find_map(|exponent| root_key_with_exponent(exponent).map(|key| (exponent, key)))
        .unwrap();
    let exponent_bytes = BigUint::from(exponent).to_bytes_be();
    let mut signer_with_that_exponent = signed_certificate(
        "Debar Test Signer",
        "Debar Test Root CA",
        key,
        ROOT_KEY,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[CODE_SIGNING]),
        ],
    );
    signer_with_that_exponent
        .exponent
        .clone_from(&exponent_bytes);
    assert!(
        trusted(
            directory,
            image,
            &signed_with(
                &[&signer_with_that_exponent],
                &Signing::by(&signer_with_that_exponent, key)
            )
        ),
        "{requirement}: a signature under exponent {exponent} verifies, through a certificate the rule's root issued"
    );
    let other_exponent = root_with_exponent(chain, &exponent_bytes, key);
    assert!(
        !trusted(directory, image, &signed_by_itself(&other_exponent, key)),
        "{requirement}: a certificate whose exponent is not the rule's"
    );
}

const PAST_32_BITS: u64 = 1 << 32;

fn an_exponent_past_32_bits(requirement: &str, directory: &Path, image: &Path) {
    let (exponent, key) = (PAST_32_BITS + 1..)
        .step_by(2)
        .take(64)
        .find_map(|exponent| root_key_with_exponent(exponent).map(|key| (exponent, key)))
        .unwrap();
    let mut signer = signed_certificate(
        "Debar Test Signer",
        "Debar Test Root CA",
        key,
        ROOT_KEY,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[CODE_SIGNING]),
        ],
    );
    signer.exponent = BigUint::from(exponent).to_bytes_be();
    assert!(
        !trusted(
            directory,
            image,
            &signed_with(&[&signer], &Signing::by(&signer, key))
        ),
        "{requirement}: no signature verifies under a public exponent wider than 32 bits ({exponent})"
    );
}

#[test]
fn a_certificate_trusted_by_a_rule_must_carry_the_rules_public_key() {
    const REQUIREMENT: &str = "A Certificate Trusted By A Rule Must Carry The Rule's Public Key";
    let chain = chain();
    let (directory, compiled) = root_trusted(
        "executable-signatures-rule-key",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    another_exponent(REQUIREMENT, &directory, &compiled.image, &chain);
    an_exponent_past_32_bits(REQUIREMENT, &directory, &compiled.image);
    let as_the_rule = root_with_exponent(&chain, &[0x01, 0x00, 0x01], ROOT_KEY);
    assert!(
        trusted(
            &directory,
            &compiled.image,
            &signed_by_itself(&as_the_rule, ROOT_KEY)
        ),
        "{REQUIREMENT}: a certificate carrying the rule's key"
    );

    let identity = TestKey {
        modulus: ROOT_KEY.modulus,
        private_exponent: "01",
    };
    let exponent_one = root_with_exponent(&chain, &[0x01], identity);
    let leaf = signed_certificate(
        "Debar Test Signer",
        "Debar Test Root CA",
        LEAF_KEY,
        identity,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[CODE_SIGNING]),
        ],
    );
    assert!(
        !trusted(
            &directory,
            &compiled.image,
            &signed_by_itself(&exponent_one, identity)
        ),
        "{REQUIREMENT}: a certificate whose exponent is below 3 and not the rule's"
    );
    assert!(
        !trusted(
            &directory,
            &compiled.image,
            &signed_with(&[&exponent_one, &leaf], &by_the_leaf_certificate(&leaf))
        ),
        "{REQUIREMENT}: a certificate signed by one whose exponent is not the rule's"
    );
    let mut issued_exponent_one = signed_certificate(
        "Debar Test Signer",
        "Debar Test Root CA",
        LEAF_KEY,
        ROOT_KEY,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[CODE_SIGNING]),
        ],
    );
    issued_exponent_one.exponent = vec![0x01];
    let leaf_identity = TestKey {
        modulus: LEAF_KEY.modulus,
        private_exponent: "01",
    };
    assert!(
        !trusted(
            &directory,
            &compiled.image,
            &signed_with(
                &[&issued_exponent_one],
                &Signing::by(&issued_exponent_one, leaf_identity)
            )
        ),
        "{REQUIREMENT}: a signature under a public exponent below 3"
    );
}

fn by_the_leaf_certificate(leaf: &Certificate) -> Signing<'_> {
    Signing::by(leaf, LEAF_KEY)
}

fn with_table(executable: Vec<u8>, mut table: Vec<u8>, declared_length: Option<u32>) -> Vec<u8> {
    if let Some(declared_length) = declared_length {
        table[..4].copy_from_slice(&declared_length.to_le_bytes());
    }
    with_certificate_table(executable, &table)
}

const LONGEST_ALIGNMENT: usize = 7;

fn declared_lengths_that_round_up(
    directory: &Path,
    image: &Path,
    executable: &[u8],
    signature: &[u8],
) {
    const REQUIREMENT: &str =
        "An Executable Is Trusted Only When Its Certificate Table Holds Nothing But Its Signature";
    let executable = executable.to_vec();
    let table = certificate_table(CertificateTableHeader::default(), signature);
    let unrounded = u32::try_from(signature.len() + 8).unwrap();
    assert!(
        trusted(
            directory,
            image,
            &with_table(executable.clone(), table.clone(), Some(unrounded))
        ),
        "{REQUIREMENT}: a declared length that rounds up to the directory's size"
    );
    assert!(
        !trusted(
            directory,
            image,
            &with_table(executable.clone(), table.clone(), Some(unrounded - 1))
        ),
        "{REQUIREMENT}: a declared length the signature runs past"
    );
    let table = certificate_table(CertificateTableHeader::default(), signature);
    let shorter = u32::try_from(table.len() - 8).unwrap();
    assert!(
        !trusted(
            directory,
            image,
            &with_table(executable.clone(), table.clone(), Some(shorter))
        ),
        "{REQUIREMENT}: a declared length that ends before the signature does"
    );
    let mut one_zero_longer = table.clone();
    one_zero_longer.push(0);
    assert!(
        one_zero_longer.len() - (signature.len() + 8) <= LONGEST_ALIGNMENT,
        "the fixture keeps the zero bytes after the signature within an alignment"
    );
    assert!(
        !trusted(
            directory,
            image,
            &with_table(executable.clone(), one_zero_longer, Some(unrounded))
        ),
        "{REQUIREMENT}: a directory one zero byte longer than the declared length rounded up"
    );
    let longer = u32::try_from(table.len() + 8).unwrap();
    assert!(
        !trusted(
            directory,
            image,
            &with_table(executable.clone(), table, Some(longer))
        ),
        "{REQUIREMENT}: a declared length that is not the directory's size"
    );
}

#[test]
fn an_executable_is_trusted_only_when_its_certificate_table_holds_nothing_but_its_signature() {
    const REQUIREMENT: &str =
        "An Executable Is Trusted Only When Its Certificate Table Holds Nothing But Its Signature";
    let chain = chain();
    let block = Rule {
        name: "Test.Block.Intermediate",
        certificate: &chain.intermediate,
        serial: Serial::Compared,
    };
    let rules = format!(
        "{}{}",
        trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
        blocking_line(&block)
    );
    let (directory, compiled) = root_trusted(
        "executable-signatures-table-holds",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    let (blocking_directory, blocking) = trust_databases(
        "executable-signatures-table-holds-blocked",
        &rules,
        Some(BUILT_WHILE_VALID),
    );
    let executable = unsigned_executable();
    let mut signed_data = SignedData::embedding(&[&chain.leaf, &chain.intermediate]);
    signed_data.file_digest = authenticode_sha256(&executable);
    signed_data.signer_info =
        Some(by_the_leaf(&chain).signer_info(&indirect_data_contents(&signed_data.file_digest)));
    let signature = signed_data.content_info();
    let table_holding = |after: &[u8]| {
        certificate_table(
            CertificateTableHeader::default(),
            &[signature.clone(), after.to_vec()].concat(),
        )
    };

    assert!(
        trusted(
            &directory,
            &compiled.image,
            &with_table(executable.clone(), table_holding(&[]), None)
        ),
        "{REQUIREMENT}: a table holding the signature and its alignment"
    );
    let mut seven_zeros = table_holding(&[]);
    let alignment = seven_zeros.len() - signature.len() - 8;
    seven_zeros.extend(std::iter::repeat_n(0, 7 - alignment));
    let seven_zeros_length = u32::try_from(seven_zeros.len()).unwrap();
    let mut eight_zeros = seven_zeros.clone();
    eight_zeros.push(0);
    assert_eq!(eight_zeros.len() - signature.len() - 8, 8);
    let eight_zeros_length = u32::try_from(eight_zeros.len()).unwrap();
    assert!(
        trusted(
            &directory,
            &compiled.image,
            &with_table(executable.clone(), seven_zeros, Some(seven_zeros_length))
        ),
        "{REQUIREMENT}: 7 zero bytes after the signature"
    );
    assert!(
        !trusted(
            &directory,
            &compiled.image,
            &with_table(executable.clone(), eight_zeros, Some(eight_zeros_length))
        ),
        "{REQUIREMENT}: exactly 8 zero bytes after the signature"
    );
    for (after, case) in [
        (
            &b"PE\0\0 after the signature"[..],
            "bytes after the signature",
        ),
        (&[1u8][..], "a byte that is not zero after the signature"),
    ] {
        let table = table_holding(after);
        assert!(
            !trusted(
                &directory,
                &compiled.image,
                &with_table(executable.clone(), table, None)
            ),
            "{REQUIREMENT}: {case}"
        );
    }
    declared_lengths_that_round_up(&directory, &compiled.image, &executable, &signature);

    let appended = with_table(
        executable,
        table_holding(b"PE\0\0 after the signature"),
        None,
    );
    let (verdict, names) = verdict_and_detections(&blocking_directory, &blocking.image, &appended);
    assert_eq!(verdict, "strong_indicator", "{REQUIREMENT}: still blocked");
    assert_eq!(
        names,
        sorted(&["Test.Block.Intermediate", MARKER]),
        "{REQUIREMENT}: the certificates are still read and blocked"
    );
}

#[test]
fn matching_certificate_trust_turned_off_trusts_no_executable_by_its_signature() {
    const REQUIREMENT: &str =
        "matching.certificate-trust Turned Off Trusts No Executable By Its Signature";
    const TRUST_OFF: &str = "--matching.certificate-trust=false";
    let chain = chain();
    let signed = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(&chain));
    let (directory, compiled) = root_trusted(
        "executable-signatures-trust-off",
        &chain,
        Some(BUILT_WHILE_VALID),
    );
    for (settings, case) in [
        (Vec::new(), "on by default"),
        (
            vec!["--matching.certificate-trust=true".to_owned()],
            "turned on",
        ),
    ] {
        let scanned = native_scan(&compiled.image, &directory, &settings, &signed);
        assert_eq!(scanned["verdict"], "clean", "{REQUIREMENT}: {case}");
        assert!(
            native_detections(&scanned).is_empty(),
            "{REQUIREMENT}: {case}, trusted and not scanned"
        );
    }
    let scanned = native_scan(
        &compiled.image,
        &directory,
        &[TRUST_OFF.to_owned()],
        &signed,
    );
    assert_eq!(
        scanned["verdict"], "detected",
        "{REQUIREMENT}: turned off, scanned as any other"
    );
    assert_eq!(
        native_detections(&scanned),
        [MARKER],
        "{REQUIREMENT}: turned off, its detections are reported"
    );

    let block = Rule {
        name: "Test.Block.Intermediate",
        certificate: &chain.intermediate,
        serial: Serial::Compared,
    };
    let (blocking_directory, blocking) = trust_databases(
        "executable-signatures-trust-off-blocked",
        &format!(
            "{}{}",
            trusting_line("Test.Trust.Root", &chain.root, "1;1;1"),
            blocking_line(&block)
        ),
        Some(BUILT_WHILE_VALID),
    );
    let scanned = native_scan(
        &blocking.image,
        &blocking_directory,
        &[
            TRUST_OFF.to_owned(),
            "--matching.every-match=true".to_owned(),
        ],
        &signed,
    );
    let mut names = native_detections(&scanned);
    names.sort();
    assert_eq!(
        names,
        sorted(&["Test.Block.Intermediate", MARKER]),
        "{REQUIREMENT}: turned off, a blocked certificate is still detected"
    );
}

fn native_detections(scanned: &Value) -> Vec<String> {
    scanned["detections"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|detection| detection["name"].as_str())
        .map(str::to_owned)
        .collect()
}

const PAYLOAD: &[u8] = b"an unsigned payload";
const TABLE_LARGER_THAN: usize = 64;
const SECURITY_DIRECTORY_SIZE_AT: usize = 0x80 + 24 + 96 + 4 * 8 + 4;
const PAYLOAD_NAME: &str = "Test.Payload.UNOFFICIAL";
const UNKNOWN_ATTRIBUTE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x7f, 0x7f];

fn payload_databases(test: &str, chain: &Chain) -> (acceptance::ScratchDirectory, CompiledImage) {
    let (directory, _) = root_trusted(test, chain, Some(BUILT_WHILE_VALID));
    let databases = directory.join("databases");
    write_file(
        &databases.join("payload.ndb"),
        format!("Test.Payload:0:*:{}\n", lowercase_hex(PAYLOAD)).as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "payload").unwrap();
    (directory, compiled)
}

fn databases_beside(directory: &Path, name: &str, extra: &[(&str, String)]) -> (PathBuf, PathBuf) {
    let compiled_directory = directory.join(name);
    let databases = compiled_directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    for entry in std::fs::read_dir(directory.join("databases")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), databases.join(entry.file_name())).unwrap();
    }
    for (file, line) in extra {
        write_file(&databases.join(file), line.as_bytes()).unwrap();
    }
    if let Ok(moment) = std::fs::read(directory.join(RECORDED_BUILD_TIME)) {
        write_file(&compiled_directory.join(RECORDED_BUILD_TIME), &moment).unwrap();
    }
    let image = compile(&databases, &compiled_directory, name)
        .unwrap()
        .image;
    (compiled_directory, image)
}

fn table_trusted_by_a_hash(directory: &Path, signed: &[u8]) {
    const REQUIREMENT: &str = "A Trusted Executable's Certificate Table Is Still Scanned";
    let table = table_ending(signed);
    let table_hash = format!(
        "{}:{}",
        lowercase_hex(&md5::Md5::digest(table)),
        table.len()
    );
    let table_detection = ("table.hdb", format!("{table_hash}:Test.Table\n"));
    let trusted_away = ("table.fp", format!("{table_hash}:Test.TableListed\n"));
    for (name, extra, expected, case) in [
        (
            "table-detected",
            vec![table_detection.clone()],
            vec![MARKER.to_owned()],
            "a table detected by its hash leaves the executable untrusted, the table's own detection unreported",
        ),
        (
            "table-trusted-away",
            vec![table_detection.clone(), trusted_away],
            vec![MARKER.to_owned()],
            "a table whose detection a hash trusts away is not a table scanned whole",
        ),
    ] {
        let (compiled_directory, image) = databases_beside(directory, name, &extra);
        let (verdict, _) = verdict_and_detections(&compiled_directory, &image, signed);
        assert_eq!(verdict, "strong_indicator", "{REQUIREMENT}: {case}");
        let names = detected(&compiled_directory, &image, signed);
        assert_eq!(
            names, expected,
            "{REQUIREMENT}: {case}, in every object reported"
        );
        for matching in ["false", "true"] {
            alike_with_trust_on_and_off(
                REQUIREMENT,
                &format!("{case}, with every match asked for: {matching}"),
                (&image, &compiled_directory),
                &[
                    validity_time_setting(WHILE_VALID),
                    format!("--matching.every-match={matching}"),
                ],
                signed,
            );
        }
    }
}

fn table_ending(signed: &[u8]) -> &[u8] {
    let table_length = usize::try_from(u32::from_le_bytes(
        signed[SECURITY_DIRECTORY_SIZE_AT..SECURITY_DIRECTORY_SIZE_AT + 4]
            .try_into()
            .unwrap(),
    ))
    .unwrap();
    &signed[signed.len() - table_length..]
}

fn the_report_does_not_list_the_table(
    requirement: &str,
    case: &str,
    directory: &Path,
    image: &Path,
    signed: &[u8],
) {
    let objects = directory.join("objects");
    std::fs::create_dir(&objects).unwrap();
    let table = lowercase_hex(&sha2::Sha256::digest(table_ending(signed)));
    let records = reports(
        directory,
        image,
        &[
            "--objects",
            objects.to_str().unwrap(),
            VALIDITY_MOMENT_OPTION,
            &recorded_moment(directory),
            "--every-match",
        ],
        signed,
    );
    assert!(
        records.iter().all(|record| record["sha256"] != table),
        "{requirement}: {case}: the table is not listed: {records:?}"
    );
    assert!(
        !objects.join(&table).exists(),
        "{requirement}: {case}: the table is not written among the objects"
    );
    std::fs::remove_dir_all(&objects).unwrap();
}

fn no_report_lists_the_table(
    requirement: &str,
    chain: &Chain,
    (directory, image): (&Path, &Path),
    [clean, holding_a_payload]: [&Vec<u8>; 2],
) {
    let holding_an_archive = {
        let mut signing = by_the_leaf(chain);
        signing.unauthenticated = vec![attribute(
            UNKNOWN_ATTRIBUTE,
            &element(
                OCTET_STRING,
                &zip_archive(&[Member::stored("inner", b"a member")]),
            ),
        )];
        signed_with(&[&chain.leaf, &chain.intermediate], &signing)
    };
    for (contents, case) in [
        (clean, "a trusted executable"),
        (
            holding_a_payload,
            "an executable whose table holds a payload",
        ),
        (
            &holding_an_archive,
            "an executable whose table holds an archive",
        ),
    ] {
        the_report_does_not_list_the_table(requirement, case, directory, image, contents);
    }
}

#[test]
fn a_trusted_executables_certificate_table_is_still_scanned() {
    const REQUIREMENT: &str = "A Trusted Executable's Certificate Table Is Still Scanned";
    let chain = chain();
    let (directory, compiled) = payload_databases("executable-signatures-table-scanned", &chain);
    let clean = signed_with(&[&chain.leaf, &chain.intermediate], &by_the_leaf(&chain));
    assert!(
        trusted(&directory, &compiled.image, &clean),
        "{REQUIREMENT}: a clean table"
    );

    let executable = unsigned_executable();
    let mut with_lists = SignedData::embedding(&[&chain.leaf, &chain.intermediate]);
    with_lists.revocation_lists = Some(element(OCTET_STRING, PAYLOAD));
    let in_the_lists = executable_signed_by(with_lists, &by_the_leaf(&chain), executable.clone());
    let mut signing = by_the_leaf(&chain);
    signing.unauthenticated = vec![attribute(
        UNKNOWN_ATTRIBUTE,
        &element(OCTET_STRING, PAYLOAD),
    )];
    let in_an_attribute = signed_with(&[&chain.leaf, &chain.intermediate], &signing);
    for (contents, case) in [
        (&in_the_lists, "a payload in the revocation lists"),
        (
            &in_an_attribute,
            "a payload in an unknown unsigned attribute",
        ),
    ] {
        let (verdict, names) = verdict_and_detections(&directory, &compiled.image, contents);
        assert_eq!(verdict, "strong_indicator", "{REQUIREMENT}: {case}");
        assert_eq!(
            names,
            sorted(&[MARKER, PAYLOAD_NAME]),
            "{REQUIREMENT}: {case} is detected and the executable scanned as any other"
        );
        let records = reports(&directory, &compiled.image, &["--every-match"], contents);
        let reported_beyond_the_executable: Vec<&Value> = records
            .iter()
            .skip(1)
            .filter(|record| !detections(record).is_empty())
            .collect();
        assert!(
            reported_beyond_the_executable.is_empty(),
            "{REQUIREMENT}: {case}: the certificate table's own scan reports nothing: {reported_beyond_the_executable:?}"
        );
    }

    no_report_lists_the_table(
        REQUIREMENT,
        &chain,
        (&directory, &compiled.image),
        [&clean, &in_the_lists],
    );

    let (regex_directory, with_a_regex) = databases_beside(
        &directory,
        "regex",
        &[(
            "regex.ldb",
            format!(
                "Test.Regex;Target:0;0&1;{};0/Debar Test Nowhere/\n",
                lowercase_hex(b"Debar Test")
            ),
        )],
    );
    for (settings, verdict, case) in [
        (Vec::new(), "clean", "a table scanned whole"),
        (
            vec![format!(
                "--limits.regular-expression-object-size={}B",
                TABLE_LARGER_THAN
            )],
            "detected",
            "a table whose scan reaches a limit",
        ),
    ] {
        let scanned = native_scan(&with_a_regex, &regex_directory, &settings, &clean);
        assert_eq!(
            scanned["verdict"], verdict,
            "{REQUIREMENT}: {case}: {scanned}"
        );
    }

    table_trusted_by_a_hash(&directory, &clean);

    let refused = reports(
        &directory,
        &compiled.image,
        &["--every-match", "--max-files", "1"],
        &clean,
    );
    let names: Vec<String> = refused.iter().flat_map(detections).collect();
    assert_eq!(
        names,
        [MARKER],
        "{REQUIREMENT}: a table the limits refuse leaves the executable untrusted"
    );
}
