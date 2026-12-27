#[path = "../builders/default_password_document.rs"]
mod default_password_document;
mod documents_own_reading;
mod macros_read_beside_and_inside;
mod references_reading;

pub use documents_own_reading::assert_every_package_is_tried;
pub use macros_read_beside_and_inside::assert_macros_are_read_as_in_any_document;
pub use references_reading::assert_the_reference_decrypts;
use references_reading::{
    assert_the_streams_of_a_hangul_document_are_still_inflated,
    assert_what_only_the_reference_reads_is_scanned_as_it_is_stored,
    assert_what_two_readings_put_at_one_place_is_scanned_both_ways,
};

use std::path::Path;
use std::process::Command;

use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, release_binaries, run, scratch_directory, write_file,
};
use default_password_document::{
    EntryChange, INFORMATION_AT, Information, KEY_OF_ANOTHER_PASSWORD, KEY_OF_THE_DEFAULT_PASSWORD,
    KEY_WITH_A_SALT_OF_100_BYTES, SECTOR, chain_of_an_entry, deciphered_blocks,
    default_password_document, document, package, package_stating, protected_document,
    with_an_entry_changed,
};
use documents_own_reading::the_same_document_in_storages;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2\n\
     0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";
const MARK: &[u8] = b"debar default password mark";
const ENCRYPTED: &str = "encrypted-document";

fn databases(test: &str, more: &[(&str, &str)]) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let bodies = format!("Test.Mark:0:*:{}\n", lowercase_hex(MARK));
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", &bodies)]
        .iter()
        .chain(more)
    {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

#[derive(Debug)]
struct Scanned {
    found: Vec<String>,
    left_out: Vec<String>,
    verdict: String,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let result = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
    Scanned::of(&result)
}

impl Scanned {
    fn is_named_encrypted(&self) -> bool {
        self.left_out.iter().any(|named| named == ENCRYPTED)
    }

    fn of(result: &Value) -> Self {
        let texts = |list: &str, keys: &[&str]| {
            let mut texts: Vec<String> = result[list]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|entry| keys.iter().find_map(|key| entry[*key].as_str()))
                .map(str::to_owned)
                .collect();
            texts.sort();
            texts.dedup();
            texts
        };
        Self {
            found: texts("detections", &["name"]),
            left_out: texts("findings", &["what", "limit"]),
            verdict: result["verdict"].as_str().unwrap().to_owned(),
        }
    }
}

fn left_unsaid_in(
    directory: &Path,
    image: &Path,
    documents: &[(String, Vec<u8>)],
    is_said: impl Fn(&Scanned) -> bool,
) -> Vec<String> {
    let inputs = directory.join("scanned-together");
    std::fs::create_dir(&inputs).unwrap();
    let mut scan = Command::new(&release_binaries().unwrap().debar);
    scan.args(["scan", "--matching.every-match=true", "--image"])
        .arg(image);
    for (number, (_, document)) in documents.iter().enumerate() {
        let input = inputs.join(format!("{number:05}"));
        write_file(&input, document).unwrap();
        scan.arg(input);
    }
    let output = scan.output().unwrap();
    let results: Vec<Scanned> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| Scanned::of(&serde_json::from_str(line).unwrap()))
        .collect();
    assert_eq!(results.len(), documents.len());
    documents
        .iter()
        .zip(&results)
        .filter(|(_, result)| !is_said(result))
        .map(|((case, _), result)| format!("{case}: {result:?}"))
        .collect()
}

fn hashes_reported(directory: &Path, image: &Path, contents: &[u8], beyond: bool) -> Vec<String> {
    let input = directory.join("reported");
    write_file(&input, contents).unwrap();
    let options: &[&str] = if beyond {
        &["--every-match", "--unproved-extra-content"]
    } else {
        &["--every-match"]
    };
    let mut hashes: Vec<String> = comparison_report_objects(image, options, &input, directory)
        .unwrap()
        .iter()
        .skip(1)
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect();
    hashes.sort();
    hashes
}

fn sorted_hashes(objects: &[&[u8]]) -> Vec<String> {
    let mut hashes: Vec<String> = objects
        .iter()
        .map(|bytes| lowercase_hex(&Sha256::digest(bytes)))
        .collect();
    hashes.sort();
    hashes
}

fn hash_line(bytes: &[u8], name: &str) -> String {
    format!(
        "{}:{}:{name}\n",
        lowercase_hex(&Sha256::digest(bytes)),
        bytes.len()
    )
}

fn text(tag: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {tag}\n").into_bytes())
        .take(length)
        .collect()
}

fn marked(tag: &str, length: usize) -> Vec<u8> {
    let mut marked = text(tag, length);
    marked[length / 2..][..MARK.len()].copy_from_slice(MARK);
    marked
}

fn deciphered_as_a_package(stored: &[u8]) -> Vec<u8> {
    let stated = u64::from_le_bytes(stored[..8].try_into().unwrap());
    let mut plain = deciphered_blocks(&KEY_OF_THE_DEFAULT_PASSWORD, &stored[8..]);
    plain.truncate(usize::try_from(stated).unwrap_or(usize::MAX));
    plain
}

pub fn assert_a_document_is_scanned_decrypted(requirement: &str) {
    let plain = marked("a package", 4993);
    let small = text("a small stream", 300);
    let hash = hash_line(&plain, "Test.WholePackage");
    let (directory, compiled) = databases("default-password", &[("whole.hsb", &hash)]);
    let protected = default_password_document(&package(&plain), &[("Small", &small)]);

    let result = scanned(&directory, &compiled.image, &protected);
    assert_eq!(
        result.found,
        ["Test.Mark.UNOFFICIAL", "Test.WholePackage.UNOFFICIAL"],
        "{requirement}"
    );
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
    assert_eq!(
        hashes_reported(&directory, &compiled.image, &protected, false),
        sorted_hashes(&[&Information::default().bytes(), &plain, &small]),
        "{requirement}"
    );
    assert_eq!(
        hashes_reported(&directory, &compiled.image, &protected, true),
        sorted_hashes(&[
            &Information::default().bytes(),
            &plain,
            &small,
            &package(&plain),
        ]),
        "{requirement}: each reading once"
    );

    let harmless = default_password_document(&package(&text("harmless", 6000)), &[]);
    let result = scanned(&directory, &compiled.image, &harmless);
    assert_eq!(result.verdict, "incomplete", "{requirement}");
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");

    let workbook = zip_archive(&[
        Member::deflated("[Content_Types].xml", b"<Types/>"),
        Member::deflated("xl/worksheets/sheet1.xml", &marked("a sheet", 40_000)),
        Member::stored("xl/media/image1.bin", &text("a picture", 9000)),
    ]);
    let held = default_password_document(&package(&workbook), &[]);
    let result = scanned(&directory, &compiled.image, &held);
    assert_eq!(result.found, ["Test.Mark.UNOFFICIAL"], "{requirement}");
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");

    let salted = Information {
        salt_size: 100,
        key: KEY_WITH_A_SALT_OF_100_BYTES,
        ..Information::default()
    };
    let ciphered = [
        &4993u64.to_le_bytes()[..],
        &default_password_document::enciphered_blocks(&salted.key, &plain),
    ]
    .concat();
    let result = scanned(
        &directory,
        &compiled.image,
        &protected_document(&salted, &ciphered, &[]),
    );
    assert_eq!(result.found.len(), 2, "{requirement}: a longer salt");

    let beside_macros = default_password_document(&package(&plain), &[("WordDocument", &small)]);
    let result = scanned(&directory, &compiled.image, &beside_macros);
    assert_eq!(result.found.len(), 2, "{requirement}: beside macros");
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
}

pub fn assert_nothing_is_lost_beside_the_package(requirement: &str) {
    assert_what_two_readings_put_at_one_place_is_scanned_both_ways(requirement);
    assert_what_only_the_reference_reads_is_scanned_as_it_is_stored(requirement);
    assert_the_streams_of_a_hangul_document_are_still_inflated(requirement);
    let plain = text("a package", 5000);
    let beside = marked("a plain stream", 8192 + 8);
    let short = text("a short stream", 700);
    let hash = [
        hash_line(&beside, "Test.Beside"),
        hash_line(&short, "Test.Short"),
    ]
    .concat();
    let (directory, compiled) = databases("default-password-beside", &[("beside.hsb", &hash)]);
    let both = ["Test.Beside.UNOFFICIAL", "Test.Mark.UNOFFICIAL"];
    let all_three = [both[0], both[1], "Test.Short.UNOFFICIAL"];

    let protected = default_password_document(&package(&plain), &[("Beside", &beside)]);
    let result = scanned(&directory, &compiled.image, &protected);
    assert_eq!(result.found, both, "{requirement}");
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
    let information = Information::default().bytes();
    let noise = deciphered_as_a_package(&beside);
    assert_eq!(
        hashes_reported(&directory, &compiled.image, &protected, false),
        sorted_hashes(&[&information, &plain, &noise]),
        "{requirement}"
    );
    assert_eq!(
        hashes_reported(&directory, &compiled.image, &protected, true),
        sorted_hashes(&[&information, &plain, &noise, &beside, &package(&plain)]),
        "{requirement}"
    );

    let mut inflating = 9000u32.to_le_bytes().to_vec();
    inflating.extend(zlib(&marked("a compressed stream", 9000)));
    inflating.resize(8192, 0);
    let protected = default_password_document(&package(&plain), &[("Packed", &inflating)]);
    let result = scanned(&directory, &compiled.image, &protected);
    assert_eq!(result.found, ["Test.Mark.UNOFFICIAL"], "{requirement}");

    for ending_the_walk in [9, 15] {
        let breaking = text("a stream of an odd length", 4096 + 8 + ending_the_walk);
        let protected = document(&[
            ("EncryptionInfo", &information),
            ("Breaking", &breaking),
            ("EncryptedPackage", &package(&marked("behind it", 7000))),
            ("Beside", &beside),
            ("Short", &short),
        ]);
        let result = scanned(&directory, &compiled.image, &protected);
        assert_eq!(result.found, all_three, "{requirement}: {ending_the_walk}");
        assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
        assert_eq!(
            hashes_reported(&directory, &compiled.image, &protected, false),
            sorted_hashes(&[&information]),
            "{requirement}: {ending_the_walk}"
        );
    }

    let mut never_encrypted = 5000u64.to_le_bytes().to_vec();
    never_encrypted.extend(marked("a package never encrypted", 5000));
    never_encrypted.resize(5016, 0);
    let hash = hash_line(&never_encrypted, "Test.StoredPackage");
    let (stored_package, with_its_hash) =
        databases("default-password-stored-package", &[("stored.hsb", &hash)]);
    let protected = default_password_document(&never_encrypted, &[]);
    let result = scanned(&stored_package, &with_its_hash.image, &protected);
    assert_eq!(
        result.found,
        ["Test.Mark.UNOFFICIAL", "Test.StoredPackage.UNOFFICIAL"],
        "{requirement}: a package never encrypted"
    );
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");

    let stated = [text("cut to its length", 7008), vec![0; 16]].concat();
    let breaking = text("a stream of an odd length", 4096 + 8 + 9);
    let protected = document(&[
        ("EncryptionInfo", &information),
        ("Breaking", &breaking),
        ("EncryptedPackage", &package_stating(7008, &stated)),
    ]);
    for (length, name) in [(7008, "Test.Cut"), (7024, "Test.Whole")] {
        let hash = hash_line(&stated[..length], name);
        let (directory, compiled) = databases(
            &format!("default-password-{length}"),
            &[("length.hsb", &hash)],
        );
        let result = scanned(&directory, &compiled.image, &protected);
        assert_eq!(
            result.found,
            [format!("{name}.UNOFFICIAL")],
            "{requirement}"
        );
        assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
    }

    let hidden_behind = package_stating(4500, &marked("behind the length", 12_000));
    let protected = default_password_document(&hidden_behind, &[]);
    let result = scanned(&directory, &compiled.image, &protected);
    assert_eq!(result.found, ["Test.Mark.UNOFFICIAL"], "{requirement}");
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

type Built<'b> = &'b dyn Fn(usize) -> Vec<u8>;
type Named = (&'static str, Vec<u8>);

fn agile_information() -> Vec<u8> {
    let mut agile = [4u16, 4, 0x40, 0].map(u16::to_le_bytes).concat();
    agile.extend(b"<?xml version=\"1.0\"?><encryption/>");
    agile.resize(700, b' ');
    agile
}

fn documents_not_decrypted() -> Vec<Named> {
    let ciphered = package(&text("a package", 6000));
    let stating = |information: Information| protected_document(&information, &ciphered, &[]);
    let wrong_hash = Information {
        hash: [0x5a; 32],
        ..Information::default()
    };
    vec![
        (
            "another password",
            stating(Information {
                key: KEY_OF_ANOTHER_PASSWORD,
                ..Information::default()
            }),
        ),
        ("a wrong verifier", stating(wrong_hash)),
        (
            "a longer key",
            stating(Information {
                algorithm: 0x6610,
                key_bits: 256,
                ..Information::default()
            }),
        ),
        (
            "another cipher",
            stating(Information {
                flags: 4,
                header_flags: 4,
                algorithm: 0x6801,
                ..Information::default()
            }),
        ),
        (
            "the encryption newer versions write",
            document(&[
                ("EncryptionInfo", &agile_information()),
                ("EncryptedPackage", &ciphered),
            ]),
        ),
    ]
}

fn packages_not_decrypted_whole() -> Vec<Named> {
    let plain = text("a package", 6000);
    let whole = default_password_document(&package(&plain), &[]);
    let chain_cut_short = {
        let mut cut = whole.clone();
        let table = u32::from_le_bytes(cut[0x4c..0x50].try_into().unwrap());
        let table = SECTOR * (usize::try_from(table).unwrap() + 1);
        let package_at = cut[SECTOR + 2 * 128 + 116..][..4].try_into().unwrap();
        let package_at = usize::try_from(u32::from_le_bytes(package_at)).unwrap();
        let ended = table + 4 * (package_at + 9);
        cut[ended..ended + 4].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        cut
    };
    let (start, size) = chain_of_an_entry(&whole, 1);
    let information_cut_short = with_an_entry_changed(
        whole,
        1,
        EntryChange {
            chain: Some((start, size + 1000)),
            ..EntryChange::default()
        },
    );
    vec![
        ("a chain cut short", chain_cut_short),
        ("information cut short", information_cut_short),
        (
            "more stated than held",
            default_password_document(&package_stating(7000, &plain), &[]),
        ),
        (
            "too short to state its length",
            default_password_document(&[0; 7], &[]),
        ),
        ("an empty package", default_password_document(&[], &[])),
        (
            "information and no package",
            document(&[
                ("EncryptionInfo", &Information::default().bytes()),
                ("Notes", &plain),
            ]),
        ),
        (
            "a package and no information",
            document(&[("EncryptedPackage", &package(&plain)), ("Notes", &plain)]),
        ),
        (
            "a package and nothing else",
            document(&[("EncryptedPackage", &package(&plain))]),
        ),
    ]
}

pub fn assert_a_protected_document_is_named(requirement: &str) {
    let (directory, compiled) = databases("default-password-named", &[]);
    for (case, document) in documents_not_decrypted()
        .into_iter()
        .chain(packages_not_decrypted_whole())
    {
        let result = scanned(&directory, &compiled.image, &document);
        assert!(
            result.is_named_encrypted(),
            "{requirement}: {case}: {result:?}"
        );
        assert_ne!(result.verdict, "clean", "{requirement}: {case}");
    }
    let ordinary = document(&[("One", &text("one", 900)), ("Two", &text("two", 9000))]);
    let result = scanned(&directory, &compiled.image, &ordinary);
    assert_eq!(result.verdict, "clean", "{requirement}: an ordinary file");
}

fn work_on(directory: &Path, image: &Path, document: &[u8]) -> f64 {
    let input = directory.join("measured");
    write_file(&input, document).unwrap();
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(&input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_f64().unwrap()
}

#[test]
fn work_on_a_document_the_default_password_opens_grows_with_the_file() {
    const MOST_GROWTH_WHEN_DOUBLED: f64 = 2.3;
    let (directory, compiled) = databases("default-password-work", &[]);
    let many_members = |members: usize| {
        let members: Vec<Member> = (0..members)
            .map(|number| Member::stored(&format!("{number}.txt"), &text("a member", 300)))
            .collect();
        default_password_document(&package(&zip_archive(&members)), &[])
    };
    let one_stream = |kilobytes: usize| {
        default_password_document(&package(&text("a package", kilobytes * 1024)), &[])
    };
    let unending_name = |kilobytes: usize| {
        let mut document = default_password_document(&vec![0xff; kilobytes * 1024], &[]);
        document[INFORMATION_AT + 44..].fill(0xff);
        document
    };
    let long_information = Information {
        provider: "x".repeat(2100),
        ..Information::default()
    }
    .bytes();
    let many_storages = |storages: usize| {
        let held = package(&text("a package", 5000));
        the_same_document_in_storages(storages, &long_information, &held)
    };
    let many_pairs = |streams: usize| {
        let held = package(&text("a package", 5000));
        let mut both = Vec::new();
        for _ in 0..streams {
            both.push(("EncryptionInfo", long_information.as_slice()));
            both.push(("EncryptedPackage", held.as_slice()));
        }
        document(&both)
    };
    let cases: [(&str, Built<'_>, usize); 5] = [
        ("storages with information each", &many_storages, 50),
        ("information and packages in one storage", &many_pairs, 50),
        ("members of a package", &many_members, 500),
        ("the bytes of a package", &one_stream, 1000),
        ("a provider name without an end", &unending_name, 1000),
    ];
    for (case, built, size) in cases {
        let least = work_on(&directory, &compiled.image, &built(size));
        let more = work_on(&directory, &compiled.image, &built(2 * size));
        let growth = more / least;
        println!("{case}: {least} units, then {more}");
        assert!(
            growth <= MOST_GROWTH_WHEN_DOUBLED,
            "{case}: twice the file took {growth} times the work"
        );
    }
}

#[test]
fn a_document_stating_a_salt_of_four_gigabytes_ends_at_the_scan_work_limit() {
    let (directory, compiled) = databases("default-password-salt", &[]);
    let salted = Information {
        salt_size: u32::MAX,
        ..Information::default()
    };
    let document = protected_document(&salted, &package(&text("a package", 6000)), &[]);
    let input = directory.join("salted");
    write_file(&input, &document).unwrap();
    let result = native_scan(&compiled.image, &["--limits.scan-work=1s"], &input).unwrap();
    assert_eq!(result["verdict"], "incomplete", "{result}");
}
