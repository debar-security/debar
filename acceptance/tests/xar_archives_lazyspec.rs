#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::xar_archive::{
    HEADER_BYTES, Members, Method, Place, archive, archive_around, data, file, table_of_contents,
    zlib,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:78617221:XAR:CL_TYPE_ANY:CL_TYPE_XAR\n\
                          0:0:425a68:BZip2:CL_TYPE_ANY:CL_TYPE_BZ\n\
                          0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ\n";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const HOLDING: &[u8] = b"MEMBERBODY of an archived file";
const FIRST: &[u8] = b"the first archived file";
const SECOND: &[u8] = b"the second archived file, a longer one";
const CHECKSUM: [u8; 20] = [0xc5; 20];
const UNPROVED: &str = "--unproved-extra-content";

fn databases(test: &str, more: &[(&str, &str)]) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)]
        .iter()
        .chain(more)
    {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Json> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn members_reported(found: &[Json]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    left_out: Vec<String>,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let record = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    let mut limits_named = texts("findings", "limit");
    limits_named.dedup();
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named,
        left_out: texts("findings", "what"),
    }
}

fn digests(contents: &[Vec<u8>]) -> Vec<String> {
    contents
        .iter()
        .map(|contents| lowercase_hex(&Sha256::digest(contents)))
        .collect()
}

struct Case {
    named: &'static str,
    archive: Vec<u8>,
    by_the_reference: Vec<Vec<u8>>,
    by_debar_alone: Vec<Vec<u8>>,
    limits_named: &'static [&'static str],
}

fn owned(contents: &[&[u8]]) -> Vec<Vec<u8>> {
    contents.iter().map(|bytes| bytes.to_vec()).collect()
}

fn check(requirement: &str, directory: &Path, image: &Path, cases: &[Case]) {
    for case in cases {
        let named = case.named;
        let proved = members_reported(&objects(directory, image, &case.archive, &[]));
        assert_eq!(
            proved,
            digests(&case.by_the_reference),
            "{requirement}: {named}"
        );
        let mut every = members_reported(&objects(directory, image, &case.archive, &[UNPROVED]));
        let mut expected = digests(&case.by_the_reference);
        expected.extend(digests(&case.by_debar_alone));
        every.sort();
        expected.sort();
        assert_eq!(
            every, expected,
            "{requirement}: {named}, with extra content"
        );
        let seen = scanned(directory, image, &case.archive);
        assert_eq!(
            seen.limits_named, case.limits_named,
            "{requirement}: {named}"
        );
        let verdict = if case.limits_named.is_empty() {
            "clean"
        } else {
            "incomplete"
        };
        assert_eq!(seen.verdict, verdict, "{requirement}: {named}");
    }
}

struct Layout {
    encoding: &'static str,
    files: String,
    heap: Vec<u8>,
}

impl Layout {
    fn of(files: String, heap: &[&[u8]]) -> Self {
        Self {
            encoding: "UTF-8",
            files,
            heap: heap.concat(),
        }
    }

    fn declared_in(self, encoding: &'static str) -> Self {
        Self { encoding, ..self }
    }

    fn case(
        &self,
        named: &'static str,
        by_the_reference: &[&[u8]],
        by_debar_alone: &[&[u8]],
        limits_named: &'static [&'static str],
    ) -> Case {
        let table = String::from_utf8(table_of_contents(&self.files))
            .unwrap()
            .replacen("UTF-8", self.encoding, 1)
            .into_bytes();
        let archive = archive(&table, &self.heap).unwrap();
        let mut in_order = vec![table];
        in_order.extend(owned(by_the_reference));
        Case {
            named,
            archive,
            by_the_reference: in_order,
            by_debar_alone: owned(by_debar_alone),
            limits_named,
        }
    }
}

fn at(offset: usize, contents: &[u8], size: usize) -> Place {
    Place {
        offset,
        length: contents.len(),
        size,
    }
}

#[test]
fn the_table_of_contents_of_a_xar_archive_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "The Table Of Contents Of A XAR Archive Is Scanned As An Object Of Its Own";
    let (directory, compiled) = databases("xar-table", &[]);
    let members = Members::holding(&[(Method::Zlib, FIRST)]).unwrap();
    let table = String::from_utf8(table_of_contents(&members.files))
        .unwrap()
        .replace("<toc>", "<subdoc><a>MEMBERBODY</a></subdoc>\n<toc>")
        .into_bytes();
    let packed = archive(&table, &members.heap).unwrap();
    let found = objects(&directory, &compiled.image, &packed, &[]);
    assert_eq!(
        members_reported(&found),
        digests(&owned(&[&table, b"<a>MEMBERBODY</a>", FIRST])),
        "{REQUIREMENT}"
    );
    assert_eq!(found[1]["depth"], 1, "{REQUIREMENT}");
    assert_eq!(detections(&found[1]), [MEMBER], "{REQUIREMENT}");
    assert_eq!(detections(&found[2]), [MEMBER], "{REQUIREMENT}");
}

#[test]
fn the_files_in_a_xar_archive_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "The Files In A XAR Archive Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("xar-files", &[]);
    for method in Method::ALL {
        let members =
            Members::holding(&[(Method::Zlib, FIRST), (method, HOLDING), (method, SECOND)])
                .unwrap();
        let packed = members.archive().unwrap();
        let found = objects(&directory, &compiled.image, &packed, &[]);
        let is_unpacked_deeper = matches!(method, Method::Bzip2 | Method::Xz);
        let as_handed_on = |contents: &[u8]| {
            if is_unpacked_deeper {
                method.packed(contents).unwrap()
            } else {
                contents.to_vec()
            }
        };
        assert_eq!(
            members_reported(&found),
            digests(&[
                table_of_contents(&members.files),
                FIRST.to_vec(),
                as_handed_on(HOLDING),
                as_handed_on(SECOND),
            ]),
            "{REQUIREMENT}: {method:?}"
        );
        let holding = found
            .iter()
            .find(|object| object["sha256"] == digests(&owned(&[HOLDING]))[0])
            .unwrap();
        assert_eq!(detections(holding), [MEMBER], "{REQUIREMENT}: {method:?}");
        assert_eq!(
            holding["depth"],
            1 + u32::from(is_unpacked_deeper),
            "{REQUIREMENT}: {method:?}"
        );
        let seen = scanned(&directory, &compiled.image, &packed);
        assert_eq!(seen.verdict, "detected", "{REQUIREMENT}: {method:?}");
        assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}: {method:?}");
        assert_eq!(
            seen.limits_named,
            Vec::<String>::new(),
            "{REQUIREMENT}: {method:?}"
        );
    }
    let first = data("ea", at(0, FIRST, FIRST.len()), Method::Stored.style());
    let second = data(
        "data",
        at(FIRST.len(), SECOND, SECOND.len()),
        Method::Stored.style(),
    );
    let some_fields = "<data><length>4</length><offset>0</offset></data>";
    let no_number = first.replacen(&format!("<length>{}", FIRST.len()), "<length>many", 1);
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            Layout::of(file("a", &(first.clone() + &second)), &[FIRST, SECOND]).case(
                "an extended attribute",
                &[FIRST, SECOND],
                &[],
                &[],
            ),
            Layout::of(
                file("\u{1b}$B<!--\u{1b}(B", &first) + &file("c", &second),
                &[FIRST, SECOND],
            )
            .declared_in("ISO-2022-JP")
            .case(
                "opening marks among the Kanji of a name",
                &[FIRST, SECOND],
                &[],
                &[],
            ),
            Layout::of(
                file("a", &first) + &file("b", some_fields) + &file("c", &second),
                &[FIRST, SECOND],
            )
            .case("some of the fields", &[FIRST], &[SECOND], &[]),
            Layout::of(
                file("a", &no_number) + &file("c", &second),
                &[FIRST, SECOND],
            )
            .case("no number", &[], &[FIRST, SECOND], &["damaged-structure"]),
        ],
    );
}

#[test]
fn what_else_a_xar_archive_holds_is_scanned_in_native_mode_as_extra_content() {
    const REQUIREMENT: &str =
        "What Else A XAR Archive Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("xar-extra", &[]);
    let checksum = "<checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>";
    let packed = Method::Zlib.packed(SECOND).unwrap();
    let first = |offset| {
        file(
            "a",
            &data(
                "data",
                at(offset, FIRST, FIRST.len()),
                Method::Stored.style(),
            ),
        )
    };
    let odd = |style| {
        file(
            "b",
            &data("data", at(FIRST.len(), &packed, SECOND.len()), style),
        )
    };
    let unknown = b"packed in a way of its own";
    let ticket = b"t8lr and what a notary wrote";
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            Layout::of(checksum.to_owned() + &first(20), &[&CHECKSUM, FIRST]).case(
                "a checksum",
                &[FIRST],
                &[&CHECKSUM],
                &[],
            ),
            Layout::of(first(packed.len()), &[&packed, FIRST]).case(
                "a deleted file",
                &[FIRST],
                &[&packed, SECOND],
                &["damaged-structure"],
            ),
            Layout::of(first(0), &[FIRST, ticket]).case(
                "a ticket after the last file",
                &[FIRST],
                &[ticket],
                &[],
            ),
            Layout::of(first(0), &[FIRST, &packed, ticket]).case(
                "a packed file and a ticket after the last file",
                &[FIRST],
                &[&[&packed[..], ticket].concat(), SECOND, ticket],
                &[],
            ),
            Layout::of(first(0), &[FIRST, &[0; 512]]).case("zeros", &[FIRST], &[], &[]),
            Layout::of(first(0) + &odd("application/zlib"), &[FIRST, &packed]).case(
                "an unknown encoding that is a known one",
                &[FIRST, &packed],
                &[SECOND],
                &[],
            ),
            Layout::of(
                first(0)
                    + &file(
                        "b",
                        &data("data", at(FIRST.len(), unknown, 400), "application/x-own"),
                    ),
                &[FIRST, unknown],
            )
            .case(
                "an unknown encoding",
                &[FIRST, unknown],
                &[],
                &["undecoded-compression"],
            ),
        ],
    );
}

#[test]
fn a_xar_archive_that_is_cut_short_or_damaged_is_scanned_as_far_as_it_is_read_and_named() {
    const REQUIREMENT: &str = "A XAR Archive That Is Cut Short Or Damaged Is Scanned As Far As It \
                               Is Read, And Named";
    let (directory, compiled) = databases("xar-damaged", &[]);
    let long: Vec<u8> = (0..4_000u32)
        .flat_map(|line| format!("line {line} of a long file\n").into_bytes())
        .collect();
    let whole = Members::holding(&[(Method::Zlib, HOLDING), (Method::Zlib, &long)]).unwrap();
    let packed = whole.archive().unwrap();
    let table = table_of_contents(&whole.files);
    let packed_table = zlib(&table).unwrap();
    let cut_in_the_table = archive_around(&packed_table, table.len(), b"")
        [..usize::from(HEADER_BYTES) + packed_table.len() - 5]
        .to_vec();
    let cut_in_a_file = packed[..packed.len() - 900].to_vec();
    let mut damaged = packed.clone();
    let in_the_long_file = packed.len() - 900;
    damaged[in_the_long_file..in_the_long_file + 8].fill(0xff);
    let broken_table = [
        &table[..table.len() - "</toc></xar>".len()],
        b"<&></toc></xar>",
    ]
    .concat();
    let broken = archive(&broken_table, &whole.heap).unwrap();
    for (named, archive, holds_a_detection) in [
        ("cut in its table of contents", &cut_in_the_table, false),
        ("cut in a file", &cut_in_a_file, true),
        ("damaged in a file", &damaged, true),
        ("damaged in its table of contents", &broken, true),
    ] {
        let seen = scanned(&directory, &compiled.image, archive);
        assert_eq!(
            seen.detections,
            vec![MEMBER; usize::from(holds_a_detection)],
            "{REQUIREMENT}: {named}"
        );
        assert_eq!(
            seen.limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}: {named}"
        );
        let every = objects(&directory, &compiled.image, archive, &[UNPROVED]);
        assert!(
            members_reported(&every).len() > usize::from(holds_a_detection),
            "{REQUIREMENT}: {named}"
        );
    }
    let cut = objects(&directory, &compiled.image, &cut_in_a_file, &[]);
    assert_eq!(cut.len(), 4, "{REQUIREMENT}");
    assert_eq!(
        objects(&directory, &compiled.image, &damaged, &[]).len(),
        3,
        "{REQUIREMENT}"
    );
}

#[test]
fn a_xar_archive_is_not_opened_where_the_signature_databases_switch_its_reading_off() {
    const REQUIREMENT: &str = "A XAR Archive Is Not Opened Where The Signature Databases Switch \
                               Its Reading Off";
    let (directory, compiled) = databases("xar-off", &[("daily.cfg", "ARCHIVE:0x7FFFF\n")]);
    let packed = Members::holding(&[(Method::Zlib, HOLDING)])
        .unwrap()
        .archive()
        .unwrap();
    let seen = scanned(&directory, &compiled.image, &packed);
    assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}");
    assert_eq!(seen.left_out, ["xar-archive"], "{REQUIREMENT}");
}
