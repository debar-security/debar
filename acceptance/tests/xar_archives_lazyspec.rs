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
fn a_document_of_elements_in_the_table_is_scanned_and_named() {
    const REQUIREMENT: &str =
        "The Table Of Contents Of A XAR Archive Is Scanned As An Object Of Its Own";
    let (directory, compiled) = databases("xar-documents-in-the-table", &[]);
    for (named, encoding, before, root, inside) in [
        ("exactly as written", "UTF-8", "", "<xar>", ""),
        (
            "a namespace further out",
            "UTF-8",
            "",
            "<xar xmlns=\"u\">",
            "",
        ),
        (
            "characters that are not known",
            "Shift_JIS",
            "",
            "<xar>",
            "",
        ),
        (
            "a section that ends in pieces",
            "UTF-8",
            "",
            "<xar>",
            "<![CDATA[]]]]><![CDATA[>]]>",
        ),
        (
            "a namespace that is not written",
            "UTF-8",
            "",
            "<xar>",
            "<b xmlns:xmlns=\"u\"/>",
        ),
        ("a document type", "UTF-8", "<!DOCTYPE xar>", "<xar>", ""),
    ] {
        let of = |word: &str| {
            let table = format!(
                "<?xml version=\"1.0\" encoding=\"{encoding}\"?>{before}{root}\
                 <subdoc><a>{inside}{word}</a></subdoc><toc></toc></xar>"
            );
            let packed = archive(table.as_bytes(), FIRST).unwrap();
            scanned(&directory, &compiled.image, &packed)
        };
        assert_eq!(
            of("MEMBER&#66;ODY").detections,
            [MEMBER],
            "{REQUIREMENT}: {named}"
        );
        assert_eq!(
            of("ANOTHER").limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}: {named}"
        );
    }
    let short = b"<xar><subdoc xmlns='u'><b></b></subdoc><toc></toc></xar>";
    let short = archive(short, FIRST).unwrap();
    assert_eq!(
        scanned(&directory, &compiled.image, &short).verdict,
        "incomplete",
        "{REQUIREMENT}: a short document"
    );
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
                &["damaged-structure"],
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
    let packed_first = Method::LzmaAlone.packed(FIRST).unwrap();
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
            Layout::of(first(0), &[FIRST, &packed, &packed_first, ticket]).case(
                "two packed files and a ticket after the last file",
                &[FIRST],
                &[
                    &[&packed[..], &packed_first, ticket].concat(),
                    SECOND,
                    FIRST,
                    ticket,
                ],
                &[],
            ),
            Layout::of(first(0), &[FIRST, &packed[..packed.len() - 4]]).case(
                "a packed file that breaks off after the last file",
                &[FIRST],
                &[&packed[..packed.len() - 4], SECOND],
                &["damaged-structure"],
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
fn a_packed_file_that_is_said_to_be_something_else_is_unpacked() {
    const REQUIREMENT: &str =
        "What Else A XAR Archive Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("xar-said-to-be-something-else", &[]);
    let packed = Method::Zlib.packed(SECOND).unwrap();
    let first = |offset| file("a", &stored(at(offset, FIRST, FIRST.len())));
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            Layout::of(
                format!(
                    "<checksum style=\"sha1\"><offset>0</offset><size>{}</size></checksum>",
                    packed.len()
                ) + &first(packed.len()),
                &[&packed, FIRST],
            )
            .case(
                "a packed file said to be a checksum",
                &[FIRST],
                &[&packed, SECOND],
                &[],
            ),
            Layout::of(
                file(
                    "b",
                    &data(
                        "data",
                        at(0, &packed[..packed.len() - 4], 400),
                        "application/x-own",
                    ),
                ),
                &[&packed[..packed.len() - 4]],
            )
            .case(
                "a packed file that breaks off, of an unknown encoding",
                &[&packed[..packed.len() - 4]],
                &[SECOND],
                &["damaged-structure"],
            ),
        ],
    );
}

#[test]
fn a_xar_archive_whose_table_of_contents_is_not_in_the_plain_form_is_read_all_the_same_and_always_named()
 {
    const REQUIREMENT: &str = "A XAR Archive Whose Table Of Contents Is Not In The Plain Form Is Read All The Same, And Always Named";
    const DECLARED: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
    let (directory, compiled) = databases("xar-plain-form", &[]);
    let member = data(
        "data",
        at(0, HOLDING, HOLDING.len()),
        "application/octet-stream",
    );
    let plain = format!(
        "{DECLARED}\n<xar>\n <subdoc subdoc_name=\"a\">&lt;a&gt;b&#13;&lt;/a&gt;</subdoc>\n <toc>\n  \
         <signature style=\"RSA\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
         <X509Data/></KeyInfo></signature>\n  \
         <file id=\"1\"><name enctype=\"base64\">4oKs</name>{member}</file>\n </toc>\n</xar>\n"
    );
    let scanned_with = |table: &[u8], heap: &[u8]| {
        scanned(&directory, &compiled.image, &archive(table, heap).unwrap())
    };
    let harmless = HOLDING.to_ascii_lowercase();
    let many_names = (0..260)
        .map(|at| format!("<e{at}/>"))
        .collect::<Vec<_>>()
        .concat();
    let seen = scanned_with(plain.as_bytes(), &harmless);
    assert_eq!(seen.verdict, "clean", "{REQUIREMENT}: {:?}", seen.left_out);
    for (named, part, instead) in [
        ("another declaration", "UTF-8", "utf-8"),
        ("a declaration in single quotes", "\"1.0\"", "'1.0'"),
        ("no declaration", DECLARED, ""),
        ("a document type", "\n<xar>", "<!DOCTYPE xar><xar>"),
        ("a comment", "\n<xar>", "<!-- a --><xar>"),
        ("an instruction", "\n<xar>", "<?a b?><xar>"),
        ("a section of character data", "4oKs", "<![CDATA[4oKs]]>"),
        ("a namespace", "<xar>", "<xar xmlns=\"u\">"),
        ("a namespace with a prefix", "<xar>", "<xar xmlns:a=\"u\">"),
        ("an address of XML's own", "2000/09/xmldsig#", "2000/xmlns/"),
        ("an attribute with a prefix", "<file id", "<file xml:id"),
        ("an attribute in single quotes", "id=\"1\"", "id='1'"),
        (
            "a letter by its number",
            "<file id=\"1\"",
            "<file id=\"&#49;\"",
        ),
        (
            "a letter that is not ASCII in a name",
            "<name ",
            "<n\u{e9}/><name ",
        ),
        ("an element in a document", "&lt;a&gt;b", "<a/>b"),
        ("a line end in a document", "&lt;a&gt;b", "\r\nb"),
        ("a space around a number", "<offset>0", "<offset> 0"),
        ("an element beside the table", " <toc>", "<a/><toc>"),
        ("more names than a table has", "4oKs", &many_names),
        ("a space in a tag's end", "</toc>", "</toc >"),
        ("more after the table", "</xar>\n", "</xar><!---->"),
    ] {
        let table = plain.replacen(part, instead, 1);
        assert_ne!(table, plain, "{REQUIREMENT}: {named}");
        let seen = scanned_with(table.as_bytes(), HOLDING);
        assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}: {named}");
        let seen = scanned_with(table.as_bytes(), &harmless);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {named}");
        assert_eq!(
            seen.limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}: {named}"
        );
    }
    let in_utf_16: Vec<u8> = std::iter::once(0xfeff)
        .chain(plain.replacen("UTF-8", "UTF-16", 1).encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let seen = scanned_with(&in_utf_16, HOLDING);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}: in UTF-16");
    let seen = scanned_with(&in_utf_16, &harmless);
    assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: in UTF-16");
}

#[test]
fn a_xar_archive_that_is_cut_short_or_damaged_is_scanned_as_far_as_it_is_read_and_named() {
    const REQUIREMENT: &str =
        "A XAR Archive That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named";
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

fn stored(place: Place) -> String {
    data("data", place, Method::Stored.style())
}

fn noise(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()[1]
    })
    .take(length)
    .collect()
}

fn with_a_header(
    header_length: u16,
    packed_table_longer_by: i64,
    files: &str,
    heap: &[&[u8]],
) -> (Vec<u8>, Vec<u8>) {
    let table = table_of_contents(files);
    let mut archive = archive(&table, &heap.concat()).unwrap();
    let declared = i64::try_from(zlib(&table).unwrap().len()).unwrap() + packed_table_longer_by;
    archive[4..6].copy_from_slice(&header_length.to_be_bytes());
    archive[8..16].copy_from_slice(&declared.to_be_bytes());
    let more = usize::from(header_length - HEADER_BYTES);
    archive.splice(
        usize::from(HEADER_BYTES)..usize::from(HEADER_BYTES),
        std::iter::repeat_n(b'h', more),
    );
    (table, archive)
}

#[test]
fn a_header_that_is_longer_or_gives_another_length_for_the_table_hides_nothing() {
    const REQUIREMENT: &str =
        "What Else A XAR Archive Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("xar-headers", &[]);
    let first = file("a", &stored(at(0, FIRST, FIRST.len())));
    let mut cases = Vec::new();
    for (named, header_length, longer_by, is_read_by_the_reference) in [
        ("a longer header", HEADER_BYTES + 12, 0, true),
        (
            "a table given as shorter than it is",
            HEADER_BYTES,
            -9,
            false,
        ),
        (
            "a table given as longer than the archive",
            HEADER_BYTES,
            1 << 40,
            false,
        ),
    ] {
        let (table, archive) = with_a_header(header_length, longer_by, &first, &[FIRST]);
        let header = vec![b'h'; usize::from(header_length - HEADER_BYTES)];
        let both = vec![table, FIRST.to_vec()];
        let (by_the_reference, mut by_debar_alone) = if is_read_by_the_reference {
            (both, Vec::new())
        } else {
            (Vec::new(), both)
        };
        if !header.is_empty() {
            by_debar_alone.push(header);
        }
        cases.push(Case {
            named,
            archive,
            by_the_reference,
            by_debar_alone,
            limits_named: if is_read_by_the_reference {
                &[]
            } else {
                &["damaged-structure"]
            },
        });
    }
    check(REQUIREMENT, &directory, &compiled.image, &cases);
    let (_, archive) = with_a_header(HEADER_BYTES, 3, &first, &[FIRST, SECOND]);
    let found = members_reported(&objects(&directory, &compiled.image, &archive, &[UNPROVED]));
    for contents in digests(&owned(&[
        FIRST,
        &[FIRST, SECOND].concat()[3..FIRST.len() + 3],
    ])) {
        assert!(found.contains(&contents), "{REQUIREMENT}");
    }
}

#[test]
fn a_member_whose_place_or_length_is_not_that_of_its_data_is_scanned_and_named() {
    const REQUIREMENT: &str =
        "A XAR Archive That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named";
    let (directory, compiled) = databases("xar-places", &[]);
    let zlibbed = Method::Zlib.packed(SECOND).unwrap();
    let lzma = Method::LzmaAlone.packed(SECOND).unwrap();
    let long = noise(5_000);
    let long_packed = Method::Zlib.packed(&long).unwrap();
    let member = |method: Method, offset, length, size| {
        file(
            "a",
            &data(
                "data",
                Place {
                    offset,
                    length,
                    size,
                },
                method.style(),
            ),
        )
    };
    let first = |offset| member(Method::Stored, offset, FIRST.len(), FIRST.len());
    let damaged: &[&str] = &["damaged-structure"];
    let mut other_dictionary = lzma.clone();
    other_dictionary[1..5].fill(0xff);
    let mut shorter = lzma.clone();
    shorter[5..13].copy_from_slice(&9u64.to_le_bytes());
    let cut = lzma.len() - 4;
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            Layout::of(
                member(Method::Zlib, 0, long_packed.len() - 9, long.len()),
                &[&long_packed],
            )
            .case("a length some bytes too small", &[&long], &[], &[]),
            Layout::of(member(Method::Stored, 0, 400, 400), &[FIRST]).case(
                "a length past the end",
                &[FIRST],
                &[],
                damaged,
            ),
            Layout::of(
                member(Method::Zlib, 0, zlibbed.len() + 3, SECOND.len())
                    + &first(zlibbed.len() + 3),
                &[&zlibbed, b"zzz", FIRST],
            )
            .case("three bytes after its data", &[SECOND, FIRST], &[], &[]),
            Layout::of(
                member(Method::Stored, FIRST.len(), 9, 9) + &first(0),
                &[FIRST],
            )
            .case("a place at the end", &[], &[FIRST], damaged),
            Layout::of(
                member(Method::LzmaAlone, FIRST.len(), 6, 9) + &first(0),
                &[FIRST, b"zzzzzz"],
            )
            .case(
                "too little for a header of LZMA",
                &[],
                &[b"zzzzzz", FIRST],
                damaged,
            ),
            Layout::of(
                member(Method::LzmaAlone, 0, lzma.len(), SECOND.len()) + &first(lzma.len()),
                &[&other_dictionary, FIRST],
            )
            .case(
                "a dictionary larger than any",
                &[FIRST],
                &[&other_dictionary],
                damaged,
            ),
            Layout::of(
                member(Method::LzmaAlone, 0, cut, SECOND.len()) + &first(cut),
                &[&lzma[..cut], FIRST],
            )
            .case(
                "LZMA data that breaks off",
                &[&SECOND[..34], FIRST],
                &[],
                damaged,
            ),
            Layout::of(member(Method::LzmaAlone, 0, shorter.len(), 9), &[&shorter]).case(
                "LZMA data that goes on after the length it gives",
                &[&SECOND[..9]],
                &[&shorter[27..]],
                &[],
            ),
        ],
    );
}

#[test]
fn an_empty_file_and_one_in_an_encoding_that_is_another_name_no_limit() {
    const REQUIREMENT: &str =
        "What Else A XAR Archive Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("xar-encodings", &[]);
    let first = file("a", &stored(at(0, FIRST, FIRST.len())));
    let member = |packed: &[u8], size, style: &str| {
        first.clone() + &file("b", &data("data", at(FIRST.len(), packed, size), style))
    };
    let empty = Method::Zlib.packed(b"").unwrap();
    let bzip2 = Method::Bzip2.packed(SECOND).unwrap();
    let xz = Method::Xz.packed(SECOND).unwrap();
    let zlibbed = Method::Zlib.packed(SECOND).unwrap();
    let signature = |length: usize| {
        first.clone()
            + &format!(
                "<signature><offset>{}</offset><size>{length}</size></signature>",
                FIRST.len()
            )
    };
    let certificate = [&b"\x30\x82"[..], &noise(4_000)].concat();
    let own = "application/x-own";
    check(
        REQUIREMENT,
        &directory,
        &compiled.image,
        &[
            Layout::of(member(&empty, 0, Method::Zlib.style()), &[FIRST, &empty]).case(
                "an empty file",
                &[FIRST],
                &[&empty],
                &[],
            ),
            Layout::of(member(&bzip2, 900, own), &[FIRST, &bzip2]).case(
                "bzip2 under another name",
                &[FIRST, &bzip2],
                &[],
                &[],
            ),
            Layout::of(member(&xz, 900, own), &[FIRST, &xz]).case(
                "xz under another name",
                &[FIRST, &xz],
                &[],
                &[],
            ),
            Layout::of(member(SECOND, SECOND.len(), own), &[FIRST, SECOND]).case(
                "stored under another name",
                &[FIRST, SECOND],
                &[],
                &[],
            ),
            Layout::of(
                member(&zlibbed, zlibbed.len(), Method::Stored.style()),
                &[FIRST, &zlibbed],
            )
            .case(
                "a stored file that is itself zlib data",
                &[FIRST, &zlibbed],
                &[SECOND],
                &[],
            ),
            Layout::of(
                member(&zlibbed[..zlibbed.len() - 6], zlibbed.len() - 6, own),
                &[FIRST, &zlibbed[..zlibbed.len() - 6]],
            )
            .case(
                "a stored file that only starts as zlib data",
                &[FIRST, &zlibbed[..zlibbed.len() - 6]],
                &[],
                &[],
            ),
            Layout::of(signature(certificate.len()), &[FIRST, &certificate]).case(
                "a long signature",
                &[FIRST],
                &[&certificate],
                &[],
            ),
            Layout::of(
                signature(4_000) + &stored(at(FIRST.len() + 4_000, FIRST, FIRST.len())),
                &[FIRST, &noise(4_000), FIRST],
            )
            .case(
                "a long signature that is none",
                &[FIRST, FIRST],
                &[&noise(4_000)],
                &["damaged-structure"],
            ),
        ],
    );
}

#[test]
fn a_xar_archive_is_not_opened_where_the_signature_databases_switch_its_reading_off() {
    const REQUIREMENT: &str =
        "A XAR Archive Is Not Opened Where The Signature Databases Switch Its Reading Off";
    let (directory, compiled) = databases("xar-off", &[("daily.cfg", "ARCHIVE:0x7FFFF\n")]);
    let packed = Members::holding(&[(Method::Zlib, HOLDING)])
        .unwrap()
        .archive()
        .unwrap();
    let seen = scanned(&directory, &compiled.image, &packed);
    assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}");
    assert_eq!(seen.left_out, ["xar-archive"], "{REQUIREMENT}");
}
