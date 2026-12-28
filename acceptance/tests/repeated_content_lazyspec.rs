#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;
#[path = "builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;

use std::io::Write as _;
use std::path::PathBuf;

use acceptance::cabinet::{Compression as CabinetCompression, File, Folder, cabinet};
use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::ole2_document::{LARGE_SECTOR_BYTES, Node, ole2_document_in_sectors_of};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{ScratchDirectory, compile, lowercase_hex, scratch_directory, write_file};
use autoit_script::{Member as ScriptMember, PLAIN_SCRIPT, Version, autoit_archive};
use flate2::Compression;
use flate2::write::GzEncoder;
use md5::{Digest as _, Md5};
use rar_archive::{Entry, Format, rar_archive};

const NOTHING: &str = "Test.Nothing:0:*:6e6f7768657265206174616c6c20686572652131\n";
const MARK: &[u8] = b"the mark inside the copies";
const CABINETS_AND_ARCHIVES: &str = "\
0:0:4d534346:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
1:*:4d534346:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const SELF_EXTRACTORS: &str = "\
0:0:526172211a0701:RAR5:CL_TYPE_ANY:CL_TYPE_RAR
1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";
const PAGES_AND_SCRIPTS: &str = "\
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
";
const BEHIND: &[u8] = b"what stands behind the copies";

struct Databases {
    directory: ScratchDirectory,
    image: PathBuf,
}

impl Databases {
    fn of(test: &str, files: &[(&str, String)]) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("nothing.ndb"), NOTHING.as_bytes()).unwrap();
        for (name, contents) in files {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let image = compile(&databases, &directory, "repeated").unwrap().image;
        Self { directory, image }
    }

    fn scan(&self, contents: &[u8], settings: &[&str]) -> NativeScan {
        native_scan(&self.directory, &self.image, contents, settings).unwrap()
    }

    fn fewest(&self, limit: &str, contents: &[u8]) -> u32 {
        (1..40)
            .find(|most| {
                let setting = format!("--limits.{limit}={most}");
                self.scan(contents, &[&setting]).verdict == "clean"
            })
            .unwrap()
    }

    fn fewest_objects_for(&self, members: &[Member]) -> u32 {
        let mut members = members.to_vec();
        members.push(Member::deflated("last.txt", b"what is scanned last"));
        self.fewest("objects", &zip_archive(&members))
    }
}

fn body_signature(name: &str, body: &[u8]) -> String {
    format!("{name}:0:*:{}\n", lowercase_hex(body))
}

fn gzipped(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn holding_objects(count: usize) -> Vec<u8> {
    let members: Vec<Member> = (0..count)
        .map(|number| {
            Member::deflated(
                &format!("{number}.txt"),
                format!("text number {number} of an archive that is met again").as_bytes(),
            )
        })
        .collect();
    zip_archive(&members)
}

fn marked_archive() -> Vec<u8> {
    let marked = [
        b"some text around ".as_slice(),
        MARK,
        b" 4711 and more text",
    ]
    .concat();
    zip_archive(&[
        Member::deflated("first.txt", b"a member beside the marked one"),
        Member::stored("marked.txt", &marked),
    ])
}

#[test]
fn content_met_again_in_a_file_spends_only_its_own_object() {
    const REQUIREMENT: &str = "Content Met Again In A File Spends Only Its Own Object";
    let databases = Databases::of(
        "repeated-content-behind-copies",
        &[(
            "behind.ndb",
            [
                body_signature("Test.Behind", BEHIND),
                body_signature("Test.Mark", MARK),
            ]
            .concat(),
        )],
    );
    let library = holding_objects(4_000);
    let copies_before = |last: Member| {
        let mut members: Vec<Member> = (0..6)
            .map(|copy| Member::deflated(&format!("{copy}.zip"), &library))
            .collect();
        members.push(last);
        zip_archive(&members)
    };

    let scanned = databases.scan(&copies_before(Member::deflated("last.txt", BEHIND)), &[]);
    assert_eq!(scanned.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(
        scanned.detections,
        ["Test.Behind.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let scanned = databases.scan(
        &copies_before(Member::deflated("last.txt", b"nothing")),
        &[],
    );
    assert_eq!(
        scanned.verdict, "clean",
        "{REQUIREMENT}: every content was scanned once"
    );

    let small = holding_objects(2);
    let once = databases.fewest_objects_for(&[Member::deflated("a.zip", &small)]);
    assert_eq!(
        databases.fewest_objects_for(&[
            Member::deflated("a.zip", &small),
            Member::deflated("b.zip", &small),
        ]),
        once + 1,
        "{REQUIREMENT}: a copy counts one object"
    );
    assert_eq!(
        databases.fewest_objects_for(&[
            Member::stored("a.zip", &small),
            Member::stored("b.zip", &small),
        ]),
        once + 3,
        "{REQUIREMENT}: a copy stored in place is scanned where it lies"
    );
}

fn cabinet_split_over_sectors_of_a_document(packed: &[u8]) -> Vec<u8> {
    let (mut document, _) =
        ole2_document_in_sectors_of(LARGE_SECTOR_BYTES, &[Node::stream("installed.cab", packed)]);
    let starts = document
        .windows(64)
        .position(|window| packed.starts_with(window))
        .unwrap();
    let sector_at = |sector: usize| (sector + 1) * LARGE_SECTOR_BYTES;
    let first = starts / LARGE_SECTOR_BYTES;
    let second = first + 1;
    let (before, after) = document.split_at_mut(sector_at(second));
    before[sector_at(first)..].swap_with_slice(&mut after[..LARGE_SECTOR_BYTES]);
    for (from, to) in [(first - 1, second), (second, first), (first, second + 1)] {
        let entry = sector_at(0) + 4 * from;
        document[entry..entry + 4].copy_from_slice(&u32::try_from(to).unwrap().to_le_bytes());
    }
    document
}

#[test]
fn content_met_again_uncompressed_in_a_document_names_what_it_names_alone() {
    const REQUIREMENT: &str = "Content Met Again In A File Spends Only Its Own Object";
    let databases = Databases::of(
        "repeated-content-in-sectors",
        &[("types.ftm", CABINETS_AND_ARCHIVES.to_owned())],
    );
    let digits: String = (0u32..9_000)
        .map(|number| lowercase_hex(&Md5::digest(number.to_le_bytes())))
        .collect();
    let packed = cabinet(&[Folder::of(
        CabinetCompression::Mszip,
        vec![File::new("digits.txt", digits.as_bytes())],
    )])
    .unwrap();
    let document = cabinet_split_over_sectors_of_a_document(&packed);
    let alone = databases.scan(&document, &[]);
    assert_eq!(
        (alone.verdict.as_str(), &alone.named),
        ("clean", &vec![]),
        "{REQUIREMENT}"
    );

    let scanned = databases.scan(
        &zip_archive(&[
            Member::deflated("installed.cab", &packed),
            Member::deflated("installer.msi", &document),
        ]),
        &[],
    );
    assert_eq!(
        (scanned.verdict.as_str(), &scanned.named),
        ("clean", &vec![]),
        "{REQUIREMENT}"
    );
}

fn trusting(contents: &[u8]) -> String {
    format!(
        "{}:{}:Test.First\n",
        lowercase_hex(&Md5::digest(contents)),
        contents.len()
    )
}

fn self_extractor(archive: &[u8]) -> Vec<u8> {
    let mut carrier = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00".to_vec();
    carrier.extend((0u8..=255).cycle().take(600));
    carrier.extend_from_slice(archive);
    carrier
}

#[test]
fn content_met_again_is_read_as_the_kind_its_place_makes_it() {
    const REQUIREMENT: &str =
        "Content Met Again Is Detected Wherever A Signature Asks Where It Stands";
    let databases = Databases::of(
        "repeated-content-page",
        &[
            ("types.ftm", PAGES_AND_SCRIPTS.to_owned()),
            (
                "page.ndb",
                format!("Test.Page:3:*:{}\n", lowercase_hex(b"mark up")),
            ),
        ],
    );
    let lines: String = (0..80)
        .map(|line| format!("line {line} of a page, words and words\n"))
        .collect();
    let page = [
        lines.as_bytes(),
        b"<html><body>mark<b> up</b></body></html>\n",
        &holding_objects(1),
    ]
    .concat();
    let script = autoit_archive(
        Version::Ea06,
        &[
            ScriptMember::packed(Version::Ea06, PLAIN_SCRIPT, b"MsgBox(0, \"a\", \"b\")\r\n"),
            ScriptMember::packed(Version::Ea06, "page.html", &page),
        ],
    )
    .bytes;
    let program = [b"MZ".as_slice(), &[0; 700], &script].concat();

    let in_the_script = Member::deflated("setup.exe", &program);
    let alone = databases.scan(&zip_archive(std::slice::from_ref(&in_the_script)), &[]);
    assert!(alone.detections.is_empty(), "{REQUIREMENT}: {alone:?}");
    let scanned = databases.scan(
        &zip_archive(&[in_the_script, Member::deflated("page.html", &page)]),
        &[],
    );
    assert_eq!(
        scanned.detections,
        ["Test.Page.UNOFFICIAL"],
        "{REQUIREMENT}: a page first read as the text of a script"
    );
}

fn two_places_of(archive: &[u8], first_is_compressed_by_gzip: bool) -> Vec<u8> {
    let in_the_archive = Member::deflated("copy.zip", archive);
    let in_gzip = Member::stored("copy.gz", &gzipped(archive));
    zip_archive(&if first_is_compressed_by_gzip {
        [in_gzip, in_the_archive]
    } else {
        [in_the_archive, in_gzip]
    })
}

#[test]
fn content_met_again_is_detected_wherever_a_signature_asks_where_it_stands() {
    const REQUIREMENT: &str =
        "Content Met Again Is Detected Wherever A Signature Asks Where It Stands";
    let mark = lowercase_hex(MARK);
    let marked = marked_archive();
    let marked_deeper = zip_archive(&[Member::deflated("inner.zip", &marked)]);
    for (name, archive, signature, case) in [
        (
            "container",
            &marked,
            format!("Test.Placed;Engine:51-255,Target:0,Container:CL_TYPE_GZ;0;{mark}\n"),
            "a signature that asks for the container",
        ),
        (
            "intermediates",
            &marked,
            format!(
                "Test.Placed;Engine:51-255,Target:0,Intermediates:CL_TYPE_GZ>CL_TYPE_ZIP;0;{mark}\n"
            ),
            "a signature that asks for the kinds around a member of it",
        ),
        (
            "deeper-intermediates",
            &marked_deeper,
            format!(
                "Test.Placed;Engine:51-255,Target:0,Intermediates:CL_TYPE_GZ>CL_TYPE_ZIP>CL_TYPE_ZIP;0;{mark}\n"
            ),
            "a signature that asks for the kinds around a member of an archive in it",
        ),
        (
            "expression",
            &marked,
            format!(
                "Test.Placed;Engine:81-255,Target:0,Container:CL_TYPE_GZ;0&1;{mark};0/copies [0-9]+ and/\n"
            ),
            "a regular expression only searched for in its container",
        ),
    ] {
        let databases = Databases::of(
            &format!("repeated-content-{name}"),
            &[("local.ldb", signature)],
        );
        for first_is_in_gzip in [false, true] {
            let contents = two_places_of(archive, first_is_in_gzip);
            assert_eq!(
                databases.scan(&contents, &[]).detections,
                ["Test.Placed.UNOFFICIAL"],
                "{REQUIREMENT}: {case}, first in gzip: {first_is_in_gzip}"
            );
        }
    }

    let first_place = gzipped(&marked_archive());
    let trusting_the_first_place = Databases::of(
        "repeated-content-trusted-away",
        &[
            ("mark.ndb", body_signature("Test.Mark", MARK)),
            ("first.fp", trusting(&first_place)),
        ],
    );
    let trusted_then_not = two_places_of(&marked_archive(), true);
    assert!(
        !trusting_the_first_place
            .scan(&trusted_then_not, &[])
            .detections
            .is_empty(),
        "{REQUIREMENT}: a detection a trusted hash took back at the first place is made at the second"
    );

    let beyond_the_reference = self_extractor(&rar_archive(
        Format::Rar5,
        &[Entry::file("inner.zip", &marked)],
    ));
    let holding_it = zip_archive(&[Member::deflated("setup.exe", &beyond_the_reference)]);
    let first_place = gzipped(&holding_it);
    let trusting_the_first_place = Databases::of(
        "repeated-content-beyond-the-reference",
        &[
            ("types.ftm", SELF_EXTRACTORS.to_owned()),
            ("mark.ndb", body_signature("Test.Mark", MARK)),
            ("first.fp", trusting(&first_place)),
        ],
    );
    assert_eq!(
        trusting_the_first_place
            .scan(&two_places_of(&holding_it, true), &[])
            .detections,
        ["Test.Mark.UNOFFICIAL"],
        "{REQUIREMENT}: content only Debar finds, first in a trusted place"
    );

    let nowhere = Databases::of("repeated-content-depth", &[]);
    let nested = zip_archive(&[Member::deflated("inner.zip", &marked_archive())]);
    let deeper = (0..2).fold(nested.clone(), |held, _| {
        zip_archive(&[Member::deflated("around.zip", &held)])
    });
    let contents = zip_archive(&[
        Member::deflated("near.zip", &nested),
        Member::deflated("far.zip", &deeper),
    ]);
    let near = zip_archive(&[Member::deflated("near.zip", &nested)]);
    let far = zip_archive(&[Member::deflated("far.zip", &deeper)]);
    let deep_enough = nowhere.fewest("depth", &far);
    assert!(nowhere.fewest("depth", &near) < deep_enough);
    assert_eq!(
        nowhere.fewest("depth", &contents),
        deep_enough,
        "{REQUIREMENT}"
    );
    let one_level_short = format!("--limits.depth={}", deep_enough - 1);
    let scanned = nowhere.scan(&contents, &[&one_level_short]);
    assert_eq!(scanned.verdict, "incomplete", "{REQUIREMENT}");
    assert!(
        scanned.named.contains(&"depth".to_owned()),
        "{REQUIREMENT}: {scanned:?}"
    );
}
