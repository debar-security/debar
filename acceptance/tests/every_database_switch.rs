#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

#[path = "builders/aspack_packed.rs"]
#[allow(dead_code)]
mod aspack_packed;
#[path = "builders/embedded_executables.rs"]
#[allow(dead_code)]
mod embedded_executables;
#[path = "builders/fsg_packed.rs"]
#[allow(dead_code)]
mod fsg_packed;
#[path = "builders/jpegs.rs"]
mod jpegs;
#[path = "builders/lzma_symbols.rs"]
#[allow(dead_code)]
mod lzma_symbols;
#[path = "builders/mew_packed.rs"]
#[allow(dead_code)]
mod mew_packed;
#[path = "builders/nspack_packed.rs"]
#[allow(dead_code)]
mod nspack_packed;
#[path = "builders/pespin_packed.rs"]
#[allow(dead_code)]
mod pespin_packed;
#[path = "builders/petite_packed.rs"]
#[allow(dead_code)]
mod petite_packed;
#[path = "builders/pictures.rs"]
mod pictures;
#[path = "builders/tiffs.rs"]
mod tiffs;
#[path = "builders/upack_packed.rs"]
#[allow(dead_code)]
mod upack_packed;
#[path = "builders/upx_packed.rs"]
#[allow(dead_code)]
mod upx_packed;
#[path = "builders/wwpack_packed.rs"]
#[allow(dead_code)]
mod wwpack_packed;
#[path = "builders/yc_packed.rs"]
#[allow(dead_code)]
mod yc_packed;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::{Value, json};

use acceptance::encoded_script::encoded_script;
use acceptance::onenote_file::{section_on_disk, section_saved_online};
use acceptance::rtf_document::{embedding, hex, ole1_object, package};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    ScratchDirectory, comparison_report_objects, compile, lowercase_hex, native_scan,
    scratch_directory, write_file,
};

const PLACE: &str = "database_switches_lazyspec.rs or built_in_alerts_lazyspec.rs";
const SWITCHES_TESTED_WITH_THEIR_REQUIREMENTS: [&str; 45] = [
    "archive-alz",
    "archive-arj",
    "archive-autoit",
    "archive-binhex",
    "archive-bzip2",
    "archive-cab",
    "archive-cpio",
    "archive-dmg",
    "archive-egg",
    "archive-gzip",
    "archive-installshield",
    "archive-lha",
    "archive-ole2",
    "archive-rar",
    "archive-seven-zip",
    "archive-sis",
    "archive-szdd",
    "archive-tar",
    "archive-xz",
    "archive-zip",
    "document-html",
    "document-html-skip-raw",
    "document-hwp",
    "document-javascript-normalisation",
    "document-pdf",
    "document-script",
    "executable-certificates",
    "executable-icons",
    "executable-import-hashes",
    "executable-kriz-check",
    "executable-magistr-check",
    "executable-parite-check",
    "executable-polipos-check",
    "executable-section-hashes",
    "mail-mbox",
    "mail-tnef",
    "other-lzw",
    "other-pdf-name-objects",
    "other-riff",
    "phishing-engine",
    "phishing-entity-conversion",
    "program-interpreter",
    "regular-expression-global",
    "regular-expression-options",
    "regular-expression-support",
];
const EVERY_MODULE_OFF: &str = "PE:0x0\nELF:0x0\nMACHO:0x0\nARCHIVE:0x0\nDOCUMENT:0x0\nMAIL:0x0\n\
OTHER:0x0\nPHISHING:0x0\nBYTECODE:0x0\nPCRE:0x0\n";

struct Switched {
    switch: &'static str,
    line: &'static str,
    left: Value,
    files: Vec<(&'static str, Vec<u8>)>,
}

fn text() -> Vec<u8> {
    b"text of a program that a packer packed, ".repeat(24)
}

fn unpacking(
    switch: &'static str,
    line: &'static str,
    what: &'static str,
    packed: Vec<u8>,
) -> Switched {
    Switched {
        switch,
        line,
        left: json!(what),
        files: vec![(what, packed)],
    }
}

fn packed_executables() -> Vec<Switched> {
    let first = |cases: Vec<(&'static str, Vec<u8>)>| cases.into_iter().next().unwrap().1;
    let fsg = fsg_packed::Fsg20::of(fsg_packed::stream(&text())).bytes();
    let nspack = nspack_packed::Nspack::of(&nspack_packed::padded(
        &text(),
        nspack_packed::FIRST_UNPACKED_LENGTH,
    ))
    .bytes();
    let pespin = pespin_packed::Spin::of(vec![pespin_packed::SpinSection::keyed(&text())]).bytes();
    let (upack, calls) = upack_packed::ThreeSections::of(&text(), 3);
    let upx = upx_packed::UpxPacked {
        packed: upx_packed::nrv_compressed(upx_packed::NrvStream::TwoB, &text()),
        decompressor: upx_packed::Decompressor::Named(upx_packed::NrvStream::TwoB),
        room_in_memory: 0x3000,
        packed_room_in_memory: None,
        wide: false,
        bytes_after_the_entry_point: None,
        skew: 0,
        import_pointer: None,
        packed_address: None,
        file_alignment: None,
        packed_bytes_in_the_file: None,
        entry_point_address: None,
        image_base: None,
    };
    vec![
        unpacking("unpack-upx", "PE:0xfff5f", "upx-packed-image", upx.bytes()),
        unpacking("unpack-fsg", "PE:0xfff3f", "fsg-packed-image", fsg),
        unpacking(
            "unpack-petite",
            "PE:0xffe7f",
            "petite-packed-image",
            first(petite_packed::successes()),
        ),
        unpacking("unpack-pespin", "PE:0xffd7f", "pespin-packed-image", pespin),
        unpacking(
            "unpack-yc",
            "PE:0xffb7f",
            "yc-packed-image",
            first(yc_packed::successes(&mut yc_packed::Encrypter::new())),
        ),
        unpacking(
            "unpack-wwpack",
            "PE:0xff77f",
            "wwpack-packed-image",
            first(wwpack_packed::successes()),
        ),
        unpacking("unpack-nspack", "PE:0xfef7f", "nspack-packed-image", nspack),
        unpacking(
            "unpack-mew",
            "PE:0xfdf7f",
            "mew-packed-image",
            mew_packed::Mew::of(&[(0, &text())]).bytes(),
        ),
        unpacking(
            "unpack-upack",
            "PE:0xfbf7f",
            "upack-packed-image",
            upack.bytes(calls),
        ),
        unpacking(
            "unpack-aspack",
            "PE:0xf7f7f",
            "aspack-packed-image",
            first(aspack_packed::successes()),
        ),
    ]
}

fn compressed_flash_file(contents: &[u8]) -> Vec<u8> {
    let declared = u32::try_from(contents.len() + 8).unwrap();
    let mut stream = ZlibEncoder::new(
        [&b"CWS\x08"[..], &declared.to_le_bytes()].concat(),
        Compression::best(),
    );
    stream.write_all(contents).unwrap();
    stream.finish().unwrap()
}

fn universal_binary_of(slice: &[u8]) -> Vec<u8> {
    const SLICE_AT: usize = 0x1000;
    let number = |value: usize| u32::try_from(value).unwrap().to_be_bytes();
    let mut file = [
        [0xca, 0xfe, 0xba, 0xbe],
        number(1),
        [1, 0, 0, 7],
        number(3),
        number(SLICE_AT),
        number(slice.len()),
        number(12),
    ]
    .concat();
    file.resize(SLICE_AT, 0);
    file.extend_from_slice(slice);
    file
}

fn onenote_sections() -> Vec<Switched> {
    let text = text();
    vec![Switched {
        switch: "archive-sis",
        line: "ARCHIVE:0x3ffffbff",
        left: json!("onenote-document"),
        files: vec![
            ("on a disk", section_on_disk(&[&text]).bytes),
            ("in a package", section_saved_online(&[&text])),
        ],
    }]
}

fn documents() -> Vec<Switched> {
    let office = |folder: &str| {
        zip_archive(&[
            Member::stored("[Content_Types].xml", b"<Types/>"),
            Member::stored(&format!("{folder}/a.xml"), &text()),
        ])
    };
    vec![
        Switched {
            switch: "document-rtf",
            line: "DOCUMENT:0x7fd",
            left: json!("rtf-document"),
            files: vec![(
                "rtf",
                embedding(&hex(&ole1_object(b"Package\0", &package("a", &text())))),
            )],
        },
        Switched {
            switch: "document-swf",
            line: "DOCUMENT:0x7bf",
            left: json!("compressed-flash-file"),
            files: vec![("swf", compressed_flash_file(&text()))],
        },
        Switched {
            switch: "other-script-encoder",
            line: "OTHER:0x7fbd",
            left: json!("encoded-script"),
            files: vec![("encoded script", encoded_script(&text()))],
        },
        Switched {
            switch: "mach-o-parsing",
            line: "MACHO:0x0",
            left: json!("mach-o-universal-binary"),
            files: vec![("universal", universal_binary_of(&text()))],
        },
        Switched {
            switch: "archive-zip",
            line: "ARCHIVE:0x3ffffffd",
            left: json!("zip-archive"),
            files: ["word", "ppt", "xl"]
                .map(|folder| (folder, office(folder)))
                .to_vec(),
        },
        Switched {
            switch: "mail-mbox",
            line: "MAIL:0x2",
            left: json!("mail-message"),
            files: vec![(
                "mhtml",
                b"MIME-Version: 1.0\nContent-Type: multipart/related; boundary=B\n\n--B\n\
Content-Type: application/x-a\nContent-Transfer-Encoding: base64\n\nd29yZHMgb2YgYSBwYXJ0IGluIGEgcGFnZQ==\n--B--\n"
                    .to_vec(),
            )],
        },
    ]
}

fn pictures_left_without_fingerprint() -> Vec<Switched> {
    let named = |name: &str| pictures::study_fixture(name);
    let png = named("png-rgb8-96x64.png");
    let gif = named("gif-animated-96x64.gif");
    let jpeg = jpegs::grey(32, 32).encoded();
    let tiff = tiffs::rgb8(32, 32).encoded();
    let every_one = vec![
        ("png", png.clone()),
        ("gif", gif.clone()),
        ("jpeg", jpeg.clone()),
        ("tiff", tiff.clone()),
    ];
    let of = |switch, line, files| Switched {
        switch,
        line,
        left: json!({"what": "fact", "fact": "picture-fingerprint"}),
        files,
    };
    vec![
        of("other-image-fuzzy-hash", "OTHER:0x3fbf", every_one),
        of("other-png", "OTHER:0x77bf", vec![("png", png)]),
        of("other-gif", "OTHER:0x6fbf", vec![("gif", gif)]),
        of("other-jpeg", "OTHER:0x7fb7", vec![("jpeg", jpeg)]),
        of("other-tiff", "OTHER:0x5fbf", vec![("tiff", tiff)]),
    ]
}

struct Databases {
    directory: ScratchDirectory,
}

impl Databases {
    fn image(&self, case: &str, switches: Option<&str>) -> PathBuf {
        let databases = self.directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        let signatures = format!(
            "Any.Picture;Engine:150-255,Target:5;0;fuzzy_img#{}\n",
            "0123456789abcdef"
        );
        write_file(&databases.join("own.ldb"), signatures.as_bytes()).unwrap();
        let words = format!("Never:0:*:{}\n", lowercase_hex(b"NEVERFOUND"));
        write_file(&databases.join("own.ndb"), words.as_bytes()).unwrap();
        if let Some(switches) = switches {
            write_file(&databases.join("own.cfg"), switches.as_bytes()).unwrap();
        }
        compile(&databases, &self.directory, &format!("{case}-image"))
            .unwrap()
            .image
    }

    fn objects(&self, image: &Path, file: &[u8]) -> usize {
        let input = self.directory.join("input");
        write_file(&input, file).unwrap();
        comparison_report_objects(image, &["--every-match"], &input, &self.directory)
            .unwrap()
            .len()
    }

    fn findings(&self, image: &Path, file: &[u8]) -> Vec<Value> {
        let input = self.directory.join("input");
        write_file(&input, file).unwrap();
        let result = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
        result["findings"].as_array().unwrap().clone()
    }
}

fn left_because_of(switched: &Switched) -> Value {
    let mut finding = json!({
        "kind": "not-scanned",
        "cause": "database-switch",
        "switch": switched.switch
    });
    match &switched.left {
        Value::Object(left) => finding.as_object_mut().unwrap().extend(left.clone()),
        what => finding["what"] = what.clone(),
    }
    finding
}

#[test]
fn every_switch_a_compile_names_changes_what_a_scan_finds() {
    let databases = Databases {
        directory: scratch_directory("every-database-switch").unwrap(),
    };
    let on = databases.image("on", None);
    let mut tested: BTreeSet<String> = SWITCHES_TESTED_WITH_THEIR_REQUIREMENTS
        .map(str::to_owned)
        .into();
    let rows = [
        packed_executables(),
        documents(),
        onenote_sections(),
        pictures_left_without_fingerprint(),
    ];
    for (at, switched) in rows.into_iter().flatten().enumerate() {
        let off = databases.image(&format!("off-{at}"), Some(switched.line));
        let left = left_because_of(&switched);
        for (file, contents) in &switched.files {
            let named = format!("{} {file}", switched.switch);
            let findings = databases.findings(&off, contents);
            assert!(findings.contains(&left), "{named}: {findings:?}");
            let findings = databases.findings(&on, contents);
            assert!(!findings.contains(&left), "{named}, on: {findings:?}");
            if !switched.left.is_object() {
                let opened = databases.objects(&on, contents);
                let unopened = databases.objects(&off, contents);
                assert!(opened > unopened, "{named}: {opened}, {unopened} off");
            }
        }
        tested.insert(switched.switch.to_owned());
    }

    let none = databases.image("none", Some(EVERY_MODULE_OFF));
    let account: Value =
        serde_json::from_slice(&std::fs::read(none.with_extension("account.json")).unwrap())
            .unwrap();
    let named: BTreeSet<String> = account["switched_off"]
        .as_array()
        .unwrap()
        .iter()
        .map(|switched| switched["switch"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        named, tested,
        "each switch has a row here or a test in {PLACE}"
    );
}

#[test]
fn what_only_looks_like_content_a_switch_leaves_unopened_is_not_named() {
    let databases = Databases {
        directory: scratch_directory("marks-of-no-archive").unwrap(),
    };
    let on = databases.image("on", None);
    let off = databases.image("off", Some("ARCHIVE:0x0\n"));
    let mut compared = 0;
    for mark in [
        &b"PK\x03\x04"[..],
        b"Rar!\x1a\x07\x00",
        b"Rar!\x1a\x07\x01\x00",
        b"7z\xbc\xaf\x27\x1c",
        b"MSCF\0\0\0\0",
    ] {
        for after in [&[][..], &[0; 200], &[0xff; 200]] {
            let file = [&[0x90; 600][..], mark, after].concat();
            if databases.findings(&on, &file).is_empty() && databases.objects(&on, &file) == 1 {
                assert_eq!(
                    databases.findings(&off, &file),
                    Vec::<Value>::new(),
                    "{mark:?} before {after:?}"
                );
                compared += 1;
            }
        }
    }
    let mut stub = vec![0x90; 600];
    stub.splice(28..32, *b"RSFX");
    assert_eq!(databases.findings(&on, &stub), Vec::<Value>::new());
    assert_eq!(databases.findings(&off, &stub), Vec::<Value>::new());
    assert!(compared >= 6, "{compared} marks nothing is opened at");
}

#[test]
fn an_executable_inside_another_file_names_the_switches_that_leave_it_unread() {
    let databases = Databases {
        directory: scratch_directory("executable-in-another").unwrap(),
    };
    let off = databases.image("off", Some("PE:0x0\n"));
    let on = databases.image("on", None);
    let file = [&[0x90; 600][..], &embedded_executables::host()].concat();
    let left = json!({
        "kind": "not-scanned",
        "what": "windows-executable",
        "cause": "database-switch",
        "switch": "executable-section-hashes"
    });

    assert!(databases.objects(&on, &file) > databases.objects(&off, &file));
    assert_eq!(databases.findings(&off, &file), [left]);
    assert_eq!(databases.findings(&on, &file), Vec::<Value>::new());
}
