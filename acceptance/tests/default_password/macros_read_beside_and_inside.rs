use super::{ENCRYPTED, databases, scanned};
use super::{
    EntryChange, Information, Scanned, default_password_document, document, marked, package, text,
    with_an_entry_changed,
};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::vba_project::{CacheNumbers, compressed, vba_project_stream_caching};
use acceptance::word_6_document::{WordBasicMacro, WordVersion, word_document_with_macros};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{lowercase_hex, native_scan, write_file};

const SOURCE: &[u8] =
    b"Attribute VB_Name = \"One\"\r\nSub AutoOpen()\r\n    Shell  \"CMD.EXE\"\r\n";
const PART_OF_THE_SOURCE: &[u8] = b"Shell  \"CMD.EXE\"";
const IN_A_MACRO: &str = "Test.Macro.UNOFFICIAL";
const MARKED: &str = "Test.Mark.UNOFFICIAL";

fn cache_of(offsets: impl Iterator<Item = u32>) -> Vec<u8> {
    let modules: Vec<(&str, u32)> = offsets.map(|offset| ("One", offset)).collect();
    vba_project_stream_caching(CacheNumbers::LittleEndian, &modules)
}

fn project() -> Vec<u8> {
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &cache_of(0..1)),
            Node::stream("One", &compressed(SOURCE)),
        ],
    )])
}

fn word_6_document() -> Vec<u8> {
    let macros = [WordBasicMacro {
        text: SOURCE.to_vec(),
        key: 0x51,
    }];
    let stream = word_document_with_macros(WordVersion::Six, &[], &macros);
    ole2_document(&[Node::stream("WordDocument", &stream)])
}

pub fn assert_macros_are_read_as_in_any_document(requirement: &str) {
    let of_a_macro = format!("Test.Macro:2:*:{}\n", lowercase_hex(PART_OF_THE_SOURCE));
    let (directory, compiled) = databases("default-password-macros", &[("macro.ndb", &of_a_macro)]);
    let workbook = zip_archive(&[
        Member::deflated("[Content_Types].xml", b"<Types/>"),
        Member::deflated("xl/vbaProject.bin", &project()),
    ]);
    for (what, inside) in [
        ("a workbook's project", workbook),
        ("a Word 6 document", word_6_document()),
    ] {
        let protected = default_password_document(&package(&inside), &[]);
        let result = scanned(&directory, &compiled.image, &protected);
        assert_eq!(result.found, [IN_A_MACRO], "{requirement}: {what}");
        assert_eq!(result.left_out, [ENCRYPTED], "{requirement}: {what}");
    }

    let held = package(&marked("a package", 6000));
    let module = compressed(SOURCE);
    let beside = |cache: &[u8]| {
        default_password_document(&held, &[("VBA/_VBA_PROJECT", cache), ("VBA/One", &module)])
    };
    let once = beside(&cache_of(0..1));
    let result = scanned(&directory, &compiled.image, &once);
    assert_eq!(result.found, [IN_A_MACRO, MARKED], "{requirement}: beside");
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}: beside");

    let read_too_often = beside(&cache_of((0..1000).map(|place| place % 60)));
    let result = scanned(&directory, &compiled.image, &read_too_often);
    assert!(
        result.found.contains(&MARKED.to_owned()),
        "{requirement}: a package beside macros read too often: {result:?}"
    );
    assert!(
        result.left_out.contains(&"damaged-structure".to_owned()),
        "{requirement}: macros read too often are named: {result:?}"
    );

    let limited = |contents: &[u8], limit: &str| {
        let input = directory.join("limited");
        write_file(&input, contents).unwrap();
        let settings = [limit, "--matching.every-match=true"];
        Scanned::of(&native_scan(&compiled.image, &settings, &input).unwrap())
    };
    for (what, document, limit, named) in [
        (
            "without work for the package",
            once,
            "--limits.extra-content-work=1ms",
            "extra-content-work",
        ),
        (
            "without memory for the packages",
            many_packages_beside(&cache_of(0..1), &module),
            "--memory.extra-content=64KiB",
            "extra-content",
        ),
    ] {
        let result = limited(&document, limit);
        assert_eq!(result.found, [IN_A_MACRO], "{requirement}: {what}");
        assert!(
            result.left_out.contains(&named.to_owned()),
            "{requirement}: {what}: {result:?}"
        );
    }
}

fn many_packages_beside(cache: &[u8], module: &[u8]) -> Vec<u8> {
    const PACKAGES: usize = 3000;
    const FIRST_PACKAGE: usize = 6;
    let information = Information::default().bytes();
    let units = text("the packages' units", 4000);
    let mut streams = vec![
        ("VBA/_VBA_PROJECT", cache),
        ("VBA/One", module),
        ("Units", units.as_slice()),
        ("EncryptionInfo", information.as_slice()),
    ];
    streams.resize(PACKAGES + 4, ("EncryptedPackage", [].as_slice()));
    (0..PACKAGES).fold(document(&streams), |document, package| {
        let place = u32::try_from(package % 60).unwrap();
        let bytes = u32::try_from(24 + package / 60).unwrap();
        with_an_entry_changed(
            document,
            FIRST_PACKAGE + package,
            EntryChange {
                kind: Some(0),
                chain: Some((place, bytes)),
                ..EntryChange::default()
            },
        )
    })
}
