#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::hostile_onenote_files::{pages_sharing_a_page, revisions_sharing_a_page};
use acceptance::onenote_file::{
    Data, Id, Object, Package, ROOT_ROLE, SECTION, Stream, Value, attachment, author,
    file_data_object, id, image, outline, outline_element, page, section_of, section_on_disk,
    section_on_disk_with, section_saved_online, text,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:e4525c7b8cd8a74daeb15378d02996d3:OneNote:CL_TYPE_ANY:CL_TYPE_ONENOTE
";
const BODIES: &str = "Test.Member:0:0:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const HOLDING: &[u8] = b"MEMBERBODY of an embedded file";
const FIRST: &[u8] = b"the first embedded file";
const SECOND: &[u8] = b"the second embedded file, a longer one";
const DELETED: &[u8] = b"a file taken out of the section";
const PICTURE: &[u8] = b"what stands for a picture";
const AFTER_THE_PROPERTIES: &[u8] = b"what follows the properties";
const UNPROVED: &str = "--unproved-extra-content";
const OUTLINE: usize = 0x100;
const PARAGRAPH: usize = 0x200;
const PARAGRAPH_BELOW: usize = 0x300;
const ATTACHED: usize = 0x400;
const FORM_AT: usize = 48;
const FORM_ENDS_AT: usize = 64;
const IDENTITY_AT: usize = 16;
const ROLE_OF_A_KEY: u32 = 3;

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

fn contents_reported(found: &[Json]) -> Vec<String> {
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

fn scanned(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--matching.every-match=true"];
    all.extend_from_slice(settings);
    let record = native_scan(image, &all, &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named: texts("findings", "limit"),
        left_out: texts("findings", "what"),
    }
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn digests(contents: &[&[u8]]) -> Vec<String> {
    contents.iter().map(|contents| sha256(contents)).collect()
}

fn in_order(mut digests: Vec<String>) -> Vec<String> {
    digests.sort();
    digests
}

fn telling_how_often_objects_change(section: &[u8]) -> Vec<u8> {
    const END_OF_THE_DECLARATIONS_AND_START_OF_THE_DATA: [u8; 3] = [0x75, 0xf4, 0x00];
    let mut told = Stream::default();
    told.start_long(0x79, true, 0);
    for how_often in [1, 4] {
        told.start_long(0x78, false, 1);
        told.compact(how_often);
    }
    told.0.extend_from_slice(&[0xe7, 0x01]);
    let mut file = Vec::new();
    let mut left = section;
    while let Some(at) = left
        .windows(END_OF_THE_DECLARATIONS_AND_START_OF_THE_DATA.len())
        .position(|window| window == END_OF_THE_DECLARATIONS_AND_START_OF_THE_DATA)
    {
        file.extend_from_slice(&left[..=at]);
        file.extend_from_slice(&told.0);
        left = &left[at + 1..];
    }
    assert!(file.len() > told.0.len());
    file.extend_from_slice(left);
    file
}

fn attached_in_the_order(files: &[usize]) -> Vec<u8> {
    let mut objects = Vec::new();
    for (number, contents) in [FIRST, SECOND].into_iter().enumerate() {
        objects.extend(attachment(ATTACHED + 2 * number, "attached.txt", contents));
    }
    let named = files.iter().map(|file| id(ATTACHED + 2 * file)).collect();
    paragraph(named, Vec::new(), objects).bytes()
}

fn revision_with_a_root(role: u32) -> Vec<u8> {
    let mut ids = Stream::default();
    ids.id(id(0x5001));
    ids.id(Id::default());
    let mut root = Stream::default();
    root.id(Id(ROOT_ROLE, role));
    root.id(id(0x5002));
    let mut body = Stream::default();
    body.sized(0x1a, false, &ids.0);
    body.sized(0x0a, false, &root.0);
    let mut element = Stream::default();
    element.element(id(0x5000), 4, &body.0);
    element.0
}

fn first_place_of(wanted: &[u8], within: &[u8]) -> usize {
    within
        .windows(wanted.len())
        .position(|window| window == wanted)
        .unwrap()
}

fn paragraph(contents: Vec<Id>, below: Vec<Id>, more: Vec<Object>) -> Package {
    let mut objects = vec![
        outline(OUTLINE, vec![id(PARAGRAPH)]),
        outline_element(PARAGRAPH, contents, below),
        author(PARAGRAPH + 1),
    ];
    objects.extend(more);
    section_of(vec![page(0, vec![id(OUTLINE)], objects)])
}

fn a_section_holding_a_file_in_every_place() -> (Vec<u8>, Vec<Vec<u8>>) {
    let below: &[u8] = b"a file below another paragraph";
    let on_no_page: &[u8] = b"a file on no page";
    let mut objects = Vec::new();
    objects.extend(attachment(ATTACHED, "first.txt", FIRST));
    objects.extend(image(ATTACHED + 2, PICTURE));
    objects.extend(attachment(ATTACHED + 4, "below.txt", below));
    objects.extend(attachment(ATTACHED + 6, "none.txt", on_no_page));
    objects.push(outline_element(
        PARAGRAPH_BELOW,
        vec![id(ATTACHED + 4)],
        Vec::new(),
    ));
    objects.push(author(PARAGRAPH_BELOW + 1));
    let mut package = paragraph(
        vec![id(ATTACHED), id(ATTACHED + 2)],
        vec![id(PARAGRAPH_BELOW)],
        objects,
    );
    let after = b"text after the end";
    package.after = after.to_vec();
    let beyond = [PICTURE, below, on_no_page, after]
        .map(<[u8]>::to_vec)
        .to_vec();
    (package.bytes(), beyond)
}

fn files_named_again_are_scanned_once_at_their_last_place(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let named_again = attached_in_the_order(&[0, 1, 0]);
    let found = objects(directory, image, &named_again, &[]);
    assert_eq!(
        contents_reported(&found),
        digests(&[FIRST, SECOND]),
        "{requirement}: attached twice"
    );
    let mut pages = Vec::new();
    for (number, contents) in [FIRST, SECOND].into_iter().enumerate() {
        let mut objects = attachment(ATTACHED, "attached.txt", contents).to_vec();
        objects.push(outline(OUTLINE, vec![id(PARAGRAPH)]));
        objects.push(outline_element(PARAGRAPH, vec![id(ATTACHED)], Vec::new()));
        objects.push(author(PARAGRAPH + 1));
        pages.push(page(number, vec![id(OUTLINE)], objects));
    }
    let mut package = section_of(pages);
    let first = package.pages[0].cell;
    let (_, named) = &mut package.section.objects[2].properties[1];
    *named = Value::Spaces(vec![first, package.pages[1].cell, first]);
    let found = objects(directory, image, &package.bytes(), &[]);
    assert_eq!(
        contents_reported(&found),
        digests(&[FIRST, SECOND]),
        "{requirement}: a page named twice"
    );
    let shared = objects(
        directory,
        image,
        &revisions_sharing_a_page(2_000, 1_000, HOLDING),
        &[],
    );
    assert_eq!(
        contents_reported(&shared),
        digests(&[HOLDING]),
        "{requirement}: revisions sharing a group"
    );
}

#[test]
fn the_files_embedded_in_a_onenote_section_are_scanned_each_as_one_object() {
    const REQUIREMENT: &str =
        "The Files Embedded In A OneNote Section Are Scanned Each As One Object";
    let (directory, compiled) = databases("onenote-embedded", &[]);
    let files = [FIRST, HOLDING, SECOND];
    let on_disk = section_on_disk(&files);
    let saved_online = section_saved_online(&files);
    let mut above_four_gib = on_disk.bytes.clone();
    above_four_gib[on_disk.file_data[1].start - 16] = 1;
    let mut past_the_end = on_disk.bytes.clone();
    past_the_end[on_disk.file_data[1].start - 18] = 1;
    let mut not_as_defined = saved_online.clone();
    let last = not_as_defined.len() - 1;
    not_as_defined[last] = 0;
    not_as_defined.extend_from_slice(&file_data_object(HOLDING));

    for (case, file, found_in_it) in [
        ("on a disk", &on_disk.bytes, vec![FIRST, HOLDING, SECOND]),
        ("saved online", &saved_online, vec![SECOND, HOLDING, FIRST]),
        (
            "a length above 4 GiB",
            &above_four_gib,
            vec![FIRST, HOLDING, SECOND],
        ),
        ("one that does not fit", &past_the_end, vec![FIRST]),
        ("saved online and damaged", &not_as_defined, vec![HOLDING]),
    ] {
        let found = objects(&directory, &compiled.image, file, &[]);
        assert_eq!(found[0]["type"], "CL_TYPE_ONENOTE", "{REQUIREMENT}: {case}");
        assert_eq!(
            contents_reported(&found),
            digests(&found_in_it),
            "{REQUIREMENT}: {case}"
        );
        for object in &found[1..] {
            assert_eq!(object["depth"], 1, "{REQUIREMENT}: {case}");
            assert_eq!(
                object["type"], "CL_TYPE_TEXT_ASCII",
                "{REQUIREMENT}: {case}"
            );
            let detected = object["sha256"] == sha256(HOLDING);
            assert_eq!(
                detections(object) == [MEMBER],
                detected,
                "{REQUIREMENT}: {case}"
            );
        }
    }

    files_named_again_are_scanned_once_at_their_last_place(
        REQUIREMENT,
        &directory,
        &compiled.image,
    );

    let (directory, of_the_same_name) = databases(
        "onenote-switch-of-the-same-name",
        &[("daily.cfg", "DOCUMENT:0x3FF\n")],
    );
    let found = objects(&directory, &of_the_same_name.image, &on_disk.bytes, &[]);
    assert_eq!(
        contents_reported(&found),
        digests(&files),
        "{REQUIREMENT}: the switch named for OneNote"
    );
    let (directory, switched_off) = databases(
        "onenote-switched-off",
        &[("daily.cfg", "ARCHIVE:0x3FFFFBFF\n")],
    );
    for file in [&on_disk.bytes, &saved_online] {
        let found = objects(&directory, &switched_off.image, file, &[]);
        assert_eq!(found.len(), 1, "{REQUIREMENT}: switched off");
        let seen = scanned(&directory, &switched_off.image, file, &[]);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: switched off");
        assert_eq!(
            seen.left_out,
            ["onenote-document"],
            "{REQUIREMENT}: switched off"
        );
    }
}

fn zeros_that_fill_up_a_section_are_nothing(requirement: &str, directory: &Path, image: &Path) {
    let filled_up = [section_saved_online(&[FIRST]), vec![0; 3000]].concat();
    let every = objects(directory, image, &filled_up, &[UNPROVED]);
    assert_eq!(
        contents_reported(&every),
        digests(&[FIRST]),
        "{requirement}"
    );
    let seen = scanned(directory, image, &filled_up, &[]);
    assert_eq!(
        seen.verdict, "clean",
        "{requirement}: {:?}",
        seen.limits_named
    );
}

#[test]
fn what_else_a_onenote_section_holds_is_scanned_in_native_mode_as_extra_content() {
    const REQUIREMENT: &str =
        "What Else A OneNote Section Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("onenote-extra", &[]);
    let (saved_online, beyond) = a_section_holding_a_file_in_every_place();
    let mut in_the_slack = paragraph(
        Vec::new(),
        Vec::new(),
        vec![Object::new(
            id(ATTACHED),
            0x0012_0001,
            vec![(0x2222, Value::Bytes(AFTER_THE_PROPERTIES.to_vec()))],
        )],
    )
    .bytes();
    let left_over = first_place_of(AFTER_THE_PROPERTIES, &in_the_slack);
    in_the_slack[left_over - 4] = 0;

    for (case, file, proved, unproved) in [
        ("saved online", &saved_online, vec![FIRST], beyond),
        (
            "after an object's properties",
            &in_the_slack,
            vec![],
            vec![AFTER_THE_PROPERTIES.to_vec()],
        ),
    ] {
        let plain = objects(&directory, &compiled.image, file, &[]);
        assert_eq!(
            contents_reported(&plain),
            digests(&proved),
            "{REQUIREMENT}: {case}"
        );
        let every = objects(&directory, &compiled.image, file, &[UNPROVED]);
        let mut expected = digests(&proved);
        expected.extend(unproved.iter().map(|contents| sha256(contents)));
        assert_eq!(
            in_order(contents_reported(&every)),
            in_order(expected),
            "{REQUIREMENT}: {case}"
        );
    }

    let picture_beside_metadata = objects(
        &directory,
        &compiled.image,
        &telling_how_often_objects_change(&saved_online),
        &[UNPROVED],
    );
    let every = objects(&directory, &compiled.image, &saved_online, &[UNPROVED]);
    assert_eq!(
        in_order(contents_reported(&picture_beside_metadata)),
        in_order(contents_reported(&every)),
        "{REQUIREMENT}: how often objects change told"
    );

    zeros_that_fill_up_a_section_are_nothing(REQUIREMENT, &directory, &compiled.image);

    let picture = paragraph(
        vec![id(ATTACHED)],
        Vec::new(),
        image(ATTACHED, HOLDING).to_vec(),
    )
    .bytes();
    let seen = scanned(&directory, &compiled.image, &picture, &[]);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
    let harmless = paragraph(
        vec![id(ATTACHED)],
        Vec::new(),
        image(ATTACHED, PICTURE).to_vec(),
    )
    .bytes();
    for (setting, limit) in [
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--memory.extra-content=1B", "extra-content"),
        ("--limits.extra-content-work=0ms", "extra-content-work"),
    ] {
        let left_out = scanned(&directory, &compiled.image, &harmless, &[setting]);
        assert_eq!(left_out.verdict, "incomplete", "{REQUIREMENT}: {setting}");
        assert_eq!(left_out.limits_named, [limit], "{REQUIREMENT}: {setting}");
    }
}

#[test]
fn a_value_of_an_object_is_scanned_unless_it_is_short_or_a_text() {
    const REQUIREMENT: &str =
        "What Else A OneNote Section Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("onenote-values", &[]);
    let long = [HOLDING, &[b'.'; 64]].concat();
    let short = &long[..63];
    let characters: String = "MEMBERBODY of a page \u{20ac} ".repeat(8);
    let properties = [
        (0x2221, Value::Bytes(short.to_vec())),
        (0x2222, Value::Bytes(long.clone())),
        (0x2223, text(&characters)),
        (
            0x2224,
            Value::Sets(
                0,
                vec![vec![(
                    0x2222,
                    Value::Bytes([long.as_slice(), b"."].concat()),
                )]],
            ),
        ),
    ];
    let saved_online = paragraph(
        Vec::new(),
        Vec::new(),
        vec![Object::new(id(ATTACHED), 0x0012_0001, properties.to_vec())],
    )
    .bytes();
    let scanned_apart = in_order(digests(&[&long, &[long.as_slice(), b"."].concat()]));
    let every = objects(&directory, &compiled.image, &saved_online, &[UNPROVED]);
    assert_eq!(
        in_order(contents_reported(&every)),
        scanned_apart,
        "{REQUIREMENT}"
    );
    let seen = scanned(&directory, &compiled.image, &saved_online, &[]);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
    assert!(seen.limits_named.is_empty(), "{REQUIREMENT}");
}

#[test]
fn a_onenote_section_whose_structure_is_damaged_is_named_and_scanned_as_far_as_it_is_read() {
    const REQUIREMENT: &str =
        "A OneNote Section Whose Structure Is Damaged Is Named And Scanned As Far As It Is Read";
    let (directory, compiled) = databases("onenote-damaged", &[]);
    let saved_online = section_saved_online(&[FIRST, SECOND]);
    let seen = scanned(&directory, &compiled.image, &saved_online, &[]);
    assert_eq!(seen.verdict, "clean", "{REQUIREMENT}: whole");
    let cut_short = &saved_online[..saved_online.len() - 40];
    let seen = scanned(&directory, &compiled.image, cut_short, &[]);
    assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: cut short");
    assert_eq!(seen.limits_named, ["damaged-structure"], "{REQUIREMENT}");

    let mut without_its_file = paragraph(
        vec![id(ATTACHED)],
        Vec::new(),
        attachment(ATTACHED, "first.txt", FIRST).to_vec(),
    );
    without_its_file.pages[0].objects.last_mut().unwrap().data = Data::NamesABlobThatIsNotThere;
    let seen = scanned(&directory, &compiled.image, &without_its_file.bytes(), &[]);
    assert_eq!(seen.limits_named, ["damaged-structure"], "{REQUIREMENT}");

    let shared_too_often = pages_sharing_a_page(3_000, 1_000, HOLDING);
    let seen = scanned(&directory, &compiled.image, &shared_too_often, &[]);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}: shared too often");
    assert_eq!(
        seen.limits_named,
        ["damaged-structure"],
        "{REQUIREMENT}: shared too often"
    );
}

#[test]
fn a_onenote_section_kept_on_a_disk_is_named_as_not_wholly_scanned() {
    const REQUIREMENT: &str = "A OneNote Section Kept On A Disk Is Named As Not Wholly Scanned";
    let (directory, compiled) = databases("onenote-on-a-disk", &[]);
    let on_disk = section_on_disk(&[FIRST, SECOND]).bytes;
    let mut of_another_form = section_saved_online(&[FIRST]);
    of_another_form[FORM_AT] ^= 1;
    let mut says_it_was_saved_online = on_disk.clone();
    says_it_was_saved_online[FORM_AT..FORM_ENDS_AT]
        .copy_from_slice(&section_saved_online(&[])[FORM_AT..FORM_ENDS_AT]);
    let cut_short = on_disk[..on_disk.len() - 8].to_vec();
    let before_a_text = [SECTION.as_slice(), &[b'x'; 2000]].concat();
    for (case, file) in [
        ("whole", &on_disk),
        ("cut short", &cut_short),
        ("of a form that is neither", &of_another_form),
        ("that says it was saved online", &says_it_was_saved_online),
        ("the first 16 bytes alone", &SECTION.to_vec()),
        ("the first 16 bytes before a text", &before_a_text),
    ] {
        let seen = scanned(&directory, &compiled.image, file, &[]);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert_eq!(seen.left_out, ["onenote-document"], "{REQUIREMENT}: {case}");
        assert!(seen.limits_named.is_empty(), "{REQUIREMENT}: {case}");
    }
    let seen = scanned(
        &directory,
        &compiled.image,
        &section_on_disk(&[FIRST, HOLDING]).bytes,
        &[],
    );
    assert_eq!(seen.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");

    let beside_the_reference = section_on_disk_with(&[FIRST], &[DELETED]);
    let mut not_reached = beside_the_reference.bytes.clone();
    not_reached[beside_the_reference.file_data[0].start - 18] = 1;
    let every = objects(&directory, &compiled.image, &not_reached, &[UNPROVED]);
    assert!(contents_reported(&every).is_empty(), "{REQUIREMENT}");
    let seen = scanned(&directory, &compiled.image, &not_reached, &[]);
    assert_eq!(seen.left_out, ["onenote-document"], "{REQUIREMENT}");
}

#[test]
fn a_section_of_two_identities_or_with_properties_of_no_form_is_not_as_the_format_defines_it() {
    const REQUIREMENT: &str =
        "A OneNote Section Whose Structure Is Damaged Is Named And Scanned As Far As It Is Read";
    let (directory, compiled) = databases("onenote-not-as-defined", &[]);
    let mut two_identities = section_saved_online(&[FIRST]);
    two_identities[IDENTITY_AT] ^= 1;
    two_identities.extend_from_slice(&file_data_object(HOLDING));
    let found = objects(&directory, &compiled.image, &two_identities, &[]);
    assert_eq!(
        contents_reported(&found),
        digests(&[HOLDING]),
        "{REQUIREMENT}: two identities"
    );

    let of_no_form = [(0x2222, Value::Bytes(HOLDING.to_vec()))];
    let objects_of_a_page = vec![Object::new(id(ATTACHED), 0x0012_0001, of_no_form.to_vec())];
    let mut saved_online = paragraph(Vec::new(), Vec::new(), objects_of_a_page).bytes();
    let form_at = first_place_of(HOLDING, &saved_online) - 5;
    saved_online[form_at] = 0x7c;
    let seen = scanned(&directory, &compiled.image, &saved_online, &[]);
    assert_eq!(seen.limits_named, ["damaged-structure"], "{REQUIREMENT}");
}

#[test]
fn a_onenote_section_protected_by_a_password_is_named_as_encrypted() {
    const REQUIREMENT: &str = "A OneNote Section Protected By A Password Is Named As Encrypted";
    let (directory, compiled) = databases("onenote-encrypted", &[]);
    let mut saved_online = section_of(vec![page(0, Vec::new(), Vec::new())]);
    saved_online.elements_beside = revision_with_a_root(ROLE_OF_A_KEY);
    let seen = scanned(&directory, &compiled.image, &saved_online.bytes(), &[]);
    assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}");
    assert_eq!(seen.limits_named, ["encrypted"], "{REQUIREMENT}");
    let mut not_protected = section_of(vec![page(0, Vec::new(), Vec::new())]);
    not_protected.elements_beside = revision_with_a_root(ROLE_OF_A_KEY + 1);
    let seen = scanned(&directory, &compiled.image, &not_protected.bytes(), &[]);
    assert_eq!(seen.verdict, "clean", "{REQUIREMENT}");
}

#[test]
fn a_onenote_section_whose_parts_are_handed_out_in_pieces_is_named_as_not_built() {
    const REQUIREMENT: &str =
        "A OneNote Section Whose Parts Are Handed Out In Pieces Is Named As Not Built";
    let (directory, compiled) = databases("onenote-pieces", &[]);
    let mut package = section_of(vec![page(0, Vec::new(), Vec::new())]);
    let whole = [HOLDING, SECOND].concat();
    let pieces = [HOLDING, SECOND];
    let mut pieces_at = 0;
    for (number, piece) in pieces.into_iter().enumerate() {
        let mut body = Stream::default();
        body.start_long(0x6a, true, 0);
        body.id(id(0x7000));
        for value in [whole.len(), pieces_at, piece.len()] {
            body.compact(u64::try_from(value).unwrap());
        }
        body.0.extend_from_slice(piece);
        let mut element = Stream::default();
        element.element(id(0x7100 + number), 6, &body.0);
        package.elements_beside.extend(element.0);
        pieces_at += piece.len();
    }
    let file = package.bytes();
    let every = objects(&directory, &compiled.image, &file, &[UNPROVED]);
    assert_eq!(
        in_order(contents_reported(&every)),
        in_order(digests(&pieces)),
        "{REQUIREMENT}"
    );
    let seen = scanned(&directory, &compiled.image, &file, &[]);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
    assert_eq!(seen.limits_named, ["not-built"], "{REQUIREMENT}");
}
