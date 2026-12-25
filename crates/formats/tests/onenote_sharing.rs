#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;
#[path = "modules/onenote_reading.rs"]
#[allow(dead_code)]
mod onenote_reading;

use debar_formats::{Limit, ModuleError, Reached};
use onenote_file::{
    Data, ENCRYPTION_KEY, Id, Object as Made, Package, ROOT_ROLE, Stream, Value, author,
    file_data_object, group_of, id, identity, node, outline, outline_element, packaged, page,
    property_sets, section_of, text,
};
use onenote_reading::{
    ATTACHED, ATTACHED_FILE, AUTHOR, Disk, END_OF_A_TRANSACTION, OBJECT_NODE, OTHER_FILE, OUTLINE,
    PAGE_CONTENT, PAGE_GROUP_ELEMENT, PAGE_MANIFEST_ELEMENT, PAGE_METADATA, PAGE_REVISION,
    PAGE_REVISION_ELEMENT, PARAGRAPH, REFERS_TO_DATA, RICH_TEXT, ROOT_LIST, STYLE, THIRD_FILE,
    TheReference, Window, assert_read_as, attachments, blob_beside, blob_element, element_of,
    fragment_element, group_declaring_only_a_kind, group_of_the_page, log_fragment, mapping,
    marked_after_the_end, number, object_node, one_file, one_page, opened, page_objects, place_of,
    put, revision_manifest, rich_text, short, telling_how_often_objects_change, units, window_of,
};

const MISSING_CELL: usize = 0x4000;
const ADDED_CELL: usize = 0x9100;
const LATER_CELL: usize = 0x9200;
const ADDED_MANIFEST: usize = 0x9300;
const ADDED_REVISION: usize = 0x9400;
const ADDED_REVISION_ELEMENT: usize = 0x9500;
const MORE_GROUPS: usize = 0x9600;
const MORE_OBJECTS: usize = 0x9700;
const ADDED_CELLS: usize = 0x20_0000;
const SHARED_OBJECTS: usize = 0x10_0000;
const SECOND_SERIES: usize = 0x103;
const CONTAINER_AMONG_THE_PAGE_OBJECTS: usize = 4;
const OBJECT_KIND: u32 = 0x0012_0001;
const COUNTS_NODE: u32 = 0x084;
const FILE_DATA_NODE: u32 = 0x094;
const FILE_DATA_STARTS_AFTER: usize = 36;
const PLAIN_NODE: u32 = 0x111;
const HASHED_CHUNKS_AT: usize = 148;
const LIST_END_BYTES: usize = 20;
const MARGIN: usize = 100 * 1024;
const READ_WHATEVER_THE_LENGTH: usize = 1024 * 1024;
const TIMES_THE_LENGTH: usize = 4;
const PACKAGED_FORM: [u8; 16] = [
    0x2f, 0xe9, 0x8d, 0x63, 0xd4, 0xa6, 0xc1, 0x4b, 0x9a, 0x36, 0xb3, 0xfc, 0x25, 0x11, 0xa5, 0xb7,
];

fn series_names(package: &mut Package, cells: Vec<(Id, Id)>) {
    if let Some((_, named)) = package
        .section
        .objects
        .last_mut()
        .and_then(|series| series.properties.last_mut())
    {
        *named = Value::Spaces(cells);
    }
}

fn cell_of(package: &Package, at: usize) -> (Id, Id) {
    package
        .pages
        .get(at)
        .map_or((Id::default(), Id::default()), |page| page.cell)
}

#[test]
fn a_page_without_an_answer_is_met_before_a_later_page_whose_cell_is_missing()
-> Result<(), ModuleError> {
    for (case, half, missing, read) in [
        ("both", true, true, TheReference::HasNoAnswer),
        ("no answer alone", true, false, TheReference::HasNoAnswer),
        (
            "missing cell alone",
            false,
            true,
            TheReference::SearchesForMarks,
        ),
    ] {
        let written = if half {
            units(&[0xd800])
        } else {
            text("whole")
        };
        let (mut objects, mut named) = attachments(&[ATTACHED_FILE]);
        objects.extend([
            rich_text(written, Vec::new()),
            Made::new(id(STYLE), 0x0012_004d, Vec::new()),
        ]);
        named.push(id(RICH_TEXT));
        let mut package = one_page(objects, named);
        let mut cells = vec![cell_of(&package, 0)];
        if missing {
            cells.push((id(1), id(MISSING_CELL)));
        }
        series_names(&mut package, cells);
        assert_read_as(case, &marked_after_the_end(package), read, ATTACHED_FILE)?;
    }
    Ok(())
}

#[test]
fn a_page_without_an_answer_is_met_before_a_later_series_that_is_none() -> Result<(), ModuleError> {
    for (case, half, first, read) in [
        ("both", true, 0, TheReference::HasNoAnswer),
        ("the page alone", false, 0, TheReference::SearchesForMarks),
        (
            "the other way round",
            true,
            1,
            TheReference::SearchesForMarks,
        ),
    ] {
        let written = if half {
            units(&[0xd800])
        } else {
            text("whole")
        };
        let (mut objects, mut named) = attachments(&[ATTACHED_FILE]);
        objects.extend([
            rich_text(written, Vec::new()),
            Made::new(id(STYLE), 0x0012_004d, Vec::new()),
        ]);
        named.push(id(RICH_TEXT));
        let mut package = one_page(objects, named);
        let cell = cell_of(&package, 0);
        series_of(&mut package, &[vec![cell]], &[first, 1 - first]);
        package.section.objects.push(author(SECOND_SERIES));
        assert_read_as(case, &marked_after_the_end(package), read, ATTACHED_FILE)?;
    }
    Ok(())
}

fn properties_referring_to(stream: usize, entries: &[u32]) -> Vec<u8> {
    let count = short(entries.len());
    let none_follows = 1u32 << 31;
    let contexts_follow = 1u32 << 30;
    let headers = match stream {
        0 => vec![count | none_follows],
        1 => vec![0, count],
        _ => vec![0, contexts_follow, count],
    };
    headers
        .iter()
        .chain(entries)
        .flat_map(|word| word.to_le_bytes())
        .chain(0u16.to_le_bytes())
        .collect()
}

#[test]
fn a_list_of_identities_that_are_none_is_handed_on_in_both_forms() -> Result<(), ModuleError> {
    const REAL: u32 = 0x00ff_ffff;
    const NOT_REAL: u32 = 0x0100_0000;
    let real = [REAL; 16];
    let mut first = real;
    first[0] = NOT_REAL;
    let mut last = real;
    last[15] = NOT_REAL;
    let fifteen = [NOT_REAL | 0x41; 15];
    for stream in 0..3 {
        for (case, entries, handed_on) in [
            ("the first is none", first.as_slice(), true),
            ("the last is none", &last, true),
            ("all real", &real, false),
            ("fifteen", &fifteen, false),
        ] {
            let properties = properties_referring_to(stream, entries);
            let listed: Vec<u8> = entries.iter().flat_map(|word| word.to_le_bytes()).collect();

            let mut package = one_file();
            if let Some(page) = package.pages.first_mut() {
                page.objects
                    .push(Made::new(id(MORE_OBJECTS), OBJECT_KIND, Vec::new()));
            }
            let group = group_of_the_page(&package, |made, written| {
                if made.id == id(MORE_OBJECTS) {
                    written.properties.clone_from(&properties);
                }
            });
            package.elements_beside = element_of(id(PAGE_GROUP_ELEMENT), 5, &group);
            let packaged = package.bytes();

            let mut disk = Disk::new();
            let chunk = disk.holding(&properties);
            disk.root_list(&object_node(chunk));
            for (form, file) in [("packaged", packaged), ("on disk", disk.finished())] {
                let opened = opened(&file)?;
                let window = window_of(&listed, &file);
                assert_eq!(
                    opened.by_debar_alone().contains(&&window),
                    handed_on,
                    "{form}, stream {stream}, {case}: {:?}",
                    opened.parts
                );
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum OfTheBlob {
    Referred,
    Excluded,
    WithoutData,
}

fn a_container_last(blob_there: bool, of_the_blob: OfTheBlob) -> Vec<u8> {
    let mut package = one_file();
    if let Some(page) = package.pages.first_mut()
        && page.objects.len() > CONTAINER_AMONG_THE_PAGE_OBJECTS
    {
        let mut container = page.objects.remove(CONTAINER_AMONG_THE_PAGE_OBJECTS);
        if !blob_there {
            container.data = Data::NamesABlobThatIsNotThere;
        }
        page.objects.push(container);
    }
    let objects = page_objects(&package);
    let mut body = Stream::default();
    body.compact(0);
    body.compact(0);
    body.id(blob_beside(objects)(id(ATTACHED + 1)));
    let mut referred = Stream::default();
    referred.sized(0x1c, false, &body.0);
    let mut instead = Stream::default();
    if of_the_blob == OfTheBlob::Excluded {
        let mut body = Stream::default();
        for value in [0, 0, 17] {
            body.compact(value);
        }
        instead.sized(0x03, false, &body.0);
    } else if of_the_blob == OfTheBlob::Referred {
        instead.0.clone_from(&referred.0);
    }
    let mut file = package.bytes();
    let at = place_of(&referred.0, &file);
    file.splice(at..at + referred.0.len(), instead.0);
    file
}

#[test]
fn a_blob_a_declaration_names_has_to_be_there() -> Result<(), ModuleError> {
    for of_the_blob in [
        OfTheBlob::Referred,
        OfTheBlob::Excluded,
        OfTheBlob::WithoutData,
    ] {
        for blob_there in [true, false] {
            let opened = opened(&a_container_last(blob_there, of_the_blob))?;
            assert_eq!(
                opened.names(Limit::DamagedStructure),
                !blob_there,
                "{of_the_blob:?}, blob there {blob_there}"
            );
        }
    }
    let mut package = one_file();
    if let Some(container) = package
        .pages
        .first_mut()
        .and_then(|page| page.objects.get_mut(CONTAINER_AMONG_THE_PAGE_OBJECTS))
    {
        container.data = Data::NamesABlobThatIsNotThere;
    }
    package.elements_beside = fragment_element(MORE_OBJECTS, b"pc");
    let opened = opened(&package.bytes())?;
    assert!(opened.names(Limit::NotBuilt));
    assert!(!opened.names(Limit::DamagedStructure));
    Ok(())
}

fn bare_node(body: &[u8]) -> Vec<u8> {
    let header = PLAIN_NODE | short(4 + body.len()) << 10 | 1 << 31;
    [header.to_le_bytes().as_slice(), body].concat()
}

fn characters(high: u8, low: u8, count: usize) -> Vec<u8> {
    [low, high].repeat(count)
}

#[test]
fn the_body_of_a_node_is_handed_on_unless_it_is_short_or_a_text() -> Result<(), ModuleError> {
    let mut late = characters(0, b'a', 1000);
    if let Some(byte) = late.get_mut(1501) {
        *byte = 0x30;
    }
    for (case, body, handed_on) in [
        ("64 bytes", vec![0xab; 64], true),
        ("65 bytes", vec![0xab; 65], true),
        ("63 bytes", vec![0xab; 63], false),
        ("a text", characters(0, b'a', 32), false),
        ("high low bytes", characters(0, 0xff, 32), false),
        ("the last row of text", characters(0x20, b'a', 32), false),
        ("the row after it", characters(0x21, b'a', 32), true),
        ("no text late on", late, true),
    ] {
        let mut disk = Disk::new();
        disk.root_list(&bare_node(&body));
        let file = disk.finished();
        let opened = opened(&file)?;
        let expected = handed_on.then(|| window_of(&body, &file));
        assert_eq!(
            opened.by_debar_alone(),
            expected.iter().collect::<Vec<_>>(),
            "{case}"
        );
        assert!(opened.refusals.is_empty(), "{case}: {:?}", opened.refusals);
    }
    let after_a_reference = [0xcd; 70];
    let mut disk = Disk::new();
    disk.root_list(&node(PLAIN_NODE, REFERS_TO_DATA, 0, 0, &after_a_reference));
    let file = disk.finished();
    assert_eq!(
        opened(&file)?.by_debar_alone(),
        [&window_of(&after_a_reference, &file)]
    );
    Ok(())
}

#[test]
fn a_value_in_a_nested_set_of_a_disk_section_is_handed_on() -> Result<(), ModuleError> {
    let value = [b'w'; 80];
    let nested = vec![(0x2222, Value::Bytes(value.to_vec()))];
    let (set, _) = property_sets(&[(0x2221, Value::Sets(0, vec![nested]))]);
    let mut disk = Disk::new();
    let chunk = disk.holding(&set);
    disk.root_list(&object_node(chunk));
    let file = disk.finished();
    assert_eq!(opened(&file)?.by_debar_alone(), [&window_of(&value, &file)]);
    Ok(())
}

#[test]
fn what_lies_behind_the_last_entry_of_a_list_is_handed_on() -> Result<(), ModuleError> {
    let behind = [0xdd; 24];
    let end = (0x0ffu32 | 4 << 10 | 1 << 31).to_le_bytes();
    let after_zeros = [[0; 8].as_slice(), &behind].concat();
    let after_the_end = [end.as_slice(), &behind].concat();
    for (case, tail, handed_on) in [
        ("zeros", vec![0; 24], None),
        ("after zeros", after_zeros, Some(behind.to_vec())),
        ("after the end", after_the_end, Some(behind.to_vec())),
        ("too short for a node", vec![0xdd; 3], Some(vec![0xdd; 3])),
    ] {
        let mut disk = Disk::new();
        disk.root_list(&[bare_node(&[1; 4]), tail].concat());
        let file = disk.finished();
        let opened = opened(&file)?;
        let expected = handed_on.map(|bytes| Window {
            offset: file.len() - LIST_END_BYTES - bytes.len(),
            length: bytes.len(),
        });
        assert_eq!(
            opened.by_debar_alone(),
            expected.iter().collect::<Vec<_>>(),
            "{case}"
        );
        assert!(opened.refusals.is_empty(), "{case}: {:?}", opened.refusals);
    }
    Ok(())
}

#[test]
fn a_list_that_ends_before_the_count_committed_for_it_is_named() -> Result<(), ModuleError> {
    for (committed, damaged) in [(None, false), (Some(2), false), (Some(3), true)] {
        let mut disk = Disk::new();
        disk.root_list(&[bare_node(&[1; 4]), bare_node(&[2; 4])].concat());
        if let Some(committed) = committed {
            let entries = [(ROOT_LIST, committed), (END_OF_A_TRANSACTION, 0)];
            let log = disk.holding(&log_fragment(&entries, None));
            disk.logged(1, log);
        }
        let opened = opened(&disk.finished())?;
        assert_eq!(
            opened.names(Limit::DamagedStructure),
            damaged,
            "{committed:?}"
        );
    }
    Ok(())
}

struct Stretches {
    file: Vec<u8>,
    base: usize,
}

fn stretches(kinds_of_them: &[(u32, usize, usize)]) -> Stretches {
    let mut disk = Disk::new();
    let furthest = kinds_of_them
        .iter()
        .map(|(_, _, to)| *to)
        .max()
        .unwrap_or(0);
    let base = disk.holding(&vec![0xab; furthest.min(200)]).start;
    let nodes: Vec<u8> = kinds_of_them
        .iter()
        .flat_map(|(kind, from, to)| node(*kind, REFERS_TO_DATA, base + from, to - from, &[0; 16]))
        .collect();
    disk.root_list(&nodes);
    Stretches {
        file: disk.finished(),
        base,
    }
}

fn assert_handed_on(
    case: &str,
    made: &Stretches,
    expected: &[(usize, usize)],
    damaged: bool,
) -> Result<(), ModuleError> {
    let opened = opened(&made.file)?;
    let expected: Vec<Window> = expected
        .iter()
        .map(|(from, to)| Window {
            offset: made.base + from,
            length: to - from,
        })
        .collect();
    assert_eq!(
        opened.by_debar_alone(),
        expected.iter().collect::<Vec<_>>(),
        "{case}"
    );
    assert_eq!(opened.names(Limit::DamagedStructure), damaged, "{case}");
    Ok(())
}

#[test]
fn stretches_an_object_names_that_overlap_are_handed_on_without_their_overlap()
-> Result<(), ModuleError> {
    let counts = COUNTS_NODE;
    for (case, named, expected, damaged) in [
        ("one", vec![(counts, 0, 100)], vec![(0, 100)], false),
        (
            "over one another",
            vec![(counts, 0, 100), (counts, 50, 150)],
            vec![(0, 50), (50, 150)],
            true,
        ),
        (
            "one inside another",
            vec![(counts, 0, 100), (counts, 10, 20), (counts, 50, 120)],
            vec![(0, 10), (10, 50), (50, 120)],
            true,
        ),
        (
            "the same start twice",
            vec![(counts, 0, 50), (counts, 0, 100)],
            vec![(0, 100)],
            true,
        ),
        (
            "properties over counts",
            vec![(counts, 0, 100), (OBJECT_NODE, 50, 150)],
            vec![(0, 50), (50, 150)],
            true,
        ),
    ] {
        assert_handed_on(case, &stretches(&named), &expected, damaged)?;
    }
    let past_the_end = stretches(&[(counts, 0, 4096)]);
    let opened = opened(&past_the_end.file)?;
    assert!(opened.names(Limit::DamagedStructure));
    let rest = Window {
        offset: past_the_end.base,
        length: 200,
    };
    assert_eq!(opened.by_debar_alone(), [&rest]);
    Ok(())
}

#[test]
fn file_data_references_without_a_mark_or_cut_are_handed_on_without_their_overlap()
-> Result<(), ModuleError> {
    let data = FILE_DATA_NODE;
    for (case, named, expected) in [
        ("no mark", vec![(data, 0, 100)], vec![(0, 100)]),
        (
            "over one another",
            vec![(data, 0, 100), (data, 50, 150)],
            vec![(0, 50), (50, 150)],
        ),
        (
            "one within another",
            vec![(data, 0, 150), (data, 50, 100)],
            vec![(0, 50), (50, 150)],
        ),
        (
            "the same start twice",
            vec![(data, 0, 50), (data, 0, 100)],
            vec![(0, 100)],
        ),
    ] {
        assert_handed_on(case, &stretches(&named), &expected, true)?;
    }

    let mut disk = Disk::new();
    let mut cut = file_data_object(&[0xab; 300]);
    cut.truncate(FILE_DATA_STARTS_AFTER + 200);
    put(&mut cut, 16, &4096u64.to_le_bytes());
    let mark = disk.holding(&cut).start;
    let data_at = mark + FILE_DATA_STARTS_AFTER;
    let second = data_at + 100;
    disk.root_list(
        &[
            node(data, REFERS_TO_DATA, mark, 1000, &[0; 16]),
            node(data, REFERS_TO_DATA, second, 100, &[0; 16]),
        ]
        .concat(),
    );
    let file = disk.finished();
    let rest = Window {
        offset: data_at,
        length: file.len() - data_at,
    };
    let the_first_as_named = Window {
        offset: mark,
        length: file.len() - mark,
    };
    let the_second = Window {
        offset: second,
        length: 100,
    };
    assert_eq!(
        opened(&file)?.by_debar_alone(),
        [&the_first_as_named, &rest, &the_second]
    );
    Ok(())
}

#[test]
fn a_section_that_says_it_is_a_package_and_is_none_is_read_by_its_lists() -> Result<(), ModuleError>
{
    let unreadable = [0xab; 32];
    let mut disk = Disk::new();
    let chunk = disk.holding(&unreadable);
    disk.root_list(&object_node(chunk));
    let mut file = disk.finished();
    put(&mut file, 48, &PACKAGED_FORM);
    assert_eq!(
        opened(&file)?.by_debar_alone(),
        [&window_of(&unreadable, &file)]
    );

    assert!(opened(&file)?.names(Limit::DamagedStructure));
    let mut of_a_key = Disk::new();
    let chunk = of_a_key.holding(&unreadable);
    of_a_key.root_list(&node(
        ENCRYPTION_KEY,
        REFERS_TO_DATA,
        chunk.start,
        chunk.length,
        &[],
    ));
    let file = of_a_key.finished();
    let of_a_key = opened(&file)?;
    assert_eq!(of_a_key.by_debar_alone(), [&window_of(&unreadable, &file)]);
    assert!(!of_a_key.names(Limit::DamagedStructure));

    let mut keyed = Disk::new();
    let chunk = keyed.holding(&unreadable);
    let key = node(ENCRYPTION_KEY, REFERS_TO_DATA, 0, 0, &[]);
    keyed.root_list(&[key, object_node(chunk)].concat());
    let opened = opened(&keyed.finished())?;
    assert!(opened.names(Limit::Encrypted));
    assert!(!opened.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn both_identities_of_a_package_are_compared_whole() -> Result<(), ModuleError> {
    for (at, read) in [
        (15, TheReference::ReadsThePackage),
        (16, TheReference::SearchesForMarks),
        (31, TheReference::SearchesForMarks),
        (32, TheReference::SearchesForMarks),
        (47, TheReference::SearchesForMarks),
    ] {
        let mut file = marked_after_the_end(one_file());
        if let Some(byte) = file.get_mut(at) {
            *byte ^= 0x40;
        }
        assert_read_as(&format!("byte {at}"), &file, read, ATTACHED_FILE)?;
    }
    Ok(())
}

fn revision_element(of: usize, base: Id, roots: &[(Id, Id)], groups: &[Id]) -> Vec<u8> {
    let mut ids = Stream::default();
    ids.id(id(of));
    ids.id(base);
    let mut body = Stream::default();
    body.sized(0x1a, false, &ids.0);
    for (role, object) in roots {
        let mut declared = Stream::default();
        declared.id(*role);
        declared.id(*object);
        body.sized(0x0a, false, &declared.0);
    }
    for group in groups {
        let mut referred = Stream::default();
        referred.id(*group);
        body.sized(0x19, false, &referred.0);
    }
    let element = if of == PAGE_REVISION {
        PAGE_REVISION_ELEMENT
    } else {
        ADDED_REVISION_ELEMENT + of - ADDED_REVISION
    };
    element_of(id(element), 4, &body.0)
}

#[test]
fn a_root_has_the_role_its_whole_identifier_names() -> Result<(), ModuleError> {
    for (case, role, encrypted, read) in [
        (
            "a key",
            Id(ROOT_ROLE, 3),
            true,
            TheReference::ReadsThePackage,
        ),
        (
            "version metadata",
            Id(ROOT_ROLE, 4),
            false,
            TheReference::ReadsThePackage,
        ),
        (
            "another identity",
            Id(identity(3), 3),
            false,
            TheReference::SearchesForMarks,
        ),
    ] {
        let mut package = one_file();
        let roots = [
            (Id(ROOT_ROLE, 1), id(PAGE_CONTENT)),
            (Id(ROOT_ROLE, 2), id(PAGE_METADATA)),
            (role, id(MORE_OBJECTS)),
        ];
        package.elements_beside = revision_element(
            PAGE_REVISION,
            Id::default(),
            &roots,
            &[id(PAGE_GROUP_ELEMENT)],
        );
        let file = marked_after_the_end(package);
        assert_read_as(case, &file, read, ATTACHED_FILE)?;
        assert_eq!(opened(&file)?.names(Limit::Encrypted), encrypted, "{case}");
    }
    Ok(())
}

struct AddedRevision {
    base: Id,
    groups: Vec<Id>,
}

fn with_cells(
    package: &mut Package,
    cells: &[(usize, usize)],
    revisions: &[AddedRevision],
    groups: &[Vec<u8>],
) {
    for (at, group) in groups.iter().enumerate() {
        package
            .elements_beside
            .extend(element_of(id(MORE_GROUPS + at), 5, group));
    }
    for (at, revision) in revisions.iter().enumerate() {
        let element = revision_element(ADDED_REVISION + at, revision.base, &[], &revision.groups);
        package.elements_beside.extend(element);
        package.more_mappings.extend(mapping(
            0x0d,
            &[id(ADDED_REVISION + at), id(ADDED_REVISION_ELEMENT + at)],
        ));
    }
    for (cell, current) in cells {
        let mut named = Stream::default();
        named.id(id(ADDED_REVISION + current));
        let mut body = Stream::default();
        body.sized(0x0b, false, &named.0);
        let manifest = ADDED_MANIFEST + cell - ADDED_CELL;
        package
            .elements_beside
            .extend(element_of(id(manifest), 3, &body.0));
        package
            .more_mappings
            .extend(mapping(0x0e, &[id(1), id(*cell), id(manifest)]));
    }
}

fn a_whole_object(of: usize) -> Vec<u8> {
    group_of(&[Made::new(id(of), OBJECT_KIND, Vec::new())], |_| {
        Id::default()
    })
}

#[test]
fn a_cell_no_page_names_is_read_unless_each_of_its_groups_is_sound_alone() -> Result<(), ModuleError>
{
    let faulty = || group_declaring_only_a_kind(id(MORE_OBJECTS));
    let sound = || a_whole_object(MORE_OBJECTS + 1);
    for (case, groups, read) in [
        ("sound", vec![sound()], TheReference::ReadsThePackage),
        ("faulty", vec![faulty()], TheReference::SearchesForMarks),
        (
            "faulty and then sound",
            vec![faulty(), sound()],
            TheReference::SearchesForMarks,
        ),
    ] {
        let mut package = one_file();
        let revision = AddedRevision {
            base: Id::default(),
            groups: (0..groups.len()).map(|at| id(MORE_GROUPS + at)).collect(),
        };
        with_cells(&mut package, &[(ADDED_CELL, 0)], &[revision], &groups);
        assert_read_as(case, &marked_after_the_end(package), read, ATTACHED_FILE)?;
    }
    Ok(())
}

#[test]
fn a_revision_that_was_sound_beside_another_is_not_taken_as_sound() -> Result<(), ModuleError> {
    let object = MORE_OBJECTS;
    let groups = [
        a_whole_object(object),
        group_declaring_only_a_kind(id(object)),
    ];
    let revisions = [
        AddedRevision {
            base: id(ADDED_REVISION + 1),
            groups: vec![id(MORE_GROUPS)],
        },
        AddedRevision {
            base: Id::default(),
            groups: vec![id(MORE_GROUPS + 1)],
        },
    ];
    for (case, cells, read) in [
        (
            "beside the other",
            vec![(ADDED_CELL, 0)],
            TheReference::ReadsThePackage,
        ),
        (
            "and alone after that",
            vec![(ADDED_CELL, 0), (LATER_CELL, 1)],
            TheReference::SearchesForMarks,
        ),
    ] {
        let mut package = one_file();
        with_cells(&mut package, &cells, &revisions, &groups);
        assert_read_as(case, &marked_after_the_end(package), read, ATTACHED_FILE)?;
    }
    Ok(())
}

#[test]
fn a_loop_of_revisions_has_no_answer_only_where_nothing_read_before_it_is_faulty()
-> Result<(), ModuleError> {
    for (faulty, read) in [
        (false, TheReference::HasNoAnswer),
        (true, TheReference::SearchesForMarks),
    ] {
        let group = if faulty {
            group_declaring_only_a_kind(id(MORE_OBJECTS))
        } else {
            a_whole_object(MORE_OBJECTS)
        };

        let mut of_a_page = one_file();
        of_a_page.elements_beside = revision_manifest(
            id(ADDED_REVISION),
            &[id(PAGE_GROUP_ELEMENT), id(MORE_GROUPS)],
        );
        let back = AddedRevision {
            base: id(PAGE_REVISION),
            groups: Vec::new(),
        };
        with_cells(&mut of_a_page, &[], &[back], std::slice::from_ref(&group));

        let mut of_no_page = one_file();
        let itself = AddedRevision {
            base: id(ADDED_REVISION),
            groups: vec![id(MORE_GROUPS)],
        };
        with_cells(&mut of_no_page, &[(ADDED_CELL, 0)], &[itself], &[group]);

        for (case, package) in [("of a page", of_a_page), ("of no page", of_no_page)] {
            let file = marked_after_the_end(package);
            assert_read_as(
                &format!("{case}, faulty {faulty}"),
                &file,
                read,
                ATTACHED_FILE,
            )?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Heavy {
    Group,
    RevisionManifest,
}

fn pages_reading_the_same(heavy: Heavy, added: usize, named: bool) -> (Vec<u8>, usize) {
    let mut package = one_file();
    let mut referred = vec![id(PAGE_GROUP_ELEMENT)];
    if let Some(page) = package.pages.first_mut() {
        if heavy == Heavy::Group {
            page.objects.extend(
                (0..1_000).map(|at| Made::new(id(SHARED_OBJECTS + at), OBJECT_KIND, Vec::new())),
            );
        } else {
            referred = vec![id(PAGE_GROUP_ELEMENT); 5_500];
        }
    }
    let manifest = revision_manifest(Id::default(), &referred);
    let read_for_each = match heavy {
        Heavy::Group => group_of_the_page(&package, |_, _| {}).len(),
        Heavy::RevisionManifest => manifest.len(),
    };
    package.elements_beside = manifest;
    let mut cells = vec![cell_of(&package, 0)];
    for at in 0..added {
        let cell = id(ADDED_CELLS + at);
        package
            .more_mappings
            .extend(mapping(0x0e, &[id(1), cell, id(PAGE_MANIFEST_ELEMENT)]));
        cells.push((id(1), cell));
    }
    if named {
        series_names(&mut package, cells);
    }
    package.after = vec![0; 400 * 1024];
    (package.bytes(), read_for_each)
}

#[test]
fn the_pages_of_a_section_are_read_up_to_four_times_its_length_and_a_mebibyte()
-> Result<(), ModuleError> {
    for heavy in [Heavy::Group, Heavy::RevisionManifest] {
        let (alone, read_for_each) = pages_reading_the_same(heavy, 0, true);
        let (with_one, _) = pages_reading_the_same(heavy, 1, true);
        let longer_by_a_page = with_one.len() - alone.len();
        let past_the_bound = |added: usize| {
            let read = (added + 1) * read_for_each;
            let most = TIMES_THE_LENGTH * (alone.len() + added * longer_by_a_page)
                + READ_WHATEVER_THE_LENGTH;
            (read + MARGIN <= most, read >= most + MARGIN)
        };
        let within = (0..1_000)
            .take_while(|added| past_the_bound(*added).0)
            .last()
            .unwrap_or_default();
        let beyond = (0..1_000)
            .find(|added| past_the_bound(*added).1)
            .unwrap_or_default();
        for (added, named, refused) in [
            (within, true, false),
            (beyond, true, true),
            (beyond, false, false),
        ] {
            let (file, _) = pages_reading_the_same(heavy, added, named);
            let opened = opened(&file)?;
            let case = format!("{heavy:?}, {added} more cells, named {named}");
            assert_eq!(
                opened
                    .refusals
                    .contains(&Reached::Silently(Limit::DamagedStructure)),
                refused,
                "{case}"
            );
            assert_eq!(opened.by_the_reference().is_empty(), refused, "{case}");
        }
    }
    Ok(())
}

fn pages_of(files: &[&[&[u8]]]) -> Package {
    let pages = files
        .iter()
        .enumerate()
        .map(|(at, files)| {
            let (mut objects, named) = attachments(files);
            objects.extend([
                outline(OUTLINE, vec![id(PARAGRAPH)]),
                outline_element(PARAGRAPH, named, Vec::new()),
                author(AUTHOR),
            ]);
            page(at, vec![id(OUTLINE)], objects)
        })
        .collect();
    section_of(pages)
}

fn series_of(package: &mut Package, series: &[Vec<(Id, Id)>], in_the_order: &[usize]) {
    let named: Vec<Id> = in_the_order
        .iter()
        .map(|at| id(SECOND_SERIES - 1 + at))
        .collect();
    if let Some((_, children)) = package
        .section
        .objects
        .first_mut()
        .and_then(|root| root.properties.get_mut(1))
    {
        *children = Value::Objects(named);
    }
    if let Some(cells) = series.first() {
        series_names(package, cells.clone());
    }
    for (at, cells) in series.iter().enumerate().skip(1) {
        package.section.objects.push(Made::new(
            id(SECOND_SERIES - 1 + at),
            0x0006_0008,
            vec![
                (0x1c30, Value::Bytes(identity(SECOND_SERIES).to_vec())),
                (0x1d63, Value::Spaces(cells.clone())),
            ],
        ));
    }
}

#[test]
fn files_come_in_the_order_of_their_last_naming() -> Result<(), ModuleError> {
    let [first, second]: [&[u8]; 2] = [ATTACHED_FILE, OTHER_FILE];
    let two_pages: [&[&[u8]]; 2] = [&[first], &[second]];
    let [one, other] = [0, 1].map(|at| cell_of(&pages_of(&two_pages), at));
    let again = (id(1), id(ADDED_CELLS));
    let in_one_series = |cells: Vec<(Id, Id)>| (vec![cells], vec![0]);
    let cases = [
        (
            "one series",
            in_one_series(vec![one, other]),
            [second, first],
        ),
        (
            "two series",
            (vec![vec![one], vec![other]], vec![0, 1]),
            [second, first],
        ),
        (
            "a series named again",
            (vec![vec![one], vec![other]], vec![0, 1, 0]),
            [first, second],
        ),
        (
            "a page named again",
            in_one_series(vec![one, other, one]),
            [first, second],
        ),
        (
            "a file on two pages",
            in_one_series(vec![one, other, again]),
            [first, second],
        ),
    ];
    for (case, (series, order), expected) in cases {
        let mut package = pages_of(&two_pages);
        series_of(&mut package, &series, &order);
        if series.iter().any(|cells| cells.contains(&again)) {
            package.more_mappings = mapping(0x0e, &[again.0, again.1, id(PAGE_MANIFEST_ELEMENT)]);
        }
        let file = package.bytes();
        let expected = expected.map(|contents| window_of(contents, &file));
        assert_eq!(
            opened(&file)?.by_the_reference(),
            expected.iter().collect::<Vec<_>>(),
            "{case}"
        );
    }
    let file = pages_of(&[&[first, second]]).bytes();
    assert_eq!(
        opened(&file)?.by_the_reference(),
        [&window_of(second, &file), &window_of(first, &file)]
    );
    Ok(())
}

#[test]
fn a_series_named_again_and_again_is_gathered_from_once() -> Result<(), ModuleError> {
    const TIMES: usize = 1_000;
    const MOST_UNITS_FOR_A_BYTE: u64 = 40;
    let mut package = pages_of(&[&[ATTACHED_FILE]]);
    let cells = vec![cell_of(&package, 0); TIMES];
    series_of(&mut package, &[cells], &[0; TIMES]);
    let file = package.bytes();
    let opened = opened(&file)?;
    assert_eq!(
        opened.by_the_reference(),
        [&window_of(ATTACHED_FILE, &file)]
    );
    let most = number(file.len()) * MOST_UNITS_FOR_A_BYTE;
    assert!(opened.units <= most, "{} units, {most}", opened.units);
    Ok(())
}

#[test]
fn a_block_of_metadata_ends_with_its_own_end_and_a_piece_has_its_own_length()
-> Result<(), ModuleError> {
    for (end, damaged) in [([0xe7, 0x01], false), ([0xe3, 0x01], true)] {
        let mut file = telling_how_often_objects_change(&one_file().bytes(), 1);
        while let Some(at) = file.windows(2).position(|window| window == [0xe7, 0x01]) {
            put(&mut file, at, &end);
            if end == [0xe7, 0x01] {
                break;
            }
        }
        assert_eq!(
            opened(&file)?.names(Limit::DamagedStructure),
            damaged,
            "{end:?}"
        );
    }

    let piece = b"a piece";
    let mut body = Stream::default();
    body.start_long(0x6a, true, 0);
    body.id(id(MORE_OBJECTS));
    for value in [number(100), 0, number(piece.len())] {
        body.compact(value);
    }
    body.0.extend_from_slice(piece);
    let mut package = one_file();
    package.elements_beside = element_of(id(MORE_OBJECTS), 6, &body.0);
    let file = package.bytes();
    let opened = opened(&file)?;
    assert!(
        !opened.names(Limit::DamagedStructure),
        "{:?}",
        opened.refusals
    );
    assert!(
        opened.by_debar_alone().contains(&&window_of(piece, &file)),
        "{:?}",
        opened.parts
    );
    Ok(())
}

#[test]
fn a_package_that_does_not_say_it_is_one_is_read_by_its_lists_too() -> Result<(), ModuleError> {
    let unreadable = [0xab; 32];
    let mut disk = Disk::new();
    let chunk = disk.holding(&unreadable);
    let empty = packaged(&[], &[]);
    put(&mut disk.0, 64, empty.get(64..).unwrap_or_default());
    put(&mut disk.0, HASHED_CHUNKS_AT, &[0; 24]);
    disk.root_list(&object_node(chunk));
    let file = disk.finished();
    let window = window_of(&unreadable, &file);
    let opened = opened(&file)?;
    assert!(
        opened.by_debar_alone().contains(&&window),
        "{:?} {window:?}",
        opened.parts
    );
    Ok(())
}

#[test]
fn blobs_are_found_in_whatever_order_their_elements_come() -> Result<(), ModuleError> {
    let mut package = one_file();
    package.elements_beside = [
        blob_element(id(2), OTHER_FILE),
        blob_element(id(1), THIRD_FILE),
    ]
    .concat();
    let opened = opened(&package.bytes())?;
    assert!(
        !opened.names(Limit::DamagedStructure),
        "{:?}",
        opened.refusals
    );
    Ok(())
}

#[test]
fn the_reference_takes_a_piece_to_be_as_long_as_its_whole_element() -> Result<(), ModuleError> {
    let piece = b"a piece";
    let mut body = Stream::default();
    body.start_long(0x6a, true, 0);
    body.id(id(MORE_OBJECTS));
    for value in [number(piece.len() + 1), 0, number(piece.len())] {
        body.compact(value);
    }
    body.0.extend_from_slice(piece);
    let mut package = one_file();
    package.elements_beside = element_of(id(MORE_OBJECTS), 6, &body.0);
    assert_read_as(
        "a piece",
        &marked_after_the_end(package),
        TheReference::ReadsThePackage,
        ATTACHED_FILE,
    )
}
