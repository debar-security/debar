#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;
#[path = "modules/onenote_reading.rs"]
#[allow(dead_code)]
mod onenote_reading;

use debar_formats::{Limit, ModuleError};
use onenote_file::{file_data_object, list_fragment, node};
use onenote_reading::{
    Chunk, Disk, END_OF_A_TRANSACTION, LOG_AT, OBJECT_NODE, REFERS_TO_DATA, ROOT_LIST,
    ROOT_LIST_AT, Window, log_fragment, object_node, opened, put, window_of,
};

const REFERS_TO_A_LIST: u32 = 2;
const LIST_NODE: u32 = 0x010;
const FILE_DATA_NODE: u32 = 0x094;
const HASHED_CHUNKS_AT: usize = 148;
const LIST: u32 = 0x11;
const OTHER_LIST: u32 = 0x12;
const VALUES: [[u8; 80]; 3] = [[b'1'; 80], [b'2'; 80], [b'3'; 80]];

fn list_node(chunk: Chunk) -> Vec<u8> {
    node(LIST_NODE, REFERS_TO_A_LIST, chunk.start, chunk.length, &[])
}

fn committed(disk: &mut Disk, counts: &[(u32, u32)]) {
    let entries = [counts, &[(END_OF_A_TRANSACTION, 0)]].concat();
    let log = disk.holding(&log_fragment(&entries, None));
    disk.logged(1, log);
}

fn assert_holds(case: &str, file: &[u8], held: &[&[u8]], damaged: bool) -> Result<(), ModuleError> {
    let opened = opened(file)?;
    for bytes in held {
        let wanted = window_of(bytes, file);
        assert!(
            opened.by_debar_alone().contains(&&wanted),
            "{case}: {:?}",
            opened.parts
        );
    }
    assert_eq!(
        opened.names(Limit::DamagedStructure),
        damaged,
        "{case}: {:?}",
        opened.refusals
    );
    Ok(())
}

#[test]
fn a_list_goes_on_only_in_its_own_next_part() -> Result<(), ModuleError> {
    for (case, list, part, damaged) in [
        ("the next part", LIST, 1, false),
        ("of another list", OTHER_LIST, 1, true),
        ("the part after the next", LIST, 2, true),
        ("a first part", LIST, 0, true),
    ] {
        let mut disk = Disk::new();
        let [first, second, _] = VALUES.map(|value| object_node(disk.properties(&value)));
        let next = disk.holding(&list_fragment(list, part, &second, None));
        let start = disk.holding(&list_fragment(
            LIST,
            0,
            &first,
            Some((next.start, next.length)),
        ));
        let nodes = list_node(start);
        disk.root_list(&nodes);
        committed(&mut disk, &[(ROOT_LIST, 1), (LIST, 2)]);
        assert_holds(case, &disk.finished(), &[&VALUES[0], &VALUES[1]], damaged)?;
    }
    Ok(())
}

#[test]
fn a_list_that_starts_in_a_later_part_or_goes_on_in_itself_is_named() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let later = disk.holding(&list_fragment(LIST, 1, &object, None));
    disk.root_list(&list_node(later));
    assert_holds("a later part", &disk.finished(), &[&VALUES[0]], true)?;

    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let start = disk.next_place();
    let length = list_fragment(LIST, 0, &object, None).len();
    let itself = disk.holding(&list_fragment(LIST, 0, &object, Some((start, length))));
    disk.root_list(&list_node(itself));
    committed(&mut disk, &[(ROOT_LIST, 1), (LIST, 2)]);
    assert_holds("itself", &disk.finished(), &[&VALUES[0]], true)
}

#[test]
fn a_list_two_entries_name_is_read_once_and_named_where_they_differ() -> Result<(), ModuleError> {
    for (case, shorter, damaged) in [("alike", 0, false), ("one shorter", 16, true)] {
        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        let list = disk.holding(&list_fragment(LIST, 0, &object, None));
        let again = Chunk {
            start: list.start,
            length: list.length - shorter,
        };
        disk.root_list(&[list_node(list), list_node(again)].concat());
        let file = disk.finished();
        assert_holds(case, &file, &[&VALUES[0]], damaged || shorter > 0)?;
    }
    Ok(())
}

#[test]
fn entries_of_the_log_that_name_no_list_of_the_section_are_handed_on() -> Result<(), ModuleError> {
    let named_by_nothing = [(0x6161_6161, 0x6262_6262); 12];
    let entries = [
        [(ROOT_LIST, 1)].as_slice(),
        &named_by_nothing,
        &[(END_OF_A_TRANSACTION, 0)],
    ]
    .concat();
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let log = disk.holding(&log_fragment(&entries, None));
    disk.root_list(&object);
    disk.logged(1, log);
    let held = [b"aaaabbbb".as_slice(); 12].concat();
    assert_holds("a log", &disk.finished(), &[&VALUES[0], &held], false)
}

#[test]
fn a_log_and_a_list_in_one_place_are_named() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let list = disk.holding(&list_fragment(ROOT_LIST, 0, &object, None));
    put(&mut disk.0, ROOT_LIST_AT, &list.bytes());
    put(&mut disk.0, LOG_AT, &list.bytes());
    disk.logged(1, list);
    let file = disk.finished();
    let opened = opened(&file)?;
    let value = window_of(&VALUES[0], &file);
    assert!(opened.names(Limit::DamagedStructure));
    assert!(
        opened
            .by_debar_alone()
            .iter()
            .any(|part| part.offset <= value.offset
                && part.offset + part.length >= value.offset + value.length),
        "{:?}",
        opened.parts
    );
    Ok(())
}

#[test]
fn a_list_the_header_names_of_hashed_objects_is_read() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let hashed = disk.holding(&list_fragment(LIST, 0, &object, None));
    put(&mut disk.0, HASHED_CHUNKS_AT, &hashed.bytes());
    disk.root_list(&[]);
    assert_holds("hashed", &disk.finished(), &[&VALUES[0]], false)
}

#[test]
fn what_an_entry_names_beyond_a_whole_file_is_handed_on() -> Result<(), ModuleError> {
    let behind = [0xdd; 200];
    let mut disk = Disk::new();
    let file = disk.holding(&file_data_object(b"attached"));
    disk.holding(&behind);
    let names = node(
        FILE_DATA_NODE,
        REFERS_TO_DATA,
        file.start,
        file.length + behind.len(),
        &[0; 16],
    );
    disk.root_list(&names);
    assert_holds("behind a file", &disk.finished(), &[&behind], false)
}

#[test]
fn what_nothing_names_is_handed_on_from_its_first_byte_set() -> Result<(), ModuleError> {
    let first = [0xc1; 40];
    let second = [0xc2; 40];
    let mut disk = Disk::new();
    let reserved = [0xc3; 32];
    put(&mut disk.0, 512, &reserved);
    disk.holding(&[[0; 24].as_slice(), &first].concat());
    let object = object_node(disk.properties(&VALUES[0]));
    disk.holding(&second);
    disk.root_list(&object);
    let file = disk.finished();
    let opened = opened(&file)?;
    let expected = [
        window_of(&reserved, &file).offset,
        window_of(&first, &file).offset,
        window_of(&VALUES[0], &file).offset,
        window_of(&second, &file).offset,
    ];
    let found: Vec<usize> = opened
        .by_debar_alone()
        .iter()
        .map(|part| part.offset)
        .collect();
    assert_eq!(found, expected);
    assert!(opened.refusals.is_empty(), "{:?}", opened.refusals);
    Ok(())
}

#[test]
fn an_entry_that_does_not_read_leaves_the_list_going_on() -> Result<(), ModuleError> {
    let too_short_for_its_reference = (OBJECT_NODE | 8 << 10 | 1 << 27).to_le_bytes();
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let next = disk.holding(&list_fragment(LIST, 1, &object, None));
    let nodes = [too_short_for_its_reference.as_slice(), &[0xaa; 4]].concat();
    let start = disk.holding(&list_fragment(
        LIST,
        0,
        &nodes,
        Some((next.start, next.length)),
    ));
    disk.root_list(&list_node(start));
    assert_holds("unreadable", &disk.finished(), &[&VALUES[0], &nodes], true)
}

#[test]
fn files_within_files_are_handed_on_whole_until_they_sum_to_the_section() -> Result<(), ModuleError>
{
    let within = file_data_object(b"the file within");
    let mut disk = Disk::new();
    let outer = disk.holding(&file_data_object(&within));
    let inner = Chunk {
        start: outer.start + 36,
        length: within.len(),
    };
    disk.root_list(
        &[outer, inner]
            .map(|chunk| {
                node(
                    FILE_DATA_NODE,
                    REFERS_TO_DATA,
                    chunk.start,
                    chunk.length,
                    &[0; 16],
                )
            })
            .concat(),
    );
    let file = disk.finished();
    let found = opened(&file)?;
    let every: Vec<&Window> = found.parts.iter().map(|(window, _)| window).collect();
    assert!(every.contains(&&window_of(&within, &file)), "{every:?}");
    assert!(
        every.contains(&&window_of(b"the file within", &file)),
        "{every:?}"
    );
    assert!(found.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn lists_of_a_log_that_goes_on_elsewhere_are_all_counted() -> Result<(), ModuleError> {
    for (transactions, damaged) in [(1, false), (2, true)] {
        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        disk.root_list(&object);
        let [second, first] = [2, 1].map(|count| [(ROOT_LIST, count), (END_OF_A_TRANSACTION, 0)]);
        let second = disk.holding(&log_fragment(&second, None));
        let first = disk.holding(&log_fragment(&first, Some(second)));
        disk.logged(transactions, first);
        let case = format!("{transactions}");
        assert_holds(&case, &disk.finished(), &[&VALUES[0]], damaged)?;
    }
    Ok(())
}
