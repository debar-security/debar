#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;
#[path = "modules/onenote_reading.rs"]
#[allow(dead_code)]
mod onenote_reading;

use debar_formats::{Limit, ModuleError};
use onenote_file::{Value, file_data_object, list_fragment, node, property_sets};
use onenote_reading::{
    Chunk, Disk, END_OF_A_TRANSACTION, EXPECTED_LENGTH_AT, LOG_AT, OBJECT_NODE, REFERS_TO_DATA,
    ROOT_LIST, ROOT_LIST_AT, Window, log_fragment, number, object_node, opened, place_of, put,
    window_of,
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

type LeftBehind = fn(Chunk, Chunk) -> Vec<u8>;

const COUNTS_NODE: u32 = 0x084;
const BYTES_BEFORE_THE_DATA: usize = 36;
const PLANTED: [u8; 200] = [0xee; 200];

fn node_of(kind: u32, chunk: Chunk) -> Vec<u8> {
    let body = [0; 16];
    let body = if kind == FILE_DATA_NODE {
        body.as_slice()
    } else {
        &[]
    };
    node(kind, REFERS_TO_DATA, chunk.start, chunk.length, body)
}

fn part_of(chunk: Chunk, from: usize, length: usize) -> Chunk {
    Chunk {
        start: chunk.start + from,
        length,
    }
}

fn file_around_what_is_planted(disk: &mut Disk) -> (Chunk, Chunk) {
    let data = [[0xab; 60].as_slice(), &PLANTED, &[0xac; 60]].concat();
    let file = disk.holding(&file_data_object(&data));
    let planted = part_of(file, BYTES_BEFORE_THE_DATA + 60, PLANTED.len());
    (file, planted)
}

fn assert_hands_on(
    case: &str,
    file: &[u8],
    chunk: Chunk,
    damaged: bool,
) -> Result<(), ModuleError> {
    let opened = opened(file)?;
    let wanted = Window {
        offset: chunk.start,
        length: chunk.length,
    };
    assert!(
        opened.by_debar_alone().contains(&&wanted),
        "{case}: {wanted:?} of {:?}",
        opened.parts
    );
    assert_eq!(opened.names(Limit::DamagedStructure), damaged, "{case}");
    Ok(())
}

#[test]
fn what_a_list_names_inside_a_file_is_handed_on_from_its_own_start() -> Result<(), ModuleError> {
    for kind in [COUNTS_NODE, OBJECT_NODE] {
        for (case, file_named_with, damaged) in [
            ("a file no list names", None, false),
            ("a file named with its length", Some(usize::MAX), true),
            ("a file named shorter than it is", Some(56), true),
        ] {
            let mut disk = Disk::new();
            let (file, planted) = file_around_what_is_planted(&mut disk);
            let mut nodes = node_of(kind, planted);
            if let Some(length) = file_named_with {
                let named = part_of(file, 0, length.min(file.length));
                nodes.extend(node_of(FILE_DATA_NODE, named));
            }
            disk.root_list(&nodes);
            let damaged = damaged || kind == OBJECT_NODE;
            assert_hands_on(
                &format!("{kind:#x} in {case}"),
                &disk.finished(),
                planted,
                damaged,
            )?;
        }
    }
    Ok(())
}

#[test]
fn what_starts_where_a_file_starts_is_handed_on_with_the_mark() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let (file, _) = file_around_what_is_planted(&mut disk);
    let start = part_of(file, 0, 100);
    disk.root_list(&node_of(COUNTS_NODE, start));
    assert_hands_on("at the mark", &disk.finished(), start, false)
}

#[test]
fn what_lies_beyond_the_end_a_section_expects_is_handed_on_from_there() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    disk.root_list(&object);
    let (_, planted) = file_around_what_is_planted(&mut disk);
    let mut file = disk.finished();
    put(
        &mut file,
        EXPECTED_LENGTH_AT,
        &number(planted.start).to_le_bytes(),
    );
    let beyond = Chunk {
        start: planted.start,
        length: file.len() - planted.start,
    };
    assert_hands_on("beyond the end", &file, beyond, false)
}

#[test]
fn a_file_that_runs_out_of_what_holds_its_mark_is_named() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    disk.root_list(&object);
    let mut file = disk.finished();
    let start = 960;
    let length = file.len() - start - BYTES_BEFORE_THE_DATA;
    let whole = file_data_object(&vec![0; length]);
    file.resize(start + whole.len(), 0);
    let footer = whole.len() - 16;
    put(&mut file, start, &whole[..BYTES_BEFORE_THE_DATA]);
    put(&mut file, start + footer, &whole[footer..]);
    assert!(opened(&file)?.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn stretches_inside_a_file_are_handed_on_until_they_sum_to_the_section() -> Result<(), ModuleError>
{
    let mut disk = Disk::new();
    let data = [0xab; 2000];
    let file = disk.holding(&file_data_object(&data));
    let nodes: Vec<u8> = (0..64)
        .flat_map(|at| node_of(COUNTS_NODE, part_of(file, 40 + 8 * at, 1400)))
        .collect();
    disk.root_list(&nodes);
    committed(&mut disk, &[(ROOT_LIST, 0)]);
    let file = disk.finished();
    let opened = opened(&file)?;
    let again: usize = opened
        .parts
        .iter()
        .map(|(part, _)| part.length)
        .filter(|length| *length == 1400)
        .sum();
    assert!(again > file.len() / 2 && again <= file.len(), "{again}");
    assert!(opened.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn what_an_interrupted_save_left_behind_is_scanned_and_names_no_damage() -> Result<(), ModuleError>
{
    let gone = [0x77; 160];
    let cases: [(&str, LeftBehind); 6] = [
        ("a list written over", |gone, _| list_node(gone)),
        ("a file written over", |gone, _| {
            node_of(FILE_DATA_NODE, gone)
        }),
        ("properties written over", |gone, _| object_node(gone)),
        ("half of what another entry names", |_, used| {
            object_node(part_of(used, 8, used.length - 16))
        }),
        ("a list in properties", |_, used| list_node(used)),
        ("what never reached the file", |gone, _| {
            node_of(COUNTS_NODE, part_of(gone, 1 << 20, 64))
        }),
    ];
    for (case, left_behind) in cases {
        for (in_use, damaged) in [(1, false), (2, true)] {
            let mut disk = Disk::new();
            let used = disk.properties(&VALUES[0]);
            let gone = disk.holding(&gone);
            disk.root_list(&[object_node(used), left_behind(gone, used)].concat());
            committed(&mut disk, &[(ROOT_LIST, in_use)]);
            let case = format!("{case}, {in_use} in use");
            assert_holds(
                &case,
                &disk.finished(),
                &[&VALUES[0], &[0x77; 160]],
                damaged,
            )?;
        }
    }
    Ok(())
}

#[test]
fn what_an_interrupted_save_left_behind_leads_no_further_as_the_section() -> Result<(), ModuleError>
{
    let file_gone = node_of(
        FILE_DATA_NODE,
        Chunk {
            start: 1024,
            length: 64,
        },
    );
    for (case, in_use, damaged) in [("left behind", 1, false), ("in use", 2, true)] {
        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        let list = disk.holding(&list_fragment(LIST, 0, &file_gone, None));
        disk.root_list(&[object, list_node(list)].concat());
        committed(&mut disk, &[(ROOT_LIST, in_use)]);
        assert_holds(case, &disk.finished(), &[&VALUES[0]], damaged)?;
    }
    for (case, in_use, damaged) in [("a part left behind", 1, false), ("a part in use", 2, true)] {
        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        let next = disk.holding(&list_fragment(LIST, 1, &file_gone, None));
        let list = disk.holding(&list_fragment(
            LIST,
            0,
            &object,
            Some((next.start, next.length)),
        ));
        disk.root_list(&list_node(list));
        committed(&mut disk, &[(ROOT_LIST, 1), (LIST, in_use)]);
        assert_holds(case, &disk.finished(), &[&VALUES[0]], damaged)?;
    }
    Ok(())
}

#[test]
fn a_list_in_use_is_read_as_such_even_where_what_was_left_behind_names_it_too()
-> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let list = disk.holding(&list_fragment(LIST, 0, &object, None));
    let left_behind = disk.holding(&list_fragment(OTHER_LIST, 0, &list_node(list), None));
    disk.root_list(&[list_node(list), list_node(left_behind)].concat());
    committed(&mut disk, &[(ROOT_LIST, 1), (LIST, 2)]);
    assert_holds("too short", &disk.finished(), &[&VALUES[0]], true)
}

#[test]
fn a_part_of_the_log_that_names_itself_is_read_once() -> Result<(), ModuleError> {
    for apart in 0..8 {
        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        disk.root_list(&object);
        let start = disk.next_place() + apart;
        let itself = Chunk { start, length: 12 };
        disk.holding(&[vec![0; apart], itself.bytes()].concat());
        disk.logged(1, itself);
        let opened = opened(&disk.finished())?;
        assert!(opened.names(Limit::DamagedStructure), "{apart}");
        assert!(
            opened.units_beyond_the_reference < 4000,
            "{apart}: {}",
            opened.units_beyond_the_reference
        );
    }
    Ok(())
}

fn attached_node(chunk: Chunk) -> Vec<u8> {
    node_of(FILE_DATA_NODE, chunk)
}

fn two_values(second_declares: u32) -> Vec<u8> {
    let (mut set, _) = property_sets(&[
        (0x2222, Value::Bytes(VALUES[0].to_vec())),
        (0x2223, Value::Bytes(VALUES[1].to_vec())),
    ]);
    let second = place_of(&VALUES[1], &set) - 4;
    put(&mut set, second, &second_declares.to_le_bytes());
    set.resize(set.len().next_multiple_of(8), 0);
    set
}

fn windows_of(file: &[u8]) -> Result<Vec<Window>, ModuleError> {
    Ok(opened(file)?
        .by_debar_alone()
        .into_iter()
        .cloned()
        .collect())
}

const fn window(chunk: Chunk) -> Window {
    Window {
        offset: chunk.start,
        length: chunk.length,
    }
}

#[test]
fn properties_that_break_off_are_handed_on_whole_beside_ones_that_do_not() -> Result<(), ModuleError>
{
    let (sound, _) = property_sets(&[
        (0x2222, Value::Bytes(VALUES[0].to_vec())),
        (0x2223, Value::Bytes([VALUES[1].as_slice(), b"22"].concat())),
    ]);
    assert_eq!(sound.len() % 8, 0);
    let broken = two_values(4000);
    let mut disk = Disk::new();
    let both = disk.holding(&[sound.as_slice(), &broken].concat());
    let nodes = [
        object_node(part_of(both, 0, sound.len())),
        object_node(part_of(both, sound.len(), broken.len())),
    ]
    .concat();
    disk.holding(&[0; 8]);
    disk.root_list(&nodes);
    let file = disk.finished();
    let broken = window(part_of(both, sound.len(), broken.len()));
    let first = window_of(&VALUES[0], &file);
    let second = window_of(&[VALUES[1].as_slice(), b"22"].concat(), &file);
    let found = windows_of(&file)?;
    let first_byte_set = file[broken.offset..]
        .iter()
        .take_while(|byte| **byte == 0)
        .count();
    let handed_on: Vec<&Window> = found
        .iter()
        .filter(|part| part.offset >= broken.offset && **part != first && **part != second)
        .collect();
    assert_eq!(handed_on.len(), 2, "{found:?}");
    assert!(handed_on.contains(&&Window {
        offset: broken.offset + first_byte_set,
        length: broken.length - first_byte_set,
    }));
    assert!(found.contains(&first) && found.contains(&second));
    Ok(())
}

#[test]
fn properties_that_break_off_inside_a_file_are_handed_on_from_their_start()
-> Result<(), ModuleError> {
    let broken = two_values(4000);
    let mut disk = Disk::new();
    let data = [[0xab; 60].as_slice(), &broken, &[0xac; 60]].concat();
    let file = disk.holding(&file_data_object(&data));
    let broken = part_of(file, BYTES_BEFORE_THE_DATA + 60, broken.len());
    disk.root_list(&object_node(broken));
    let file = disk.finished();
    assert!(
        windows_of(&file)?
            .iter()
            .any(|part| part.offset < broken.start + 8
                && part.offset >= broken.start
                && part.offset + part.length == broken.start + broken.length)
    );
    Ok(())
}

#[test]
fn a_list_read_inside_a_file_leaves_the_rest_of_the_file_to_the_file() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let list = list_fragment(LIST, 0, &object, None);
    let data = [[0xab; 60].as_slice(), &list, &[0xac; 60]].concat();
    let file = disk.holding(&file_data_object(&data));
    let within = part_of(file, BYTES_BEFORE_THE_DATA + 60, list.len());
    disk.root_list(&list_node(within));
    let file = disk.finished();
    assert_eq!(windows_of(&file)?, [window_of(&VALUES[0], &file)]);
    assert!(!opened(&file)?.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn what_is_named_as_a_list_or_a_log_and_is_none_is_handed_on_from_its_start()
-> Result<(), ModuleError> {
    let within = |disk: &mut Disk, length| {
        let around = disk.holding(&[0xab; 400]);
        part_of(around, 80, length)
    };
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let list = within(&mut disk, 160);
    disk.root_list(&[object.as_slice(), &list_node(list)].concat());
    assert_hands_on("a list", &disk.finished(), list, true)?;

    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let next = within(&mut disk, 160);
    let list = disk.holding(&list_fragment(
        LIST,
        0,
        &object,
        Some((next.start, next.length)),
    ));
    disk.root_list(&list_node(list));
    assert_hands_on("a next part", &disk.finished(), next, true)?;

    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    disk.root_list(&object);
    let log = within(&mut disk, 8);
    disk.logged(1, log);
    assert_hands_on("a log", &disk.finished(), log, true)
}

#[test]
fn the_end_of_a_list_that_has_no_end_mark_is_handed_on() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    let mut list = list_fragment(LIST, 0, &object, None);
    let end = list.len() - 8;
    put(&mut list, end, &[0xdd; 8]);
    let list = disk.holding(&list);
    disk.root_list(&list_node(list));
    let file = disk.finished();
    assert!(
        windows_of(&file)?
            .iter()
            .any(|part| part.offset + part.length >= list.start + list.length
                && part.offset <= list.start + end)
    );
    assert!(opened(&file)?.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn a_list_left_behind_names_one_in_use_or_its_next_part_without_damage() -> Result<(), ModuleError>
{
    for (in_use, damaged) in [(1, false), (2, true)] {
        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        let list = disk.holding(&list_fragment(LIST, 0, &object, None));
        let shorter = part_of(list, 0, list.length - 8);
        disk.root_list(&[list_node(list), list_node(shorter)].concat());
        committed(&mut disk, &[(ROOT_LIST, in_use), (LIST, 1)]);
        let held: &[&[u8]] = if damaged { &[] } else { &[&VALUES[0]] };
        assert_holds("one in use", &disk.finished(), held, damaged)?;

        let mut disk = Disk::new();
        let object = object_node(disk.properties(&VALUES[0]));
        let gone = disk.holding(&[0x77; 160]);
        let list = disk.holding(&list_fragment(
            LIST,
            0,
            &object,
            Some((gone.start, gone.length)),
        ));
        disk.root_list(&list_node(list));
        committed(&mut disk, &[(ROOT_LIST, 1), (LIST, in_use)]);
        assert_holds("a next part", &disk.finished(), &[&[0x77; 160]], damaged)?;
    }
    Ok(())
}

#[test]
fn properties_left_behind_are_read_wherever_they_lie() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let left_behind = disk.properties(&VALUES[1]);
    let used = disk.properties(&VALUES[0]);
    disk.root_list(&[object_node(used), object_node(left_behind)].concat());
    committed(&mut disk, &[(ROOT_LIST, 1)]);
    assert_holds("before", &disk.finished(), &[&VALUES[0], &VALUES[1]], false)
}

#[test]
fn properties_inside_others_are_handed_on_as_they_lie_and_not_read() -> Result<(), ModuleError> {
    let (inner, _) = property_sets(&[(0x2222, Value::Bytes(VALUES[1].to_vec()))]);
    let mut disk = Disk::new();
    let outer = disk.properties(&[[0x55; 80].as_slice(), &inner, &[0x55; 80]].concat());
    let set: &[u8] = &inner;
    let at = place_of(set, &disk.0);
    let within = Chunk {
        start: at,
        length: inner.len(),
    };
    disk.root_list(&[object_node(outer), object_node(within)].concat());
    let file = disk.finished();
    let first_byte_set = inner.iter().take_while(|byte| **byte == 0).count();
    let whole = part_of(within, first_byte_set, within.length - first_byte_set);
    assert_hands_on("inside", &file, whole, true)?;
    assert!(!windows_of(&file)?.contains(&window_of(&VALUES[1], &file)));
    Ok(())
}

#[test]
fn properties_named_twice_are_read_with_the_longer_length() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let whole = disk.properties(&VALUES[0]);
    let shorter = part_of(whole, 0, whole.length - 32);
    disk.root_list(&[object_node(shorter), object_node(whole)].concat());
    assert_holds("twice", &disk.finished(), &[&VALUES[0]], true)
}

#[test]
fn a_stretch_the_section_names_counts_as_such_though_a_save_left_its_name_too()
-> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let used = disk.properties(&VALUES[0]);
    let overlapping = part_of(used, 8, used.length);
    disk.root_list(
        &[
            object_node(used),
            object_node(overlapping),
            node_of(COUNTS_NODE, overlapping),
        ]
        .concat(),
    );
    committed(&mut disk, &[(ROOT_LIST, 2)]);
    assert_holds("both", &disk.finished(), &[&VALUES[0]], true)
}

#[test]
fn what_an_entry_names_beyond_a_file_overlaps_what_another_names() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let file = disk.holding(&file_data_object(b"attached"));
    let behind = disk.holding(&PLANTED);
    let named = part_of(file, 0, behind.start + 100 - file.start);
    disk.root_list(
        &[
            attached_node(named),
            node_of(COUNTS_NODE, part_of(behind, 48, 152)),
        ]
        .concat(),
    );
    assert_hands_on("behind", &disk.finished(), part_of(behind, 48, 152), true)
}

#[test]
fn files_named_inside_files_are_handed_on_until_they_sum_to_the_section() -> Result<(), ModuleError>
{
    let mut held = vec![b'x'; 800];
    let mut starts = Vec::new();
    for _ in 0..40 {
        held = file_data_object(&held);
        starts.push(held.len());
    }
    let mut disk = Disk::new();
    let outermost = disk.holding(&held);
    let nodes: Vec<u8> = starts
        .iter()
        .rev()
        .enumerate()
        .flat_map(|(depth, length)| {
            attached_node(part_of(outermost, depth * BYTES_BEFORE_THE_DATA, *length))
        })
        .collect();
    disk.root_list(&nodes);
    committed(&mut disk, &[(ROOT_LIST, 0)]);
    disk.holding(&vec![0; 20_000]);
    let file = disk.finished();
    let handed_on: usize = windows_of(&file)?.iter().map(|part| part.length).sum();
    assert!(
        handed_on > file.len() / 2 && handed_on < 2 * file.len(),
        "{handed_on}"
    );
    assert!(opened(&file)?.names(Limit::DamagedStructure));
    Ok(())
}

#[test]
fn a_part_of_the_log_that_starts_unread_inside_a_file_is_handed_on_from_its_start()
-> Result<(), ModuleError> {
    let entries = [
        [(0x6161_6161, 1); 12].as_slice(),
        &[(ROOT_LIST, 1), (END_OF_A_TRANSACTION, 0)],
    ]
    .concat();
    let log = log_fragment(&entries, None);
    let mut disk = Disk::new();
    let object = object_node(disk.properties(&VALUES[0]));
    disk.root_list(&object);
    let data = [[0xab; 60].as_slice(), &log, &[0xac; 60]].concat();
    let file = disk.holding(&file_data_object(&data));
    let within = part_of(file, BYTES_BEFORE_THE_DATA + 60, log.len());
    disk.logged(1, within);
    assert_hands_on("a log", &disk.finished(), within, false)
}
