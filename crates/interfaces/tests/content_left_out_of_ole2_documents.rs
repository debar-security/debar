#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/vba_project.rs"]
#[allow(dead_code)]
mod vba_project;

use std::io::Write;
use std::ops::Range;

use debar_formats::OLE2_DOCUMENTS;
use debar_scan::{NotScannedRecords, OmittedContent, ScanReport, ScanTime, Verdict};
use ole2_document::{
    LARGE_SECTOR_BYTES, Layout, Node, directory_entry_offset, ole2_document_in_sectors_of,
    ole2_document_with_layout, sector_offset,
};
use scans_by_one_module::{scanned_by, scanned_keeping};
use vba_project::{Module, compressed, dir_stream_in_codepage, minimal_vba_project_stream};

const SECTOR: usize = 512;
const ENTRIES: usize = SECTOR / 4;
const HEADER_TABLES: usize = 109;
const TABLES_IN_A_TABLE_OF_TABLES: usize = ENTRIES - 1;
const TYPE_AT: usize = 66;
const NAME_SIZE_AT: usize = 64;
const RIGHT_AT: usize = 72;
const START_AT: usize = 116;
const SIZE_AT: usize = 120;
const TABLE_COUNT_AT: usize = 0x2c;
const DIRECTORY_AT: usize = 0x30;
const CUTOFF_AT: usize = 0x38;
const SMALL_SECTOR_TABLE_AT: usize = 0x3c;
const TABLE_OF_TABLES_AT: usize = 0x44;
const TABLE_LIST_AT: usize = 0x4c;
const FREE: u32 = 0xffff_ffff;
const END: u32 = 0xffff_fffe;
const TABLE: u32 = 0xffff_fffd;
const TABLE_OF_TABLES: u32 = 0xffff_fffc;
const LOWEST_MARK: u32 = 0xffff_fffa;
const NO_SUCH_SECTOR: u32 = 0x400;
const SHORTEST_IN_WHOLE_SECTORS: usize = 4_096;
const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const DAMAGED: &str = "DamagedStructure";
const SCRIPT_NO_MODULE_HERE_OPENS: &str = "Content(\"script\")";
const NOT_CHECKED: &str = "Content(\"account-of-what-was-scanned\")";

fn number_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn put(bytes: &mut [u8], at: usize, number: u32) {
    bytes[at..at + 4].copy_from_slice(&number.to_le_bytes());
}

fn table_entry_at(sector: u32) -> usize {
    sector_offset(0) + usize::try_from(sector).unwrap() * 4
}

fn table_entry_in_large_sectors_at(sector: u32) -> usize {
    LARGE_SECTOR_BYTES + usize::try_from(sector).unwrap() * 4
}

fn chain_from(document: &[u8], start: u32) -> Vec<u32> {
    let mut chain = vec![start];
    loop {
        let next = number_at(document, table_entry_at(*chain.last().unwrap()));
        if next == END {
            return chain;
        }
        chain.push(next);
    }
}

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of a stream\n").into_bytes())
        .take(length)
        .collect()
}

fn scanned(document: &[u8]) -> ScanReport {
    scanned_by(&OLE2_DOCUMENTS, document, None)
}

fn named(report: &ScanReport) -> Vec<String> {
    report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what))
        .chain(
            report
                .limits
                .iter()
                .map(|event| format!("{:?}", event.limit)),
        )
        .filter(|name| name != SCRIPT_NO_MODULE_HERE_OPENS)
        .collect()
}

fn compressed_stream_of_nine_sectors(after_the_compressed_data: &[u8]) -> Vec<u8> {
    const ZEROS: usize = 4 * SECTOR + SECTOR - 11;
    let words = text(2 * SECTOR - 9);
    let whole = [vec![0; ZEROS], words.clone()].concat();
    let block = |last: u8, bytes: &[u8]| {
        let length = u16::try_from(bytes.len()).unwrap();
        [
            &[last][..],
            &length.to_le_bytes(),
            &(!length).to_le_bytes(),
            bytes,
        ]
        .concat()
    };
    let mut stream = u32::try_from(whole.len()).unwrap().to_le_bytes().to_vec();
    stream.extend([0x78, 0x9c]);
    stream.extend(block(0, &whole[..ZEROS]));
    stream.extend(block(1, &words));
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
    encoder.write_all(&whole).unwrap();
    let checked = encoder.finish().unwrap();
    stream.extend(&checked[checked.len() - 4..]);
    assert_eq!(stream.len(), 7 * SECTOR);
    stream.extend(after_the_compressed_data);
    stream.resize(9 * SECTOR, 0);
    stream
}

fn with_its_stream_placed(document: &[u8], layout: Layout, order: &[usize]) -> Vec<u8> {
    let entry = directory_entry_offset(layout, 1);
    let chain = chain_from(document, number_at(document, entry + START_AT));
    let placed: Vec<u32> = order.iter().map(|at| chain[*at]).collect();
    let mut moved = document.to_vec();
    for (at, sector) in placed.iter().enumerate() {
        let from = sector_offset(chain[at]);
        let to = sector_offset(*sector);
        moved[to..to + SECTOR].copy_from_slice(&document[from..from + SECTOR]);
        let next = placed.get(at + 1).copied().unwrap_or(END);
        put(&mut moved, table_entry_at(*sector), next);
    }
    put(&mut moved, entry + START_AT, placed[0]);
    moved
}

#[test]
fn what_follows_compressed_data_is_scanned_as_stored_wherever_the_streams_sectors_lie() {
    let orders = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8],
        [8, 7, 6, 5, 4, 3, 2, 1, 0],
        [3, 5, 8, 1, 6, 4, 7, 0, 2],
    ];
    for order in orders {
        for after in [text(SECTOR), Vec::new()] {
            let stream = compressed_stream_of_nine_sectors(&after);
            let (document, layout) =
                ole2_document_with_layout(&[Node::stream("Compressed", &stream)]);
            let document = with_its_stream_placed(&document, layout, &order);
            assert_eq!(
                named(&scanned(&document)),
                Vec::<String>::new(),
                "{order:?}, {} bytes after",
                after.len()
            );
        }
    }
}

fn document_with_a_stream_to_lose() -> (Vec<u8>, Layout) {
    ole2_document_with_layout(&[
        Node::stream("Small", &text(300)),
        Node::stream("Seen", &text(5_000)),
        Node::stream("Lost", &text(9_000)),
    ])
}

const LOST: usize = 3;

fn ways_to_lose_the_stream() -> [(&'static str, Vec<u8>); 2] {
    let lost = |how: &dyn Fn(&mut Vec<u8>, usize, Layout)| {
        let (mut document, layout) = document_with_a_stream_to_lose();
        let entry = directory_entry_offset(layout, LOST);
        how(&mut document, entry, layout);
        document
    };
    let of_no_type = lost(&|document, entry, _| document[entry + TYPE_AT] = 0);
    let of_no_type_and_linked_by_nothing = lost(&|document, _, layout| {
        for entry in 0..LOST {
            let entry = directory_entry_offset(layout, entry);
            for link in [RIGHT_AT - 4, RIGHT_AT, RIGHT_AT + 4] {
                if number_at(document, entry + link) == u32::try_from(LOST).unwrap() {
                    put(document, entry + link, FREE);
                }
            }
        }
        document[directory_entry_offset(layout, LOST) + TYPE_AT] = 0;
    });
    [
        ("no type", of_no_type),
        ("no type and no link", of_no_type_and_linked_by_nothing),
    ]
}

#[test]
fn a_lost_stream_is_named_whichever_structure_chain_goes_on_into_its_sectors() {
    for (how, document) in ways_to_lose_the_stream() {
        assert_eq!(named(&scanned(&document)), [BYTES_IN_USE], "{how}");
    }
    let (mut document, layout) = document_with_a_stream_to_lose();
    document[directory_entry_offset(layout, LOST) + TYPE_AT] = 3;
    let start_of = |entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT);
    for (chain, start) in [
        ("the small-sector stream", start_of(0)),
        (
            "the small-sector table",
            number_at(&document, SMALL_SECTOR_TABLE_AT),
        ),
        ("the directory", layout.first_directory_sector),
    ] {
        let last = *chain_from(&document, start).last().unwrap();
        let mut joined = document.clone();
        put(&mut joined, table_entry_at(last), start_of(LOST));
        assert_eq!(named(&scanned(&joined)), [DAMAGED], "{chain} going on");
    }
}

#[test]
fn a_document_of_ordinary_streams_is_clean_with_its_structure_and_free_sectors() {
    let (mut document, _) = document_with_a_stream_to_lose();
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
    document.extend(text(3 * SECTOR));
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn a_table_is_no_content_whatever_its_own_entry_says() {
    let (document, layout) = document_with_a_stream_to_lose();
    let one_past_the_end = u32::try_from(document.len() / SECTOR - 1).unwrap();
    for entry in [0, 1, one_past_the_end, END, FREE] {
        let mut document = document.clone();
        put(&mut document, table_entry_at(0), entry);
        assert_eq!(
            named(&scanned(&document)),
            Vec::<String>::new(),
            "{entry:#x}"
        );
        document[directory_entry_offset(layout, LOST) + TYPE_AT] = 0;
        assert_eq!(named(&scanned(&document)), [BYTES_IN_USE], "{entry:#x}");
    }
}

#[test]
fn a_small_sector_stream_may_have_more_sectors_than_its_size_fills() {
    let (document, layout) = document_with_a_stream_to_lose();
    let start_of = |entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT);
    let its_last = *chain_from(&document, start_of(0)).last().unwrap();
    let after_the_last = u32::try_from(document.len() / SECTOR - 1).unwrap();
    let seen = chain_from(&document, start_of(2));
    for (goes_on_into, sector) in [
        ("a stream read whole", seen[0]),
        ("the middle of one", seen[4]),
        ("old text", after_the_last),
        ("itself", its_last),
        ("the table", 0),
        ("no sector", NO_SUCH_SECTOR),
    ] {
        let mut document = [document.clone(), text(2 * SECTOR)].concat();
        put(
            &mut document,
            table_entry_at(after_the_last),
            after_the_last + 1,
        );
        put(&mut document, table_entry_at(after_the_last + 1), END);
        put(&mut document, table_entry_at(its_last), sector);
        let expected = if sector == after_the_last {
            vec![]
        } else {
            vec![BYTES_IN_USE]
        };
        assert_eq!(named(&scanned(&document)), expected, "{goes_on_into}");
        put(&mut document, table_entry_at(after_the_last), FREE);
        put(&mut document, table_entry_at(after_the_last + 1), FREE);
        assert_eq!(
            named(&scanned(&document)),
            Vec::<String>::new(),
            "{goes_on_into}, and no other old text"
        );
    }
}

#[test]
fn the_spare_sectors_of_a_small_sector_stream_end_where_the_table_begins() {
    let (mut document, layout) = document_with_a_stream_to_lose();
    let start_of = |entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT);
    let (small_sector_stream, lost) = (start_of(0), start_of(LOST));
    let its_last = *chain_from(&document, small_sector_stream).last().unwrap();
    document[directory_entry_offset(layout, LOST) + TYPE_AT] = 0;
    put(&mut document, table_entry_at(its_last), 0);
    put(&mut document, table_entry_at(0), lost);
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
}

#[test]
fn a_small_stream_does_not_start_in_the_sector_that_has_its_small_sectors_number() {
    const SMALL_SECTOR: usize = 64;
    let streams: Vec<Node> = (0..40)
        .map(|stream| Node::stream(&format!("Small{stream}"), &text(SMALL_SECTOR)))
        .collect();
    let (mut document, layout) = ole2_document_with_layout(&streams);
    let old_text = u32::try_from(document.len() / SECTOR - 1).unwrap();
    let starts_of_small_streams: Vec<u32> = (1..=streams.len())
        .map(|entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT))
        .collect();
    assert!(starts_of_small_streams.contains(&old_text));
    let small_sector_stream = number_at(&document, directory_entry_offset(layout, 0) + START_AT);
    let its_last = *chain_from(&document, small_sector_stream).last().unwrap();
    document.extend(text(SECTOR));
    put(&mut document, table_entry_at(its_last), old_text);
    put(&mut document, table_entry_at(old_text), END);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn a_small_sector_table_that_goes_on_into_no_sector_or_into_the_table_is_no_loop() {
    let (document, _) = document_with_a_stream_to_lose();
    let small_sector_table = number_at(&document, SMALL_SECTOR_TABLE_AT);
    for (goes_on_into, sector) in [("no sector", NO_SUCH_SECTOR), ("the table", 0)] {
        let mut document = document.clone();
        put(&mut document, table_entry_at(small_sector_table), sector);
        assert_eq!(
            named(&scanned(&document)),
            Vec::<String>::new(),
            "{goes_on_into}"
        );
    }
}

#[test]
fn a_document_with_a_stream_where_none_can_start_is_all_in_use() {
    let (mut document, layout) = ole2_document_in_sectors_of(
        LARGE_SECTOR_BYTES,
        &[
            Node::stream("One", &text(SHORTEST_IN_WHOLE_SECTORS)),
            Node::stream("Small", &text(300)),
        ],
    );
    let small_sector_table = number_at(&document, SMALL_SECTOR_TABLE_AT);
    let spare = u32::try_from(document.len() / LARGE_SECTOR_BYTES - 1).unwrap();
    document.extend([0xff; LARGE_SECTOR_BYTES]);
    let spare_follows = table_entry_in_large_sectors_at(small_sector_table);
    put(&mut document, spare_follows, spare);
    put(&mut document, table_entry_in_large_sectors_at(spare), END);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
    let start_at = |entry| directory_entry_offset(layout, entry) + START_AT;
    let start = number_at(&document, start_at(1));
    for (starts_in, sector) in [
        ("a free sector", start),
        ("the directory", layout.first_directory_sector),
        (
            "the last sector of the small-sector stream, not filled by its size",
            number_at(&document, start_at(0)),
        ),
        ("a spare sector of the small-sector table", spare),
    ] {
        let mut document = document.clone();
        put(&mut document, start_at(1), sector);
        put(&mut document, table_entry_in_large_sectors_at(start), FREE);
        assert_eq!(named(&scanned(&document)), [BYTES_IN_USE], "{starts_in}");
    }
}

#[test]
fn the_header_of_a_document_that_is_all_in_use_is_not_content() {
    let (mut document, layout) = ole2_document_with_layout(&[Node::stream("All", &text(5_120))]);
    let entry = directory_entry_offset(layout, 1);
    let directory = layout.first_directory_sector;
    let chain = chain_from(&document, number_at(&document, entry + START_AT));
    let sectors = [&[0], chain.as_slice(), &[directory, END]].concat();
    for pair in sectors.windows(2) {
        put(&mut document, table_entry_at(pair[0]), pair[1]);
    }
    put(&mut document, entry + START_AT, 0);
    let size = u32::try_from((sectors.len() - 1) * SECTOR).unwrap();
    put(&mut document, entry + SIZE_AT, size);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
    put(&mut document, entry + SIZE_AT, size - 512);
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
}

#[test]
fn a_document_cut_short_inside_a_sector_is_checked_to_its_last_byte() {
    const LEFT: usize = 100;
    let (mut document, layout) =
        ole2_document_with_layout(&[Node::stream("Seen", &text(12 * SECTOR))]);
    let size = directory_entry_offset(layout, 1) + SIZE_AT;
    put(&mut document, size, u32::try_from(11 * SECTOR).unwrap());
    document.truncate(document.len() - SECTOR + LEFT);
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
    let left_at = document.len() - LEFT;
    document[left_at..].fill(b' ');
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn a_document_whose_root_holds_no_small_streams_is_clean_wherever_its_root_says_they_start() {
    let (mut document, layout) =
        ole2_document_with_layout(&[Node::stream("Workbook", &text(9_000))]);
    let start_at = |entry| directory_entry_offset(layout, entry) + START_AT;
    let start = number_at(&document, start_at(1));
    put(&mut document, start_at(0), start);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn a_lost_stream_is_named_though_the_header_counts_a_table_too_few_or_too_many() {
    for (streams, tables) in [(5_000, 1), (70_000, 2)] {
        let (mut document, layout) = ole2_document_with_layout(&[
            Node::stream("Seen", &text(streams)),
            Node::stream("Lost", &text(9_000)),
        ]);
        assert_eq!(number_at(&document, TABLE_COUNT_AT), tables);
        let entry = directory_entry_offset(layout, 2);
        for (entry_type, expected) in [(0, BYTES_IN_USE), (3, DAMAGED)] {
            document[entry + TYPE_AT] = entry_type;
            for counted in [tables - 1, tables, tables + 1] {
                put(&mut document, TABLE_COUNT_AT, counted);
                assert_eq!(
                    named(&scanned(&document)),
                    [expected],
                    "{counted} of {tables} tables, an entry of type {entry_type}"
                );
            }
        }
    }
}

#[test]
fn a_sector_listed_after_the_tables_that_cover_the_document_is_no_table() {
    let (document, layout) = ole2_document_in_sectors_of(
        LARGE_SECTOR_BYTES,
        &[
            Node::stream("Seen", &text(SHORTEST_IN_WHOLE_SECTORS)),
            Node::stream("Lost", &text(SHORTEST_IN_WHOLE_SECTORS)),
        ],
    );
    assert_eq!(number_at(&document, TABLE_COUNT_AT), 1);
    let start_of = |entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT);
    let listing = |sector| {
        let mut document = document.clone();
        put(&mut document, TABLE_LIST_AT + 4, sector);
        document
    };
    let of_a_stream_read_whole = listing(start_of(1));
    assert_eq!(
        named(&scanned(&of_a_stream_read_whole)),
        Vec::<String>::new()
    );
    let mut of_a_lost_stream = listing(start_of(2));
    of_a_lost_stream[directory_entry_offset(layout, 2) + TYPE_AT] = 0;
    assert_eq!(named(&scanned(&of_a_lost_stream)), [BYTES_IN_USE]);
}

#[test]
fn a_stream_the_tables_call_free_is_named_and_a_deleted_one_is_not() {
    for (entry_type, mark, expected) in [
        (3, FREE, vec![DAMAGED]),
        (0, FREE, vec![]),
        (0, LOWEST_MARK, vec![]),
    ] {
        let (mut document, layout) = document_with_a_stream_to_lose();
        let entry = directory_entry_offset(layout, LOST);
        for sector in chain_from(&document, number_at(&document, entry + START_AT)) {
            put(&mut document, table_entry_at(sector), mark);
        }
        document[entry + TYPE_AT] = entry_type;
        assert_eq!(named(&scanned(&document)), expected, "type {entry_type}");
    }
}

#[test]
fn small_streams_are_accounted_for_and_the_small_sectors_no_table_uses_are_not() {
    let streams: Vec<Node> = (0..40)
        .map(|stream| Node::stream(&format!("Small{stream}"), &text(4_000)))
        .collect();
    let (mut document, layout) = ole2_document_with_layout(&streams);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
    let mut the_last_cut_short = document.clone();
    let last = directory_entry_offset(layout, streams.len());
    put(&mut the_last_cut_short, last + SIZE_AT, 1_000);
    assert_eq!(named(&scanned(&the_last_cut_short)), [BYTES_IN_USE]);
    let small_sector_table = sector_offset(number_at(&document, SMALL_SECTOR_TABLE_AT));
    let its_first = usize::try_from(number_at(&document, last + START_AT)).unwrap();
    assert!(its_first > ENTRIES);
    let its_last_kept = its_first + 1_000 / 64;
    let entry_of = |small_sector: usize| small_sector_table + small_sector * 4;
    put(&mut the_last_cut_short, entry_of(its_last_kept), END);
    for small_sector in its_last_kept + 1..its_first + 63 {
        put(&mut the_last_cut_short, entry_of(small_sector), FREE);
    }
    assert_eq!(named(&scanned(&the_last_cut_short)), Vec::<String>::new());
    let last_kept = 10;
    for small_sector in last_kept..63 {
        put(&mut document, entry_of(small_sector), FREE);
    }
    put(&mut document, entry_of(last_kept - 1), END);
    let size = u32::try_from(last_kept * 64).unwrap();
    let first = directory_entry_offset(layout, 1);
    put(&mut document, first + SIZE_AT, size);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
    put(&mut document, first + SIZE_AT, size - 100);
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
    put(&mut document, first + SIZE_AT, size + 100);
    assert_eq!(named(&scanned(&document)), [DAMAGED]);
}

#[test]
fn a_document_whose_tables_the_format_does_not_allow_is_all_in_use() {
    for (what, at, value) in [
        ("another size for small streams", CUTOFF_AT, 4_095),
        ("a table outside the document", TABLE_LIST_AT, 0x00ff_0000),
        ("a header of no known sector size", 0x1e, 0x0006_0040),
    ] {
        let (mut document, _) = document_with_a_stream_to_lose();
        put(&mut document, at, value);
        assert_eq!(
            scanned(&document).verdict,
            Verdict::NotWhollyScanned,
            "{what}"
        );
    }
    let (document, _) = document_with_a_stream_to_lose();
    assert_eq!(named(&scanned(&document[..400])), [BYTES_IN_USE]);
}

#[test]
fn a_table_left_behind_by_a_program_that_wrote_a_new_one_is_not_content() {
    let (document, layout) = ole2_document_with_layout(&[
        Node::stream("Seen", &text(5_000)),
        Node::stream("Behind", &text(5_120)),
    ]);
    let entry = directory_entry_offset(layout, 2);
    let chain = chain_from(&document, number_at(&document, entry + START_AT));
    let of_words = |words: [u32; 2]| {
        let mut document = document.clone();
        document[entry..entry + 128].fill(0);
        let previous = directory_entry_offset(layout, 1);
        for link in [RIGHT_AT - 4, RIGHT_AT] {
            put(&mut document, previous + link, FREE);
        }
        let root = directory_entry_offset(layout, 0);
        put(&mut document, root + RIGHT_AT + 4, 1);
        for sector in &chain {
            for word in 0..ENTRIES {
                let at = sector_offset(*sector) + word * 4;
                put(&mut document, at, words[word % 2]);
            }
        }
        document
    };
    assert_eq!(
        named(&scanned(&of_words([chain[0], FREE]))),
        Vec::<String>::new()
    );
    assert_eq!(
        named(&scanned(&of_words([0x00ff_0000, FREE]))),
        [BYTES_IN_USE]
    );
    let mut led_to_by_the_directory = of_words([chain[0], FREE]);
    put(&mut led_to_by_the_directory, entry + START_AT, chain[0]);
    assert_eq!(named(&scanned(&led_to_by_the_directory)), [BYTES_IN_USE]);
}

#[test]
fn many_heads_into_one_table_left_behind_are_each_judged_once() {
    let (mut document, layout) = ole2_document_with_layout(&[
        Node::stream("Seen", &text(5_000)),
        Node::stream("Behind", &text(40 * SECTOR)),
    ]);
    let entry = directory_entry_offset(layout, 2);
    let chain = chain_from(&document, number_at(&document, entry + START_AT));
    document[entry..entry + 128].fill(0);
    for sector in &chain {
        for word in 0..ENTRIES {
            put(
                &mut document,
                sector_offset(*sector) + word * 4,
                u32::from(word % 2 == 1),
            );
        }
    }
    let one_chain = scanned(&document).work_spent;
    let (heads, tail) = chain.split_at(20);
    for head in heads {
        put(&mut document, table_entry_at(*head), tail[0]);
    }
    assert!(scanned(&document).work_spent <= one_chain + 1_000);
}

fn with_the_tail_of_a_streams_chain_unread(filler: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let (mut document, layout) =
        ole2_document_with_layout(&[Node::stream("Seen", &text(40 * SECTOR))]);
    let entry = directory_entry_offset(layout, 1);
    let chain = chain_from(&document, number_at(&document, entry + START_AT));
    let read = 20;
    put(
        &mut document,
        entry + SIZE_AT,
        u32::try_from(read * SECTOR).unwrap(),
    );
    for (at, sector) in chain.iter().enumerate().skip(read) {
        let from = sector_offset(*sector);
        document[from..from + SECTOR].copy_from_slice(&filler(at - read));
    }
    document
}

#[test]
fn a_gap_is_read_to_its_end_before_it_is_taken_for_padding() {
    const SECTORS_IN_THE_FIRST_READ: usize = 8;
    for byte in [0, b' ', 0xff] {
        let padding = with_the_tail_of_a_streams_chain_unread(|_| vec![byte; SECTOR]);
        assert_eq!(named(&scanned(&padding)), Vec::<String>::new(), "{byte}");
    }
    let of_two_bytes = with_the_tail_of_a_streams_chain_unread(|at| {
        vec![
            if at < SECTORS_IN_THE_FIRST_READ {
                b'a'
            } else {
                b'b'
            };
            SECTOR
        ]
    });
    assert_eq!(named(&scanned(&of_two_bytes)), [BYTES_IN_USE]);
    for sectors_of_padding in [SECTORS_IN_THE_FIRST_READ, 19] {
        let content = with_the_tail_of_a_streams_chain_unread(|at| {
            if at < sectors_of_padding {
                vec![0; SECTOR]
            } else {
                text(SECTOR)
            }
        });
        assert_eq!(named(&scanned(&content)), [BYTES_IN_USE]);
    }
}

#[test]
fn a_gap_of_padding_does_not_end_the_search_for_content() {
    let (mut document, layout) = ole2_document_with_layout(&[
        Node::stream("Padding", &vec![0; 5_120]),
        Node::stream("Seen", &text(5_120)),
        Node::stream("Lost", &text(9_000)),
    ]);
    for entry in [1, 3] {
        document[directory_entry_offset(layout, entry) + TYPE_AT] = 0;
    }
    let root = directory_entry_offset(layout, 0);
    put(&mut document, root + RIGHT_AT + 4, 2);
    for link in [RIGHT_AT - 4, RIGHT_AT, RIGHT_AT + 4] {
        put(
            &mut document,
            directory_entry_offset(layout, 2) + link,
            FREE,
        );
    }
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
    document[directory_entry_offset(layout, 3)..][..128].fill(0);
    let lost = chain_from(&document, {
        let (document, layout) = (&document, layout);
        let seen = number_at(document, directory_entry_offset(layout, 2) + START_AT);
        chain_from(document, seen).last().unwrap() + 1
    });
    for sector in lost {
        put(&mut document, table_entry_at(sector), FREE);
    }
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn structure_that_loops_is_not_believed_and_costs_no_more_than_the_document() {
    let work_of = |sectors: usize| {
        let mut document = document_of_scattered_sectors(sectors, 1);
        let directory = number_at(&document, DIRECTORY_AT);
        let first = directory + 1;
        let half = u32::try_from(sectors / 2).unwrap();
        for (from, to) in [(first, first + half), (first + half, first + 2 * half)] {
            for sector in from..to {
                let next = if sector + 1 < to { sector + 1 } else { from };
                put(&mut document, table_entry_at(sector), next);
                let words = if from == first { END } else { 0 };
                for word in 0..ENTRIES {
                    put(&mut document, sector_offset(sector) + word * 4, words);
                }
            }
        }
        put(&mut document, SMALL_SECTOR_TABLE_AT, first);
        let root = sector_offset(directory);
        put(&mut document, root + START_AT, first + half);
        put(&mut document, root + SIZE_AT, 1 << 30);
        put(&mut document, root + 128 + START_AT, 0);
        put(&mut document, root + 128 + SIZE_AT, 64);
        let report = scanned(&document);
        assert_eq!(report.verdict, Verdict::NotWhollyScanned);
        report.work_spent
    };
    let (once, twice) = (work_of(4_000), work_of(8_000));
    assert!(twice < once * 3, "{once} units, then {twice}");
}

fn project(modules: &[(&str, Vec<u8>)], codepage: u16, named: &[&str]) -> (Vec<u8>, Layout) {
    let listed: Vec<Module> = named
        .iter()
        .map(|name| Module {
            name: (*name).to_owned(),
            source: Vec::new(),
        })
        .collect();
    let mut streams = vec![
        Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
        Node::stream(
            "dir",
            &compressed(&dir_stream_in_codepage("VBAProject", codepage, &listed)),
        ),
    ];
    streams.extend(
        modules
            .iter()
            .map(|(name, source)| Node::stream(name, source)),
    );
    ole2_document_with_layout(&[Node::storage("VBA", streams)])
}

fn source_copied_from_before_its_start(then: &[u8]) -> Vec<u8> {
    const COMPRESSED_CHUNK: u16 = 0xb000;
    let tokens = [&[1, 0x00, 0x70], then].concat();
    let header = COMPRESSED_CHUNK | u16::try_from(tokens.len() - 1).unwrap();
    [&[1][..], &header.to_le_bytes(), &tokens].concat()
}

#[test]
fn a_vba_project_missing_the_source_of_one_module_is_named() {
    let source = compressed(b"Sub One()\r\nCall Two\r\nEnd Sub\r\nSub Two()\r\nEnd Sub\r\n");
    let damaged = [&source[..3], &[1, b'S']].concat();
    let copied_from_nowhere = source_copied_from_before_its_start(b"Sub Two");
    let both = ["One", "Two"];
    for (what, modules, codepage, expected) in [
        (
            "whole",
            vec![("One", source.clone()), ("Two", source.clone())],
            1252,
            vec![],
        ),
        (
            "one whose stream ends before its first chunk",
            vec![("One", source.clone()), ("Two", vec![1])],
            1252,
            vec!["DamagedStructure"],
        ),
        (
            "one that does not decompress",
            vec![("One", source.clone()), ("Two", damaged)],
            1252,
            vec!["DamagedStructure"],
        ),
        (
            "one whose first word is copied from before its start",
            vec![("One", source.clone()), ("Two", copied_from_nowhere)],
            1252,
            vec!["DamagedStructure"],
        ),
        (
            "one whose stream has another name",
            vec![("One", source.clone()), ("Three", source.clone())],
            1252,
            vec!["DamagedStructure"],
        ),
        (
            "a codepage of two bytes a character",
            vec![("One", source.clone()), ("Two", source.clone())],
            932,
            vec![],
        ),
        (
            "a codepage Debar does not read",
            vec![("One", source.clone()), ("Two", source)],
            10_001,
            vec!["Content(\"vba-project-code-page\")"],
        ),
    ] {
        let (document, _) = project(&modules, codepage, &both);
        assert_eq!(named(&scanned(&document)), expected, "{what}");
    }
}

#[test]
fn a_source_the_project_does_not_name_is_scanned_as_extra_content() {
    let source = compressed(b"Sub One()\r\nEnd Sub\r\n");
    let (document, _) = project(
        &[("One", source.clone()), ("Three", source)],
        1252,
        &["One", "Two"],
    );
    let report = scanned(&document);
    let omitted: Vec<OmittedContent> = report.limits.iter().map(|event| event.omitted).collect();
    assert_eq!(omitted, [OmittedContent::Extra]);
    let left: Vec<String> = report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what))
        .collect();
    assert_eq!(left, [SCRIPT_NO_MODULE_HERE_OPENS]);
}

#[test]
fn a_module_source_copied_from_before_its_start_is_named_as_extra_content_where_a_scan_does_not_say_what_it_left_out()
 {
    let copied_from_nowhere = source_copied_from_before_its_start(b"Sub One");
    let (document, _) = project(&[("One", copied_from_nowhere)], 1252, &["One"]);
    assert_eq!(named(&scanned(&document)), ["DamagedStructure"]);
    let report = scanned_keeping(NotScannedRecords::Dropped, &OLE2_DOCUMENTS, &document, None);
    let omitted: Vec<OmittedContent> = report.limits.iter().map(|event| event.omitted).collect();
    assert_eq!(omitted, [OmittedContent::Extra]);
}

#[test]
fn a_dir_stream_that_does_not_decompress_is_named_and_one_of_another_kind_is_not() {
    let (document, _) = project(&[], 1252, &[]);
    let dir = compressed(&dir_stream_in_codepage("VBAProject", 1252, &[]));
    let at = document
        .windows(dir.len())
        .position(|window| window == dir)
        .unwrap();
    for (byte, value, expected) in [(3, 1, vec!["DamagedStructure"]), (0, 2, vec![])] {
        let mut changed = document.clone();
        changed[at + byte] = value;
        let report = scanned(&changed);
        assert_eq!(named(&report), expected);
        assert!(
            report
                .limits
                .iter()
                .all(|event| event.omitted == OmittedContent::Required)
        );
    }
}

fn document_of_scattered_sectors(sectors: usize, streams: usize) -> Vec<u8> {
    document_of_sectors(sectors, streams, |all| all.step_by(2).rev().collect())
}

fn document_of_sectors(
    sectors: usize,
    streams: usize,
    in_the_order_read: impl Fn(Range<usize>) -> Vec<usize>,
) -> Vec<u8> {
    let mut tables = sectors.div_ceil(ENTRIES);
    while tables * ENTRIES < sectors + tables + tables / TABLES_IN_A_TABLE_OF_TABLES + 64 {
        tables += 1;
    }
    let of_tables = tables
        .saturating_sub(HEADER_TABLES)
        .div_ceil(TABLES_IN_A_TABLE_OF_TABLES);
    let directory = tables + of_tables;
    let directory_sectors = (streams + 1).div_ceil(4);
    let first = directory + directory_sectors;
    let last = first + sectors;
    let sector = |number: usize| u32::try_from(number).unwrap();
    let mut entries = vec![FREE; tables * ENTRIES];
    entries[..tables].fill(TABLE);
    entries[tables..directory].fill(TABLE_OF_TABLES);
    for (at, entry) in entries.iter_mut().enumerate().take(first).skip(directory) {
        *entry = if at + 1 < first { sector(at + 1) } else { END };
    }
    let used = in_the_order_read(first..last);
    for pair in used.windows(2) {
        entries[pair[0]] = sector(pair[1]);
    }
    entries[used[used.len() - 1]] = END;
    let mut document = ole2_document_with_layout(&[]).0;
    document.truncate(SECTOR);
    put(&mut document, TABLE_COUNT_AT, sector(tables));
    put(&mut document, DIRECTORY_AT, sector(directory));
    let first_of_tables = if of_tables == 0 { END } else { sector(tables) };
    put(&mut document, TABLE_OF_TABLES_AT, first_of_tables);
    put(&mut document, TABLE_OF_TABLES_AT + 4, sector(of_tables));
    for slot in 0..HEADER_TABLES {
        let listed = if slot < tables { sector(slot) } else { FREE };
        put(&mut document, TABLE_LIST_AT + slot * 4, listed);
    }
    document.extend(entries.iter().flat_map(|entry| entry.to_le_bytes()));
    for table in 0..of_tables {
        let from = HEADER_TABLES + table * TABLES_IN_A_TABLE_OF_TABLES;
        for listed in from..from + TABLES_IN_A_TABLE_OF_TABLES {
            let listed = if listed < tables {
                sector(listed)
            } else {
                FREE
            };
            document.extend(listed.to_le_bytes());
        }
        let next = if table + 1 < of_tables {
            sector(tables + table + 1)
        } else {
            END
        };
        document.extend(next.to_le_bytes());
    }
    let bytes = u32::try_from(used.len() * SECTOR).unwrap();
    for entry in 0..=streams {
        let mut written = vec![0; 128];
        written[..2].copy_from_slice(b"S\0");
        written[NAME_SIZE_AT] = 4;
        written[TYPE_AT] = if entry == 0 { 5 } else { 2 };
        for link in [RIGHT_AT - 4, RIGHT_AT, RIGHT_AT + 4] {
            put(&mut written, link, FREE);
        }
        if entry == 0 {
            put(&mut written, RIGHT_AT + 4, 1);
            put(&mut written, START_AT, END);
        } else {
            if entry < streams {
                put(&mut written, RIGHT_AT, sector(entry + 1));
            }
            put(&mut written, START_AT, sector(used[0]));
            put(&mut written, SIZE_AT, bytes);
        }
        document.extend(written);
    }
    document.resize((first + 1) * SECTOR, 0);
    let words = text(SECTOR);
    for _ in first..last {
        document.extend(&words);
    }
    document
}

#[test]
fn a_large_scattered_document_is_checked_through_its_tables_of_tables() {
    let mut document = document_of_scattered_sectors(20_000, 1);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
    let directory = sector_offset(number_at(&document, DIRECTORY_AT));
    document[directory + 128 + TYPE_AT] = 0;
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
}

#[test]
fn free_sectors_are_free_in_a_document_of_several_tables_of_tables() {
    const FREE_AT_THE_END: usize = 200;
    let document = document_of_sectors(40_000, 1, |all| {
        (all.start..all.end - FREE_AT_THE_END).collect()
    });
    assert!(number_at(&document, TABLE_OF_TABLES_AT + 4) > 1);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn a_document_that_counts_more_tables_than_it_lists_is_all_in_use() {
    let mut document = document_of_scattered_sectors(20_000, 1);
    let directory = number_at(&document, DIRECTORY_AT);
    document[sector_offset(directory) + 128 + TYPE_AT] = 0;
    let listed_in_the_header = u32::try_from(HEADER_TABLES * ENTRIES).unwrap();
    for sector in directory + 1..listed_in_the_header {
        put(&mut document, table_entry_at(sector), FREE);
    }
    put(&mut document, TABLE_OF_TABLES_AT, END);
    assert_eq!(named(&scanned(&document)), [BYTES_IN_USE]);
}

#[test]
fn a_document_in_more_pieces_than_the_account_has_room_for_is_named() {
    let document = document_of_scattered_sectors(140_000, 1);
    assert_eq!(named(&scanned(&document)), [NOT_CHECKED]);
}

#[test]
fn a_large_document_in_one_piece_needs_no_more_room_than_a_small_one() {
    let document = document_of_sectors(70_000, 1, Range::collect);
    assert_eq!(named(&scanned(&document)), Vec::<String>::new());
}

#[test]
fn an_account_whose_work_runs_out_is_named_and_takes_no_more() {
    let document = document_of_scattered_sectors(4_094, 100);
    let unbounded = scanned(&document);
    assert_eq!(named(&unbounded), Vec::<String>::new());
    let shortest = (1..10_000)
        .map(ScanTime::from_milliseconds)
        .find(|longest| longest.work_allowed() >= unbounded.work_spent)
        .unwrap();
    let bounded = scanned_by(&OLE2_DOCUMENTS, &document, Some(shortest));
    assert_eq!(named(&bounded), [NOT_CHECKED]);
    assert!(bounded.work_spent < unbounded.work_spent);
}
