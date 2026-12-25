use std::ops::Range;

use super::hfs_plus_volume::NODE;

pub const COUNT_OF_BLOCKS_AT: usize = 44;
pub const CATALOG_FORK_AT: usize = 272;
pub const EXTENTS_IN_A_FORK_AT: usize = 16;
pub const BLOCKS_IN_A_FORK_AT: usize = 12;
pub const DATA_FORK_IN_A_RECORD_AT: usize = 88;
pub const RECORDS_OF_ALL_LEAVES_AT: usize = 20;
const FILE: u16 = 2;

#[derive(Debug, Clone, Copy)]
pub struct RecordAt {
    pub node: usize,
    pub index: usize,
    pub at: usize,
    pub body: usize,
    pub end: usize,
}

pub fn half(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

pub fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub fn put(bytes: &mut [u8], at: usize, written: &[u8]) {
    bytes[at..at + written.len()].copy_from_slice(written);
}

pub fn put_word(bytes: &mut [u8], at: usize, number: u32) {
    put(bytes, at, &number.to_be_bytes());
}

pub fn put_half(bytes: &mut [u8], at: usize, number: usize) {
    put(bytes, at, &u16::try_from(number).unwrap().to_be_bytes());
}

pub fn offset_at(node: usize, index: usize) -> usize {
    node + NODE - 2 * (index + 1)
}

pub fn records_of_the_leaves(bytes: &[u8], tree: &Range<usize>) -> Vec<RecordAt> {
    let mut records = Vec::new();
    for node in tree.clone().step_by(NODE) {
        if bytes[node + 8] != 0xff {
            continue;
        }
        for index in 0..half(bytes, node + 10) {
            let at = node + half(bytes, offset_at(node, index));
            let end = node + half(bytes, offset_at(node, index + 1));
            let body = at + (2 + half(bytes, at)).next_multiple_of(2);
            records.push(RecordAt {
                node,
                index,
                at,
                body,
                end,
            });
        }
    }
    records
}

pub fn file_record(bytes: &[u8], catalog: &Range<usize>, name: &str) -> RecordAt {
    let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_be_bytes).collect();
    records_of_the_leaves(bytes, catalog)
        .into_iter()
        .find(|record| {
            let count = half(bytes, record.at + 6);
            half(bytes, record.body) == usize::from(FILE)
                && bytes[record.at + 8..record.at + 8 + 2 * count] == units[..]
        })
        .unwrap()
}

pub fn extent_of_a_data_fork(record: RecordAt, extent: usize) -> usize {
    record.body + DATA_FORK_IN_A_RECORD_AT + EXTENTS_IN_A_FORK_AT + 8 * extent
}
