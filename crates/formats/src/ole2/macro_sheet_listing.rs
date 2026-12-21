use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::ole2::biff_records::{BiffRecords, NextRecord};
use crate::ole2::listing_lines::{LISTING_HEADER, record_line};
use crate::pulled::Pull;

pub const LISTING_BLOCK_BYTES: usize = 4096;

pub struct MacroSheetListing<S> {
    records: BiffRecords<S>,
    work: WorkMeter,
    lines: Vec<u8>,
    header_given: bool,
    ending: Option<ListingEnd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingEnd {
    Whole,
    Damaged,
}

impl<S: ObjectBytes> MacroSheetListing<S> {
    pub fn new(workbook: S, work: WorkMeter) -> Self {
        Self {
            records: BiffRecords::new(workbook),
            work,
            lines: Vec::new(),
            header_given: false,
            ending: None,
        }
    }

    pub const fn ending(&self) -> Option<ListingEnd> {
        self.ending
    }

    fn whole_blocks_into(&mut self, into: &mut Vec<u8>) {
        let whole = self
            .lines
            .len()
            .checked_div(LISTING_BLOCK_BYTES)
            .unwrap_or(0)
            .saturating_mul(LISTING_BLOCK_BYTES);
        into.extend(self.lines.drain(..whole));
    }
}

impl<S: ObjectBytes> Pull for MacroSheetListing<S> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if !self.header_given {
            self.header_given = true;
            into.extend_from_slice(LISTING_HEADER);
            return Ok(true);
        }
        if self.ending.is_some() {
            return Ok(false);
        }
        loop {
            match self.records.next()? {
                NextRecord::Record { opcode, .. } => {
                    let before = self.lines.len();
                    record_line(opcode, self.records.record(), &mut self.lines);
                    let written = self.lines.len().saturating_sub(before);
                    self.work.charge_bytes_within_the_budget(
                        ByteWork::Decoded,
                        u64::try_from(written).unwrap_or(u64::MAX),
                    )?;
                    if self.lines.len() >= LISTING_BLOCK_BYTES {
                        self.whole_blocks_into(into);
                        return Ok(true);
                    }
                }
                NextRecord::End => {
                    self.ending = Some(ListingEnd::Whole);
                    self.lines.clear();
                    return Ok(false);
                }
                NextRecord::Damaged(_) => {
                    self.ending = Some(ListingEnd::Damaged);
                    self.lines.clear();
                    return Ok(false);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn record(opcode: u16, data: &[u8]) -> Vec<u8> {
        let mut record = opcode.to_le_bytes().to_vec();
        record.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
        record.extend_from_slice(data);
        record
    }

    fn listed(workbook: &[u8]) -> (Vec<u8>, Option<ListingEnd>) {
        let mut listing = MacroSheetListing::new(workbook, WorkMeter::unlimited());
        let mut listed = Vec::new();
        while listing.pull(&mut listed).unwrap() {}
        (listed, listing.ending())
    }

    #[test]
    fn record_lines_short_of_a_whole_block_leave_the_header_alone() {
        let workbook = [record(0x000a, &[]), record(0x0099, &[1, 2, 3])].concat();

        assert_eq!(
            listed(&workbook),
            (LISTING_HEADER.to_vec(), Some(ListingEnd::Whole))
        );
    }

    #[test]
    fn only_whole_blocks_of_record_lines_follow_the_header() {
        let line = b"000a      0   EOF : End of File\n";
        let records = 4096 / line.len() * 3 + 1;
        let workbook = record(0x000a, &[]).repeat(records);

        let (bytes, ending) = listed(&workbook);

        let lines = line.repeat(records);
        let expected = [LISTING_HEADER, &lines[..lines.len() / 4096 * 4096]].concat();
        assert_eq!(ending, Some(ListingEnd::Whole));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn a_record_longer_than_any_or_cut_short_damages_the_listing() {
        let too_long = [0x99, 0x00, 0x25, 0x20].to_vec();
        let cut_short = record(0x0099, &[0; 10])[..9].to_vec();

        assert_eq!(listed(&too_long).1, Some(ListingEnd::Damaged));
        assert_eq!(listed(&cut_short).1, Some(ListingEnd::Damaged));
        assert_eq!(listed(&[1, 2, 3]).1, Some(ListingEnd::Whole));
    }
}
