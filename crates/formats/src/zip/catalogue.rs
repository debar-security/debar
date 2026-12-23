use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::ModuleContext;
use crate::facts::Fact;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::little_endian::{Fields, read_within};
use crate::module::ContainerEntry;
use crate::zip::headers::{
    CentralParse, DeclaredSizes, LOCAL_HEADER_MAGIC, LocalParse, Record, central_record_at,
    local_record_at,
};
use crate::zip::members_left_out::named_as_left_out;

const END_RECORD_MAGIC: [u8; 4] = *b"PK\x05\x06";
const END_RECORD_LENGTH: u64 = 22;
const END_RECORD_READ: u64 = 20;
const COMMENT_LENGTH_BYTES: usize = 2;
const CENTRAL_DIRECTORY_OFFSET_AT: usize = 16;
const SHORTEST_CENTRAL_RECORD: u64 = 46;
const OVERLAP_ALLOWANCE: u64 = 2;
const MOST_OVERLAPS_TOLERATED: u64 = 5;
const SEARCH_CHUNK: u64 = 64 * 1024;
const LARGEST_RECORD_END: u64 = 1 << 32;

pub enum Indexed {
    Entry(ContainerEntry),
    Fact(Fact),
    Records(ChargedItems<Record>),
}

pub struct Catalogue {
    phase: Phase,
    pending: VecDeque<Indexed>,
    counted: u64,
    records: ChargedList<Record>,
    memory: BoundedMemory,
    listed: usize,
    central_records_cut: bool,
    beside_the_members: BesideTheMembers,
    retained: Option<Retained>,
}

#[derive(Debug, Clone, Copy, Default)]
struct BesideTheMembers {
    central_records: Span,
    end_record_comment: Span,
}

#[derive(Debug, Clone, Copy, Default)]
struct Span {
    start: u64,
    end: u64,
}

impl Span {
    const fn holds(self, at: u64) -> bool {
        self.start <= at && at < self.end
    }
}

impl BesideTheMembers {
    const fn hold(self, at: u64) -> bool {
        self.central_records.holds(at) || self.end_record_comment.holds(at)
    }
}

struct Retained {
    end: usize,
    confirmed: usize,
    next: usize,
}

enum Phase {
    FindingTheEndRecord,
    WalkingTheCentralDirectory { at: u64 },
    OrderingTheCentralRecords,
    SearchingGaps(Gaps),
    MergingFoundRecords,
    Finished,
}

struct Gaps {
    current: usize,
    at: Option<u64>,
}

enum Ordered {
    Kept,
    TooManyOverlaps,
    Unordered,
    Unknown,
}

impl Catalogue {
    pub fn new(memory: &BoundedMemory) -> Self {
        Self {
            phase: Phase::FindingTheEndRecord,
            pending: VecDeque::new(),
            counted: 0,
            records: ChargedList::within(memory),
            memory: memory.clone(),
            listed: 0,
            central_records_cut: false,
            beside_the_members: BesideTheMembers::default(),
            retained: None,
        }
    }

    pub fn next(
        &mut self,
        object: &dyn ObjectBytes,
        context: &mut ModuleContext,
    ) -> Result<Indexed, InputError> {
        loop {
            if let Some(indexed) = self.pending.pop_front() {
                return Ok(indexed);
            }
            match &mut self.phase {
                Phase::FindingTheEndRecord => {
                    self.phase = match end_record(object)? {
                        Some(end_record) => {
                            let at = end_record.central_directory_offset;
                            self.beside_the_members = BesideTheMembers {
                                central_records: Span { start: at, end: at },
                                end_record_comment: end_record.comment,
                            };
                            Phase::WalkingTheCentralDirectory { at }
                        }
                        None => Phase::SearchingGaps(Gaps::FIRST),
                    };
                }
                Phase::WalkingTheCentralDirectory { at } => {
                    let at = *at;
                    self.walk_one_central_record(object, at, context)?;
                }
                Phase::OrderingTheCentralRecords => self.order_the_central_records(),
                Phase::SearchingGaps(_) => self.search_gaps(object, context)?,
                Phase::MergingFoundRecords => self.merge_found_records(context),
                Phase::Finished => {
                    let records =
                        std::mem::replace(&mut self.records, ChargedList::within(&self.memory));
                    return Ok(Indexed::Records(records.into_items()));
                }
            }
        }
    }

    fn walk_one_central_record(
        &mut self,
        object: &dyn ObjectBytes,
        at: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let position = self.counted.saturating_add(1);
        let (entry, local_header_offset, listed, length) =
            match central_record_at(object, at, position)? {
                CentralParse::EndOfDirectory => {
                    self.phase = Phase::OrderingTheCentralRecords;
                    return Ok(());
                }
                CentralParse::EndAfter(entry) => {
                    self.pending.push_back(Indexed::Entry(entry));
                    self.phase = Phase::OrderingTheCentralRecords;
                    return Ok(());
                }
                CentralParse::Record {
                    entry,
                    local_header_offset,
                    listed,
                    length,
                } => (entry, local_header_offset, listed, length),
            };
        self.beside_the_members.central_records.end = at.saturating_add(length);
        let listed_name = entry.name.clone();
        self.pending.push_back(Indexed::Entry(entry));
        let record =
            match local_record_at(object, local_header_offset, Some(listed.sizes), position)? {
                LocalParse::NoHeader | LocalParse::HeaderCutShort => Record::UNREAD,
                LocalParse::Rejected { entry, because } => {
                    self.pending.push_back(Indexed::Entry(entry));
                    self.pending
                        .extend(named_as_left_out(because, context).map(Indexed::Fact));
                    Record::UNREAD
                }
                LocalParse::Accepted { entry, record } => {
                    let named_alike = entry.name == listed_name;
                    self.pending.push_back(Indexed::Entry(entry));
                    self.pending.extend(
                        record
                            .disagrees_with(listed, named_alike)
                            .and_then(|because| named_as_left_out(because, context))
                            .map(Indexed::Fact),
                    );
                    record
                }
            };
        if !self.records.pushed(record) {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            self.central_records_cut = true;
            self.phase = Phase::OrderingTheCentralRecords;
            return Ok(());
        }
        self.counted = position;
        self.phase = if self.reached_most_files(context) {
            Phase::OrderingTheCentralRecords
        } else {
            Phase::WalkingTheCentralDirectory {
                at: at.saturating_add(length),
            }
        };
        Ok(())
    }

    fn reached_most_files(&self, context: &mut ModuleContext) -> bool {
        let reached = context
            .most_files()
            .is_some_and(|most| self.counted >= most);
        if reached {
            context.reached(Limit::MostFiles);
        }
        reached
    }

    fn order_the_central_records(&mut self) {
        if self.records.len() > 1 {
            self.records.sort_by_key(|record| record.offset);
        }
        let ordered = if self.central_records_cut {
            Ordered::Unknown
        } else {
            ordering_of(self.records.as_slice())
        };
        match ordered {
            Ordered::Kept => {
                self.listed = self.records.len();
                self.phase = Phase::SearchingGaps(Gaps::FIRST);
                return;
            }
            Ordered::TooManyOverlaps => {
                self.pending
                    .push_back(Indexed::Fact(Fact::OverlappingParts));
            }
            Ordered::Unknown => {
                self.retained = Some(Retained {
                    end: self.records.len(),
                    confirmed: 0,
                    next: 0,
                });
                self.listed = 0;
                self.counted = 0;
                self.phase = Phase::SearchingGaps(Gaps::FIRST);
                return;
            }
            Ordered::Unordered => {}
        }
        self.records.clear();
        self.listed = 0;
        self.counted = 0;
        self.phase = Phase::SearchingGaps(Gaps::FIRST);
    }

    fn search_gaps(
        &mut self,
        object: &dyn ObjectBytes,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let Phase::SearchingGaps(gaps) = &mut self.phase else {
            return Ok(());
        };
        let listed = self
            .records
            .as_slice()
            .get(..self.listed)
            .unwrap_or_default();
        let Some((start, end)) = gap_bounds(listed, gaps.current, object.length()) else {
            self.phase = Phase::MergingFoundRecords;
            return Ok(());
        };
        let first_gap = gaps.current == 0;
        let at = if let Some(at) = gaps.at {
            at
        } else {
            if !first_gap
                && context
                    .most_files()
                    .is_some_and(|most| self.counted >= most)
            {
                context.reached(Limit::MostFiles);
                self.phase = Phase::MergingFoundRecords;
                return Ok(());
            }
            if start > end {
                self.leave_every_member_out(context);
                self.phase = Phase::Finished;
                return Ok(());
            }
            start
        };
        let Some(candidate) = next_local_magic(object, at, end)? else {
            gaps.current = gaps.current.saturating_add(1);
            gaps.at = None;
            return Ok(());
        };
        let position = self.counted.saturating_add(1);
        let lent = sizes_lent_at(&mut self.retained, &self.records, candidate);
        let a_mark_in_names_and_comments = self.beside_the_members.hold(candidate);
        let resume_at = match local_record_at(object, candidate, lent, position)? {
            LocalParse::NoHeader => candidate.saturating_add(1),
            LocalParse::HeaderCutShort => {
                if !a_mark_in_names_and_comments {
                    context.reached_silently(Limit::DamagedStructure);
                }
                candidate.saturating_add(1)
            }
            LocalParse::Rejected { entry, because } => {
                self.pending.push_back(Indexed::Entry(entry));
                if !a_mark_in_names_and_comments {
                    self.pending
                        .extend(named_as_left_out(because, context).map(Indexed::Fact));
                }
                candidate.saturating_add(1)
            }
            LocalParse::Accepted { entry, record } => {
                self.pending.push_back(Indexed::Entry(entry));
                if !found_kept(
                    &mut self.retained,
                    &mut self.records,
                    record,
                    lent.is_some(),
                ) {
                    context.reached_silently(Limit::RegeneratedReadingMemory);
                    self.phase = Phase::MergingFoundRecords;
                    return Ok(());
                }
                self.counted = position;
                record.end().max(candidate.saturating_add(1))
            }
        };
        gaps.at = Some(resume_at);
        if context
            .most_files()
            .is_some_and(|most| self.counted >= most)
        {
            context.reached(Limit::MostFiles);
            self.phase = Phase::MergingFoundRecords;
        }
        Ok(())
    }

    fn leave_every_member_out(&mut self, context: &mut ModuleContext) {
        context.reached_silently(Limit::DamagedStructure);
        self.records.clear();
    }

    fn merge_found_records(&mut self, context: &mut ModuleContext) {
        if let Some(retained) = self.retained.take() {
            self.records.remove_range(retained.confirmed, retained.end);
        }
        if self.records.len() > self.listed {
            self.records.sort_by_key(|record| record.offset);
        }
        if matches!(
            ordering_of(self.records.as_slice()),
            Ordered::TooManyOverlaps
        ) {
            self.pending
                .push_back(Indexed::Fact(Fact::OverlappingParts));
            self.leave_every_member_out(context);
        }
        self.phase = Phase::Finished;
    }
}

impl Gaps {
    const FIRST: Self = Self {
        current: 0,
        at: None,
    };
}

fn gap_bounds(listed: &[Record], gap: usize, length: u64) -> Option<(u64, u64)> {
    let start = match gap.checked_sub(1) {
        None => 0,
        Some(before) => listed.get(before)?.end(),
    };
    let end = match listed.get(gap) {
        Some(after) => after.offset,
        None if gap == listed.len() => length,
        None => return None,
    };
    Some((start, end))
}

fn ordering_of(records: &[Record]) -> Ordered {
    let mut overlaps = 0u64;
    for pair in records.windows(2) {
        let [before, after] = pair else {
            continue;
        };
        if before.end() >= LARGEST_RECORD_END || after.end() >= LARGEST_RECORD_END {
            return Ordered::Unordered;
        }
        if after.offset.saturating_add(OVERLAP_ALLOWANCE) < before.end() {
            overlaps = overlaps.saturating_add(1);
            if !after.same_member_as(before) && overlaps > MOST_OVERLAPS_TOLERATED {
                return Ordered::TooManyOverlaps;
            }
        }
    }
    Ordered::Kept
}

pub fn central_directory_offset(object: &dyn ObjectBytes) -> Result<Option<u64>, InputError> {
    Ok(end_record(object)?.map(|end_record| end_record.central_directory_offset))
}

struct EndRecord {
    central_directory_offset: u64,
    comment: Span,
}

fn end_record(object: &dyn ObjectBytes) -> Result<Option<EndRecord>, InputError> {
    let length = object.length();
    let Some(last_start) = length.checked_sub(END_RECORD_LENGTH) else {
        return Ok(None);
    };
    let mut chunk_end = last_start.saturating_add(END_RECORD_READ);
    while chunk_end > 1 {
        let chunk_start = chunk_end.saturating_sub(SEARCH_CHUNK).max(1);
        let Some(chunk) = read_within(object, chunk_start, chunk_end.saturating_sub(chunk_start))?
        else {
            return Ok(None);
        };
        let mut candidates = chunk
            .windows(END_RECORD_MAGIC.len())
            .enumerate()
            .filter(|(_, window)| *window == END_RECORD_MAGIC)
            .map(|(index, _)| chunk_start.saturating_add(u64::try_from(index).unwrap_or(0)))
            .filter(|start| *start <= last_start)
            .collect::<Vec<u64>>();
        candidates.reverse();
        for start in candidates {
            let Some(fixed) = read_within(object, start, END_RECORD_READ)? else {
                continue;
            };
            let offset = u64::from(Fields::of(&fixed).u32_at(CENTRAL_DIRECTORY_OFFSET_AT));
            if offset.saturating_add(SHORTEST_CENTRAL_RECORD) <= length {
                return Ok(Some(EndRecord {
                    central_directory_offset: offset,
                    comment: comment_after(start, chunk_start, &chunk),
                }));
            }
        }
        let overlap = u64::try_from(END_RECORD_MAGIC.len())
            .unwrap_or(0)
            .saturating_sub(1);
        chunk_end = chunk_start.saturating_add(overlap);
        if chunk_start <= 1 {
            break;
        }
    }
    Ok(None)
}

fn comment_after(end_record: u64, chunk_start: u64, chunk: &[u8]) -> Span {
    let start = end_record.saturating_add(END_RECORD_LENGTH);
    let length = usize::try_from(
        end_record
            .saturating_add(END_RECORD_READ)
            .saturating_sub(chunk_start),
    )
    .ok()
    .and_then(|at| chunk.get(at..at.checked_add(COMMENT_LENGTH_BYTES)?))
    .map_or(0, |field| Fields::of(field).u16_at(0));
    Span {
        start,
        end: start.saturating_add(u64::from(length)),
    }
}

fn next_local_magic(
    object: &dyn ObjectBytes,
    from: u64,
    gap_end: u64,
) -> Result<Option<u64>, InputError> {
    let magic_length = u64::try_from(LOCAL_HEADER_MAGIC.len()).unwrap_or(0);
    let Some(last_start) = object.length().checked_sub(magic_length) else {
        return Ok(None);
    };
    let search_end = gap_end.min(last_start.saturating_add(1));
    let mut at = from;
    while at < search_end {
        let chunk_end = at
            .saturating_add(SEARCH_CHUNK)
            .min(search_end)
            .saturating_add(magic_length.saturating_sub(1));
        let Some(chunk) = read_within(object, at, chunk_end.saturating_sub(at))? else {
            return Ok(None);
        };
        if let Some(index) = chunk
            .windows(LOCAL_HEADER_MAGIC.len())
            .position(|window| window == LOCAL_HEADER_MAGIC)
        {
            let found = at.saturating_add(u64::try_from(index).unwrap_or(u64::MAX));
            return Ok((found < search_end).then_some(found));
        }
        at = chunk_end.saturating_sub(magic_length.saturating_sub(1));
    }
    Ok(None)
}

fn sizes_lent_at(
    retained: &mut Option<Retained>,
    records: &ChargedList<Record>,
    candidate: u64,
) -> Option<DeclaredSizes> {
    let retained = retained.as_mut()?;
    let records = records.as_slice().get(..retained.end)?;
    while records
        .get(retained.next)
        .is_some_and(|record| record.offset < candidate)
    {
        retained.next = retained.next.saturating_add(1);
    }
    records
        .get(retained.next)
        .filter(|record| record.offset == candidate && record.header_length > 0)
        .map(|record| DeclaredSizes {
            compressed: record.compressed_size,
            real: record.real_size,
        })
}

fn found_kept(
    retained: &mut Option<Retained>,
    records: &mut ChargedList<Record>,
    record: Record,
    lent: bool,
) -> bool {
    let Some(retained) = retained.as_mut().filter(|_| lent) else {
        return records.pushed(record);
    };
    if let Some(slot) = records.get_mut(retained.confirmed) {
        *slot = record;
    }
    retained.confirmed = retained.confirmed.saturating_add(1);
    retained.next = retained.next.saturating_add(1);
    true
}
