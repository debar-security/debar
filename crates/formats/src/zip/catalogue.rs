use std::collections::VecDeque;
use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::{ModuleContext, UnprovedExtraContent};
use crate::facts::Fact;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, JudgedBytesInNoMember, ListedMember, Settled, ToldInSeveralWays,
};
use crate::object::Object;
use crate::zip::directories::{END_RECORD_LENGTH, the_end_record_the_reference_reads};
use crate::zip::headers::{
    CentralParse, DeclaredSizes, LOCAL_HEADER_MAGIC, LocalParse, Record, SizesTold,
    central_record_at, local_record_at,
};
use crate::zip::marks::SearchedForAMark;
use crate::zip::members_left_out::named_as_left_out;
use crate::zip::settlement::{HowRead, MembersRead, settled};

const OVERLAP_ALLOWANCE: u64 = 2;
const MOST_OVERLAPS_TOLERATED: u64 = 5;
const LARGEST_RECORD_END: u64 = 1 << 32;

pub enum Indexed {
    Entry(ContainerEntry),
    Fact(Fact),
    ListedMember(ListedMember),
    Records(ChargedItems<Record>),
}

pub struct Catalogue {
    phase: Phase,
    pending: VecDeque<Indexed>,
    listed_and_not_read_last_first: ChargedList<ListedMember>,
    counted: u64,
    records: ChargedList<Record>,
    memory: BoundedMemory,
    listed: usize,
    central_records_cut: bool,
    cut_by_a_limit: bool,
    beside_the_members: BesideTheMembers,
    left_out_by_name_at: ChargedList<u64>,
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
    HoldingWhatWasReadAgainstTheDirectories,
    Finished,
}

struct Gaps {
    marks: SearchedForAMark,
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
            listed_and_not_read_last_first: ChargedList::within(memory),
            counted: 0,
            records: ChargedList::within(memory),
            memory: memory.clone(),
            listed: 0,
            central_records_cut: false,
            cut_by_a_limit: false,
            beside_the_members: BesideTheMembers::default(),
            left_out_by_name_at: ChargedList::within(memory),
            retained: None,
        }
    }

    pub fn next(
        &mut self,
        object: &Object<'_>,
        context: &mut ModuleContext,
    ) -> Result<Indexed, InputError> {
        loop {
            if let Some(indexed) = self.pending.pop_front() {
                return Ok(indexed);
            }
            if let Some(member) = self.listed_and_not_read_last_first.pop() {
                return Ok(Indexed::ListedMember(member));
            }
            match &mut self.phase {
                Phase::FindingTheEndRecord => {
                    self.phase = match the_end_record_the_reference_reads(object)? {
                        Some(end_record) => {
                            let at = u64::from(end_record.directory_said_to_start_at);
                            let comment_at = end_record.at.saturating_add(END_RECORD_LENGTH);
                            self.beside_the_members = BesideTheMembers {
                                central_records: Span { start: at, end: at },
                                end_record_comment: Span {
                                    start: comment_at,
                                    end: comment_at.saturating_add(end_record.comment_length),
                                },
                            };
                            Phase::WalkingTheCentralDirectory { at }
                        }
                        None => Phase::SearchingGaps(Gaps::from_the_first()),
                    };
                }
                Phase::WalkingTheCentralDirectory { at } => {
                    let at = *at;
                    self.walk_one_central_record(object, at, context)?;
                }
                Phase::OrderingTheCentralRecords => self.order_the_central_records(),
                Phase::SearchingGaps(_) => self.search_gaps(object, context)?,
                Phase::MergingFoundRecords => self.merge_found_records(context),
                Phase::HoldingWhatWasReadAgainstTheDirectories => {
                    self.hold_what_was_read_against_the_directories(object, context)?;
                    self.phase = Phase::Finished;
                }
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
        let (entry, local_header_offset, sizes, sizes_wherever_told, length) =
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
                    sizes,
                    sizes_wherever_told,
                    length,
                } => (
                    entry,
                    local_header_offset,
                    sizes,
                    sizes_wherever_told,
                    length,
                ),
            };
        self.beside_the_members.central_records.end = at.saturating_add(length);
        self.pending.push_back(Indexed::Entry(entry));
        let record = match local_record_at(
            object,
            local_header_offset,
            SizesTold::BesideIt(sizes),
            position,
        )? {
            LocalParse::NoHeader | LocalParse::HeaderCutShort => Record::UNREAD,
            LocalParse::Rejected { entry, because } => {
                self.pending.push_back(Indexed::Entry(entry));
                self.pending
                    .extend(named_as_left_out(because, context).map(Indexed::Fact));
                note_as_named(&mut self.left_out_by_name_at, local_header_offset, context);
                Record::UNREAD
            }
            LocalParse::Accepted { entry, record } => {
                self.pending.push_back(Indexed::Entry(entry));
                self.pending.extend(
                    record
                        .leaves_out_what_is_past_it(sizes_wherever_told)
                        .and_then(|because| named_as_left_out(because, context))
                        .map(Indexed::Fact),
                );
                record
            }
        };
        if !self.records.pushed(record) {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            self.central_records_cut = true;
            self.cut_by_a_limit = true;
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

    fn reached_most_files(&mut self, context: &mut ModuleContext) -> bool {
        let reached = context
            .most_files()
            .is_some_and(|most| self.counted >= most);
        if reached {
            context.reached(Limit::MostFiles);
            self.cut_by_a_limit = true;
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
                self.phase = Phase::SearchingGaps(Gaps::from_the_first());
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
                self.phase = Phase::SearchingGaps(Gaps::from_the_first());
                return;
            }
            Ordered::Unordered => {}
        }
        self.records.clear();
        self.listed = 0;
        self.counted = 0;
        self.phase = Phase::SearchingGaps(Gaps::from_the_first());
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
                self.cut_by_a_limit = true;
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
        let Some(candidate) = gaps.marks.next_between(object, at..end, &mut |_| Ok(()))? else {
            gaps.current = gaps.current.saturating_add(1);
            gaps.at = None;
            return Ok(());
        };
        let position = self.counted.saturating_add(1);
        let lent = sizes_lent_at(&mut self.retained, &self.records, candidate);
        let a_mark_in_names_and_comments = self.beside_the_members.hold(candidate);
        let resume_at = match local_record_at(
            object,
            candidate,
            lent.map_or(SizesTold::Nowhere, SizesTold::BesideIt),
            position,
        )? {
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
                    note_as_named(&mut self.left_out_by_name_at, candidate, context);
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
                    self.cut_by_a_limit = true;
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
            self.cut_by_a_limit = true;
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
            self.phase = Phase::Finished;
            return;
        }
        self.phase = Phase::HoldingWhatWasReadAgainstTheDirectories;
    }

    fn hold_what_was_read_against_the_directories(
        &mut self,
        object: &Object<'_>,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let unread_is_scanned = context.content_the_reference_passes_over_is_scanned();
        let told_in_several_ways = match context.unproved_extra_content() {
            UnprovedExtraContent::Scanned => ToldInSeveralWays::HandedOn,
            UnprovedExtraContent::LeftOut => ToldInSeveralWays::LeftOut,
        };
        if self.cut_by_a_limit
            || (!context.records_wanted() && told_in_several_ways == ToldInSeveralWays::LeftOut)
        {
            return Ok(());
        }
        self.left_out_by_name_at.sort_by_key(|at| *at);
        let read =
            MembersOfTheCatalogue::of(self.records.as_slice(), self.left_out_by_name_at.as_slice());
        let most_files = context.most_files().unwrap_or(u64::MAX);
        let mut not_read = 0u64;
        let mut every_one_fits = true;
        let settled = settled(object, &read, told_in_several_ways, &mut |member| {
            if !member.holds_nothing() {
                not_read = not_read.saturating_add(1);
                if unread_is_scanned && not_read <= most_files {
                    every_one_fits =
                        every_one_fits && self.listed_and_not_read_last_first.pushed(member);
                }
            }
        })?;
        let is_contradicted = matches!(settled, Settled::Contradicted { .. });
        if is_contradicted && told_in_several_ways == ToldInSeveralWays::LeftOut {
            self.listed_and_not_read_last_first.clear();
            every_one_fits = true;
            not_read = 0;
        }
        self.listed_and_not_read_last_first.reverse_from(0);
        if !every_one_fits {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
        }
        if unread_is_scanned && not_read > most_files {
            context.reached_beyond_the_reference(Limit::ExtraFiles);
        }
        if !unread_is_scanned && not_read > 0 {
            context.reached_silently(Limit::DamagedStructure);
        }
        match settled {
            Settled::Contradicted { .. }
            | Settled::BytesAreListedTwice { .. }
            | Settled::ContradictedFromCarriedData { .. }
            | Settled::ItsFirstHeaderMayBePassedOver { .. }
                if context.records_wanted() =>
            {
                context.reached_silently(Limit::DamagedStructure);
            }
            Settled::Contradicted { .. }
            | Settled::BytesAreListedTwice { .. }
            | Settled::ContradictedFromCarriedData { .. }
            | Settled::ItsFirstHeaderMayBePassedOver { .. }
            | Settled::EveryListedMemberIsAccountedFor => {}
        }
        Ok(())
    }
}

struct MembersOfTheCatalogue<'a> {
    at_the_start: Option<&'a Record>,
    past_the_start: &'a [Record],
    left_out_by_name_at: &'a [u64],
}

impl<'a> MembersOfTheCatalogue<'a> {
    fn of(records: &'a [Record], left_out_by_name_at: &'a [u64]) -> Self {
        let (at_the_start, past_the_start) =
            records.split_at(records.partition_point(|record| record.offset == 0));
        Self {
            at_the_start: at_the_start.iter().find(|record| record.header_length > 0),
            past_the_start,
            left_out_by_name_at,
        }
    }

    fn record_from(&self, at: u64) -> Option<&'a Record> {
        let next = self
            .past_the_start
            .partition_point(|record| record.offset < at);
        self.at_the_start
            .filter(|_| at == 0)
            .or_else(|| self.past_the_start.get(next))
    }

    fn record_up_to(&self, at: u64) -> Option<&'a Record> {
        let after = self
            .past_the_start
            .partition_point(|record| record.offset <= at);
        match after.checked_sub(1) {
            Some(index) => self.past_the_start.get(index),
            None => self.at_the_start,
        }
    }
}

impl MembersRead for MembersOfTheCatalogue<'_> {
    fn first_from(&self, at: u64) -> Option<(u64, HowRead)> {
        let left_out = self.left_out_by_name_at.partition_point(|left| *left < at);
        self.record_from(at)
            .map(how_a_record_was_read)
            .into_iter()
            .chain(
                self.left_out_by_name_at
                    .get(left_out)
                    .map(|left| (*left, HowRead::NamedAsLeftOut)),
            )
            .min_by_key(|(at, _)| *at)
    }

    fn last_up_to(&self, at: u64) -> Option<(u64, HowRead)> {
        self.record_up_to(at).map(how_a_record_was_read)
    }

    fn is_the_archives_own_module(&self) -> bool {
        true
    }

    fn scanned_apart_around(&self, _record: &Range<u64>) -> Option<Range<u64>> {
        None
    }

    fn part_waiting_around(&self, _record: &Range<u64>) -> Option<Range<u64>> {
        None
    }

    fn bytes_in_no_member(&self) -> Option<JudgedBytesInNoMember<'_>> {
        None
    }
}

const fn how_a_record_was_read(record: &Record) -> (u64, HowRead) {
    let sizes = DeclaredSizes {
        compressed: record.compressed_size,
        real: record.real_size,
    };
    (
        record.offset,
        HowRead::As {
            sizes,
            method: record.method,
        },
    )
}

fn note_as_named(named_at: &mut ChargedList<u64>, at: u64, context: &mut ModuleContext) {
    if !named_at.pushed(at) {
        context.reached_silently(Limit::RegeneratedReadingMemory);
    }
}

impl Gaps {
    const fn from_the_first() -> Self {
        Self {
            marks: SearchedForAMark::new(&LOCAL_HEADER_MAGIC),
            current: 0,
            at: None,
        }
    }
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
