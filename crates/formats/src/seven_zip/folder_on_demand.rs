use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::accounts::{DecodedRun, DecodingEnd, ReadFrom};
use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::decoder_history::DecoderMemory;
use crate::folder_kept::FolderKept;
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::limits::Limit;
use crate::lzma_history::OutputSoFar;
use crate::module::{ModuleError, ObjectWindow, PartBytes};
use crate::object::Object;
use crate::object_windows::ObjectWindows;
use crate::pulled::{Pull as _, Reading};
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource};
use crate::seven_zip::packed_read::PackedRead;
use crate::seven_zip::walk::{FileRecord, FolderPlace};
use crate::solid_blocks::SolidBlockKept;

const ZEROS_WRITTEN_TOGETHER: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub offset: u64,
    pub size: u64,
}

pub fn held_for_each_folder_member() -> u64 {
    [size_of::<Member>(), size_of::<Crc>()]
        .into_iter()
        .fold(0u64, |held, bytes| {
            held.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX))
        })
}

pub fn end_of_the_last(members: &[Member]) -> u64 {
    members
        .iter()
        .map(|member| member.offset.saturating_add(member.size))
        .max()
        .unwrap_or(0)
}

pub enum MemberBytes<'o> {
    Bytes(PartBytes<'o>),
    Empty,
    Failed,
    NotDecoded,
}

pub struct FolderToDecode<'o> {
    pub source: FolderSource,
    pub decoder_memory: DecoderMemory,
    pub length: u64,
    pub check: Option<u32>,
    pub run: Option<DecodedRun>,
    pub read_apart: Option<Object<'o>>,
    pub members: Vec<Member>,
    pub starts_failed: bool,
}

pub struct FolderOnDemand<'o> {
    object: Object<'o>,
    folder: FolderToDecode<'o>,
    kept_until: u64,
    bytes: Option<FolderBytes<'o>>,
    kept: FolderKept,
    carried: Vec<u8>,
    carried_from: usize,
    pulled: u64,
    pulled_so_far: PulledSoFar,
    crc: Crc,
    member_crcs: Vec<Crc>,
    next_member: usize,
    decoded_again_unfiltered: bool,
    cut_short: bool,
    verdict_given: bool,
    within_the_solid_blocks: SolidBlockKept,
    _state_charged: ChargedRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PulledSoFar {
    Going,
    ZerosFrom(u64),
    Ended,
}

struct FolderSoFar<'f> {
    kept: &'f FolderKept,
    producing: Option<&'f dyn Production>,
}

impl OutputSoFar for FolderSoFar<'_> {
    fn length(&self) -> u64 {
        self.kept
            .end()
            .saturating_add(self.producing.map_or(0, Production::length))
    }

    fn kept_whole(&self) -> bool {
        self.producing
            .is_none_or(|producing| producing.kept_whole().is_ok())
    }

    fn read_back(&self, offset: u64, into: &mut [u8], work: &WorkMeter) -> Result<(), InputError> {
        let kept_end = self.kept.end();
        let from_the_kept = usize::try_from(kept_end.saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(into.len());
        let (earlier, later) = into.split_at_mut(from_the_kept);
        if !earlier.is_empty() {
            self.kept.read(offset, earlier, work)?;
        }
        if later.is_empty() {
            return Ok(());
        }
        let within_the_unit = offset
            .saturating_add(u64::try_from(from_the_kept).unwrap_or(u64::MAX))
            .saturating_sub(kept_end);
        match self.producing {
            Some(producing) => producing.read_back(within_the_unit, later),
            None => Err(InputError::BeyondTheEnd {
                offset: within_the_unit,
                wanted: later.length(),
                length: 0,
            }),
        }
    }
}

impl<'o> FolderOnDemand<'o> {
    pub fn opened(
        object: &Object<'o>,
        folder: FolderToDecode<'o>,
        within_the_solid_blocks: SolidBlockKept,
        state_charged: ChargedRoom,
        memory: &BoundedMemory,
    ) -> Result<Self, ModuleError> {
        let bytes = FolderBytes::new(
            object.clone(),
            folder.source,
            Reading::First,
            folder.decoder_memory.clone(),
        )?
        .accounting_for_its_end_through(folder.read_apart.clone());
        let member_crcs = folder.members.iter().map(|_| Crc::new()).collect();
        Ok(Self {
            object: object.clone(),
            kept_until: end_of_the_last(&folder.members),
            folder,
            bytes: Some(bytes),
            kept: FolderKept::within(memory),
            carried: Vec::new(),
            carried_from: 0,
            pulled: 0,
            pulled_so_far: PulledSoFar::Going,
            crc: Crc::new(),
            member_crcs,
            next_member: 0,
            decoded_again_unfiltered: false,
            cut_short: false,
            verdict_given: false,
            within_the_solid_blocks,
            _state_charged: state_charged,
        })
    }

    pub fn member(
        &mut self,
        place: FolderPlace,
        record: &FileRecord,
        starts_the_decoding: bool,
        context: &mut ModuleContext,
    ) -> Result<MemberBytes<'o>, ModuleError> {
        let size = record.size();
        let end = place.offset.saturating_add(size);
        if end > self.kept.end() && end <= self.kept_until {
            self.kept_up_to(end, context)?;
        }
        if starts_the_decoding {
            self.settled_when_pulled_whole()?;
            if self.starting_member_fails(context) {
                return Ok(MemberBytes::Failed);
            }
        }
        Ok(match self.cut(place, record) {
            Ok(bytes) => bytes,
            Err(Limit::DamagedStructure) => MemberBytes::Failed,
            Err(limit) => {
                context.reached_silently(limit);
                MemberBytes::NotDecoded
            }
        })
    }

    pub fn finish(mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.verdict_given {
            if let Some(bytes) = &self.bytes {
                self.account_for(bytes.packed_read(), context);
            }
            return Ok(());
        }
        self.verdict_given = true;
        self.carried = Vec::new();
        if let Some(mut bytes) = self.bytes.take() {
            self.pull_the_rest(&mut bytes)?;
            self.bytes = Some(bytes);
        }
        let Some(bytes) = &self.bytes else {
            return Ok(());
        };
        let ending = bytes.ending();
        let (ending, ended_short, check, packed_read) = if ending == Ending::HistoryOutgrown {
            if self.cut_short {
                return Ok(());
            }
            let again = self.checked_with_its_history_in_memory()?;
            if again.cut_by_the_history {
                context.reached_silently(Limit::LargestDecoderHistory);
                return Ok(());
            }
            (
                again.ending,
                again.ended_short,
                again.check,
                again.packed_read,
            )
        } else {
            if bytes.failed_then_cut_by_the_history() && !self.cut_short {
                context.reached_silently(Limit::LargestDecoderHistory);
            }
            (
                ending,
                bytes.ended_short(),
                self.crc.sum(),
                bytes.packed_read(),
            )
        };
        let checked = self.folder.check.is_none_or(|expected| expected == check);
        if ending != Ending::Whole || ended_short || !checked || self.folder.starts_failed {
            context.reached_silently(Limit::DamagedStructure);
        }
        self.account_for(packed_read, context);
        Ok(())
    }

    fn account_for(&self, packed_read: PackedRead, context: &ModuleContext) {
        match (&self.folder.run, context.accounts()) {
            (Some(run), accounts) => packed_read.decoded_to(run, accounts),
            (None, Some(accounts)) => packed_read.counted_by_the_windows_of_its_files(accounts),
            (None, None) => {}
        }
    }

    fn starting_member_fails(&mut self, context: &mut ModuleContext) -> bool {
        if self.folder.starts_failed {
            self.verdict_given = true;
            return true;
        }
        let Some(bytes) = &self.bytes else {
            return false;
        };
        let ended = self.decoding_ended();
        match bytes.ending() {
            Ending::Failed => {
                self.verdict_given = true;
                true
            }
            Ending::Going if ended => {
                self.verdict_given = true;
                true
            }
            Ending::Whole if ended => {
                self.verdict_given = true;
                if bytes.ended_short() {
                    context.reached_silently(Limit::DamagedStructure);
                }
                let check = self.crc.sum();
                self.folder.check.is_some_and(|expected| expected != check)
            }
            Ending::Going | Ending::Whole | Ending::HistoryOutgrown => false,
        }
    }

    fn settled_when_pulled_whole(&mut self) -> Result<(), ModuleError> {
        if self.pulled < self.folder.length {
            return Ok(());
        }
        if let Some(mut bytes) = self.bytes.take() {
            let settled = self.pull_the_rest(&mut bytes);
            self.bytes = Some(bytes);
            settled?;
        }
        Ok(())
    }

    fn decoding_ended(&self) -> bool {
        self.pulled_so_far != PulledSoFar::Going
    }

    fn cut(&self, place: FolderPlace, record: &FileRecord) -> Result<MemberBytes<'o>, Limit> {
        let size = record.size();
        if place
            .offset
            .checked_add(size)
            .is_none_or(|end| end > self.kept.end())
        {
            return if self.cut_short {
                Ok(MemberBytes::NotDecoded)
            } else {
                Err(Limit::DamagedStructure)
            };
        }
        if size == 0 {
            return Ok(MemberBytes::Empty);
        }
        let check = self
            .folder
            .members
            .binary_search_by_key(&place.offset, |member| member.offset)
            .ok()
            .and_then(|found| self.member_crcs.get(found))
            .map(Crc::sum);
        if let Some(expected) = record.check()
            && check != Some(expected)
        {
            return Err(Limit::DamagedStructure);
        }
        self.kept
            .window(place.offset, size, &self.object.work())
            .map(|window| MemberBytes::Bytes(self.member_kept(window, place.offset, size)))
    }

    fn member_kept(&self, kept: Rc<dyn ObjectBytes>, offset: u64, size: u64) -> PartBytes<'o> {
        let packed = self.folder.source.packed_as_its_bytes().filter(|packed| {
            offset
                .checked_add(size)
                .is_some_and(|end| end <= packed.length)
        });
        match packed.and_then(|packed| packed.offset.checked_add(offset)) {
            Some(offset) => PartBytes::KeptCopy {
                kept,
                of: ObjectWindows::one(ObjectWindow {
                    offset,
                    length: size,
                }),
            },
            None => match &self.folder.run {
                Some(run) => PartBytes::Decoded {
                    kept,
                    from: ReadFrom::ARun {
                        run: run.clone(),
                        window: ObjectWindow {
                            offset,
                            length: size,
                        },
                    },
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                },
                None => PartBytes::Kept(kept),
            },
        }
    }

    fn kept_up_to(&mut self, end: u64, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let kept = self.units_kept_up_to(end, context)?;
        if let Err(limit) = kept {
            self.cut_short = true;
            context.reached_silently(limit);
        }
        Ok(())
    }

    fn units_kept_up_to(
        &mut self,
        end: u64,
        context: &mut ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        if let Err(limit) = self.unit_kept_up_to(end, context)? {
            return Ok(Err(limit));
        }
        let failed = self
            .bytes
            .as_ref()
            .is_some_and(|bytes| bytes.ending() == Ending::Failed);
        if failed && self.folder.source.has_branches() && !self.decoded_again_unfiltered {
            self.decode_again_unfiltered()?;
            if let Err(limit) = self.unit_kept_up_to(end, context)? {
                return Ok(Err(limit));
            }
        }
        let cut_by_the_history = self.bytes.as_ref().is_some_and(|bytes| {
            (bytes.ending() == Ending::HistoryOutgrown && self.pulled < self.kept_until)
                || bytes.failed_then_cut_by_the_history()
        });
        if cut_by_the_history && !self.cut_short {
            self.within_the_solid_blocks
                .give_back_beyond(self.most_still_kept());
            return Ok(Err(Limit::LargestDecoderHistory));
        }
        Ok(Ok(()))
    }

    fn most_still_kept(&self) -> u64 {
        let carried_unwritten = self.carried.len().saturating_sub(self.carried_from);
        self.kept
            .end()
            .saturating_add(u64::try_from(carried_unwritten).unwrap_or(u64::MAX))
    }

    fn decode_again_unfiltered(&mut self) -> Result<(), ModuleError> {
        self.decoded_again_unfiltered = true;
        self.bytes = Some(
            FolderBytes::new(
                self.object.clone(),
                self.folder.source.unfiltered(),
                Reading::First,
                self.folder.decoder_memory.clone(),
            )?
            .accounting_for_its_end_through(self.folder.read_apart.clone()),
        );
        self.kept.start_over();
        self.carried.clear();
        self.carried_from = 0;
        self.pulled = 0;
        self.pulled_so_far = PulledSoFar::Going;
        self.crc = Crc::new();
        self.member_crcs = self.folder.members.iter().map(|_| Crc::new()).collect();
        self.next_member = 0;
        Ok(())
    }

    fn unit_kept_up_to(
        &mut self,
        end: u64,
        context: &ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        let Some(mut bytes) = self.bytes.take() else {
            return Ok(Ok(()));
        };
        let mut production = context.produce()?;
        let target = end.min(self.kept_until);
        let written = self.written_up_to(&mut bytes, production.as_mut(), target);
        let kept_whole = production.kept_whole().is_ok();
        let listed = self.kept.extended_by(production.finished());
        if written.is_ok() && kept_whole && listed.is_ok() {
            self.bytes = Some(bytes);
        } else {
            self.within_the_solid_blocks
                .give_back_beyond(self.kept.end());
        }
        written.map(|()| listed)
    }

    fn written_up_to(
        &mut self,
        bytes: &mut FolderBytes<'o>,
        production: &mut dyn Production,
        target: u64,
    ) -> Result<(), ModuleError> {
        let mut fresh = Vec::new();
        loop {
            self.write_carried(production, target)?;
            let written = self.kept.end().saturating_add(production.length());
            if written >= target || production.kept_whole().is_err() {
                return Ok(());
            }
            match self.pulled_so_far {
                PulledSoFar::Going => {}
                PulledSoFar::ZerosFrom(zeros_from) => {
                    return self.write_zeros(production, written.max(zeros_from), target);
                }
                PulledSoFar::Ended => return Ok(()),
            }
            fresh.clear();
            let more = bytes.pull_reading_back(
                &mut fresh,
                &FolderSoFar {
                    kept: &self.kept,
                    producing: Some(&*production),
                },
            )?;
            self.pulled_in(&fresh);
            if let Some(zeros) = bytes.only_zeros_left() {
                self.zeros_left(zeros);
            } else if !more {
                self.pulled_so_far = PulledSoFar::Ended;
            }
        }
    }

    fn pull_the_rest(&mut self, bytes: &mut FolderBytes<'o>) -> Result<(), ModuleError> {
        let mut fresh = Vec::new();
        while !self.decoding_ended() {
            fresh.clear();
            let more = bytes.pull_reading_back(
                &mut fresh,
                &FolderSoFar {
                    kept: &self.kept,
                    producing: None,
                },
            )?;
            self.crc.update(&fresh);
            self.pulled = self.pulled.saturating_add(fresh.as_slice().length());
            if let Some(zeros) = bytes.only_zeros_left() {
                self.crc.combine(&crc_of_zeros(zeros));
                self.pulled_so_far = PulledSoFar::ZerosFrom(self.pulled);
            } else if !more {
                self.pulled_so_far = PulledSoFar::Ended;
            }
        }
        Ok(())
    }

    fn pulled_in(&mut self, fresh: &[u8]) {
        self.crc.update(fresh);
        self.update_member_crcs(fresh);
        let length = fresh.length();
        let kept_from = usize::try_from(self.kept_until.saturating_sub(self.pulled))
            .unwrap_or(usize::MAX)
            .min(fresh.len());
        self.carried
            .drain(..self.carried_from.min(self.carried.len()));
        self.carried_from = 0;
        self.carried
            .extend_from_slice(fresh.get(..kept_from).unwrap_or_default());
        self.pulled = self.pulled.saturating_add(length);
    }

    fn update_member_crcs(&mut self, fresh: &[u8]) {
        let at = self.pulled;
        let end = at.saturating_add(fresh.length());
        for (member, crc) in self
            .folder
            .members
            .iter()
            .zip(&mut self.member_crcs)
            .skip(self.next_member)
        {
            if member.offset >= end {
                break;
            }
            let member_end = member.offset.saturating_add(member.size);
            let from = usize::try_from(member.offset.saturating_sub(at)).unwrap_or(usize::MAX);
            let to = usize::try_from(member_end.min(end).saturating_sub(at)).unwrap_or(0);
            crc.update(fresh.get(from..to).unwrap_or_default());
        }
        while self
            .folder
            .members
            .get(self.next_member)
            .is_some_and(|member| member.offset.saturating_add(member.size) <= end)
        {
            self.next_member = self.next_member.saturating_add(1);
        }
    }

    fn zeros_left(&mut self, zeros: u64) {
        let at = self.pulled;
        self.crc.combine(&crc_of_zeros(zeros));
        let end = at.saturating_add(zeros);
        for (member, crc) in self
            .folder
            .members
            .iter()
            .zip(&mut self.member_crcs)
            .skip(self.next_member)
        {
            let from = member.offset.max(at);
            let to = member.offset.saturating_add(member.size).min(end);
            if to > from {
                crc.combine(&crc_of_zeros(to.saturating_sub(from)));
            }
        }
        self.pulled_so_far = PulledSoFar::ZerosFrom(at);
    }

    fn write_carried(
        &mut self,
        production: &mut dyn Production,
        target: u64,
    ) -> Result<(), ModuleError> {
        let written = self.kept.end().saturating_add(production.length());
        let unwritten = self.carried.get(self.carried_from..).unwrap_or_default();
        let now = usize::try_from(target.saturating_sub(written))
            .unwrap_or(usize::MAX)
            .min(unwritten.len());
        if now == 0 {
            return Ok(());
        }
        production.write(unwritten.get(..now).unwrap_or_default())?;
        self.carried_from = self.carried_from.saturating_add(now);
        if self.carried_from >= self.carried.len() {
            self.carried.clear();
            self.carried_from = 0;
        }
        Ok(())
    }

    fn write_zeros(
        &self,
        production: &mut dyn Production,
        from: u64,
        target: u64,
    ) -> Result<(), ModuleError> {
        let count = target.saturating_sub(from);
        self.object
            .charge_decoded(usize::try_from(count).unwrap_or(usize::MAX))?;
        let zeros = [0u8; ZEROS_WRITTEN_TOGETHER];
        let mut left = count;
        while left > 0 {
            let now = usize::try_from(left).unwrap_or(usize::MAX).min(zeros.len());
            production.write(zeros.get(..now).unwrap_or_default())?;
            left = left.saturating_sub(u64::try_from(now).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    fn checked_with_its_history_in_memory(&self) -> Result<CheckedAgain, ModuleError> {
        let mut bytes = FolderBytes::new(
            self.object.clone(),
            self.folder.source.held_in_memory(),
            Reading::Again,
            self.folder.decoder_memory.clone(),
        )?
        .accounting_for_its_end_through(self.folder.read_apart.clone());
        let mut crc = Crc::new();
        let mut fresh = Vec::new();
        while bytes.pull(&mut fresh)? {
            crc.update(&fresh);
            fresh.clear();
            if let Some(zeros) = bytes.only_zeros_left() {
                crc.combine(&crc_of_zeros(zeros));
                break;
            }
        }
        Ok(CheckedAgain {
            ending: bytes.ending(),
            cut_by_the_history: bytes.ending() == Ending::HistoryOutgrown
                || bytes.failed_then_cut_by_the_history(),
            ended_short: bytes.ended_short(),
            check: crc.sum(),
            packed_read: bytes.packed_read(),
        })
    }
}

struct CheckedAgain {
    ending: Ending,
    cut_by_the_history: bool,
    ended_short: bool,
    check: u32,
    packed_read: PackedRead,
}

fn crc_of_zeros(count: u64) -> Crc {
    let mut zeros = Crc::new();
    let mut power = Crc::new();
    power.update(&[0]);
    let mut left = count;
    while left > 0 {
        if left & 1 == 1 {
            zeros.combine(&power);
        }
        let mut doubled = Crc::new();
        doubled.combine(&power);
        power.combine(&doubled);
        left >>= 1;
    }
    zeros
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use debar_image::ObjectKind;
    use debar_matching::WorkMeter;
    use lzma_rust2::filter::bcj2::{Bcj2Options, Bcj2Writer};

    use super::{FolderOnDemand, FolderSoFar, FolderToDecode, Member, end_of_the_last};
    use crate::byte_store::{ProducedInMemory, Production as _, StoreInMemory};
    use crate::context::{ContextOfTheObject, ModuleContext};
    use crate::folder_kept::FolderKept;
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::Room;
    use crate::lzma_decoder::{EarlierOutput as _, EarlierRead};
    use crate::lzma_history::OutputKept;
    use crate::object::Object;
    use crate::seven_zip::folder::MainCoder;
    use crate::seven_zip::folder_bytes::{FolderSource, PackedStream};
    use crate::seven_zip::four_streams::{FourStreamSource, SubStream};
    use crate::seven_zip::walk::{Content, FileRecord, FolderPlace};
    use crate::solid_blocks::SolidBlocksKept;

    const CALLS: usize = 40_000;
    const LARGEST_HISTORY: u64 = 8 * 1024;
    const FIRST_FILE_BYTES: u64 = 100;

    fn stored(offset: usize, bytes: &[u8]) -> SubStream {
        let length = u64::try_from(bytes.len()).unwrap();
        SubStream {
            coder: MainCoder::Copy,
            packed: PackedStream {
                offset: u64::try_from(offset).unwrap(),
                length,
            },
            length,
        }
    }

    fn writing_over_its_main_stream() -> (Vec<u8>, FourStreamSource) {
        let contents = [0xe8; 5].repeat(CALLS);
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, range_coded] = writer.finish().unwrap();
        let range_at = main.len();
        let calls_at = range_at + range_coded.len();
        let jumps_at = calls_at + call_targets.len();
        let source = FourStreamSource {
            jumps: stored(jumps_at, &jump_targets),
            calls: stored(calls_at, &call_targets),
            main: stored(0, &main),
            range: PackedStream {
                offset: u64::try_from(range_at).unwrap(),
                length: u64::try_from(range_coded.len()).unwrap(),
            },
            length: u64::try_from(main.len()).unwrap(),
        };
        let archive = [main, range_coded, call_targets, jump_targets].concat();
        (archive, source)
    }

    fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: u64::MAX,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: crate::DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: LARGEST_HISTORY,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::SevenZip,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
        .keeping_produced_bytes_in(&StoreInMemory)
    }

    fn record(offset: u64, size: u64) -> (FolderPlace, FileRecord) {
        let place = FolderPlace { folder: 0, offset };
        let record = FileRecord {
            index: 0,
            content: Content::Stream {
                size,
                size_recorded: true,
                check: None,
            },
            place: Some(place),
        };
        (place, record)
    }

    #[test]
    fn a_folder_cut_by_its_history_keeps_no_more_than_it_still_holds_reserved() {
        let (archive, source) = writing_over_its_main_stream();
        let length = source.length;
        let members = vec![
            Member {
                offset: 0,
                size: FIRST_FILE_BYTES,
            },
            Member {
                offset: FIRST_FILE_BYTES,
                size: length - FIRST_FILE_BYTES,
            },
        ];
        let most = end_of_the_last(&members);
        let blocks = SolidBlocksKept::within(Some(most));
        let mut reserved = blocks.keep();
        reserved.reserve(most).unwrap();
        let object = Object::held(archive, WorkMeter::unlimited());
        let held = ProducedBytesHeld::default();
        let mut folder = FolderOnDemand::opened(
            &object,
            FolderToDecode {
                source: FolderSource::FourStreams(source),
                decoder_memory: crate::decoder_history::DecoderMemory::of_its_own(LARGEST_HISTORY),
                length,
                check: None,
                run: Some(context(&held).decoded_run(length)),
                read_apart: None,
                members: members.clone(),
                starts_failed: false,
            },
            reserved,
            crate::BoundedMemory::default().room_for(0).unwrap(),
            &crate::BoundedMemory::default(),
        )
        .unwrap();
        let still_reserved = || most - blocks.keep().reserve_what_fits(u64::MAX);

        for member in &members {
            let (place, record) = record(member.offset, member.size);
            folder
                .member(place, &record, member.offset == 0, &mut context(&held))
                .unwrap();
            assert!(
                folder.kept.end() <= still_reserved(),
                "kept {} beyond the {} still reserved",
                folder.kept.end(),
                still_reserved()
            );
        }
        assert!(folder.cut_short, "the folder is cut by its history");
        assert!(
            folder.kept.end() > FIRST_FILE_BYTES,
            "bytes carried past the first file are kept for the later one"
        );
    }

    #[test]
    fn history_read_back_from_a_folder_is_charged_for_each_stretch_it_crosses() {
        let spent_reading_back = |stretch: usize| {
            let mut kept = FolderKept::within(&crate::BoundedMemory::default());
            for bytes in [b'A'; 1000].chunks(stretch) {
                let mut production = Box::new(ProducedInMemory::default());
                production.write(bytes).unwrap();
                kept.extended_by(production.finished()).unwrap();
            }
            let work = WorkMeter::unlimited();
            let kept_so_far = FolderSoFar {
                kept: &kept,
                producing: None,
            };
            let mut read = [0; 1000];
            let earlier = OutputKept {
                kept_so_far: &kept_so_far,
                output_starts_at: 0,
                work: &work,
            }
            .read(0, &mut read)
            .unwrap();
            assert!(matches!(earlier, EarlierRead::Read));
            work.spent()
        };
        let (whole, in_pieces) = (spent_reading_back(1000), spent_reading_back(1));
        assert!(in_pieces > whole + 3000, "{whole} then {in_pieces}");
    }

    #[test]
    fn a_member_joined_from_kept_stretches_is_charged_for_each_of_them() {
        const LENGTH: u64 = 2000;
        let spent_joining = |earlier: u64| {
            let archive = vec![b'A'; usize::try_from(LENGTH).unwrap()];
            let source = FolderSource::FourStreams(FourStreamSource {
                jumps: stored(0, &[]),
                calls: stored(0, &[]),
                main: stored(0, &archive),
                range: PackedStream {
                    offset: 0,
                    length: 5,
                },
                length: LENGTH,
            });
            let members: Vec<Member> = (0..earlier)
                .map(|offset| Member { offset, size: 1 })
                .chain([Member {
                    offset: 0,
                    size: LENGTH,
                }])
                .collect();
            let blocks = SolidBlocksKept::within(Some(LENGTH));
            let mut reserved = blocks.keep();
            reserved.reserve(LENGTH).unwrap();
            let work = WorkMeter::unlimited();
            let object = Object::held(archive, work.clone());
            let mut folder = FolderOnDemand::opened(
                &object,
                FolderToDecode {
                    source,
                    decoder_memory: crate::decoder_history::DecoderMemory::of_its_own(
                        LARGEST_HISTORY,
                    ),
                    length: LENGTH,
                    check: None,
                    members: members.clone(),
                    starts_failed: false,
                    run: None,
                    read_apart: None,
                },
                reserved,
                crate::BoundedMemory::default().room_for(0).unwrap(),
                &crate::BoundedMemory::default(),
            )
            .unwrap();
            let held = ProducedBytesHeld::default();
            let mut before_the_last = 0;
            for member in &members {
                before_the_last = work.spent();
                let (place, record) = record(member.offset, member.size);
                folder
                    .member(place, &record, false, &mut context(&held))
                    .unwrap();
            }
            (folder.kept.stretches(), work.spent() - before_the_last)
        };
        let (few, few_cost) = spent_joining(1);
        let (many, many_cost) = spent_joining(1000);
        assert!(many > few + 900, "{few} then {many} stretches");
        assert!(many_cost > few_cost + 1000, "{few_cost} then {many_cost}");
    }
}
