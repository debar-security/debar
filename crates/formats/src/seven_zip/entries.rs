use debar_image::FoundBy;
use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::byte_store::{Production, released_unfinished};
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact};
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::pulled::{Pull as _, Reading};
use crate::seven_zip::coder_bytes::CoderHistory;
use crate::seven_zip::folder::Decoding;
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource, packs_from};
use crate::seven_zip::opening::{
    Archive, LARGEST_ALLOCATION, Opened, StartHeader, opened, start_header,
};
use crate::seven_zip::walk::{Content, FileRecord, FolderPlace, Walk};
use crate::solid_blocks::SolidBlockKept;

const WALKED_RECORD_BYTES: usize = 32;
const ZEROS_WRITTEN_TOGETHER: usize = 4 * 1024;

pub struct Entries<'o> {
    object: Object<'o>,
    state: State,
    pending: VecDeque<ModuleOutput<'o>>,
    awaiting_the_file: bool,
}

enum State {
    Unopened,
    Walking(Box<Walking>),
    Finished,
}

struct Walking {
    archive: Archive,
    walk: Walk,
    folder_packs: Vec<Option<FolderPacks>>,
    decoded_folder: Option<DecodedFolder>,
    encrypted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FolderPacks {
    first: usize,
    offset: u64,
}

struct DecodedFolder {
    index: u32,
    content: FolderContent,
}

enum FolderContent {
    Kept {
        unit: Rc<dyn ObjectBytes>,
        _within_the_solid_blocks: SolidBlockKept,
        available: u64,
        member_checks: Vec<MemberCheck>,
        cut_by_the_history: bool,
    },
    Encrypted,
    NotDecoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Member {
    offset: u64,
    size: u64,
}

pub(super) fn held_for_each_folder_member() -> u64 {
    [
        size_of::<Member>(),
        size_of::<MemberCheck>(),
        size_of::<Crc>(),
    ]
    .into_iter()
    .fold(0u64, |held, bytes| {
        held.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemberCheck {
    offset: u64,
    check: u32,
}

enum Extraction<'o> {
    Bytes(PartBytes<'o>),
    Empty,
    Failed,
    Encrypted,
    NotDecoded,
}

enum Opening {
    Decoded,
    Failed,
    Encrypted,
    NotDecoded,
}

impl<'o> Entries<'o> {
    pub const fn new(object: Object<'o>) -> Self {
        Self {
            object,
            state: State::Unopened,
            pending: VecDeque::new(),
            awaiting_the_file: false,
        }
    }
}

impl<'o> PartSource<'o> for Entries<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(output) = self.pending.pop_front() {
            self.awaiting_the_file = matches!(output, ModuleOutput::Part(_));
            return Ok(Some(output));
        }
        if std::mem::take(&mut self.awaiting_the_file)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.state = State::Finished;
        }
        if matches!(self.state, State::Unopened) {
            self.open(context)?;
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
        }
        let State::Walking(walking) = &mut self.state else {
            return Ok(None);
        };
        if walking
            .next_entry(&self.object, context, &mut self.pending)?
            .is_none()
        {
            self.state = State::Finished;
        }
        Ok(self.pending.pop_front())
    }
}

impl Entries<'_> {
    fn open(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        self.state = State::Finished;
        match opened(&self.object, context.largest_decoder_history())? {
            Opened::Archive(archive) => {
                let archive = *archive;
                if archive.header_ended_short {
                    context.reached_silently(Limit::DamagedStructure);
                }
                let folder_packs = folder_packs(&archive);
                self.state = State::Walking(Box::new(Walking {
                    archive,
                    walk: Walk::default(),
                    folder_packs,
                    decoded_folder: None,
                    encrypted: false,
                }));
            }
            Opened::Nothing => {}
            Opened::NoNextHeader if context.found_inside_another() => {}
            Opened::NoNextHeader => return Err(ModuleError::Damaged { at: 0 }),
            Opened::Damaged { .. }
                if context.found_inside_another()
                    && start_header(&self.object)? == StartHeader::Fails => {}
            Opened::Damaged { at } => return Err(ModuleError::Damaged { at }),
            Opened::Encrypted => self.pending.push_back(encrypted_fact()),
            Opened::HeaderBeyondTheLargestAllocation { .. } if context.found_inside_another() => {
                context.reached_silently(Limit::LargestDecoderHistory);
            }
            Opened::HeaderBeyondTheLargestAllocation { at } => {
                return Err(ModuleError::Damaged { at });
            }
            Opened::HeaderBeyondTheDecoderLimit => {
                context.reached_silently(Limit::LargestDecoderHistory);
            }
        }
        Ok(())
    }
}

fn folder_packs(archive: &Archive) -> Vec<Option<FolderPacks>> {
    let pack_sizes = archive
        .header
        .streams
        .pack_sizes
        .as_deref()
        .unwrap_or_default();
    let mut first_pack_stream = 0usize;
    let mut starts = Vec::with_capacity(pack_sizes.len());
    let mut start = archive.data_start;
    for size in pack_sizes {
        starts.push(start);
        start = start.wrapping_add(*size);
    }
    archive
        .header
        .streams
        .folders
        .iter()
        .map(|folder| {
            let index = first_pack_stream;
            first_pack_stream = first_pack_stream.saturating_add(folder.pack_streams.len());
            pack_sizes.get(index)?;
            Some(FolderPacks {
                first: index,
                offset: *starts.get(index)?,
            })
        })
        .collect()
}

impl Walking {
    fn next_entry<'o>(
        &mut self,
        object: &Object<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<Option<()>, ModuleError> {
        loop {
            let Ok(Some(record)) = self.walk.next_file(&self.archive.header) else {
                return Ok(None);
            };
            if context.admit(0).is_err() {
                return Ok(None);
            }
            if record.content == Content::Directory {
                continue;
            }
            if !record.size_recorded() {
                context.reached_silently(Limit::DamagedStructure);
            }
            let size = record.size();
            if context.admit(size).is_err() {
                continue;
            }
            let extraction = self.extract(object, &record, context)?;
            if matches!(extraction, Extraction::Failed) {
                context.reached_silently(Limit::DamagedStructure);
            }
            if matches!(extraction, Extraction::Encrypted) && !self.encrypted {
                self.encrypted = true;
                pending.push_back(encrypted_fact());
            }
            pending.push_back(ModuleOutput::Entry(ContainerEntry {
                name: Some(self.name_of(record.index)),
                compressed_size: 0,
                real_size: size,
                encrypted: self.encrypted,
                position: u64::from(record.index),
            }));
            if let Extraction::Bytes(bytes) = extraction {
                pending.push_back(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::TheReference,
                    },
                }));
            }
            return Ok(Some(()));
        }
    }

    fn name_of(&self, index: u32) -> Vec<u8> {
        self.archive
            .header
            .files
            .names
            .as_ref()
            .and_then(|names| names.name(index))
            .map_or_else(Vec::new, <[u8]>::to_vec)
    }

    fn extract<'o>(
        &mut self,
        object: &Object<'o>,
        record: &FileRecord,
        context: &mut ModuleContext,
    ) -> Result<Extraction<'o>, ModuleError> {
        let Some(place) = record.place else {
            return Ok(Extraction::Empty);
        };
        let Some(packs) = self
            .folder_packs
            .get(usize::try_from(place.folder).unwrap_or(usize::MAX))
            .copied()
            .flatten()
        else {
            return Ok(Extraction::Failed);
        };
        if self
            .decoded_folder
            .as_ref()
            .is_none_or(|decoded| decoded.index != place.folder)
        {
            self.decoded_folder = None;
            match self.decode_folder(object, place.folder, packs, record, context)? {
                Opening::Decoded => {}
                Opening::Failed => return Ok(Extraction::Failed),
                Opening::Encrypted => return Ok(Extraction::Encrypted),
                Opening::NotDecoded => return Ok(Extraction::NotDecoded),
            }
        }
        let Some(decoded) = &self.decoded_folder else {
            return Ok(Extraction::Failed);
        };
        Ok(cut(&decoded.content, place, record))
    }

    fn members_of(
        &self,
        object: &Object<'_>,
        folder: u32,
        folder_length: u64,
        first: &FileRecord,
        context: &ModuleContext,
    ) -> Result<Vec<Member>, InputError> {
        let room_to_scan = context.room_to_decode();
        let mut members = Vec::new();
        let mut walk = self.walk.clone();
        let mut record = Some(*first);
        while let Some(found) = record {
            match found.place {
                Some(place) if place.folder == folder => {
                    let within_the_folder = place
                        .offset
                        .checked_add(found.size())
                        .is_some_and(|end| end <= folder_length);
                    let could_be_scanned = room_to_scan.is_none_or(|room| found.size() <= room);
                    if found.size() != 0 && within_the_folder && could_be_scanned {
                        members.push(Member {
                            offset: place.offset,
                            size: found.size(),
                        });
                    }
                }
                Some(_) => break,
                None => {}
            }
            object.charge_decoded(WALKED_RECORD_BYTES)?;
            record = walk.next_file(&self.archive.header).ok().flatten();
        }
        Ok(members)
    }

    fn not_decoded(&mut self, index: u32) -> Opening {
        self.decoded_folder = Some(DecodedFolder {
            index,
            content: FolderContent::NotDecoded,
        });
        Opening::NotDecoded
    }

    fn decode_folder(
        &mut self,
        object: &Object<'_>,
        index: u32,
        packs: FolderPacks,
        first: &FileRecord,
        context: &mut ModuleContext,
    ) -> Result<Opening, ModuleError> {
        let Some(folder) = self
            .archive
            .header
            .streams
            .folders
            .get(usize::try_from(index).unwrap_or(usize::MAX))
        else {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(self.not_decoded(index));
        };
        let length = folder.unpack_size();
        if length > LARGEST_ALLOCATION {
            context.reached_silently(Limit::LargestDecodedFolder);
            return Ok(self.not_decoded(index));
        }
        let decoding = folder.decoding();
        if decoding == Decoding::Encrypted {
            self.decoded_folder = Some(DecodedFolder {
                index,
                content: FolderContent::Encrypted,
            });
            return Ok(Opening::Encrypted);
        }
        let largest_history = context.largest_decoder_history();
        if decoding.model_memory() > largest_history {
            context.reached_silently(Limit::LargestDecoderHistory);
            return Ok(self.not_decoded(index));
        }
        let pack_sizes = self
            .archive
            .header
            .streams
            .pack_sizes
            .as_deref()
            .unwrap_or_default();
        let source = pack_sizes
            .get(packs.first..)
            .and_then(|sizes| packs_from(packs.offset, sizes, folder.pack_streams.len()))
            .and_then(|packs| {
                FolderSource::of(
                    &decoding,
                    folder,
                    &packs,
                    largest_history,
                    CoderHistory::ReadBackFromTheFolder,
                )
            });
        let (source, opening) = match source {
            Some(source) if decoding != Decoding::Fails => (source, Opening::Decoded),
            Some(_) | None => (FolderSource::failing(length), Opening::Failed),
        };
        let members = self.members_of(object, index, length, first, context)?;
        let members = members.as_slice();
        let mut solid_block = context.keep_a_solid_block();
        let Some((production, pass, opening)) = decoded_whole(
            object,
            &FolderToKeep {
                source,
                members,
                kept_until: end_of_the_last(members),
                check: folder.check,
            },
            opening,
            &mut solid_block,
            context,
        )?
        else {
            context.reached_silently(Limit::LargestSolidBlocks);
            return Ok(self.not_decoded(index));
        };
        let cut_by_the_history = pass.cut_by_the_history;
        if cut_by_the_history {
            context.reached_silently(Limit::LargestDecoderHistory);
        }
        self.decoded_folder = Some(DecodedFolder {
            index,
            content: FolderContent::Kept {
                unit: production.finished(),
                _within_the_solid_blocks: solid_block,
                available: pass.kept,
                cut_by_the_history,
                member_checks: pass.member_checks,
            },
        });
        Ok(opening)
    }
}

struct FolderToKeep<'m> {
    source: FolderSource,
    members: &'m [Member],
    kept_until: u64,
    check: Option<u32>,
}

type Decoded = (Box<dyn Production>, Pass, Opening);

fn decoded_whole(
    object: &Object<'_>,
    folder: &FolderToKeep<'_>,
    opening: Opening,
    solid_block: &mut SolidBlockKept,
    context: &mut ModuleContext,
) -> Result<Option<Decoded>, ModuleError> {
    let FolderToKeep {
        source,
        members,
        kept_until,
        check,
    } = *folder;
    let mut production = context.produce()?;
    let Some(pass) = whole_folder(
        object,
        source,
        members,
        kept_until,
        production.as_mut(),
        solid_block,
    )?
    else {
        released_unfinished(production);
        return Ok(None);
    };
    let pass = if pass.ending == Ending::HistoryOutgrown && !pass.cut_by_the_history {
        checked_with_its_history_in_memory(object, source, pass)?
    } else {
        pass
    };
    let settled = match (pass.ending, opening) {
        (Ending::Whole, Opening::Decoded) => {
            if pass.ended_short {
                context.reached_silently(Limit::DamagedStructure);
            }
            let checked = check.is_none_or(|check| check == pass.check);
            let opening = if checked {
                Opening::Decoded
            } else {
                Opening::Failed
            };
            (production, pass, opening)
        }
        (Ending::HistoryOutgrown, _) => (production, pass, Opening::Decoded),
        (Ending::Going | Ending::Failed | Ending::Whole, _) => {
            if source.has_branches() {
                released_unfinished(production);
                *solid_block = context.keep_a_solid_block();
                let mut unfiltered = context.produce()?;
                let Some(pass) = whole_folder(
                    object,
                    source.unfiltered(),
                    members,
                    kept_until,
                    unfiltered.as_mut(),
                    solid_block,
                )?
                else {
                    released_unfinished(unfiltered);
                    return Ok(None);
                };
                (unfiltered, pass, Opening::Failed)
            } else {
                (production, pass, Opening::Failed)
            }
        }
    };
    Ok(Some(settled))
}

fn checked_with_its_history_in_memory(
    object: &Object<'_>,
    source: FolderSource,
    kept_pass: Pass,
) -> Result<Pass, ModuleError> {
    let mut bytes = FolderBytes::new(object.clone(), source.held_in_memory(), Reading::Again)?;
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
    Ok(Pass {
        ending: bytes.ending(),
        cut_by_the_history: bytes.ending() == Ending::HistoryOutgrown
            || bytes.failed_then_cut_by_the_history(),
        ended_short: bytes.ended_short(),
        check: crc.sum(),
        ..kept_pass
    })
}

fn end_of_the_last(members: &[Member]) -> u64 {
    members
        .iter()
        .map(|member| member.offset.saturating_add(member.size))
        .max()
        .unwrap_or(0)
}

struct Pass {
    ending: Ending,
    cut_by_the_history: bool,
    ended_short: bool,
    kept: u64,
    check: u32,
    member_checks: Vec<MemberCheck>,
}

struct MemberCrcs<'m> {
    members: &'m [Member],
    next: usize,
    crcs: Vec<Crc>,
}

impl<'m> MemberCrcs<'m> {
    fn new(members: &'m [Member]) -> Self {
        Self {
            members,
            next: 0,
            crcs: members.iter().map(|_| Crc::new()).collect(),
        }
    }

    fn update(&mut self, at: u64, bytes: &[u8]) {
        let end = at.saturating_add(bytes.length());
        for (member, crc) in self.members.iter().zip(&mut self.crcs).skip(self.next) {
            if member.offset >= end {
                break;
            }
            let member_end = member.offset.saturating_add(member.size);
            let from = usize::try_from(member.offset.saturating_sub(at)).unwrap_or(usize::MAX);
            let to = usize::try_from(member_end.min(end).saturating_sub(at)).unwrap_or(0);
            crc.update(bytes.get(from..to).unwrap_or_default());
        }
        while self
            .members
            .get(self.next)
            .is_some_and(|member| member.offset.saturating_add(member.size) <= end)
        {
            self.next = self.next.saturating_add(1);
        }
    }

    fn zeros(&mut self, at: u64, count: u64) {
        let end = at.saturating_add(count);
        for (member, crc) in self.members.iter().zip(&mut self.crcs).skip(self.next) {
            let from = member.offset.max(at);
            let to = member.offset.saturating_add(member.size).min(end);
            if to > from {
                crc.combine(&crc_of_zeros(to.saturating_sub(from)));
            }
        }
    }

    fn checks(self) -> Vec<MemberCheck> {
        self.members
            .iter()
            .zip(self.crcs)
            .map(|(member, crc)| MemberCheck {
                offset: member.offset,
                check: crc.sum(),
            })
            .collect()
    }
}

fn whole_folder(
    object: &Object<'_>,
    source: FolderSource,
    members: &[Member],
    kept_until: u64,
    kept: &mut dyn Production,
    solid_block: &mut SolidBlockKept,
) -> Result<Option<Pass>, ModuleError> {
    if solid_block.reserve(kept_until).is_err() {
        return Ok(None);
    }
    let mut bytes = FolderBytes::new(object.clone(), source, Reading::First)?;
    let mut crc = Crc::new();
    let mut member_crcs = MemberCrcs::new(members);
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while bytes.pull_reading_back(&mut fresh, kept)? {
        crc.update(&fresh);
        member_crcs.update(length, &fresh);
        let to_keep = fresh
            .get(..usize::try_from(kept_until.saturating_sub(length)).unwrap_or(usize::MAX))
            .unwrap_or(&fresh);
        kept.write(to_keep)?;
        length = length.saturating_add(fresh.as_slice().length());
        fresh.clear();
        if let Some(zeros) = bytes.only_zeros_left() {
            crc.combine(&crc_of_zeros(zeros));
            member_crcs.zeros(length, zeros);
            let to_keep = zeros.min(kept_until.saturating_sub(length));
            object.charge_decoded(usize::try_from(to_keep).unwrap_or(usize::MAX))?;
            write_zeros(kept, to_keep)?;
            break;
        }
    }
    solid_block.give_back_beyond(kept.length());
    let outgrown = bytes.ending() == Ending::HistoryOutgrown;
    Ok(Some(Pass {
        ending: bytes.ending(),
        cut_by_the_history: (outgrown && length < kept_until)
            || bytes.failed_then_cut_by_the_history(),
        ended_short: bytes.ended_short(),
        kept: kept.length(),
        check: crc.sum(),
        member_checks: member_crcs.checks(),
    }))
}

fn cut<'o>(folder: &FolderContent, place: FolderPlace, record: &FileRecord) -> Extraction<'o> {
    let (unit, available, member_checks, cut_by_the_history) = match folder {
        FolderContent::Kept {
            unit,
            available,
            member_checks,
            cut_by_the_history,
            ..
        } => (unit, *available, member_checks, *cut_by_the_history),
        FolderContent::Encrypted => return Extraction::Encrypted,
        FolderContent::NotDecoded => return Extraction::NotDecoded,
    };
    let size = record.size();
    if place
        .offset
        .checked_add(size)
        .is_none_or(|end| end > available)
    {
        return if cut_by_the_history {
            Extraction::NotDecoded
        } else {
            Extraction::Failed
        };
    }
    if size == 0 {
        return Extraction::Empty;
    }
    let check = member_checks
        .binary_search_by_key(&place.offset, |member| member.offset)
        .ok()
        .and_then(|found| member_checks.get(found))
        .map(|member| member.check);
    if let Some(expected) = record.check()
        && check != Some(expected)
    {
        return Extraction::Failed;
    }
    match KeptWindow::of(unit, place.offset, size) {
        Some(window) => Extraction::Bytes(PartBytes::Kept(Rc::new(window))),
        None => Extraction::Failed,
    }
}

fn write_zeros(kept: &mut dyn Production, count: u64) -> Result<(), ModuleError> {
    let zeros = [0u8; ZEROS_WRITTEN_TOGETHER];
    let mut left = count;
    while left > 0 {
        let now = usize::try_from(left).unwrap_or(usize::MAX).min(zeros.len());
        kept.write(zeros.get(..now).unwrap_or_default())?;
        left = left.saturating_sub(u64::try_from(now).unwrap_or(u64::MAX));
    }
    Ok(())
}

const fn encrypted_fact<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Archive,
        decryptable: false,
    })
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
    #![allow(clippy::unwrap_used)]

    use std::rc::Rc;

    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use super::{Member, whole_folder};
    use crate::byte_store::{Production, StoreError, StoreFault};
    use crate::object::Object;
    use crate::seven_zip::coder_bytes::{CoderHistory, CoderSource};
    use crate::seven_zip::folder::MainCoder;
    use crate::seven_zip::folder_bytes::{FolderSource, PackedStream};
    use crate::solid_blocks::SolidBlocksKept;

    const FOLDER_BYTES: u64 = 4096;

    struct NeverRead;

    impl ObjectBytes for NeverRead {
        fn length(&self) -> u64 {
            FOLDER_BYTES
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            Err(InputError::BeyondTheEnd {
                offset,
                wanted: u64::try_from(into.len()).unwrap(),
                length: 0,
            })
        }
    }

    #[derive(Default)]
    struct Written(Vec<u8>);

    impl Production for Written {
        fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }

        fn length(&self) -> u64 {
            self.0.as_slice().length()
        }

        fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.0.as_slice().read_at(offset, into)
        }

        fn kept_whole(&self) -> Result<(), &StoreFault> {
            Ok(())
        }

        fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
            let unread: &'static [u8] = &[];
            Rc::new(unread)
        }
    }

    #[test]
    fn a_folder_past_the_solid_blocks_kept_is_refused_before_any_of_it_is_read() {
        let object = Object::kept(Rc::new(NeverRead), WorkMeter::unlimited());
        let source = FolderSource::OneCoder(CoderSource {
            main: Some(MainCoder::Copy),
            branches: None,
            packed: PackedStream {
                offset: 0,
                length: FOLDER_BYTES,
            },
            length: FOLDER_BYTES,
            largest_history: FOLDER_BYTES,
            history: CoderHistory::ReadBackFromTheFolder,
        });
        let members = [Member {
            offset: 0,
            size: FOLDER_BYTES,
        }];
        let blocks = SolidBlocksKept::within(Some(FOLDER_BYTES - 1));

        let pass = whole_folder(
            &object,
            source,
            &members,
            FOLDER_BYTES,
            &mut Written::default(),
            &mut blocks.keep(),
        )
        .unwrap();

        assert!(pass.is_none());
    }
}
