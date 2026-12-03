use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact, Unsupported};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::pulled::{Pull, PullFactory, Reading, Regenerated};
use crate::seven_zip::folder::Decoding;
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource, PackedStream};
use crate::seven_zip::opening::{Archive, LARGEST_ALLOCATION, Opened, opened};
use crate::seven_zip::walk::{Content, FileRecord, FolderPlace, Walk};

const PIECE_FROM_THE_CURSOR: u64 = 64 * 1024;
const WALKED_RECORD_BYTES: usize = 32;

pub struct Entries<'o> {
    object: Object<'o>,
    state: State<'o>,
    pending: VecDeque<ModuleOutput<'o>>,
    awaiting_the_file: bool,
}

enum State<'o> {
    Unopened,
    Walking(Box<Walking<'o>>),
    Finished,
}

struct Walking<'o> {
    archive: Archive,
    walk: Walk,
    packed_streams: Vec<Option<PackedStream>>,
    decoded_folder: Option<DecodedFolder<'o>>,
    encrypted: bool,
    unsupported_reported: bool,
}

struct DecodedFolder<'o> {
    index: u32,
    content: FolderContent<'o>,
}

enum FolderContent<'o> {
    Cut {
        cursor: Rc<RefCell<FolderCursor<'o>>>,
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

struct FolderCursor<'o> {
    object: Object<'o>,
    source: FolderSource,
    folder: FolderBytes<'o>,
    at: u64,
    ahead: Vec<u8>,
    ahead_taken: usize,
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
                let packed_streams = packed_streams(&archive);
                self.state = State::Walking(Box::new(Walking {
                    archive,
                    walk: Walk::default(),
                    packed_streams,
                    decoded_folder: None,
                    encrypted: false,
                    unsupported_reported: false,
                }));
            }
            Opened::Nothing => {}
            Opened::Damaged { at } => return Err(ModuleError::Damaged { at }),
            Opened::Encrypted => self.pending.push_back(encrypted_fact()),
            Opened::NotDecodedByDebar => {
                context.reached_silently(Limit::UnsupportedCompression);
                self.pending.push_back(unsupported_fact());
            }
            Opened::HeaderBeyondTheDecoderLimit => {
                context.reached_silently(Limit::LargestDecoderHistory);
            }
        }
        Ok(())
    }
}

fn packed_streams(archive: &Archive) -> Vec<Option<PackedStream>> {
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
            Some(PackedStream {
                offset: *starts.get(index)?,
                length: *pack_sizes.get(index)?,
            })
        })
        .collect()
}

impl<'o> Walking<'o> {
    fn next_entry(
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
            let extraction = self.extract(object, &record, context, pending)?;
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
                    role: PartRole::Child { kind: None },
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

    fn extract(
        &mut self,
        object: &Object<'o>,
        record: &FileRecord,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<Extraction<'o>, InputError> {
        let Some(place) = record.place else {
            return Ok(Extraction::Empty);
        };
        let Some(packed) = self
            .packed_streams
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
            match self.decode_folder(object, place.folder, packed, record, context, pending)? {
                Opening::Decoded => {}
                Opening::Failed => return Ok(Extraction::Failed),
                Opening::Encrypted => return Ok(Extraction::Encrypted),
                Opening::NotDecoded => return Ok(Extraction::NotDecoded),
            }
        }
        let Some(decoded) = &self.decoded_folder else {
            return Ok(Extraction::Failed);
        };
        cut(
            object,
            &decoded.content,
            place,
            record,
            context.room_to_produce(),
        )
    }

    fn members_of(
        &self,
        object: &Object<'o>,
        folder: u32,
        folder_length: u64,
        first: &FileRecord,
    ) -> Result<Vec<Member>, InputError> {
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
                    if found.size() != 0 && within_the_folder {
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
        object: &Object<'o>,
        index: u32,
        packed: PackedStream,
        first: &FileRecord,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<Opening, InputError> {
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
        let (source, opening) = match folder.decoding() {
            Decoding::Decoded(plan) => (
                FolderSource::of(plan, packed, length, context.largest_decoder_history()),
                Opening::Decoded,
            ),
            Decoding::Fails => (FolderSource::failing(length), Opening::Failed),
            Decoding::Encrypted => {
                self.decoded_folder = Some(DecodedFolder {
                    index,
                    content: FolderContent::Encrypted,
                });
                return Ok(Opening::Encrypted);
            }
            Decoding::NotDecodedByDebar => {
                context.reached_silently(Limit::UnsupportedCompression);
                if !self.unsupported_reported {
                    self.unsupported_reported = true;
                    pending.push_back(unsupported_fact());
                }
                return Ok(self.not_decoded(index));
            }
        };
        let members = self.members_of(object, index, length, first)?;
        let members = members.as_slice();
        let pass = whole_folder(object, source, members)?;
        let (source, pass, opening) = match (pass.ending, opening) {
            (Ending::Whole, Opening::Decoded) => {
                if pass.ended_short {
                    context.reached_silently(Limit::DamagedStructure);
                }
                let checked = folder.check.is_none_or(|check| check == pass.check);
                let opening = if checked {
                    Opening::Decoded
                } else {
                    Opening::Failed
                };
                (source, pass, opening)
            }
            (Ending::HistoryOutgrown, _) => (source, pass, Opening::Decoded),
            (Ending::Going | Ending::Failed | Ending::Whole, _) => {
                if source.branches.is_some() {
                    let unfiltered = source.unfiltered();
                    (
                        unfiltered,
                        whole_folder(object, unfiltered, members)?,
                        Opening::Failed,
                    )
                } else {
                    (source, pass, Opening::Failed)
                }
            }
        };
        let cut_by_the_history = pass.ending == Ending::HistoryOutgrown;
        if cut_by_the_history {
            context.reached_silently(Limit::LargestDecoderHistory);
        }
        self.decoded_folder = Some(DecodedFolder {
            index,
            content: FolderContent::Cut {
                cursor: Rc::new(RefCell::new(FolderCursor::new(object.clone(), source))),
                available: pass.length,
                cut_by_the_history,
                member_checks: pass.member_checks,
            },
        });
        Ok(opening)
    }
}

struct Pass {
    ending: Ending,
    ended_short: bool,
    length: u64,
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
) -> Result<Pass, InputError> {
    let mut bytes = FolderBytes::new(object.clone(), source, Reading::First);
    let mut crc = Crc::new();
    let mut member_crcs = MemberCrcs::new(members);
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while bytes.pull(&mut fresh)? {
        crc.update(&fresh);
        member_crcs.update(length, &fresh);
        length = length.saturating_add(fresh.as_slice().length());
        fresh.clear();
        if let Some(zeros) = bytes.only_zeros_left() {
            crc.combine(&crc_of_zeros(zeros));
            member_crcs.zeros(length, zeros);
            length = length.saturating_add(zeros);
            break;
        }
    }
    Ok(Pass {
        ending: bytes.ending(),
        ended_short: bytes.ended_short(),
        length,
        check: crc.sum(),
        member_checks: member_crcs.checks(),
    })
}

fn cut<'o>(
    object: &Object<'o>,
    content: &FolderContent<'o>,
    place: FolderPlace,
    record: &FileRecord,
    room_to_produce: u64,
) -> Result<Extraction<'o>, InputError> {
    let (cursor, available, member_checks, cut_by_the_history) = match content {
        FolderContent::Cut {
            cursor,
            available,
            member_checks,
            cut_by_the_history,
        } => (cursor, available, member_checks, *cut_by_the_history),
        FolderContent::Encrypted => return Ok(Extraction::Encrypted),
        FolderContent::NotDecoded => return Ok(Extraction::NotDecoded),
    };
    let size = record.size();
    if place
        .offset
        .checked_add(size)
        .is_none_or(|end| end > *available)
    {
        return Ok(if cut_by_the_history {
            Extraction::NotDecoded
        } else {
            Extraction::Failed
        });
    }
    if size == 0 {
        return Ok(Extraction::Empty);
    }
    let check = member_checks
        .binary_search_by_key(&place.offset, |member| member.offset)
        .ok()
        .and_then(|found| member_checks.get(found))
        .map(|member| member.check);
    if let Some(expected) = record.check()
        && check != Some(expected)
    {
        return Ok(Extraction::Failed);
    }
    if size <= room_to_produce {
        let mut held = Vec::new();
        cursor.borrow_mut().read(place.offset, size, &mut held)?;
        return Ok(Extraction::Bytes(PartBytes::Produced(held)));
    }
    let source = cursor.borrow().source;
    Ok(Extraction::Bytes(PartBytes::Regenerable(Box::new(
        Regenerated::new(
            member_in_folder(
                object.clone(),
                Rc::clone(cursor),
                source,
                place.offset,
                size,
            ),
            size,
        ),
    ))))
}

impl<'o> FolderCursor<'o> {
    fn new(object: Object<'o>, source: FolderSource) -> Self {
        Self {
            folder: FolderBytes::new(object.clone(), source, Reading::Again),
            object,
            source,
            at: 0,
            ahead: Vec::new(),
            ahead_taken: 0,
        }
    }

    fn read(&mut self, offset: u64, size: u64, into: &mut Vec<u8>) -> Result<(), InputError> {
        if offset < self.at {
            *self = Self::new(self.object.clone(), self.source);
        }
        let mut skipped = offset.saturating_sub(self.at);
        while skipped > 0 {
            let Some(piece) = self.next_piece(skipped)? else {
                return Ok(());
            };
            skipped = skipped.saturating_sub(piece.length());
        }
        let mut left = size;
        while left > 0 {
            let Some(piece) = self.next_piece(left)? else {
                break;
            };
            left = left.saturating_sub(piece.length());
            into.extend_from_slice(piece);
        }
        Ok(())
    }

    fn next_piece(&mut self, most: u64) -> Result<Option<&[u8]>, InputError> {
        if self.ahead_taken >= self.ahead.len() {
            self.ahead.clear();
            self.ahead_taken = 0;
            if !self.folder.pull(&mut self.ahead)? {
                return Ok(None);
            }
        }
        let start = self.ahead_taken;
        let taken = usize::try_from(most)
            .unwrap_or(usize::MAX)
            .min(self.ahead.len().saturating_sub(start));
        self.ahead_taken = start.saturating_add(taken);
        self.at = self
            .at
            .saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        Ok(self.ahead.get(start..self.ahead_taken))
    }
}

fn member_in_folder<'o>(
    object: Object<'o>,
    cursor: Rc<RefCell<FolderCursor<'o>>>,
    source: FolderSource,
    offset: u64,
    size: u64,
) -> PullFactory<'o> {
    let first_read = Cell::new(true);
    Box::new(move || {
        if first_read.replace(false) {
            return Box::new(FromTheCursor {
                cursor: Rc::clone(&cursor),
                at: offset,
                end: offset.saturating_add(size),
                fallen_behind: None,
                object: object.clone(),
                source,
            });
        }
        Box::new(FileInFolder {
            folder: FolderBytes::new(object.clone(), source, Reading::Again),
            skip: offset,
            left: size,
        })
    })
}

struct FromTheCursor<'o> {
    cursor: Rc<RefCell<FolderCursor<'o>>>,
    at: u64,
    end: u64,
    fallen_behind: Option<FileInFolder<'o>>,
    object: Object<'o>,
    source: FolderSource,
}

impl Pull for FromTheCursor<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if let Some(fresh) = &mut self.fallen_behind {
            return fresh.pull(into);
        }
        let left = self.end.saturating_sub(self.at);
        if left == 0 {
            return Ok(false);
        }
        let mut cursor = self.cursor.borrow_mut();
        if cursor.at > self.at {
            drop(cursor);
            let mut fresh = FileInFolder {
                folder: FolderBytes::new(self.object.clone(), self.source, Reading::Again),
                skip: self.at,
                left,
            };
            let pulled = fresh.pull(into);
            self.fallen_behind = Some(fresh);
            return pulled;
        }
        let before = into.len();
        cursor.read(self.at, left.min(PIECE_FROM_THE_CURSOR), into)?;
        let read = into.len().saturating_sub(before);
        self.at = self
            .at
            .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        Ok(read > 0)
    }
}

struct FileInFolder<'o> {
    folder: FolderBytes<'o>,
    skip: u64,
    left: u64,
}

impl Pull for FileInFolder<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        while self.left > 0 {
            let mut fresh = Vec::new();
            if !self.folder.pull(&mut fresh)? {
                return Ok(false);
            }
            let skipped = usize::try_from(self.skip)
                .unwrap_or(usize::MAX)
                .min(fresh.len());
            self.skip = self
                .skip
                .saturating_sub(fresh.get(..skipped).unwrap_or_default().length());
            let rest = fresh.get(skipped..).unwrap_or_default();
            let taken = usize::try_from(self.left)
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let kept = rest.get(..taken).unwrap_or_default();
            if kept.is_empty() {
                continue;
            }
            self.left = self.left.saturating_sub(kept.length());
            into.extend_from_slice(kept);
            return Ok(true);
        }
        Ok(false)
    }
}

const fn encrypted_fact<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Archive,
        decryptable: false,
    })
}

const fn unsupported_fact<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Unsupported(Unsupported::Compression))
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
