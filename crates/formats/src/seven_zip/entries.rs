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
    available: u64,
}

enum FolderContent<'o> {
    Held(Rc<Vec<u8>>),
    Regenerated(Box<FolderCursor<'o>>),
}

struct FolderCursor<'o> {
    object: Object<'o>,
    source: FolderSource,
    folder: FolderBytes<'o>,
    at: u64,
    ahead: Vec<u8>,
    ahead_taken: usize,
}

struct FileRead {
    check: u32,
    held: Option<Vec<u8>>,
}

enum Extraction<'o> {
    Bytes(PartBytes<'o>),
    Empty,
    Failed,
    Encrypted,
}

enum Opening {
    Decoded,
    Failed,
    Encrypted,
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
            let size = record.size();
            if context.admit(size).is_err() {
                continue;
            }
            let extraction = self.extract(object, &record, context, pending)?;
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
            match self.decode_folder(object, place.folder, packed, context, pending)? {
                Opening::Decoded => {}
                Opening::Failed => return Ok(Extraction::Failed),
                Opening::Encrypted => return Ok(Extraction::Encrypted),
            }
        }
        let Some(decoded) = &mut self.decoded_folder else {
            return Ok(Extraction::Failed);
        };
        cut(object, decoded, place, record, context.room_to_produce())
    }

    fn decode_folder(
        &mut self,
        object: &Object<'o>,
        index: u32,
        packed: PackedStream,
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
            return Ok(Opening::Failed);
        };
        let length = folder.unpack_size();
        if length > LARGEST_ALLOCATION {
            context.reached_silently(Limit::LargestDecodedFolder);
            return Ok(Opening::Failed);
        }
        let (source, opening) = match folder.decoding() {
            Decoding::Decoded(plan) => (
                FolderSource::of(plan, packed, length, context.largest_decoder_history()),
                Opening::Decoded,
            ),
            Decoding::Fails => (FolderSource::failing(length), Opening::Failed),
            Decoding::Encrypted => (FolderSource::failing(length), Opening::Encrypted),
            Decoding::NotDecodedByDebar => {
                context.reached_silently(Limit::UnsupportedCompression);
                if !self.unsupported_reported {
                    self.unsupported_reported = true;
                    pending.push_back(unsupported_fact());
                }
                return Ok(Opening::Failed);
            }
        };
        let holding = length <= context.room_to_produce();
        let pass = whole_folder(object, source, holding)?;
        let (source, pass, opening) = match (pass.ending, opening) {
            (Ending::Whole, Opening::Decoded) => {
                let checked = folder.check.is_none_or(|check| check == pass.check);
                let opening = if checked {
                    Opening::Decoded
                } else {
                    Opening::Failed
                };
                (source, pass, opening)
            }
            (Ending::HistoryOutgrown, _) => {
                context.reached_silently(Limit::LargestDecoderHistory);
                (source, pass, Opening::Decoded)
            }
            (Ending::Going | Ending::Failed | Ending::Whole, opening) => {
                let opening = match opening {
                    Opening::Encrypted => Opening::Encrypted,
                    Opening::Decoded | Opening::Failed => Opening::Failed,
                };
                if source.branches.is_some() {
                    let unfiltered = source.unfiltered();
                    (
                        unfiltered,
                        whole_folder(object, unfiltered, holding)?,
                        opening,
                    )
                } else {
                    (source, pass, opening)
                }
            }
        };
        if length != 0 {
            self.decoded_folder = Some(DecodedFolder {
                index,
                available: pass.length,
                content: match pass.held {
                    Some(bytes) => FolderContent::Held(Rc::new(bytes)),
                    None => FolderContent::Regenerated(Box::new(FolderCursor::new(
                        object.clone(),
                        source,
                    ))),
                },
            });
        }
        Ok(opening)
    }
}

struct Pass {
    ending: Ending,
    length: u64,
    check: u32,
    held: Option<Vec<u8>>,
}

fn whole_folder(
    object: &Object<'_>,
    source: FolderSource,
    holding: bool,
) -> Result<Pass, InputError> {
    let mut bytes = FolderBytes::new(object.clone(), source, Reading::First);
    let mut held = holding.then(Vec::new);
    let mut crc = Crc::new();
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while bytes.pull(&mut fresh)? {
        crc.update(&fresh);
        length = length.saturating_add(fresh.as_slice().length());
        match &mut held {
            Some(held) => held.append(&mut fresh),
            None => fresh.clear(),
        }
        if let Some(zeros) = bytes.only_zeros_left() {
            crc.combine(&crc_of_zeros(zeros));
            length = length.saturating_add(zeros);
            if let Some(held) = &mut held {
                held.resize(usize::try_from(length).unwrap_or(0), 0);
            }
            break;
        }
    }
    Ok(Pass {
        ending: bytes.ending(),
        length,
        check: crc.sum(),
        held,
    })
}

fn cut<'o>(
    object: &Object<'o>,
    decoded: &mut DecodedFolder<'o>,
    place: FolderPlace,
    record: &FileRecord,
    room_to_produce: u64,
) -> Result<Extraction<'o>, InputError> {
    let size = record.size();
    if place
        .offset
        .checked_add(size)
        .is_none_or(|end| end > decoded.available)
    {
        return Ok(Extraction::Failed);
    }
    if size == 0 {
        return Ok(Extraction::Empty);
    }
    let (bytes, check) = match &mut decoded.content {
        FolderContent::Held(held) => {
            let start = usize::try_from(place.offset).unwrap_or(usize::MAX);
            let end = start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
            let mut crc = Crc::new();
            crc.update(held.get(start..end).unwrap_or_default());
            (
                PartBytes::HeldElsewhere {
                    bytes: Rc::clone(held),
                    offset: place.offset,
                    length: size,
                },
                crc.sum(),
            )
        }
        FolderContent::Regenerated(cursor) => {
            let read = cursor.file(place.offset, size, size <= room_to_produce)?;
            let bytes = match read.held {
                Some(held) => PartBytes::Produced(held),
                None => PartBytes::Regenerable(Box::new(Regenerated::new(
                    file_in_folder(object.clone(), cursor.source, place.offset, size),
                    size,
                ))),
            };
            (bytes, read.check)
        }
    };
    if record.check().is_some_and(|expected| expected != check) {
        return Ok(Extraction::Failed);
    }
    Ok(Extraction::Bytes(bytes))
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

    fn file(&mut self, offset: u64, size: u64, holding: bool) -> Result<FileRead, InputError> {
        if offset < self.at {
            *self = Self::new(self.object.clone(), self.source);
        }
        let mut skipped = offset.saturating_sub(self.at);
        while skipped > 0 {
            let Some(piece) = self.next_piece(skipped)? else {
                break;
            };
            skipped = skipped.saturating_sub(piece.length());
        }
        let mut crc = Crc::new();
        let mut held = holding.then(Vec::new);
        let mut left = size;
        while left > 0 {
            let Some(piece) = self.next_piece(left)? else {
                break;
            };
            crc.update(piece);
            left = left.saturating_sub(piece.length());
            if let Some(held) = &mut held {
                held.extend_from_slice(piece);
            }
        }
        Ok(FileRead {
            check: crc.sum(),
            held,
        })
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

fn file_in_folder(
    object: Object<'_>,
    source: FolderSource,
    offset: u64,
    size: u64,
) -> PullFactory<'_> {
    Box::new(move || {
        Box::new(FileInFolder {
            folder: FolderBytes::new(object.clone(), source, Reading::Again),
            skip: offset,
            left: size,
        })
    })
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
