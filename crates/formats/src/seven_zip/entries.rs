use debar_image::FoundBy;
use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, DecodingEnd};
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::pulled::{Pull as _, Reading};
use crate::seven_zip::coder_bytes::CoderHistory;
use crate::seven_zip::folder::{Decoding, Folder};
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource, PackedRead, packs_from};
use crate::seven_zip::folder_on_demand::{
    FolderOnDemand, FolderToDecode, Member, MemberBytes, end_of_the_last,
};
use crate::seven_zip::opening::{
    Archive, LARGEST_ALLOCATION, Opened, START_HEADER_BYTES, StartHeader, opened, start_header,
};
use crate::seven_zip::walk::{Content, FileRecord, Walk};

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
    folder_packs: Vec<Option<FolderPacks>>,
    open_folder: Option<OpenFolder<'o>>,
    encrypted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FolderPacks {
    first: usize,
    offset: u64,
}

struct OpenFolder<'o> {
    index: u32,
    content: FolderContent<'o>,
}

enum FolderContent<'o> {
    Decoded(Box<FolderOnDemand<'o>>),
    Encrypted,
    NotDecoded,
}

enum Extraction<'o> {
    Bytes(PartBytes<'o>),
    Empty,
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
            self.awaiting_the_file = output.hands_a_part_on();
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
        let read_apart = context
            .accounts()
            .map(|accounts| accounts.read_apart(&self.object));
        match opened(&self.object, read_apart, &context.decoder_memory())? {
            Opened::Archive(archive) => {
                let archive = *archive;
                if archive.header_ended_short {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if archive.packs_reach_past_the_header {
                    named_where_a_scan_says_what_it_left_out(context);
                }
                if let (Some(accounts), Some(unpacked_from)) =
                    (context.accounts(), &archive.header_unpacked_from)
                {
                    account_for_the_header(unpacked_from, accounts);
                }
                let folder_packs = folder_packs(&archive);
                self.state = State::Walking(Box::new(Walking {
                    archive,
                    walk: Walk::default(),
                    folder_packs,
                    open_folder: None,
                    encrypted: false,
                }));
            }
            Opened::Empty => {
                if !context.found_inside_another() && self.object.length() > START_HEADER_BYTES {
                    named_where_a_scan_says_what_it_left_out(context);
                }
            }
            Opened::NothingWhereItSaysMore => {
                if !context.found_inside_another()
                    || start_header(&self.object)? != StartHeader::Fails
                {
                    named_where_a_scan_says_what_it_left_out(context);
                }
            }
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

fn account_for_the_header(unpacked_from: &PackedRead, accounts: &Accounts) {
    for window in &unpacked_from.windows {
        accounts.scanned_window(*window);
    }
    if unpacked_from.ended == DecodingEnd::BeforeIt {
        accounts.a_decoding_ended_early();
    }
}

fn named_where_a_scan_says_what_it_left_out(context: &mut ModuleContext) {
    if context.records_wanted() {
        context.reached_silently(Limit::DamagedStructure);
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

impl<'o> Walking<'o> {
    fn next_entry(
        &mut self,
        object: &Object<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<Option<()>, ModuleError> {
        loop {
            let Ok(Some(record)) = self.walk.next_file(&self.archive.header) else {
                self.leave_the_open_folder(context)?;
                if let Some(accounts) = context.accounts() {
                    self.account_for_folders_of_no_bytes(object, accounts, context)?;
                }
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

    fn leave_the_open_folder(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        match self.open_folder.take().map(|open| open.content) {
            Some(FolderContent::Decoded(folder)) => folder.finish(context),
            Some(FolderContent::Encrypted | FolderContent::NotDecoded) | None => Ok(()),
        }
    }

    fn extract(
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
        let starts_the_decoding = self
            .open_folder
            .as_ref()
            .is_none_or(|open| open.index != place.folder);
        if starts_the_decoding {
            self.leave_the_open_folder(context)?;
            let opened = self.opened_folder(object, place.folder, packs, record, context)?;
            self.open_folder = Some(OpenFolder {
                index: place.folder,
                content: opened,
            });
        }
        let Some(open) = &mut self.open_folder else {
            return Ok(Extraction::Failed);
        };
        Ok(match &mut open.content {
            FolderContent::Decoded(folder) => {
                match folder.member(place, record, starts_the_decoding, context)? {
                    MemberBytes::Bytes(bytes) => Extraction::Bytes(bytes),
                    MemberBytes::Empty => Extraction::Empty,
                    MemberBytes::Failed => Extraction::Failed,
                    MemberBytes::NotDecoded => Extraction::NotDecoded,
                }
            }
            FolderContent::Encrypted => Extraction::Encrypted,
            FolderContent::NotDecoded => Extraction::NotDecoded,
        })
    }

    fn source_of(
        &self,
        folder: &Folder,
        decoding: &Decoding,
        packs: FolderPacks,
    ) -> Option<FolderSource> {
        let pack_sizes = self.archive.header.streams.pack_sizes.as_deref()?;
        let packs = packs_from(
            packs.offset,
            pack_sizes.get(packs.first..)?,
            folder.pack_streams.len(),
        )?;
        FolderSource::of(
            decoding,
            folder,
            &packs,
            CoderHistory::ReadBackFromTheFolder,
        )
    }

    fn account_for_folders_of_no_bytes(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        let folders = &self.archive.header.streams.folders;
        for (folder, packs) in folders.iter().zip(&self.folder_packs) {
            if folder.unpack_stream_count != 0 || folder.unpack_size() != 0 {
                continue;
            }
            let Some(source) =
                packs.and_then(|packs| self.source_of(folder, &folder.decoding(), packs))
            else {
                continue;
            };
            match packed_read_of(source, &accounts.read_apart(object), context) {
                Ok(windows) => {
                    for window in windows {
                        accounts.scanned_window(window);
                    }
                }
                Err(InputError::WorkSpent) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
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

    fn opened_folder(
        &self,
        object: &Object<'o>,
        index: u32,
        packs: FolderPacks,
        first: &FileRecord,
        context: &mut ModuleContext,
    ) -> Result<FolderContent<'o>, ModuleError> {
        let Some(folder) = self
            .archive
            .header
            .streams
            .folders
            .get(usize::try_from(index).unwrap_or(usize::MAX))
        else {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(FolderContent::NotDecoded);
        };
        let length = folder.unpack_size();
        if length > LARGEST_ALLOCATION {
            context.reached_silently(Limit::LargestDecodedFolder);
            return Ok(FolderContent::NotDecoded);
        }
        let decoding = folder.decoding();
        if decoding == Decoding::Encrypted {
            return Ok(FolderContent::Encrypted);
        }
        if decoding.model_memory() > context.decoder_memory().room_left() {
            context.reached_silently(Limit::LargestDecoderHistory);
            return Ok(FolderContent::NotDecoded);
        }
        let source = self.source_of(folder, &decoding, packs);
        let (source, starts_failed) = match source {
            Some(source) if decoding != Decoding::Fails => (source, false),
            Some(_) | None => (FolderSource::failing(length), true),
        };
        let members = self.members_of(object, index, length, first, context)?;
        let mut within_the_solid_blocks = context.keep_a_solid_block();
        if within_the_solid_blocks
            .reserve(end_of_the_last(&members))
            .is_err()
        {
            context.reached_silently(Limit::LargestSolidBlocks);
            return Ok(FolderContent::NotDecoded);
        }
        Ok(FolderContent::Decoded(Box::new(FolderOnDemand::opened(
            object,
            FolderToDecode {
                source,
                decoder_memory: context.decoder_memory(),
                length,
                check: folder.check,
                run: source
                    .packed_as_its_bytes()
                    .is_none()
                    .then(|| context.decoded_run(length)),
                read_apart: context
                    .accounts()
                    .map(|accounts| accounts.read_apart(object)),
                members,
                starts_failed,
            },
            within_the_solid_blocks,
        )?)))
    }
}

fn packed_read_of(
    source: FolderSource,
    archive: &Object<'_>,
    context: &ModuleContext,
) -> Result<Vec<ObjectWindow>, InputError> {
    let mut bytes = FolderBytes::new(
        archive.clone(),
        source,
        Reading::First,
        context.decoder_memory(),
    )?
    .accounting_for_its_end_through(Some(archive.clone()));
    while bytes.pull(&mut Vec::new())? {}
    let decoded = bytes.ending() == Ending::Whole;
    Ok(if decoded {
        bytes.packed_read().windows
    } else {
        Vec::new()
    })
}

const fn encrypted_fact<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Archive,
        decryptable: false,
    })
}
