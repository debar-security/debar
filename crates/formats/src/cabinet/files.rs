use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom};
use crate::after_an_archives_end::what_follows_the_end;
use crate::cabinet::catalogue::{CabinetFile, Catalogue, CatalogueHeld, Compression, catalogue};
use crate::cabinet::data_blocks::{BlockLayout, DataBlocks};
use crate::cabinet::folder_bytes::{PiecesOfAFile, StoredFolder};
use crate::cabinet::folders_accounted_for::{
    ProgressOfEachFolder, each_folder_accounted_for, folders_as_the_cabinet_states_them,
};
use crate::cabinet::lzx_folder::LzxFolderOfACabinet;
use crate::cabinet::mszip::MszipFrames;
use crate::cabinet::quantum_folder::QuantumFolder;
use crate::context::{ModuleContext, PartOutcome};
use crate::decoded_folder::{DecodedFolder, FRAME_BYTES, FolderFrames, Progress, Wanted};
use crate::held_bytes::ChargedRoom;
use crate::limits::Limit;
use crate::lzx::{FileKept, LzxFolder};
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::object_windows::ObjectWindows;

const LARGEST_FILE_END: u64 = 32_768 * 65_535;
const DECODER_STATE_HELD_BYTES: u64 = 64 * 1024;

pub struct CabinetFiles<'o> {
    cabinet: Object<'o>,
    state: State<'o>,
    awaiting_the_file: bool,
}

enum State<'o> {
    Unopened,
    Walking(Box<Walking<'o>>),
    Finished,
}

struct Walking<'o> {
    catalogue: Catalogue,
    next: usize,
    tested: Option<CabinetFile>,
    active: Option<Active<'o>>,
    progress: Option<ProgressOfEachFolder>,
    every_file_walked: bool,
}

struct Active<'o> {
    folder: u16,
    decoder: Decoder<'o>,
}

enum Decoder<'o> {
    Stored(StoredFolder),
    Mszip {
        stream: Box<DecodedFolder<MszipFrames<'o>>>,
        _state_charged: ChargedRoom,
    },
    Lzx(Box<LzxFolder<'o, LzxFolderOfACabinet>>),
    Quantum(Box<QuantumFolder<'o>>),
    Refused(Limit),
}

enum Step<'o> {
    Output(ModuleOutput<'o>),
    NothingToHandOn,
    Ended,
}

enum Extraction<'o> {
    NoFile,
    Empty,
    Lost(Limit),
    Bytes {
        bytes: PartBytes<'o>,
        short_by: Option<Limit>,
        cut: bool,
    },
}

struct Output {
    length: u64,
    whole: bool,
    cut: bool,
}

impl<'o> CabinetFiles<'o> {
    pub const fn new(cabinet: Object<'o>) -> Self {
        Self {
            cabinet,
            state: State::Unopened,
            awaiting_the_file: false,
        }
    }
}

impl<'o> PartSource<'o> for CabinetFiles<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_file)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.state = State::Finished;
        }
        if matches!(self.state, State::Unopened) {
            self.state = State::Finished;
            let catalogue = catalogue(&self.cabinet, context.regenerated_reading())?;
            if catalogue
                .as_ref()
                .is_none_or(|catalogue| catalogue.files_passed_over)
            {
                context.reached_silently(Limit::DamagedStructure);
            }
            let Some(catalogue) = catalogue else {
                return Err(ModuleError::Damaged { at: 0 });
            };
            if catalogue.held == CatalogueHeld::AsFarAsItsMemoryLet {
                let _named = context.left_out_under(Limit::RegeneratedReadingMemory);
            }
            let progress = context
                .accounts()
                .map(|accounts| ProgressOfEachFolder::within(accounts, catalogue.folders.len()));
            self.state = State::Walking(Box::new(Walking {
                catalogue,
                next: 0,
                tested: None,
                active: None,
                progress,
                every_file_walked: false,
            }));
        }
        loop {
            let State::Walking(walking) = &mut self.state else {
                return Ok(None);
            };
            match walking.next_step(&self.cabinet, context)? {
                Step::Output(output) => {
                    self.awaiting_the_file = output.hands_a_part_on();
                    return Ok(Some(output));
                }
                Step::NothingToHandOn => {}
                Step::Ended => {
                    self.state = State::Finished;
                    return Ok(None);
                }
            }
        }
    }
}

impl<'o> Walking<'o> {
    fn next_step(
        &mut self,
        cabinet: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if let Some(file) = self.tested.take() {
            return self.file_of(cabinet, &file, context);
        }
        let position = self.next;
        let Some(file) = self.catalogue.files.as_slice().get(position).copied() else {
            return self.after_the_last_file(cabinet, context);
        };
        self.next = position.saturating_add(1);
        cabinet.charge_decoding(DecodingWork::CabinetFile)?;
        self.tested = Some(file);
        Ok(Step::Output(ModuleOutput::Entry(ContainerEntry {
            name: Some(file.name(cabinet)?),
            compressed_size: 0,
            real_size: u64::from(file.length),
            encrypted: false,
            position: u64::try_from(position).unwrap_or(u64::MAX),
            stated_check: None,
        })))
    }

    fn file_of(
        &mut self,
        cabinet: &Object<'o>,
        file: &CabinetFile,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let admitted = context.admit(0).is_ok();
        let scan_size_spent = context.scan_bytes_left() == Some(0);
        if scan_size_spent && self.content_left_unscanned(file) {
            context.reached_silently(Limit::LargestScan);
        }
        if !admitted || scan_size_spent {
            return Ok(Step::Ended);
        }
        let owed = context.content_owed();
        let room = context.room_to_decode().unwrap_or(u64::MAX);
        let extraction = self.extract(cabinet, file, room, context)?;
        if !matches!(extraction, Extraction::NoFile) && crosses_the_largest_file_end(file) {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(match extraction {
            Extraction::NoFile => left_out(owed, Limit::DamagedStructure, context),
            Extraction::Lost(limit) => left_out(owed, limit, context),
            Extraction::Empty => {
                owed.was_never_of_this_format("a file of no bytes");
                Step::NothingToHandOn
            }
            Extraction::Bytes {
                bytes,
                short_by,
                cut,
            } => {
                if let Some(limit) = short_by {
                    context.reached_silently(limit);
                }
                if cut {
                    context.reached_silently(cut_by(context));
                }
                Step::Output(owed.handed_on_as(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::TheReference,
                    },
                }))
            }
        })
    }

    fn extract(
        &mut self,
        cabinet: &Object<'o>,
        file: &CabinetFile,
        room: u64,
        context: &mut ModuleContext,
    ) -> Result<Extraction<'o>, ModuleError> {
        let offset = u64::from(file.offset);
        if offset > LARGEST_FILE_END {
            return Ok(Extraction::NoFile);
        }
        let declared = u64::from(file.length);
        let length = declared.min(LARGEST_FILE_END.saturating_sub(offset));
        let Some(folder) = self
            .catalogue
            .folders
            .as_slice()
            .get(usize::from(file.folder))
            .copied()
        else {
            return Ok(Extraction::NoFile);
        };
        if file.folder == 0 && self.catalogue.first_folder_continued_from_before {
            return Ok(Extraction::NoFile);
        }
        let layout = folder.layout(self.catalogue.data_reserve);
        let starts_again = self
            .active
            .as_ref()
            .is_none_or(|active| active.folder != file.folder || active.decoder.at() > offset);
        if starts_again {
            self.active_folder_ended();
            let read_before_up_to = self
                .catalogue
                .folders
                .as_slice()
                .get(usize::from(file.folder))
                .map_or(0, |folder| folder.read_before_up_to);
            let compression = folder.compression();
            let Some(blocks) = DataBlocks::opened(cabinet, layout, read_before_up_to) else {
                return Ok(Extraction::NoFile);
            };
            if compression == Compression::Unreadable {
                return Ok(Extraction::NoFile);
            }
            if length == 0 {
                return Ok(Extraction::Empty);
            }
            if let Some(work) = opening_work(compression) {
                cabinet.charge_decoding(work)?;
            }
            let Some(decoder) = decoder_for(
                cabinet,
                compression,
                layout,
                blocks,
                read_before_up_to,
                context,
            ) else {
                return Ok(Extraction::NoFile);
            };
            self.active = Some(Active {
                folder: file.folder,
                decoder,
            });
        }
        let Some(active) = self.active.as_mut() else {
            return Ok(Extraction::NoFile);
        };
        if length == 0 {
            if let Decoder::Quantum(folder) = &mut active.decoder {
                folder.pass_an_empty_file(offset, context)?;
            }
            return Ok(Extraction::Empty);
        }
        Ok(match &mut active.decoder {
            Decoder::Stored(stored) => stored_file(cabinet, stored, offset, length, room, context)?,
            Decoder::Mszip { stream, .. } => {
                decoded_file(stream.as_mut(), offset, length, room, context)?
            }
            Decoder::Lzx(folder) => kept_file(folder.file(offset, length, room, context)?),
            Decoder::Quantum(folder) => kept_file(folder.file(offset, length, room, context)?),
            Decoder::Refused(limit) => Extraction::Lost(*limit),
        })
    }

    fn after_the_last_file(
        &mut self,
        cabinet: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if std::mem::replace(&mut self.every_file_walked, true) {
            return Ok(Step::Ended);
        }
        self.active_folder_ended();
        if self.catalogue.held == CatalogueHeld::AsFarAsItsMemoryLet {
            return Ok(Step::Ended);
        }
        let (Some(accounts), Some(progress)) = (context.accounts().cloned(), self.progress.take())
        else {
            return Ok(Step::Ended);
        };
        each_folder_accounted_for(&mut self.catalogue, &progress, cabinet, context)?;
        let read_apart = accounts.read_apart(cabinet);
        let stated = match folders_as_the_cabinet_states_them(&self.catalogue, &read_apart) {
            Err(InputError::WorkSpent) => return Ok(Step::Ended),
            stated => stated?,
        };
        if stated.contradict_themselves {
            let _named = context.left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure);
        }
        Ok(
            match what_follows_the_end(cabinet, stated.end_at, 1, &accounts)? {
                Some(ObjectWindow { offset, length }) => Step::Output(ModuleOutput::Part(Part {
                    bytes: PartBytes::Window { offset, length },
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::DebarAlone,
                    },
                })),
                None => Step::Ended,
            },
        )
    }

    fn active_folder_ended(&mut self) {
        let Some(Active { folder, decoder }) = self.active.take() else {
            return;
        };
        let folder = usize::from(folder);
        if let Some(folder) = self.catalogue.folders.get_mut(folder) {
            folder.read_before_up_to = folder.read_before_up_to.max(decoder.read_up_to());
        }
        if let Some(progress) = &mut self.progress {
            progress.came_to(folder, decoder.progress());
        }
    }

    fn content_left_unscanned(&self, file: &CabinetFile) -> bool {
        file.length > 0
            || self
                .catalogue
                .files
                .as_slice()
                .get(self.next..)
                .is_some_and(|later| later.iter().any(|later| later.length > 0))
    }
}

fn crosses_the_largest_file_end(file: &CabinetFile) -> bool {
    let offset = u64::from(file.offset);
    offset <= LARGEST_FILE_END && u64::from(file.length) > LARGEST_FILE_END.saturating_sub(offset)
}

fn left_out<'o>(owed: ContentOwed, limit: Limit, context: &mut ModuleContext) -> Step<'o> {
    context.left_out_under(limit).settles(owed);
    Step::NothingToHandOn
}

fn decoded_part<'o>(kept: Rc<dyn ObjectBytes>) -> PartBytes<'o> {
    PartBytes::Decoded {
        kept,
        from: ReadFrom::BytesOtherPartsHold,
        ended: DecodingEnd::WhereTheFormatEndsIt,
    }
}

const fn opening_work(compression: Compression) -> Option<DecodingWork> {
    match compression {
        Compression::Lzx(_) => Some(DecodingWork::LzxFolderOpened),
        Compression::Quantum(_) => Some(DecodingWork::QuantumFolderOpened),
        Compression::Mszip => Some(DecodingWork::MszipFolderOpened),
        Compression::Stored | Compression::Unreadable => None,
    }
}

fn decoder_for<'o>(
    cabinet: &Object<'o>,
    compression: Compression,
    layout: BlockLayout,
    blocks: DataBlocks,
    read_before_up_to: u64,
    context: &ModuleContext,
) -> Option<Decoder<'o>> {
    Some(match compression {
        Compression::Stored => Decoder::Stored(StoredFolder::new(blocks)),
        Compression::Mszip => match mszip_decoder(cabinet, blocks, context) {
            Ok(decoder) => decoder,
            Err(limit) => Decoder::Refused(limit),
        },
        Compression::Lzx(window) => {
            let start = LzxFolderOfACabinet { layout, window };
            match LzxFolder::opened(cabinet, start, read_before_up_to, context) {
                Ok(folder) => Decoder::Lzx(Box::new(folder?)),
                Err(limit) => Decoder::Refused(limit),
            }
        }
        Compression::Quantum(window) => {
            match QuantumFolder::opened(cabinet, layout, blocks, window, context) {
                Ok(folder) => Decoder::Quantum(Box::new(folder)),
                Err(limit) => Decoder::Refused(limit),
            }
        }
        Compression::Unreadable => return None,
    })
}

fn mszip_decoder<'o>(
    cabinet: &Object<'o>,
    blocks: DataBlocks,
    context: &ModuleContext,
) -> Result<Decoder<'o>, Limit> {
    let state_charged = context
        .regenerated_reading()
        .room_for(DECODER_STATE_HELD_BYTES)
        .ok_or(Limit::RegeneratedReadingMemory)?;
    let window = context.history(FRAME_BYTES)?;
    Ok(Decoder::Mszip {
        stream: Box::new(DecodedFolder::new(MszipFrames::new(
            cabinet.clone(),
            blocks,
            window,
        ))),
        _state_charged: state_charged,
    })
}

impl Decoder<'_> {
    fn at(&self) -> u64 {
        match self {
            Self::Stored(stored) => stored.at(),
            Self::Mszip { stream, .. } => stream.at(),
            Self::Lzx(_) | Self::Quantum(_) | Self::Refused(_) => 0,
        }
    }

    fn progress(&self) -> Progress {
        match self {
            Self::Mszip { stream, .. } => stream.progress(),
            Self::Lzx(folder) => folder.progress(),
            Self::Quantum(folder) => folder.progress(),
            Self::Stored(_) | Self::Refused(_) => Progress::default(),
        }
    }

    fn read_up_to(&self) -> u64 {
        match self {
            Self::Stored(stored) => stored.read_up_to(),
            Self::Mszip { stream, .. } => stream.read_up_to(),
            Self::Lzx(folder) => folder.read_up_to(),
            Self::Quantum(folder) => folder.read_up_to(),
            Self::Refused(_) => 0,
        }
    }
}

fn stored_file<'o>(
    cabinet: &Object<'o>,
    stored: &mut StoredFolder,
    offset: u64,
    length: u64,
    room: u64,
    context: &ModuleContext,
) -> Result<Extraction<'o>, ModuleError> {
    let skipped = offset.saturating_sub(stored.at());
    if skipped > 0 && !stored.copied(cabinet, skipped, None)? {
        return Ok(Extraction::Lost(Limit::DamagedStructure));
    }
    let mut pieces = PiecesOfAFile::within(context.regenerated_reading());
    stored.copied(cabinet, length, Some(&mut pieces))?;
    if !pieces.every_piece_held() {
        return Ok(Extraction::Lost(Limit::RegeneratedReadingMemory));
    }
    let copied = pieces.length();
    let output = Output {
        length: copied.min(room),
        whole: copied == length,
        cut: copied > room,
    };
    let pieces = pieces.cut_to(room);
    let short_by = (!output.whole).then_some(Limit::DamagedStructure);
    Ok(match pieces.as_slice() {
        [] => Extraction::Lost(Limit::DamagedStructure),
        [only] => Extraction::Bytes {
            bytes: PartBytes::Window {
                offset: only.offset,
                length: only.length,
            },
            short_by,
            cut: output.cut,
        },
        _ => Extraction::Bytes {
            bytes: kept_pieces(cabinet, pieces, context)?,
            short_by,
            cut: output.cut,
        },
    })
}

fn kept_pieces<'o>(
    cabinet: &Object<'_>,
    pieces: ObjectWindows,
    context: &ModuleContext,
) -> Result<PartBytes<'o>, ModuleError> {
    let mut production = context.produce()?;
    let mut bytes = Vec::new();
    for piece in pieces.as_slice() {
        bytes.resize(usize::try_from(piece.length).unwrap_or(0), 0);
        cabinet.read_at(piece.offset, &mut bytes)?;
        production.write(&bytes)?;
    }
    Ok(PartBytes::KeptCopy {
        kept: production.finished(),
        of: pieces,
    })
}

fn decoded_file<'o>(
    stream: &mut DecodedFolder<impl FolderFrames>,
    offset: u64,
    length: u64,
    room: u64,
    context: &mut ModuleContext,
) -> Result<Extraction<'o>, ModuleError> {
    if !stream.reached(offset)? {
        return Ok(Extraction::Lost(Limit::DamagedStructure));
    }
    let wanted = length.min(room.saturating_add(1));
    let mut production = context.produce()?;
    let mut not_kept = None;
    let mut emitted = 0u64;
    stream.emitted(wanted, &mut |bytes| {
        let kept = room
            .saturating_sub(emitted)
            .min(u64::try_from(bytes.len()).unwrap_or(0));
        emitted = emitted.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        let kept = bytes
            .get(..usize::try_from(kept).unwrap_or(0))
            .unwrap_or_default();
        if kept.is_empty() {
            return Ok(Wanted::More);
        }
        match production.write(kept) {
            Ok(()) => Ok(Wanted::More),
            Err(error) => {
                not_kept = Some(error);
                Ok(Wanted::Enough)
            }
        }
    })?;
    if let Some(error) = not_kept {
        return Err(error.into());
    }
    if stream.passed_over_bytes_between_frames() && context.records_wanted() {
        context.reached_silently(Limit::DamagedStructure);
    }
    let output = Output {
        length: emitted.min(room),
        whole: emitted >= wanted && !stream.repaired(),
        cut: emitted > room,
    };
    if output.length == 0 {
        return Ok(Extraction::Lost(Limit::DamagedStructure));
    }
    Ok(Extraction::Bytes {
        bytes: decoded_part(production.finished()),
        short_by: (!output.whole).then_some(Limit::DamagedStructure),
        cut: output.cut,
    })
}

fn kept_file<'o>(kept: FileKept) -> Extraction<'o> {
    match kept {
        FileKept::Kept { bytes, whole, cut } => Extraction::Bytes {
            bytes: decoded_part(bytes),
            short_by: (!whole).then_some(Limit::DamagedStructure),
            cut,
        },
        FileKept::Lost(limit) => Extraction::Lost(limit),
    }
}

fn cut_by(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}
