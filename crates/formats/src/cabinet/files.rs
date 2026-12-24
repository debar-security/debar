use debar_image::FoundBy;
use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::catalogue::{CabinetFile, Catalogue, Compression, Damage, catalogue};
use crate::cabinet::data_blocks::{BlockLayout, DataBlocks, Piece};
use crate::cabinet::folder_bytes::{StoredFolder, cut_to};
use crate::cabinet::lzx_folder::LzxFolderOfACabinet;
use crate::cabinet::mszip::MszipFrames;
use crate::cabinet::quantum::QUANTUM_STARTING_WORK;
use crate::cabinet::quantum_folder::QuantumFolder;
use crate::context::{ModuleContext, PartOutcome};
use crate::decoded_folder::{DecodedFolder, FRAME_BYTES, FolderFrames, Wanted};
use crate::limits::Limit;
use crate::lzx::{FileKept, LzxFolder};
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const LARGEST_FILE_END: u64 = 32_768 * 65_535;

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
    read_before_up_to: Vec<u64>,
}

struct Active<'o> {
    folder: u16,
    decoder: Decoder<'o>,
}

enum Decoder<'o> {
    Stored(StoredFolder),
    Mszip(Box<DecodedFolder<MszipFrames<'o>>>),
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
            let catalogue = catalogue(&self.cabinet, Damage::Salvaged)?;
            if catalogue
                .as_ref()
                .is_none_or(|catalogue| catalogue.files_passed_over)
            {
                context.reached_silently(Limit::DamagedStructure);
            }
            let Some(catalogue) = catalogue else {
                return Err(ModuleError::Damaged { at: 0 });
            };
            let read_before_up_to = vec![0; catalogue.folders.len()];
            self.state = State::Walking(Box::new(Walking {
                catalogue,
                next: 0,
                tested: None,
                active: None,
                read_before_up_to,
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
        let Some(file) = self.catalogue.files.get(position).copied() else {
            return Ok(Step::Ended);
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
        let room = context.room_to_decode().unwrap_or(u64::MAX);
        let extraction = self.extract(cabinet, file, room, context)?;
        if !matches!(extraction, Extraction::NoFile) && crosses_the_largest_file_end(file) {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(match extraction {
            Extraction::NoFile => {
                context.reached_silently(Limit::DamagedStructure);
                Step::NothingToHandOn
            }
            Extraction::Lost(limit) => {
                context.reached_silently(limit);
                Step::NothingToHandOn
            }
            Extraction::Empty => Step::NothingToHandOn,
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
                Step::Output(ModuleOutput::Part(Part {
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
        context: &ModuleContext,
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
            .get(usize::from(file.folder))
            .copied()
        else {
            return Ok(Extraction::NoFile);
        };
        if folder.continued_from_before {
            return Ok(Extraction::NoFile);
        }
        let layout = BlockLayout {
            data_at: folder.data_at,
            blocks: folder.blocks,
            reserve: self.catalogue.data_reserve,
        };
        let starts_again = self
            .active
            .as_ref()
            .is_none_or(|active| active.folder != file.folder || active.decoder.at() > offset);
        if starts_again {
            if let Some(ended) = self.active.take()
                && let Some(read_before_up_to) =
                    self.read_before_up_to.get_mut(usize::from(ended.folder))
            {
                *read_before_up_to = (*read_before_up_to).max(ended.decoder.read_up_to());
            }
            let read_before_up_to = self
                .read_before_up_to
                .get(usize::from(file.folder))
                .copied()
                .unwrap_or(0);
            let Some(blocks) = DataBlocks::opened(cabinet, layout, read_before_up_to) else {
                return Ok(Extraction::NoFile);
            };
            if folder.compression == Compression::Unreadable {
                return Ok(Extraction::NoFile);
            }
            if length == 0 {
                return Ok(Extraction::Empty);
            }
            charge_opening(cabinet, folder.compression)?;
            let Some(decoder) = decoder_for(
                cabinet,
                folder.compression,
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
            Decoder::Mszip(stream) => decoded_file(stream.as_mut(), offset, length, room, context)?,
            Decoder::Lzx(folder) => kept_file(folder.file(offset, length, room, context)?),
            Decoder::Quantum(folder) => kept_file(folder.file(offset, length, room, context)?),
            Decoder::Refused(limit) => Extraction::Lost(*limit),
        })
    }

    fn content_left_unscanned(&self, file: &CabinetFile) -> bool {
        file.length > 0
            || self
                .catalogue
                .files
                .get(self.next..)
                .is_some_and(|later| later.iter().any(|later| later.length > 0))
    }
}

fn crosses_the_largest_file_end(file: &CabinetFile) -> bool {
    let offset = u64::from(file.offset);
    offset <= LARGEST_FILE_END && u64::from(file.length) > LARGEST_FILE_END.saturating_sub(offset)
}

fn charge_opening(cabinet: &Object<'_>, compression: Compression) -> Result<(), InputError> {
    match compression {
        Compression::Lzx(_) => cabinet.charge_decoding(DecodingWork::LzxFolderOpened),
        Compression::Mszip => cabinet.charge_decoding(DecodingWork::MszipFolderOpened),
        Compression::Quantum(_) => cabinet.charge_decoded(QUANTUM_STARTING_WORK),
        Compression::Stored | Compression::Unreadable => Ok(()),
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
        Compression::Mszip => match context.history(FRAME_BYTES) {
            Ok(window) => Decoder::Mszip(Box::new(DecodedFolder::new(MszipFrames::new(
                cabinet.clone(),
                blocks,
                window,
            )))),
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

impl Decoder<'_> {
    fn at(&self) -> u64 {
        match self {
            Self::Stored(stored) => stored.at(),
            Self::Mszip(stream) => stream.at(),
            Self::Lzx(_) | Self::Quantum(_) | Self::Refused(_) => 0,
        }
    }

    fn read_up_to(&self) -> u64 {
        match self {
            Self::Stored(stored) => stored.read_up_to(),
            Self::Mszip(stream) => stream.read_up_to(),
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
    let mut pieces = Vec::new();
    stored.copied(cabinet, length, Some(&mut pieces))?;
    let copied: u64 = pieces.iter().map(|piece| piece.length).sum();
    let output = Output {
        length: copied.min(room),
        whole: copied == length,
        cut: copied > room,
    };
    cut_to(&mut pieces, room);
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
            bytes: kept_pieces(cabinet, &pieces, context)?,
            short_by,
            cut: output.cut,
        },
    })
}

fn kept_pieces<'o>(
    cabinet: &Object<'_>,
    pieces: &[Piece],
    context: &ModuleContext,
) -> Result<PartBytes<'o>, ModuleError> {
    let mut production = context.produce()?;
    let mut bytes = Vec::new();
    for piece in pieces {
        bytes.resize(usize::try_from(piece.length).unwrap_or(0), 0);
        cabinet.read_at(piece.offset, &mut bytes)?;
        production.write(&bytes)?;
    }
    Ok(PartBytes::KeptCopy {
        kept: production.finished(),
        of: pieces
            .iter()
            .map(|piece| ObjectWindow {
                offset: piece.offset,
                length: piece.length,
            })
            .collect(),
    })
}

fn decoded_file<'o>(
    stream: &mut DecodedFolder<impl FolderFrames>,
    offset: u64,
    length: u64,
    room: u64,
    context: &ModuleContext,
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
    let output = Output {
        length: emitted.min(room),
        whole: emitted >= wanted && !stream.repaired(),
        cut: emitted > room,
    };
    if output.length == 0 {
        return Ok(Extraction::Lost(Limit::DamagedStructure));
    }
    Ok(Extraction::Bytes {
        bytes: PartBytes::Kept(production.finished()),
        short_by: (!output.whole).then_some(Limit::DamagedStructure),
        cut: output.cut,
    })
}

fn kept_file<'o>(kept: FileKept) -> Extraction<'o> {
    match kept {
        FileKept::Kept { bytes, whole, cut } => Extraction::Bytes {
            bytes: PartBytes::Kept(bytes),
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
