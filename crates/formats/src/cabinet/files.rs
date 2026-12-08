use debar_platform::input::ObjectBytes;

use crate::cabinet::catalogue::{CabinetFile, Catalogue, Compression, Damage, catalogue};
use crate::cabinet::data_blocks::{BlockLayout, DataBlocks, Piece};
use crate::cabinet::folder_bytes::{
    DecodedFolder, FRAME_BYTES, FolderFrames, StoredFolder, Wanted, cut_to,
};
use crate::cabinet::lzx::{LZX_STARTING_WORK, LzxFrames, lzx_history_bytes};
use crate::cabinet::mszip::MszipFrames;
use crate::context::{ModuleContext, PartOutcome};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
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
    Lzx(Box<DecodedFolder<LzxFrames<'o>>>),
    NotYetDecoded,
    HistoryRefused(Limit),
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
    NotYetDecoded,
    Bytes {
        bytes: PartBytes<'o>,
        short_by: Option<Limit>,
        cut_at_the_largest_file_end: bool,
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
                    self.awaiting_the_file = matches!(output, ModuleOutput::Part(_));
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
            Extraction::NotYetDecoded => {
                context.reached_silently(Limit::UndecodedCompression);
                Step::NothingToHandOn
            }
            Extraction::Bytes {
                bytes,
                short_by,
                cut_at_the_largest_file_end,
                cut,
            } => {
                if let Some(limit) = short_by {
                    context.reached_silently(limit);
                }
                if cut_at_the_largest_file_end {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if cut {
                    context.reached_silently(cut_by(context));
                }
                Step::Output(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child { kind: None },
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
        let cut_at_the_largest_file_end = length < declared;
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
                return Ok(nothing_to_extract(cut_at_the_largest_file_end));
            }
            cabinet.charge_decoded(starting_work(folder.compression))?;
            let Some(decoder) = decoder_for(cabinet, folder.compression, blocks, context) else {
                return Ok(Extraction::NoFile);
            };
            self.active = Some(Active {
                folder: file.folder,
                decoder,
            });
        }
        if length == 0 {
            return Ok(nothing_to_extract(cut_at_the_largest_file_end));
        }
        let Some(active) = self.active.as_mut() else {
            return Ok(Extraction::NoFile);
        };
        let extraction = match &mut active.decoder {
            Decoder::Stored(stored) => stored_file(cabinet, stored, offset, length, room, context)?,
            Decoder::Mszip(stream) => decoded_file(stream.as_mut(), offset, length, room, context)?,
            Decoder::Lzx(stream) => decoded_file(stream.as_mut(), offset, length, room, context)?,
            Decoder::NotYetDecoded => Extraction::NotYetDecoded,
            Decoder::HistoryRefused(limit) => Extraction::Lost(*limit),
        };
        Ok(match extraction {
            Extraction::Bytes {
                bytes,
                short_by,
                cut,
                ..
            } => Extraction::Bytes {
                bytes,
                short_by,
                cut_at_the_largest_file_end,
                cut,
            },
            other => other,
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

const fn nothing_to_extract<'o>(cut_at_the_largest_file_end: bool) -> Extraction<'o> {
    if cut_at_the_largest_file_end {
        Extraction::Lost(Limit::DamagedStructure)
    } else {
        Extraction::Empty
    }
}

const fn starting_work(compression: Compression) -> usize {
    match compression {
        Compression::Lzx(_) => LZX_STARTING_WORK,
        Compression::Stored
        | Compression::Mszip
        | Compression::Quantum
        | Compression::Unreadable => 0,
    }
}

fn decoder_for<'o>(
    cabinet: &Object<'o>,
    compression: Compression,
    blocks: DataBlocks,
    context: &ModuleContext,
) -> Option<Decoder<'o>> {
    let history_of = |bytes| context.history(bytes);
    Some(match compression {
        Compression::Stored => Decoder::Stored(StoredFolder::new(blocks)),
        Compression::Mszip => match history_of(FRAME_BYTES) {
            Ok(window) => Decoder::Mszip(Box::new(DecodedFolder::new(MszipFrames::new(
                cabinet.clone(),
                blocks,
                window,
            )))),
            Err(limit) => Decoder::HistoryRefused(limit),
        },
        Compression::Lzx(window) => {
            let history = lzx_history_bytes(window, context.decoder_history_left());
            if history < FRAME_BYTES {
                return Some(Decoder::HistoryRefused(Limit::LargestDecoderHistory));
            }
            match history_of(history) {
                Ok(history) => Decoder::Lzx(Box::new(DecodedFolder::new(LzxFrames::new(
                    cabinet.clone(),
                    blocks,
                    window,
                    history,
                )))),
                Err(limit) => Decoder::HistoryRefused(limit),
            }
        }
        Compression::Quantum => Decoder::NotYetDecoded,
        Compression::Unreadable => return None,
    })
}

impl Decoder<'_> {
    fn at(&self) -> u64 {
        match self {
            Self::Stored(stored) => stored.at(),
            Self::Mszip(stream) => stream.at(),
            Self::Lzx(stream) => stream.at(),
            Self::NotYetDecoded | Self::HistoryRefused(_) => 0,
        }
    }

    fn read_up_to(&self) -> u64 {
        match self {
            Self::Stored(stored) => stored.read_up_to(),
            Self::Mszip(stream) => stream.read_up_to(),
            Self::Lzx(stream) => stream.read_up_to(),
            Self::NotYetDecoded | Self::HistoryRefused(_) => 0,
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
            cut_at_the_largest_file_end: false,
            cut: output.cut,
        },
        _ => Extraction::Bytes {
            bytes: kept_pieces(cabinet, &pieces, context)?,
            short_by,
            cut_at_the_largest_file_end: false,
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
    Ok(PartBytes::Kept(production.finished()))
}

fn decoded_file<'o>(
    stream: &mut DecodedFolder<impl FolderFrames>,
    offset: u64,
    length: u64,
    room: u64,
    context: &ModuleContext,
) -> Result<Extraction<'o>, ModuleError> {
    if !stream.reached(offset)? {
        return Ok(Extraction::Lost(folder_ended_by(stream)));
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
        return Ok(Extraction::Lost(folder_ended_by(stream)));
    }
    Ok(Extraction::Bytes {
        bytes: PartBytes::Kept(production.finished()),
        short_by: (!output.whole).then(|| folder_ended_by(stream)),
        cut_at_the_largest_file_end: false,
        cut: output.cut,
    })
}

fn folder_ended_by(stream: &DecodedFolder<impl FolderFrames>) -> Limit {
    if stream.history_outgrown() {
        Limit::LargestDecoderHistory
    } else {
        Limit::DamagedStructure
    }
}

fn cut_by(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}
