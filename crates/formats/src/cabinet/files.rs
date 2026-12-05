use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::catalogue::{CabinetFile, Catalogue, Damage, catalogue};
use crate::cabinet::data_blocks::{BlockLayout, DataBlocks, Piece};
use crate::cabinet::folder_bytes::{
    MszipFile, MszipStream, StoredFolder, StoredPieces, Wanted, cut_to,
};
use crate::cabinet::mszip::DECODER_BYTES;
use crate::context::{ModuleContext, PartOutcome};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::pulled::{DecoderMemory, Pull, PullFactory, Reading, Regenerated};

const LARGEST_FILE_END: u64 = 32_768 * 65_535;
const COMPRESSION_MASK: u16 = 0x000f;
const STORED: u16 = 0;
const MSZIP: u16 = 1;
const QUANTUM: u16 = 2;
const LZX: u16 = 3;
const QUANTUM_WINDOWS: std::ops::RangeInclusive<u16> = 10..=21;
const LZX_WINDOWS: std::ops::RangeInclusive<u16> = 15..=21;

pub struct CabinetFiles<'o> {
    cabinet: Object<'o>,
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
    catalogue: Catalogue,
    next: usize,
    active: Option<Active<'o>>,
}

struct Active<'o> {
    folder: u16,
    decoder: Decoder<'o>,
}

enum Decoder<'o> {
    Stored(StoredFolder),
    Mszip(Box<MszipStream<'o>>),
    NotYetDecoded,
}

enum Extraction<'o> {
    NoFile,
    Empty,
    Lost,
    NotYetDecoded,
    Bytes {
        bytes: PartBytes<'o>,
        whole: bool,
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
            pending: VecDeque::new(),
            awaiting_the_file: false,
        }
    }
}

impl<'o> PartSource<'o> for CabinetFiles<'o> {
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
            self.state = State::Finished;
            let Some(catalogue) = catalogue(&self.cabinet, Damage::Salvaged)? else {
                return Err(ModuleError::Damaged { at: 0 });
            };
            if catalogue.files_passed_over {
                context.reached_silently(Limit::DamagedStructure);
            }
            self.state = State::Walking(Box::new(Walking {
                catalogue,
                next: 0,
                active: None,
            }));
        }
        let State::Walking(walking) = &mut self.state else {
            return Ok(None);
        };
        if !walking.next_file(&self.cabinet, context, &mut self.pending)? {
            self.state = State::Finished;
        }
        Ok(self.pending.pop_front())
    }
}

impl<'o> Walking<'o> {
    fn next_file(
        &mut self,
        cabinet: &Object<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, InputError> {
        let position = self.next;
        let Some(file) = self.catalogue.files.get(position).copied() else {
            return Ok(false);
        };
        self.next = position.saturating_add(1);
        pending.push_back(ModuleOutput::Entry(ContainerEntry {
            name: Some(file.name(cabinet)?),
            compressed_size: 0,
            real_size: u64::from(file.length),
            encrypted: false,
            position: u64::try_from(position).unwrap_or(u64::MAX),
        }));
        if context.scan_bytes_left() == Some(0) {
            return Ok(false);
        }
        let room = context.room_to_decode().unwrap_or(u64::MAX);
        match self.extract(cabinet, &file, room, context)? {
            Extraction::NoFile | Extraction::Lost => {
                context.reached_silently(Limit::DamagedStructure);
            }
            Extraction::Empty => {}
            Extraction::NotYetDecoded => context.reached_silently(Limit::UndecodedCompression),
            Extraction::Bytes { bytes, whole, cut } => {
                if !whole {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if cut {
                    context.reached_silently(cut_by(context));
                }
                pending.push_back(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child { kind: None },
                }));
            }
        }
        Ok(true)
    }

    fn extract(
        &mut self,
        cabinet: &Object<'o>,
        file: &CabinetFile,
        room: u64,
        context: &ModuleContext,
    ) -> Result<Extraction<'o>, InputError> {
        let offset = u64::from(file.offset);
        if offset > LARGEST_FILE_END {
            return Ok(Extraction::NoFile);
        }
        let length = u64::from(file.length).min(LARGEST_FILE_END.saturating_sub(offset));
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
        let starts_again = self.active.as_ref().is_none_or(|active| {
            active.folder != file.folder || active.decoder.at().is_some_and(|at| at > offset)
        });
        if starts_again {
            self.active = None;
            let Some(blocks) = DataBlocks::opened(cabinet, layout) else {
                return Ok(Extraction::NoFile);
            };
            let Some(decoder) = decoder_for(cabinet, folder.compression, blocks) else {
                return Ok(Extraction::NoFile);
            };
            self.active = Some(Active {
                folder: file.folder,
                decoder,
            });
        }
        if length == 0 {
            return Ok(Extraction::Empty);
        }
        let Some(active) = self.active.as_mut() else {
            return Ok(Extraction::NoFile);
        };
        match &mut active.decoder {
            Decoder::NotYetDecoded => Ok(Extraction::NotYetDecoded),
            Decoder::Stored(stored) => stored_file(cabinet, stored, offset, length, room, context),
            Decoder::Mszip(stream) => {
                mszip_file(cabinet, stream, layout, offset, length, room, context)
            }
        }
    }
}

fn decoder_for<'o>(
    cabinet: &Object<'o>,
    compression: u16,
    blocks: DataBlocks,
) -> Option<Decoder<'o>> {
    let window = (compression >> 8) & 0x1f;
    match compression & COMPRESSION_MASK {
        STORED => Some(Decoder::Stored(StoredFolder::new(blocks))),
        MSZIP => Some(Decoder::Mszip(Box::new(MszipStream::new(
            cabinet.clone(),
            Reading::First,
            blocks,
        )))),
        QUANTUM if QUANTUM_WINDOWS.contains(&window) => Some(Decoder::NotYetDecoded),
        LZX if LZX_WINDOWS.contains(&window) => Some(Decoder::NotYetDecoded),
        _ => None,
    }
}

impl Decoder<'_> {
    fn at(&self) -> Option<u64> {
        match self {
            Self::Stored(stored) => Some(stored.at()),
            Self::Mszip(stream) => Some(stream.at()),
            Self::NotYetDecoded => None,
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
) -> Result<Extraction<'o>, InputError> {
    let skipped = offset.saturating_sub(stored.at());
    if skipped > 0 && !stored.copied(cabinet, skipped, None)? {
        return Ok(Extraction::Lost);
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
    Ok(match pieces.as_slice() {
        [] => Extraction::Lost,
        [only] => Extraction::Bytes {
            bytes: PartBytes::Window {
                offset: only.offset,
                length: only.length,
            },
            whole: output.whole,
            cut: output.cut,
        },
        _ if output.length <= context.room_to_produce() => Extraction::Bytes {
            bytes: PartBytes::Produced(read_pieces(cabinet, &pieces)?),
            whole: output.whole,
            cut: output.cut,
        },
        _ => {
            let source = cabinet.clone();
            let factory: PullFactory<'o> = Box::new(move || -> Box<dyn Pull + 'o> {
                Box::new(StoredPieces::new(source.clone(), pieces.clone()))
            });
            Extraction::Bytes {
                bytes: PartBytes::Regenerable(Box::new(Regenerated::new(factory, output.length))),
                whole: output.whole,
                cut: output.cut,
            }
        }
    })
}

fn read_pieces(cabinet: &Object<'_>, pieces: &[Piece]) -> Result<Vec<u8>, InputError> {
    let mut bytes = Vec::new();
    for piece in pieces {
        let held = bytes.len();
        bytes.resize(
            held.saturating_add(usize::try_from(piece.length).unwrap_or(0)),
            0,
        );
        cabinet.read_at(piece.offset, bytes.get_mut(held..).unwrap_or_default())?;
    }
    Ok(bytes)
}

fn mszip_file<'o>(
    cabinet: &Object<'o>,
    stream: &mut MszipStream<'o>,
    layout: BlockLayout,
    offset: u64,
    length: u64,
    room: u64,
    context: &ModuleContext,
) -> Result<Extraction<'o>, InputError> {
    if !stream.reached(offset)? {
        return Ok(Extraction::Lost);
    }
    let room_to_hold = context.room_to_produce();
    let wanted = length.min(room.saturating_add(1));
    let mut held = Some(Vec::new());
    let mut emitted = 0u64;
    stream.emitted(wanted, &mut |bytes| {
        let kept = room
            .saturating_sub(emitted)
            .min(u64::try_from(bytes.len()).unwrap_or(0));
        emitted = emitted.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        if let Some(vec) = &mut held {
            if emitted.min(room) > room_to_hold {
                held = None;
            } else {
                vec.extend_from_slice(
                    bytes
                        .get(..usize::try_from(kept).unwrap_or(0))
                        .unwrap_or_default(),
                );
            }
        }
        Ok(Wanted::More)
    })?;
    let output = Output {
        length: emitted.min(room),
        whole: emitted >= length.min(room),
        cut: emitted > room,
    };
    if output.length == 0 {
        return Ok(Extraction::Lost);
    }
    let bytes = if let Some(held) = held {
        PartBytes::Produced(held)
    } else {
        let source = cabinet.clone();
        let file_length = output.length;
        let factory: PullFactory<'o> = Box::new(move || -> Box<dyn Pull + 'o> {
            match MszipFile::new(&source, layout, offset, file_length) {
                Some(file) => Box::new(file),
                None => Box::new(Nothing),
            }
        });
        PartBytes::Regenerable(Box::new(Regenerated::with_decoders_within(
            factory,
            output.length,
            DecoderMemory {
                each_source: DECODER_BYTES,
                sources_together: context.largest_decoder_history(),
            },
        )))
    };
    Ok(Extraction::Bytes {
        bytes,
        whole: output.whole,
        cut: output.cut,
    })
}

struct Nothing;

impl Pull for Nothing {
    fn pull(&mut self, _into: &mut Vec<u8>) -> Result<bool, InputError> {
        Ok(false)
    }
}

fn cut_by(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}
