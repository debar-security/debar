use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::data_blocks::{BlockLayout, DataBlocks};
use crate::cabinet::quantum::{QuantumDecoder, QuantumFailure};
use crate::cabinet::quantum_window::QuantumWindow;
use crate::context::ModuleContext;
use crate::decoded_folder::{FRAME_BYTES, Progress, Wanted};
use crate::decoder_history::DecoderHistory;
use crate::folder_kept::FolderKept;
use crate::held_bytes::ChargedRoom;
use crate::limits::Limit;
use crate::lzx::FileKept;
use crate::module::ModuleError;
use crate::object::Object;
use crate::solid_blocks::SolidBlockKept;

const DECODER_HELD_BYTES: u64 = 64 * 1024;

type Decoding<'o> = Box<QuantumDecoder<'o>>;

pub struct QuantumFolder<'o> {
    source: Source<'o>,
    decoding: Option<Decoding<'o>>,
    kept: FolderKept,
    within_the_solid_blocks: SolidBlockKept,
    seen: Seen,
    refused_by: Option<Limit>,
    read_up_to: u64,
    progress: Progress,
    walked: Walked,
    _decoder_charged: ChargedRoom,
}

struct Source<'o> {
    cabinet: Object<'o>,
    layout: BlockLayout,
    window: QuantumWindow,
}

#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    last_step_from: u64,
    decoded: u64,
    failure: Option<QuantumFailure>,
    unsure_from: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
enum Walked {
    To(Place),
    AtLeastTo {
        handed_out: u64,
        from: Place,
        towards: u64,
    },
}

#[derive(Debug, Clone, Copy, Default)]
struct Place {
    at: u64,
    decoded: Option<u64>,
    stuck: bool,
}

const FOLDER_START: Place = Place {
    at: 0,
    decoded: Some(0),
    stuck: false,
};

enum Halt {
    Refused(Limit),
    Module(ModuleError),
}

impl From<ModuleError> for Halt {
    fn from(error: ModuleError) -> Self {
        Self::Module(error)
    }
}

impl From<InputError> for Halt {
    fn from(error: InputError) -> Self {
        Self::Module(error.into())
    }
}

impl<'o> Source<'o> {
    fn decoder(&self, read_before_up_to: u64) -> Result<Decoding<'o>, Halt> {
        self.cabinet
            .charge_decoding(DecodingWork::QuantumFolderOpened)?;
        let blocks = DataBlocks::opened(&self.cabinet, self.layout, read_before_up_to)
            .ok_or(Halt::Refused(Limit::DamagedStructure))?;
        self.decoder_over(blocks).map_err(Halt::Refused)
    }

    fn decoder_over(&self, blocks: DataBlocks) -> Result<Decoding<'o>, Limit> {
        let whole_window = DecoderHistory::held_alone(self.window.bytes())?;
        Ok(Box::new(QuantumDecoder::new(
            self.cabinet.clone(),
            blocks,
            self.window,
            whole_window,
        )))
    }
}

impl<'o> QuantumFolder<'o> {
    pub fn opened(
        cabinet: &Object<'o>,
        layout: BlockLayout,
        blocks: DataBlocks,
        window: QuantumWindow,
        context: &ModuleContext,
    ) -> Result<Self, Limit> {
        let decoder_charged = context
            .regenerated_reading()
            .room_for(DECODER_HELD_BYTES)
            .ok_or(Limit::RegeneratedReadingMemory)?;
        let source = Source {
            cabinet: cabinet.clone(),
            layout,
            window,
        };
        Ok(Self {
            decoding: Some(source.decoder_over(blocks)?),
            source,
            kept: FolderKept::within(context.regenerated_reading()),
            within_the_solid_blocks: context.keep_a_solid_block(),
            seen: Seen::default(),
            refused_by: None,
            read_up_to: 0,
            progress: Progress::default(),
            walked: Walked::To(FOLDER_START),
            _decoder_charged: decoder_charged,
        })
    }

    pub const fn progress(&self) -> Progress {
        self.progress
    }

    pub const fn read_up_to(&self) -> u64 {
        self.read_up_to
    }

    pub fn file(
        &mut self,
        offset: u64,
        length: u64,
        room: u64,
        context: &ModuleContext,
    ) -> Result<FileKept, ModuleError> {
        match self.walked_over(offset, length, room, context) {
            Ok(handed_out) => Ok(self.file_kept(offset, handed_out, length, room)),
            Err(Halt::Refused(limit)) => Ok(FileKept::Lost(limit)),
            Err(Halt::Module(error)) => Err(error),
        }
    }

    pub fn pass_an_empty_file(
        &mut self,
        offset: u64,
        context: &ModuleContext,
    ) -> Result<(), ModuleError> {
        match self.place_before(offset, context) {
            Ok(_) | Err(Halt::Refused(_)) => Ok(()),
            Err(Halt::Module(error)) => Err(error),
        }
    }

    fn file_kept(&self, offset: u64, handed_out: u64, length: u64, room: u64) -> FileKept {
        let emitted = handed_out.saturating_sub(offset).min(room);
        if emitted == 0 {
            return FileKept::Lost(Limit::DamagedStructure);
        }
        let sure = self
            .seen
            .unsure_from
            .is_none_or(|from| from >= offset.saturating_add(emitted));
        match self
            .kept
            .window(offset, emitted, &self.source.cabinet.work())
        {
            Ok(bytes) => FileKept::Kept {
                bytes,
                whole: sure && emitted == length.min(room),
                cut: emitted == room && length > room,
            },
            Err(limit) => FileKept::Lost(limit),
        }
    }

    fn walked_over(
        &mut self,
        offset: u64,
        length: u64,
        room: u64,
        context: &ModuleContext,
    ) -> Result<u64, Halt> {
        let mut replayed = None;
        let mut place = self.place_before(offset, context)?;
        if place.at < offset {
            place = self.handed_on_to(offset, place, &mut replayed, context)?;
            self.walked = Walked::To(place);
        }
        if place.at != offset {
            return Ok(offset);
        }
        let end = offset.saturating_add(length);
        if length > room {
            let enough = self
                .source
                .window
                .end_at_or_after(offset.saturating_add(room));
            if enough < end && !place.stuck {
                self.keep_up_to(enough, context)?;
                if self.seen.failure.is_none() {
                    self.walked = Walked::AtLeastTo {
                        handed_out: enough,
                        from: place,
                        towards: end,
                    };
                    return Ok(enough);
                }
            }
        }
        let reached = self.handed_on_to(end, place, &mut replayed, context)?;
        self.walked = Walked::To(reached);
        Ok(reached.at)
    }

    fn place_before(&mut self, offset: u64, context: &ModuleContext) -> Result<Place, Halt> {
        let place = match self.walked {
            Walked::To(place) => place,
            Walked::AtLeastTo { handed_out, .. } if offset < handed_out => FOLDER_START,
            Walked::AtLeastTo { from, towards, .. } => {
                self.handed_on_to(towards, from, &mut None, context)?
            }
        };
        let place = if offset < place.at {
            FOLDER_START
        } else {
            place
        };
        self.walked = Walked::To(place);
        Ok(place)
    }

    fn handed_on_to(
        &mut self,
        end: u64,
        from: Place,
        replayed: &mut Option<Decoding<'o>>,
        context: &ModuleContext,
    ) -> Result<Place, Halt> {
        if from.stuck {
            return Ok(from);
        }
        self.keep_up_to(end, context)?;
        if let Some(failure) = self.seen.failure
            && failure.in_the_step_from < end
        {
            let handed_out = if end < failure.handed_out_up_to {
                self.source.window.start_holding(end)
            } else {
                failure.handed_out_up_to
            };
            return self.stuck_after(handed_out, end, from, replayed);
        }
        let window = self.source.window;
        let mut decoded = self.seen.end_of_the_step_reaching(end);
        if decoded.is_none() && window.bytes() < FRAME_BYTES {
            decoded = Some(self.replayed_to(end, replayed)?);
        }
        if decoded.is_some_and(|decoded| decoded > window.end_at_or_after(end))
            && window.end_at_or_after(end) > end
        {
            return self.stuck_after(window.start_holding(end), end, from, replayed);
        }
        Ok(Place {
            at: end,
            decoded,
            stuck: false,
        })
    }

    fn stuck_after(
        &mut self,
        handed_out: u64,
        end: u64,
        from: Place,
        replayed: &mut Option<Decoding<'o>>,
    ) -> Result<Place, Halt> {
        let already_decoded = match from.decoded {
            _ if handed_out > from.at => from.at,
            Some(decoded) => decoded,
            None => self.replayed_to(from.at, replayed)?,
        };
        Ok(Place {
            at: handed_out.max(already_decoded).max(from.at).min(end),
            decoded: None,
            stuck: true,
        })
    }

    fn replayed_to(&self, position: u64, replayed: &mut Option<Decoding<'o>>) -> Result<u64, Halt> {
        let mut decoding = match replayed.take() {
            Some(decoding) if decoding.step_from() < position => decoding,
            _ => self.source.decoder(self.read_up_to)?,
        };
        decoding.decode_up_to(position, &mut |_| Ok(Wanted::More))?;
        let step_end = decoding.decoded();
        *replayed = Some(decoding);
        Ok(step_end)
    }

    fn keep_up_to(&mut self, end: u64, context: &ModuleContext) -> Result<(), Halt> {
        if end <= self.kept.end() {
            return Ok(());
        }
        if let Some(limit) = self.refused_by {
            return Err(Halt::Refused(limit));
        }
        if self.seen.failure.is_some() {
            return Ok(());
        }
        let mut production = context.produce().map_err(ModuleError::from)?;
        let mut decoding = self.resumed()?;
        let solid_block = &mut self.within_the_solid_blocks;
        let mut refused = false;
        let mut not_written = None;
        let decoded = decoding.decode_up_to(end, &mut |bytes| {
            let decoded = bytes.length();
            let fits = solid_block.reserve_what_fits(decoded);
            let kept = bytes
                .get(..usize::try_from(fits).unwrap_or(usize::MAX))
                .unwrap_or_default();
            if let Err(error) = production.write(kept) {
                not_written = Some(error);
                return Ok(Wanted::Enough);
            }
            if fits < decoded {
                refused = true;
                return Ok(Wanted::Enough);
            }
            Ok(Wanted::More)
        });
        self.read_up_to = self.read_up_to.max(decoding.read_up_to());
        self.progress = self.progress.or_further(Progress {
            packed_bytes_read: decoding.packed_bytes_read(),
            decoded_up_to: decoding.decoded(),
        });
        self.seen = Seen {
            last_step_from: decoding.step_from(),
            decoded: decoding.decoded(),
            failure: decoding.failure(),
            unsure_from: decoding.unsure_from(),
        };
        let listed = self.kept.extended_by(production.finished());
        solid_block.give_back_beyond(self.kept.end());
        if let Some(error) = not_written {
            return Err(Halt::Module(error.into()));
        }
        decoded?;
        if let Err(limit) = listed {
            self.refused_by = Some(limit);
            return Err(Halt::Refused(limit));
        }
        if refused {
            self.refused_by = Some(Limit::LargestSolidBlocks);
            return Err(Halt::Refused(Limit::LargestSolidBlocks));
        }
        if self.seen.failure.is_none() && context.count_history(decoding.history_mut()).is_ok() {
            self.decoding = Some(decoding);
        }
        Ok(())
    }

    fn resumed(&mut self) -> Result<Decoding<'o>, Halt> {
        if let Some(mut decoding) = self.decoding.take() {
            decoding.history_mut().counted_alone();
            return Ok(decoding);
        }
        let mut decoding = self.source.decoder(self.read_up_to)?;
        decoding.decode_up_to(self.kept.end(), &mut |_| Ok(Wanted::More))?;
        Ok(decoding)
    }
}

impl Seen {
    fn end_of_the_step_reaching(&self, position: u64) -> Option<u64> {
        if position == 0 {
            return Some(0);
        }
        (self.last_step_from < position && position <= self.decoded).then_some(self.decoded)
    }
}
