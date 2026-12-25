use std::rc::Rc;

use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::compressed_input::CompressedBytes;
use crate::context::ModuleContext;
use crate::decoded_folder::{DecodedFolder, FolderFrames, Frame, Progress, Wanted};
use crate::decoder_history::DecoderHistory;
use crate::folder_kept::FolderKept;
use crate::held_bytes::ChargedRoom;
use crate::limits::Limit;
use crate::lzx::LzxFrames;
use crate::module::ModuleError;
use crate::object::Object;
use crate::solid_blocks::SolidBlockKept;

pub const LZX_DECODER_HELD_BYTES: u64 = 64 * 1024;

pub trait StartsAnLzxFolder {
    type Compressed: CompressedBytes;

    fn window_bytes(&self) -> usize;

    fn frames<'o>(
        &self,
        object: &Object<'o>,
        read_before_up_to: u64,
        whole_window: DecoderHistory,
    ) -> Option<LzxFrames<'o, Self::Compressed>>;
}

type Decoding<'o, S> = Box<DecodedFolder<LzxFrames<'o, <S as StartsAnLzxFolder>::Compressed>>>;

impl<B: CompressedBytes> FolderFrames for LzxFrames<'_, B> {
    fn next_frame(&mut self) -> Result<Frame, InputError> {
        Ok(self
            .next_frame()?
            .map_or(Frame::NoMore, |length| Frame::Decoded { length }))
    }

    fn decoded(&self, length: usize) -> Option<&[u8]> {
        self.decoded(length)
    }

    fn read_up_to(&self) -> u64 {
        self.read_up_to()
    }

    fn repaired(&self) -> bool {
        self.repaired()
    }

    fn packed_bytes_read(&self) -> u64 {
        self.packed_bytes_read()
    }

    fn passed_over_bytes_between_frames(&self) -> bool {
        false
    }
}

pub struct LzxFolder<'o, S: StartsAnLzxFolder> {
    object: Object<'o>,
    start: S,
    decoding: Option<Decoding<'o, S>>,
    kept: FolderKept,
    within_the_solid_blocks: SolidBlockKept,
    refused_by: Option<Limit>,
    repaired_from: Option<u64>,
    ended: bool,
    read_up_to: u64,
    progress: Progress,
    _decoder_charged: ChargedRoom,
}

pub enum FileKept {
    Kept {
        bytes: Rc<dyn ObjectBytes>,
        whole: bool,
        cut: bool,
    },
    Lost(Limit),
}

impl<'o, S: StartsAnLzxFolder> LzxFolder<'o, S> {
    pub fn opened(
        object: &Object<'o>,
        start: S,
        read_before_up_to: u64,
        context: &ModuleContext,
    ) -> Result<Option<Self>, Limit> {
        let decoder_charged = context
            .regenerated_reading()
            .room_for(LZX_DECODER_HELD_BYTES)
            .ok_or(Limit::RegeneratedReadingMemory)?;
        let whole_window = DecoderHistory::held_alone(start.window_bytes())?;
        let Some(frames) = start.frames(object, read_before_up_to, whole_window) else {
            return Ok(None);
        };
        Ok(Some(Self {
            object: object.clone(),
            start,
            decoding: Some(Box::new(DecodedFolder::new(frames))),
            kept: FolderKept::within(context.regenerated_reading()),
            within_the_solid_blocks: context.keep_a_solid_block(),
            refused_by: None,
            repaired_from: None,
            ended: false,
            read_up_to: 0,
            progress: Progress::default(),
            _decoder_charged: decoder_charged,
        }))
    }

    pub const fn read_up_to(&self) -> u64 {
        self.read_up_to
    }

    pub const fn progress(&self) -> Progress {
        self.progress
    }

    pub fn ended_at(&self) -> Option<u64> {
        self.ended.then(|| self.kept.end())
    }

    pub fn file(
        &mut self,
        offset: u64,
        length: u64,
        room: u64,
        context: &ModuleContext,
    ) -> Result<FileKept, ModuleError> {
        let scanned = length.min(room);
        let end = offset.saturating_add(scanned);
        if end > self.kept.end() && self.refused_by.is_none() {
            self.kept_up_to(end, context)?;
        }
        let emitted = self.kept.end().saturating_sub(offset).min(scanned);
        if emitted < scanned
            && let Some(limit) = self.refused_by
        {
            return Ok(FileKept::Lost(limit));
        }
        if emitted == 0 {
            return Ok(FileKept::Lost(Limit::DamagedStructure));
        }
        let whole = emitted == scanned
            && self
                .repaired_from
                .is_none_or(|from| from >= offset.saturating_add(emitted));
        Ok(
            match self.kept.window(offset, emitted, &self.object.work()) {
                Ok(bytes) => FileKept::Kept {
                    bytes,
                    whole,
                    cut: emitted == scanned && length > room,
                },
                Err(limit) => FileKept::Lost(limit),
            },
        )
    }

    fn kept_up_to(&mut self, end: u64, context: &ModuleContext) -> Result<(), ModuleError> {
        let mut production = context.produce()?;
        let Some(mut decoding) = self.resumed()? else {
            return Ok(());
        };
        let kept_before = self.kept.end();
        let solid_block = &mut self.within_the_solid_blocks;
        let mut refused = false;
        let mut not_written = None;
        let decoded = decoding.emitted(end.saturating_sub(kept_before), &mut |bytes| {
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
        self.progress = self.progress.or_further(decoding.progress());
        if self.repaired_from.is_none() {
            self.repaired_from = decoding.repaired_from();
        }
        let kept_now = kept_before.saturating_add(production.length());
        let listed = self.kept.extended_by(production.finished());
        solid_block.give_back_beyond(self.kept.end());
        self.refused_by = match listed {
            Err(limit) => Some(limit),
            Ok(()) if refused => Some(Limit::LargestSolidBlocks),
            Ok(()) => None,
        };
        if let Some(error) = not_written {
            return Err(error.into());
        }
        decoded?;
        if self.refused_by.is_none() {
            self.ended = kept_now < end;
            self.decoding = set_aside::<S>(decoding, context);
        }
        Ok(())
    }

    fn resumed(&mut self) -> Result<Option<Decoding<'o, S>>, ModuleError> {
        if let Some(mut decoding) = self.decoding.take() {
            decoding.frames_mut().history_mut().counted_alone();
            return Ok(Some(decoding));
        }
        let whole_window = match DecoderHistory::held_alone(self.start.window_bytes()) {
            Ok(whole_window) => whole_window,
            Err(limit) => {
                self.refused_by = Some(limit);
                return Ok(None);
            }
        };
        let Some(frames) = self
            .start
            .frames(&self.object, self.read_up_to, whole_window)
        else {
            return Ok(None);
        };
        self.object.charge_decoding(DecodingWork::LzxFolderOpened)?;
        let mut decoding = Box::new(DecodedFolder::new(frames));
        if !decoding.reached(self.kept.end())? {
            self.refused_by = Some(Limit::DamagedStructure);
            return Ok(None);
        }
        Ok(Some(decoding))
    }
}

fn set_aside<'o, S: StartsAnLzxFolder>(
    mut decoding: Decoding<'o, S>,
    context: &ModuleContext,
) -> Option<Decoding<'o, S>> {
    context
        .count_history(decoding.frames_mut().history_mut())
        .ok()
        .map(|()| decoding)
}
