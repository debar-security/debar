use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::data_blocks::{BlockLayout, DataBlocks};
use crate::cabinet::folder_bytes::{DecodedFolder, FolderFrames, Frame, Wanted};
use crate::context::ModuleContext;
use crate::decoder_history::DecoderHistory;
use crate::folder_kept::FolderKept;
use crate::limits::Limit;
use crate::lzx::{LZX_STARTING_WORK, LzxFrames, LzxWindow};
use crate::module::ModuleError;
use crate::object::Object;
use crate::solid_blocks::SolidBlockKept;

type Decoding<'o> = Box<DecodedFolder<LzxFrames<'o, DataBlocks>>>;

impl FolderFrames for LzxFrames<'_, DataBlocks> {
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
}

pub struct LzxFolder<'o> {
    cabinet: Object<'o>,
    layout: BlockLayout,
    window: LzxWindow,
    decoding: Option<Decoding<'o>>,
    kept: FolderKept,
    within_the_solid_blocks: SolidBlockKept,
    refused_by: Option<Limit>,
    repaired_from: Option<u64>,
    read_up_to: u64,
}

pub enum FileKept {
    Kept {
        bytes: Rc<dyn ObjectBytes>,
        whole: bool,
        cut: bool,
    },
    Lost(Limit),
}

impl<'o> LzxFolder<'o> {
    pub fn opened(
        cabinet: &Object<'o>,
        layout: BlockLayout,
        blocks: DataBlocks,
        window: LzxWindow,
        context: &ModuleContext,
    ) -> Result<Self, Limit> {
        let whole_window = DecoderHistory::held_alone(window.bytes())?;
        let decoding = Box::new(DecodedFolder::new(LzxFrames::new(
            cabinet.clone(),
            blocks,
            window,
            whole_window,
        )));
        Ok(Self {
            cabinet: cabinet.clone(),
            layout,
            window,
            decoding: Some(decoding),
            kept: FolderKept::default(),
            within_the_solid_blocks: context.keep_a_solid_block(),
            refused_by: None,
            repaired_from: None,
            read_up_to: 0,
        })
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
        Ok(match self.kept.window(offset, emitted) {
            Some(bytes) => FileKept::Kept {
                bytes,
                whole,
                cut: emitted == scanned && length > room,
            },
            None => FileKept::Lost(Limit::DamagedStructure),
        })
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
        if self.repaired_from.is_none() {
            self.repaired_from = decoding.repaired_from();
        }
        let kept_now = kept_before.saturating_add(production.length());
        solid_block.give_back_beyond(kept_now);
        self.kept.extended_by(production.finished());
        if refused {
            self.refused_by = Some(Limit::LargestSolidBlocks);
        }
        if let Some(error) = not_written {
            return Err(error.into());
        }
        decoded?;
        self.decoding = set_aside(decoding, context);
        Ok(())
    }

    fn resumed(&mut self) -> Result<Option<Decoding<'o>>, ModuleError> {
        if let Some(mut decoding) = self.decoding.take() {
            decoding.frames_mut().history_mut().counted_alone();
            return Ok(Some(decoding));
        }
        let Some(blocks) = DataBlocks::opened(&self.cabinet, self.layout, self.read_up_to) else {
            return Ok(None);
        };
        let whole_window = match DecoderHistory::held_alone(self.window.bytes()) {
            Ok(whole_window) => whole_window,
            Err(limit) => {
                self.refused_by = Some(limit);
                return Ok(None);
            }
        };
        self.cabinet.charge_decoded(LZX_STARTING_WORK)?;
        let mut decoding = Box::new(DecodedFolder::new(LzxFrames::new(
            self.cabinet.clone(),
            blocks,
            self.window,
            whole_window,
        )));
        if !decoding.reached(self.kept.end())? {
            self.refused_by = Some(Limit::DamagedStructure);
            return Ok(None);
        }
        Ok(Some(decoding))
    }
}

fn set_aside<'o>(mut decoding: Decoding<'o>, context: &ModuleContext) -> Option<Decoding<'o>> {
    context
        .count_history(decoding.frames_mut().history_mut())
        .ok()
        .map(|()| decoding)
}
