use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::deflate_decoder::WindowLeft;
use crate::folder_kept::{FolderKept, FolderSoFar};
use crate::held_bytes::BoundedMemory;
use crate::kept_output::KeptOutput;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::block_stream::{BlockStream, OUTPUT_AT_ONCE, StreamEnd};
use crate::nullsoft_installer::compression::Coding;
use crate::nullsoft_installer::the_references_end::{FileRead, KeptOfAFile};
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEnd {
    OfTheStream(StreamEnd),
    PastTheMostWritten,
    Refused(Limit),
}

impl BlockEnd {
    pub fn is_damage(self) -> bool {
        matches!(self, Self::OfTheStream(ended) if ended != StreamEnd::WhereItSaysSo)
    }
}

pub struct OneBlock<'o> {
    pub kept: Option<Rc<dyn ObjectBytes>>,
    pub length: u64,
    pub read: ObjectWindow,
    pub ended: BlockEnd,
    pub first_complement_at: Option<u64>,
    stream: BlockStream<'o>,
}

impl OneBlock<'_> {
    pub fn window_left(self) -> Option<WindowLeft> {
        self.stream.window_left()
    }

    pub fn length_kept_by_the_reference(
        &self,
        context: &ModuleContext,
    ) -> Result<u64, ModuleError> {
        let mut output = FolderKept::within(&BoundedMemory::default());
        if let Some(kept) = &self.kept {
            output
                .extended_by(Rc::clone(kept))
                .map_err(StoreError::Refused)?;
        }
        let kept = FolderSoFar {
            kept: &output,
            producing: None,
        };
        let file = FileRead::ByItself;
        Ok(
            match self.stream.kept_by_the_reference(file, &kept, context)? {
                KeptOfAFile::Whole => self.length,
                KeptOfAFile::UpToTheEnd(kept) => kept.min(self.length),
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenItDoesNotFit {
    IsRefused,
    IsMeasured,
}

pub fn decode<'o>(
    installer: &Object<'o>,
    window: ObjectWindow,
    coding: Coding,
    window_left: &WindowLeft,
    when_it_does_not_fit: WhenItDoesNotFit,
    context: &ModuleContext,
) -> Result<OneBlock<'o>, ModuleError> {
    let mut output = KeptOutput::into(context.produce())?;
    let most_written = context.room_to_decode().unwrap_or(u64::MAX);
    let mut stream = BlockStream::starting(installer, window, coding, window_left, context)?;
    let is_measured = when_it_does_not_fit == WhenItDoesNotFit::IsMeasured
        && matches!(coding, Coding::Deflate(_));
    let nothing_before = FolderKept::within(context.regenerated_reading());
    let mut fresh = Vec::new();
    let ended = loop {
        if let Some(ended) = stream.ended() {
            break BlockEnd::OfTheStream(ended);
        }
        let so_far = FolderSoFar {
            kept: &nothing_before,
            producing: output.producing(),
        };
        match stream.pull(&mut fresh, OUTPUT_AT_ONCE, &so_far) {
            Err(ModuleError::Store(StoreError::Refused(limit))) => break BlockEnd::Refused(limit),
            pulled => pulled?,
        }
        output.write(&fresh)?;
        if let Some(limit) = output.refused().filter(|_| !is_measured) {
            break BlockEnd::Refused(limit);
        }
        if output.length() > most_written {
            break BlockEnd::PastTheMostWritten;
        }
    };
    let length = output.length();
    let kept = if length > 0 && matches!(ended, BlockEnd::OfTheStream(_)) {
        output.finished()
    } else {
        output.dropped();
        None
    };
    Ok(OneBlock {
        kept,
        length,
        read: stream.read(),
        ended,
        first_complement_at: stream.first_complement_at(),
        stream,
    })
}
