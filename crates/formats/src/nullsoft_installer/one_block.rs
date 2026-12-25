use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::deflate_decoder::WindowLeft;
use crate::folder_kept::{FolderKept, FolderSoFar};
use crate::kept_output::KeptOutput;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::block_stream::{BlockStream, OUTPUT_AT_ONCE, StreamEnd};
use crate::nullsoft_installer::compression::Coding;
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

pub struct OneBlock {
    pub kept: Option<Rc<dyn ObjectBytes>>,
    pub length: u64,
    pub read: ObjectWindow,
    pub ended: BlockEnd,
    pub window_left: Option<WindowLeft>,
    pub first_complement_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenItDoesNotFit {
    IsRefused,
    IsMeasured,
}

pub fn decode(
    installer: &Object<'_>,
    window: ObjectWindow,
    coding: Coding,
    window_left: &WindowLeft,
    when_it_does_not_fit: WhenItDoesNotFit,
    context: &ModuleContext,
) -> Result<OneBlock, ModuleError> {
    let mut output = KeptOutput::into(context.produce())?;
    let most_written = context.room_to_decode().unwrap_or(u64::MAX);
    let mut stream = BlockStream::starting(installer, window, coding, window_left, context)?;
    let is_measured = when_it_does_not_fit == WhenItDoesNotFit::IsMeasured
        && matches!(coding, Coding::Deflate(_));
    let nothing_before = FolderKept::default();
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
    let read = stream.read();
    let after = stream.finished();
    Ok(OneBlock {
        kept,
        length,
        read,
        ended,
        window_left: after.window,
        first_complement_at: after.first_complement_at,
    })
}
