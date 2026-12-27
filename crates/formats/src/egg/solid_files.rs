use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::DecodedRun;
use crate::egg::as_the_format_states_it::{self as stated, Stated};
use crate::kept_window::KeptWindow;
use crate::module::ObjectWindow;
use crate::object::Object;

pub struct SolidFiles {
    pub run: DecodedRun,
    pub kept: Rc<dyn ObjectBytes>,
    pub files_at: Option<stated::Place>,
    pub blocks_start_at: u64,
    pub at: u64,
}

pub struct SolidFile {
    pub kept: Rc<dyn ObjectBytes>,
    pub window: ObjectWindow,
}

pub enum Sliced {
    File(SolidFile),
    OfNoListedFile(SolidFile),
    LacksBytes,
    Nothing,
}

impl SolidFiles {
    pub fn next(&mut self, archive: &Object<'_>) -> Result<Sliced, InputError> {
        while let Some(place) = self.files_at.take() {
            let Some(step) = stated::step_at(archive, place)? else {
                break;
            };
            match step.stated {
                Stated::Block { block, .. } if block.data_at >= self.blocks_start_at => break,
                Stated::File(head) if head.length > 0 => {
                    let sliced = self.slice_of(head.length);
                    self.files_at = sliced.is_some().then_some(step.next);
                    return Ok(sliced.map_or(Sliced::LacksBytes, Sliced::File));
                }
                Stated::File(_)
                | Stated::Block { .. }
                | Stated::Comment { .. }
                | Stated::TheFileIsEncrypted
                | Stated::SeveralVolumes
                | Stated::TheEnd
                | Stated::Unreadable(_) => self.files_at = Some(step.next),
            }
        }
        let left = self.kept.length().saturating_sub(self.at);
        if left > 0 {
            return Ok(self
                .slice_of(left)
                .map_or(Sliced::Nothing, Sliced::OfNoListedFile));
        }
        Ok(Sliced::Nothing)
    }

    fn slice_of(&mut self, length: u64) -> Option<SolidFile> {
        let window = ObjectWindow {
            offset: self.at,
            length,
        };
        let kept = KeptWindow::of(&self.kept, window.offset, length)?;
        self.at = window.end();
        Some(SolidFile {
            kept: Rc::new(kept),
            window,
        })
    }
}
