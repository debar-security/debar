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
    pub files_at: stated::Place,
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
        while self.files_at.at < self.blocks_start_at {
            let Some(step) = stated::step_at(archive, self.files_at)? else {
                break;
            };
            self.files_at = step.next;
            if let Stated::File(head) = step.stated
                && head.length > 0
            {
                return Ok(self
                    .slice_of(head.length)
                    .map_or(Sliced::LacksBytes, Sliced::File));
            }
        }
        self.files_at.at = self.blocks_start_at;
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
        let Some(kept) = KeptWindow::of(&self.kept, window.offset, length) else {
            self.files_at.at = self.blocks_start_at;
            return None;
        };
        self.at = window.end();
        Some(SolidFile {
            kept: Rc::new(kept),
            window,
        })
    }
}
