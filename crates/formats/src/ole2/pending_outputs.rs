use std::collections::VecDeque;

use crate::context::ModuleContext;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::drawing_group_pictures::DrawingGroupPictures;
use crate::ole2::stream_decoding::found_by_debar_alone;

#[derive(Default)]
pub struct PendingOutputs<'o> {
    waiting: VecDeque<Waiting<'o>>,
}

enum Waiting<'o> {
    Output(ModuleOutput<'o>),
    Pictures(Box<DrawingGroupPictures>),
}

impl<'o> PendingOutputs<'o> {
    pub fn push_back(&mut self, output: ModuleOutput<'o>) {
        self.waiting.push_back(Waiting::Output(output));
    }

    pub fn push_back_pictures(&mut self, pictures: DrawingGroupPictures) {
        self.waiting
            .push_back(Waiting::Pictures(Box::new(pictures)));
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    pub fn append_as_extra_content(&mut self, found: Self) {
        self.waiting
            .extend(found.waiting.into_iter().map(|waiting| match waiting {
                Waiting::Output(output) => Waiting::Output(found_by_debar_alone(output)),
                Waiting::Pictures(pictures) => {
                    Waiting::Pictures(Box::new(pictures.found_by_debar_alone()))
                }
            }));
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        while let Some(first) = self.waiting.pop_front() {
            let mut pictures = match first {
                Waiting::Output(output) => return Ok(Some(output)),
                Waiting::Pictures(pictures) => pictures,
            };
            if let Some(picture) = pictures.next(context)? {
                self.waiting.push_front(Waiting::Pictures(pictures));
                return Ok(Some(ModuleOutput::Part(picture)));
            }
        }
        Ok(None)
    }
}
