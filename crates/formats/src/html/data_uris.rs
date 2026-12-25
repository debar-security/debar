use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::byte_store::{Production, write_within};
use crate::charged_list::ChargedList;
use crate::context::{CharacterReferences, ModuleContext, PartOutcome};
use crate::held_bytes::BoundedMemory;
use crate::html::data_uri_files::FileBytes;
use crate::html::output::Ready;
use crate::html::page_chunks::{PageInChunks, PageReading, Reread};
use crate::html::page_normaliser::View;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::object::Object;

const KEPT_FILE_BYTES: u64 = 160;

pub struct DataUrisOfAPage<'o> {
    chunks: PageInChunks<'o>,
    written_last_first: ChargedList<WrittenFile>,
    a_file_handed_on: bool,
}

struct WrittenFile {
    kept: Rc<dyn ObjectBytes>,
    length: u64,
}

struct OpenFile {
    production: Box<dyn Production>,
    length: u64,
}

impl<'o> DataUrisOfAPage<'o> {
    pub fn new(page: Object<'o>, references: CharacterReferences, memory: &BoundedMemory) -> Self {
        Self {
            chunks: PageInChunks::new(page, PageReading::passing_over_scripts(references, memory)),
            written_last_first: ChargedList::within(memory),
            a_file_handed_on: false,
        }
    }

    pub fn next_file(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if std::mem::take(&mut self.a_file_handed_on)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            return Ok(None);
        }
        loop {
            if let Some(file) = self.written_last_first.pop() {
                if context.admit_a_part(file.length).is_err() {
                    continue;
                }
                self.a_file_handed_on = true;
                self.chunks.give_back_its_buffers();
                return Ok(Some(Part {
                    bytes: PartBytes::Kept(file.kept),
                    role: PartRole::NormalisedChild,
                }));
            }
            if !self.written_up_to_a_finished_file(context)? {
                return Ok(None);
            }
        }
    }

    fn written_up_to_a_finished_file(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        self.written_last_first = ChargedList::within(context.regenerated_reading());
        let mut open: Option<OpenFile> = None;
        while self.chunks.normalise_a_chunk(Reread::Yes)? {
            let most_written = context.most_written_before_admission();
            for bytes in self.chunks.data_uri_files().written() {
                let (bytes, ends) = match bytes {
                    FileBytes::Ending(bytes) => (bytes, true),
                    FileBytes::Continuing(bytes) => (bytes, false),
                };
                let mut file = match open.take() {
                    Some(file) => file,
                    None => OpenFile {
                        production: context.produce()?,
                        length: 0,
                    },
                };
                write_within(file.production.as_mut(), bytes, most_written)?;
                file.length = file.length.saturating_add(ObjectBytes::length(bytes));
                if ends {
                    let kept_whole = file.production.kept_whole().is_ok();
                    let kept = file.production.finished();
                    if kept_whole
                        && !(self.written_last_first.room_for_one_more()
                            && self
                                .written_last_first
                                .holds_beside_its_items(KEPT_FILE_BYTES)
                            && self.written_last_first.pushed(WrittenFile {
                                kept,
                                length: file.length,
                            }))
                    {
                        context.reached_silently(Limit::RegeneratedReadingMemory);
                    }
                } else {
                    open = Some(file);
                }
            }
            self.chunks.data_uri_files().let_go();
            for view in View::ALL {
                self.chunks.output(view).let_go_of(Ready::Every);
            }
            if open.is_none() && self.written_last_first.len() > 0 {
                break;
            }
        }
        self.written_last_first.reverse_from(0);
        Ok(self.written_last_first.len() > 0)
    }
}
