use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::byte_store::{Production, write_within};
use crate::context::{ModuleContext, PartOutcome};
use crate::html::data_uri_files::FileBytes;
use crate::html::output::{Output, Ready};
use crate::html::page_chunks::{PageInChunks, Reread};
use crate::html::page_normaliser::View;
use crate::html::script_normaliser::ScriptBounds;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::object::Object;

pub struct DataUrisOfAPage<'o> {
    chunks: PageInChunks<'o>,
    written: VecDeque<WrittenFile>,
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
    pub fn new(page: Object<'o>, script_bounds: ScriptBounds) -> Self {
        Self {
            chunks: PageInChunks::new(
                page,
                Output::new(),
                Output::new(),
                Output::new(),
                script_bounds,
            ),
            written: VecDeque::new(),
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
            if let Some(file) = self.written.pop_front() {
                if context.admit_a_part(file.length).is_err() {
                    continue;
                }
                self.a_file_handed_on = true;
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
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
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
                    if kept_whole {
                        self.written.push_back(WrittenFile {
                            kept,
                            length: file.length,
                        });
                    }
                } else {
                    open = Some(file);
                }
            }
            self.chunks.data_uri_files().let_go();
            for view in View::ALL {
                self.chunks.output(view).let_go_of(Ready::Every);
            }
            if open.is_none() && !self.written.is_empty() {
                return Ok(true);
            }
        }
        Ok(!self.written.is_empty())
    }
}
