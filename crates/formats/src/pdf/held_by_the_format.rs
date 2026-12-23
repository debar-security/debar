use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::{Production, released_unfinished};
use crate::context::ModuleContext;
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::extraction::Extraction;
use crate::pdf::javascript::{ScriptStrings, ScriptsWriter};
use crate::pdf::objects::{Home, Mark};
use crate::pdf::page_text::PageTextOf;
use crate::pdf::syntax::{MembersWalk, ObjectReader, ObjectsHeld, read_member};
use crate::pulled::{Pull as _, Reading, WindowSource};

#[derive(Default)]
struct PageContents {
    ever_wanted: RefCell<Vec<bool>>,
    waiting: RefCell<BinaryHeap<Reverse<usize>>>,
}

impl PageContents {
    fn want(&self, index: usize) {
        let mut ever_wanted = self.ever_wanted.borrow_mut();
        if ever_wanted.len() <= index {
            ever_wanted.resize(index.saturating_add(1), false);
        }
        if let Some(wanted) = ever_wanted.get_mut(index)
            && !std::mem::replace(wanted, true)
        {
            self.waiting.borrow_mut().push(Reverse(index));
        }
    }

    fn take_next(&self) -> Option<usize> {
        self.waiting.borrow_mut().pop().map(|Reverse(index)| index)
    }
}

struct ObjectStreamRead<'o> {
    part: PartByTheFormat,
    text: DocumentBytes<'o>,
    walk: MembersWalk,
}

#[derive(Clone)]
pub enum PartByTheFormat {
    InTheDocument { offset: u64, length: u64 },
    Kept(Rc<dyn ObjectBytes>),
}

#[derive(Default)]
pub struct HeldByTheFormat<'o> {
    page_contents: PageContents,
    pub pages_reader: ObjectReader,
    page_text: Option<Object<'o>>,
    object_stream: Option<ObjectStreamRead<'o>>,
}

impl<'o> Extraction<'_, 'o> {
    pub fn page_content(&self, id: u32) -> bool {
        let found = self.table.find_last(id).filter(|index| {
            self.table
                .get(*index)
                .is_some_and(|object| object.home == Home::Document)
        });
        if let Some(index) = found {
            self.held.page_contents.want(index);
        }
        found.is_some()
    }

    pub fn keep_for_its_page_text(&mut self, part: &PartByTheFormat, context: &ModuleContext) {
        self.held.page_text = self.text_of_a_part(part, context);
    }

    pub fn keep_for_its_objects(
        &mut self,
        part: PartByTheFormat,
        objects: ObjectsHeld,
        context: &ModuleContext,
    ) {
        let Some(text) = self.text_of_a_part(&part, context) else {
            return;
        };
        self.held.object_stream = Some(ObjectStreamRead {
            part,
            text: DocumentBytes::new(text),
            walk: MembersWalk::over(objects),
        });
    }

    fn text_of_a_part(
        &self,
        part: &PartByTheFormat,
        context: &ModuleContext,
    ) -> Option<Object<'o>> {
        let work = context.work_beyond_the_reference()?;
        match part {
            PartByTheFormat::Kept(bytes) => {
                let bytes: Rc<dyn ObjectBytes + 'o> = Rc::<dyn ObjectBytes>::clone(bytes);
                Some(Object::kept(bytes, work))
            }
            PartByTheFormat::InTheDocument { offset, length } => self
                .document
                .object()
                .clone()
                .read_again_and_metered_by(work)
                .window(offset.checked_sub(self.header)?, *length),
        }
    }

    pub fn next_held(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        if let Some(text) = self.held.page_text.take()
            && let Some(part) = page_text_of(text, context)?
        {
            return Ok(Some(part));
        }
        while let Some(mut stream) = self.held.object_stream.take() {
            let member = match stream.walk.next(&stream.text) {
                Ok(Some(member)) => member,
                Ok(None) => return Ok(None),
                Err(_) => {
                    context.reached_beyond_the_reference(Limit::DamagedStructure);
                    return Ok(None);
                }
            };
            let every_page_found = Cell::new(true);
            let names = read_member(&stream.text, member.start, member.end, &|id| {
                every_page_found.set(every_page_found.get() && self.page_content(id));
            });
            if !every_page_found.get() {
                context.reached_beyond_the_reference(Limit::NotBuilt);
            }
            let failure = stream.text.take_failure().map_err(ModuleError::Input);
            if contained_beyond_the_reference(FoundBy::DebarAlone, failure, context)?.is_none() {
                return Ok(None);
            }
            let length = member.end.saturating_sub(member.start);
            let part = if names.of_a_script {
                scripts_in(
                    &stream.text,
                    (member.start, length),
                    &ScriptStrings::AsStored,
                    context,
                )?
            } else if names.of_an_action {
                stream.part.member(member.start, length)
            } else {
                None
            };
            self.held.object_stream = Some(stream);
            if part.is_some() {
                return Ok(part);
            }
        }
        Ok(None)
    }

    pub fn next_page_text(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        while let Some(index) = self.held.page_contents.take_next() {
            if let Some(limit) = context.no_place_beyond_the_reference() {
                context.reached_beyond_the_reference(limit);
                return Ok(None);
            }
            let connected_by_the_reference = self.table.get(index).is_none_or(|object| {
                object.marks.has(Mark::Contents) && object.marks.has(Mark::Stream)
            });
            if connected_by_the_reference {
                continue;
            }
            if let Some(content) = self.page_content_by_the_format(index, context)? {
                let text = self.text_of_a_part(&content, context);
                if let Some(text) = text
                    && let Some(part) = page_text_of(text, context)?
                {
                    return Ok(Some(part));
                }
            }
        }
        Ok(None)
    }
}

impl PartByTheFormat {
    fn member<'o>(&self, start: u64, length: u64) -> Option<PartBytes<'o>> {
        match self {
            Self::InTheDocument { offset, .. } => Some(PartBytes::Window {
                offset: offset.saturating_add(start),
                length,
            }),
            Self::Kept(bytes) => {
                let member = KeptWindow::of(bytes, start, length)?;
                Some(PartBytes::Kept(Rc::new(member)))
            }
        }
    }
}

impl From<PartByTheFormat> for PartBytes<'_> {
    fn from(part: PartByTheFormat) -> Self {
        match part {
            PartByTheFormat::InTheDocument { offset, length } => Self::Window { offset, length },
            PartByTheFormat::Kept(bytes) => Self::Kept(bytes),
        }
    }
}

fn page_text_of<'o>(
    text: Object<'_>,
    context: &mut ModuleContext,
) -> Result<Option<PartBytes<'o>>, ModuleError> {
    let length = text.length();
    let mut source = PageTextOf::new(Box::new(WindowSource::new(text, 0, length, Reading::Again)));
    written_beyond_the_reference(context, |production| {
        let mut fresh = Vec::new();
        while source.pull(&mut fresh)? {
            production.write(&fresh)?;
            fresh.clear();
        }
        Ok(())
    })
}

pub fn scripts_in<'o>(
    text: &DocumentBytes<'_>,
    (start, length): (u64, u64),
    strings: &ScriptStrings,
    context: &mut ModuleContext,
) -> Result<Option<PartBytes<'o>>, ModuleError> {
    let Some(work) = context.work_beyond_the_reference() else {
        return Ok(None);
    };
    written_beyond_the_reference(context, |production| {
        ScriptsWriter {
            admitted: &mut |_| true,
            production,
            most_written: u64::MAX,
            strings,
            work: &work,
        }
        .write_from(text, start, length)?;
        text.take_failure()?;
        Ok(())
    })
}

fn written_beyond_the_reference<'o>(
    context: &mut ModuleContext,
    write: impl FnOnce(&mut dyn Production) -> Result<(), ModuleError>,
) -> Result<Option<PartBytes<'o>>, ModuleError> {
    if let Some(limit) = context.no_place_beyond_the_reference() {
        context.reached_beyond_the_reference(limit);
        return Ok(None);
    }
    let produced = context
        .produce_beyond_the_reference()
        .map_err(ModuleError::from)
        .and_then(|mut production| match write(production.as_mut()) {
            Ok(()) => Ok(production.finished()),
            Err(error) => {
                released_unfinished(production);
                Err(error)
            }
        });
    let kept = contained_beyond_the_reference(FoundBy::DebarAlone, produced, context)?;
    Ok(kept.filter(|bytes| bytes.length() > 0).map(PartBytes::Kept))
}

#[cfg(test)]
mod tests {
    use super::PageContents;

    #[test]
    fn each_wanted_object_is_taken_once_lowest_first_however_late_it_is_wanted() {
        let contents = PageContents::default();
        for index in [200, 3, 64, 3] {
            contents.want(index);
        }
        assert_eq!(contents.take_next(), Some(3));
        assert_eq!(contents.take_next(), Some(64));
        contents.want(5);
        contents.want(64);
        assert_eq!(contents.take_next(), Some(5));
        assert_eq!(contents.take_next(), Some(200));
        assert_eq!(contents.take_next(), None);
    }
}
