use std::rc::Rc;

use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::byte_store::released_unfinished;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::{Content, Keeping, StreamWindow, measure, pulled_into};
use crate::pdf::javascript::scripts_written;
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_streams::{
    FoundObjects, KeptObjectStream, MemberText, ObjectStreamLayout, ObjectStreams,
    object_stream_layout,
};
use crate::pdf::objects::{Filter, Home, Mark, ObjectTable, PdfObject, StreamBounds};
use crate::pdf::page_text::PageTextOf;
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::declared_length;
use crate::pulled::{Pull, PullFactory, Reading, WindowSource, pull_into};

const DUMPED_FOR: [Mark; 9] = [
    Mark::Contents,
    Mark::Flate,
    Mark::Dct,
    Mark::AsciiHex,
    Mark::Ascii85,
    Mark::EmbeddedFile,
    Mark::JavaScript,
    Mark::OpenAction,
    Mark::LaunchAction,
];

pub enum PageText<'o> {
    NotWanted,
    Wanted(PullFactory<'o>),
}

pub enum Extracted<'o> {
    Nothing,
    Refused,
    Part {
        bytes: PartBytes<'o>,
        page_text: PageText<'o>,
    },
}

pub struct Extraction<'d, 'o> {
    pub document: &'d DocumentBytes<'o>,
    pub header: u64,
    pub table: &'d mut ObjectTable,
    pub streams: &'d mut ObjectStreams,
    pub signs: &'d mut DocumentSigns,
}

impl<'o> Extraction<'_, 'o> {
    pub fn extract(
        &mut self,
        index: usize,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let Some(object) = self.table.get(index).cloned() else {
            return Ok(Extracted::Nothing);
        };
        if !dumped(&object) {
            return Ok(Extracted::Nothing);
        }
        match (object.home, object.stream) {
            (Home::Document, Some(stream)) if object.marks.has(Mark::Stream) => {
                self.stream(index, &object, stream, context)
            }
            _ if object.marks.has(Mark::JavaScript) => self.scripts(&object, context),
            _ => self.whole_object(&object, context),
        }
    }

    fn stream(
        &mut self,
        index: usize,
        object: &PdfObject,
        stream: StreamBounds,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let dictionary_length = stream.start.saturating_sub(object.start);
        let length = self.stream_length(index, object, stream, dictionary_length);
        if length == 0 {
            return Ok(Extracted::Nothing);
        }
        let layout = object_stream_layout(self.document, object.start, dictionary_length);
        let window = StreamWindow::new(self.document.object().clone(), stream.start, length);
        let filters = object.filters.as_slice();
        let mut keeping = if layout.is_some() {
            Keeping::AnObjectStream(context.keep_auxiliary_content())
        } else {
            Keeping::APart
        };
        let measured = measure(&window, filters, &mut keeping, context)?;
        let window = window.resuming_at(measured.retry_points);
        if let Some(needed) = measured.verdict.needed_beyond_the_limit {
            context.charge_noting_any_refusal(needed);
        }
        let layout = layout.filter(|_| {
            matches!(
                measured.verdict.object_stream,
                Some(Content::Raw | Content::Decoded { .. })
            )
        });
        let wants_page_text = object.marks.has(Mark::Contents);
        Ok(match measured.verdict.scanned {
            Content::Nothing => {
                context.charge_noting_any_refusal(0);
                Extracted::Nothing
            }
            Content::Raw => {
                if let Some(layout) = layout {
                    self.streams.add_in_the_document(
                        self.document.object(),
                        window.offset,
                        window.length,
                        layout,
                        &mut FoundObjects {
                            table: self.table,
                            signs: self.signs,
                            work: context.work(),
                        },
                    )?;
                }
                if context.admit_a_part(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                Extracted::Part {
                    bytes: PartBytes::Window {
                        offset: self.header.saturating_add(stream.start),
                        length,
                    },
                    page_text: stored_page_text(&window, wants_page_text),
                }
            }
            Content::Decoded { through, length } => {
                let through_filters = filters.get(..through).unwrap_or_default();
                let Some(layout) = layout else {
                    let kept = if let Some(kept) = measured.kept {
                        Kept::Part(kept)
                    } else {
                        if context.admit_a_part(length).is_err() {
                            return Ok(Extracted::Nothing);
                        }
                        let mut again = window.decoding(through_filters, Reading::Again);
                        kept_from_a_reading_again(again.as_mut(), length, context)?
                    };
                    if context.admit_a_part(length).is_err() {
                        return Ok(Extracted::Nothing);
                    }
                    return Ok(kept_part(kept, wants_page_text, context));
                };
                let decoded = DecodedObjectStream {
                    window: &window,
                    through_filters,
                    length,
                    layout,
                };
                self.object_stream_decoded(&decoded, measured.kept, keeping, context)?
                    .map_or(Extracted::Nothing, |unit| {
                        kept_part(Kept::Part(unit), wants_page_text, context)
                    })
            }
        })
    }

    fn object_stream_decoded(
        &mut self,
        decoded: &DecodedObjectStream<'_>,
        measured: Option<Rc<dyn ObjectBytes>>,
        keeping: Keeping,
        context: &mut ModuleContext,
    ) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
        let kept = match (measured, keeping) {
            (Some(unit), Keeping::AnObjectStream(charge)) => {
                Some(KeptObjectStream::new(unit, charge))
            }
            (None, measuring) | (Some(_), measuring @ Keeping::APart) => {
                drop(measuring);
                object_stream_decoded_again(
                    decoded.window,
                    decoded.through_filters,
                    decoded.length,
                    context,
                )?
            }
        };
        let Some(kept) = kept else {
            context.reached(Limit::LargestScan);
            return Ok(None);
        };
        let unit = kept.unit();
        self.streams.add_kept(
            kept,
            decoded.layout,
            &mut FoundObjects {
                table: self.table,
                signs: self.signs,
                work: context.work(),
            },
        )?;
        if context.admit_a_part(decoded.length).is_err() {
            return Ok(None);
        }
        Ok(Some(unit))
    }

    fn stream_length(
        &self,
        index: usize,
        object: &PdfObject,
        stream: StreamBounds,
        dictionary_length: u64,
    ) -> u64 {
        let declared = declared_length(
            self.document,
            self.table,
            index,
            object.start,
            dictionary_length,
        );
        let mut length = declared.min(stream.size);
        if !object.marks.has(Mark::Flate) && length == 0 {
            length = stream.size;
            let mut last = object.start.saturating_add(stream.size).checked_sub(1);
            if length > 0 {
                match last.and_then(|at| self.document.byte(at)) {
                    Some(b'\n') => {
                        last = last.and_then(|at| at.checked_sub(1));
                        length = length.saturating_sub(1);
                        if length > 0 && last.and_then(|at| self.document.byte(at)) == Some(b'\r') {
                            length = length.saturating_sub(1);
                        }
                    }
                    Some(b'\r') => length = length.saturating_sub(1),
                    _ => {}
                }
            }
        } else if stream.size > length.saturating_add(2) {
            length = stream.size;
        }
        if length == 0 {
            length = stream.size;
        }
        length
    }

    fn scripts(
        &mut self,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let mut production = context.produce()?;
        let most_written = context.most_written_before_admission();
        let work = context.work();
        let mut admitting = |so_far: u64| context.admit(so_far).is_ok();
        let length = match object.home {
            Home::Document => scripts_written(
                self.document,
                object.start,
                object.size,
                &mut admitting,
                production.as_mut(),
                most_written,
            )?,
            Home::ObjectStream(stream) => {
                match self.streams.text_of(stream, object.start, object.size) {
                    None => 0,
                    Some(MemberText::InTheDocument { offset, length }) => scripts_written(
                        self.document,
                        offset,
                        length,
                        &mut admitting,
                        production.as_mut(),
                        most_written,
                    )?,
                    Some(MemberText::Kept(member)) => {
                        let member_length = member.length();
                        let text = DocumentBytes::new(Object::kept(member, work));
                        let written = scripts_written(
                            &text,
                            0,
                            member_length,
                            &mut admitting,
                            production.as_mut(),
                            most_written,
                        )?;
                        text.take_failure()?;
                        written
                    }
                }
            }
        };
        self.document.take_failure()?;
        if length == 0 || context.admit_a_part(length).is_err() {
            return Ok(Extracted::Nothing);
        }
        let part = admitted(production.finished(), length, context);
        Ok(kept_part(part, object.marks.has(Mark::Contents), context))
    }

    fn whole_object(
        &mut self,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        if context.admit(0).is_err() {
            return Ok(Extracted::Nothing);
        }
        let Home::ObjectStream(stream) = object.home else {
            let page_text = if object.marks.has(Mark::Contents) {
                page_text_read_again(self.document.object().clone(), object.start, object.size)
            } else {
                PageText::NotWanted
            };
            return Ok(Extracted::Part {
                bytes: PartBytes::Window {
                    offset: self.header.saturating_add(object.start),
                    length: object.size,
                },
                page_text,
            });
        };
        let wants_page_text = object.marks.has(Mark::Contents);
        let part = match self.streams.text_of(stream, object.start, object.size) {
            None => return Ok(Extracted::Nothing),
            Some(MemberText::Kept(member)) => Kept::Part(member),
            Some(MemberText::InTheDocument { offset, length }) => {
                let mut copied = WindowSource::new(
                    self.document.object().clone(),
                    offset,
                    length,
                    Reading::First,
                );
                kept_from_a_reading_again(&mut copied, length, context)?
            }
        };
        Ok(kept_part(part, wants_page_text, context))
    }
}

fn stored_page_text<'o>(window: &StreamWindow<'o>, wanted: bool) -> PageText<'o> {
    if !wanted {
        return PageText::NotWanted;
    }
    let reread = window.clone();
    PageText::Wanted(Box::new(move || {
        Box::new(PageTextOf::new(Box::new(WindowSource::new(
            reread.document.clone(),
            reread.offset,
            reread.length,
            Reading::Again,
        ))))
    }))
}

fn dumped(object: &PdfObject) -> bool {
    let marks = object.marks;
    if marks.has(Mark::Uri) {
        return false;
    }
    let raw_stream = marks.has(Mark::Stream) && !marks.has(Mark::HasFilters);
    if !raw_stream && !marks.any_of(&DUMPED_FOR) {
        return false;
    }
    !marks.has(Mark::Image) || marks.has(Mark::Dct)
}

fn page_text_read_again(text: Object<'_>, offset: u64, length: u64) -> PageText<'_> {
    PageText::Wanted(Box::new(move || {
        Box::new(PageTextOf::new(Box::new(WindowSource::new(
            text.clone(),
            offset,
            length,
            Reading::Again,
        ))))
    }))
}

enum Kept {
    Part(Rc<dyn ObjectBytes>),
    Refused,
}

fn kept_from_a_pull(
    source: &mut dyn Pull,
    context: &mut ModuleContext,
) -> Result<Kept, ModuleError> {
    let (part, length) = pulled_into_the_store(source, context)?;
    Ok(admitted(part, length, context))
}

fn kept_from_a_reading_again(
    source: &mut dyn Pull,
    measured_length: u64,
    context: &mut ModuleContext,
) -> Result<Kept, ModuleError> {
    let (part, length) = pulled_into_the_store(source, context)?;
    if length != measured_length {
        return Err(ModuleError::Input(InputError::ChangedWhileScanned(
            FileChange::ProducedAgainAtAnotherLength {
                measured: measured_length,
                produced_again: length,
            },
        )));
    }
    Ok(admitted(part, length, context))
}

fn pulled_into_the_store(
    source: &mut dyn Pull,
    context: &mut ModuleContext,
) -> Result<(Rc<dyn ObjectBytes>, u64), ModuleError> {
    let mut production = context.produce()?;
    let length = pull_into(
        source,
        production.as_mut(),
        context.most_written_before_admission(),
    )?;
    Ok((production.finished(), length))
}

fn admitted(part: Rc<dyn ObjectBytes>, length: u64, context: &mut ModuleContext) -> Kept {
    if part.length() < length && context.admit_a_part(length).is_err() {
        return Kept::Refused;
    }
    Kept::Part(part)
}

fn kept_part<'o>(part: Kept, wants_page_text: bool, context: &ModuleContext) -> Extracted<'o> {
    let Kept::Part(part) = part else {
        return Extracted::Refused;
    };
    let page_text = if wants_page_text {
        let length = part.length();
        page_text_read_again(Object::kept(Rc::clone(&part), context.work()), 0, length)
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: PartBytes::Kept(part),
        page_text,
    }
}

pub enum PageTextBytes<'o> {
    NotWanted,
    Refused,
    Kept(PartBytes<'o>),
}

pub fn page_text_bytes<'o>(
    page_text: PageText<'o>,
    context: &mut ModuleContext,
) -> Result<PageTextBytes<'o>, ModuleError> {
    let PageText::Wanted(factory) = page_text else {
        return Ok(PageTextBytes::NotWanted);
    };
    let mut text = factory();
    Ok(match kept_from_a_pull(text.as_mut(), context)? {
        Kept::Part(part) => PageTextBytes::Kept(PartBytes::Kept(part)),
        Kept::Refused => PageTextBytes::Refused,
    })
}

struct DecodedObjectStream<'w> {
    window: &'w StreamWindow<'w>,
    through_filters: &'w [Filter],
    length: u64,
    layout: ObjectStreamLayout,
}

fn object_stream_decoded_again(
    window: &StreamWindow<'_>,
    filters: &[Filter],
    measured_length: u64,
    context: &ModuleContext,
) -> Result<Option<KeptObjectStream>, ModuleError> {
    let mut keeping = Keeping::AnObjectStream(context.keep_auxiliary_content());
    let mut production = context.produce()?;
    let mut again = window.decoding(filters, Reading::Again);
    let produced_again = pulled_into(
        again.as_mut(),
        production.as_mut(),
        &mut keeping,
        context.most_written_before_admission(),
    )?;
    if produced_again != measured_length {
        return Err(ModuleError::Input(InputError::ChangedWhileScanned(
            FileChange::ProducedAgainAtAnotherLength {
                measured: measured_length,
                produced_again,
            },
        )));
    }
    match keeping {
        Keeping::AnObjectStream(charge) if production.length() == measured_length => {
            Ok(Some(KeptObjectStream::new(production.finished(), charge)))
        }
        Keeping::AnObjectStream(_) | Keeping::APart => {
            released_unfinished(production);
            Ok(None)
        }
    }
}
