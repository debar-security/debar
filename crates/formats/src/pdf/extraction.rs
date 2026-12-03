use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::module::PartBytes;
use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::{Content, StreamWindow, measure};
use crate::pdf::javascript::{ScriptPiece, ScriptWalk, gathered_scripts};
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_streams::{
    DecodedAgain, ObjectStreamBytes, ObjectStreamLayout, ObjectStreams, object_stream_layout,
};
use crate::pdf::objects::{Filter, Home, Mark, ObjectTable, PdfObject, StreamBounds};
use crate::pdf::page_text::{PageTextOf, page_text_of};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::declared_length;
use crate::pulled::{Pull, PullFactory, PulledWhole, Reading, Regenerated, WindowSource, pull_all};

const SCRIPT_BYTES_PER_PULL: u64 = 64 * 1024;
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
    Held(Vec<u8>),
    Regenerated(PullFactory<'o>),
}

pub enum Extracted<'o> {
    Nothing,
    Part {
        bytes: PartBytes<'o>,
        page_text: PageText<'o>,
    },
}

pub struct Extraction<'d, 'o> {
    pub document: &'d DocumentBytes<'o>,
    pub header: u64,
    pub table: &'d mut ObjectTable,
    pub streams: &'d mut ObjectStreams<'o>,
    pub signs: &'d mut DocumentSigns,
}

impl<'o> Extraction<'_, 'o> {
    pub fn extract(
        &mut self,
        index: usize,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, InputError> {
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
            _ => Ok(self.whole_object(&object, context)),
        }
    }

    fn stream(
        &mut self,
        index: usize,
        object: &PdfObject,
        stream: StreamBounds,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, InputError> {
        let dictionary_length = stream.start.saturating_sub(object.start);
        let length = self.stream_length(index, object, stream, dictionary_length);
        if length == 0 {
            return Ok(Extracted::Nothing);
        }
        let layout = object_stream_layout(self.document, object.start, dictionary_length);
        let window = StreamWindow {
            document: self.document.object().clone(),
            offset: stream.start,
            length,
        };
        let filters = object.filters.as_slice();
        let measured = measure(
            &window,
            filters,
            context.room_to_decode(),
            context.room_to_produce(),
        )?;
        if let Some(needed) = measured.verdict.needed_beyond_the_limit {
            let _ = context.admit(needed);
        }
        if let (Some(layout), Some(content)) = (layout, measured.verdict.object_stream) {
            self.object_stream(layout, content, &window, filters, measured.held.as_ref())?;
        }
        let wants_page_text = object.marks.has(Mark::Contents);
        Ok(match measured.verdict.scanned {
            Content::Nothing => {
                let _ = context.admit(0);
                Extracted::Nothing
            }
            Content::Raw => {
                if context.admit(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                let page_text = if wants_page_text {
                    let reread = window.clone();
                    PageText::Regenerated(Box::new(move || {
                        Box::new(PageTextOf::new(Box::new(WindowSource::new(
                            reread.document.clone(),
                            reread.offset,
                            reread.length,
                            Reading::Again,
                        ))))
                    }))
                } else {
                    PageText::NotWanted
                };
                Extracted::Part {
                    bytes: PartBytes::Window {
                        offset: self.header.saturating_add(stream.start),
                        length,
                    },
                    page_text,
                }
            }
            Content::Decoded { through, length } => {
                if context.admit(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                let through_filters = filters.get(..through).unwrap_or_default();
                let held = match measured.held {
                    Some(bytes) => Some(bytes),
                    None if length <= context.room_to_produce() => {
                        held_decoding(&window, through_filters)?
                    }
                    None => None,
                };
                decoded_part(
                    &window,
                    through_filters,
                    length,
                    held,
                    wants_page_text,
                    context,
                )
            }
        })
    }

    fn object_stream(
        &mut self,
        layout: ObjectStreamLayout,
        content: Content,
        window: &StreamWindow<'o>,
        filters: &[Filter],
        decoded_whole: Option<&Vec<u8>>,
    ) -> Result<(), InputError> {
        let (through, length) = match content {
            Content::Nothing => return Ok(()),
            Content::Raw => (0, window.length),
            Content::Decoded { through, length } => (through, length),
        };
        let through_filters = filters.get(..through).unwrap_or_default();
        let held = match (content, decoded_whole) {
            _ if !self.streams.holds(length) => None,
            (Content::Raw, _) => Some(self.held_window(window)),
            (_, Some(bytes)) => Some(bytes.clone()),
            (_, None) => held_decoding(window, through_filters)?,
        };
        match held {
            Some(bytes) => self.streams.add_held(bytes, layout, self.table, self.signs),
            None => self.streams.add_decoded_again(
                DecodedAgain {
                    window: window.clone(),
                    filters: through_filters.to_vec(),
                    length,
                },
                layout,
                self.table,
                self.signs,
            )?,
        }
        Ok(())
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
            &*self.streams,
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

    fn held_window(&self, window: &StreamWindow<'o>) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.document.copy(window.offset, window.length, &mut bytes);
        bytes
    }

    fn scripts(
        &mut self,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, InputError> {
        let room = context.room_to_produce();
        let mut admitted = |so_far: u64| context.admit(so_far).is_ok();
        let (text, gathered) = match object.home {
            Home::Document => (
                ScriptText::Document(self.document.object().clone()),
                gathered_scripts(
                    self.document,
                    object.start,
                    object.size,
                    room,
                    &mut admitted,
                ),
            ),
            Home::ObjectStream(stream) => match self.streams.bytes(stream) {
                None => return Ok(Extracted::Nothing),
                Some(ObjectStreamBytes::Held(text)) => {
                    let gathered = gathered_scripts(
                        text.as_slice(),
                        object.start,
                        object.size,
                        room,
                        &mut admitted,
                    );
                    (ScriptText::ObjectStream(text), gathered)
                }
                Some(ObjectStreamBytes::DecodedAgain(text)) => {
                    let searched = DocumentBytes::reading_again(text.clone());
                    let gathered =
                        gathered_scripts(&searched, object.start, object.size, room, &mut admitted);
                    searched.take_failure()?;
                    (ScriptText::Document(text), gathered)
                }
            },
        };
        Ok(match gathered.held {
            Some(bytes) => held_part(bytes, object, context),
            None => regenerated_scripts(&text, object, gathered.length, gathered.pieces),
        })
    }

    fn whole_object(&mut self, object: &PdfObject, context: &mut ModuleContext) -> Extracted<'o> {
        if context.admit(0).is_err() {
            return Extracted::Nothing;
        }
        match object.home {
            Home::Document => {
                let page_text = if object.marks.has(Mark::Contents) {
                    let document = self.document.object().clone();
                    let (start, size) = (object.start, object.size);
                    PageText::Regenerated(Box::new(move || {
                        Box::new(PageTextOf::new(Box::new(WindowSource::new(
                            document.clone(),
                            start,
                            size,
                            Reading::Again,
                        ))))
                    }))
                } else {
                    PageText::NotWanted
                };
                Extracted::Part {
                    bytes: PartBytes::Window {
                        offset: self.header.saturating_add(object.start),
                        length: object.size,
                    },
                    page_text,
                }
            }
            Home::ObjectStream(stream) => {
                let Some(text) = self.streams.bytes(stream) else {
                    return Extracted::Nothing;
                };
                let text_length = match &text {
                    ObjectStreamBytes::Held(bytes) => Searchable::length(bytes.as_slice()),
                    ObjectStreamBytes::DecodedAgain(bytes) => bytes.length(),
                };
                let end = object.start.saturating_add(object.size).min(text_length);
                let length = end.saturating_sub(object.start);
                if length == 0 {
                    return Extracted::Nothing;
                }
                in_an_object_stream(text, object.start, length, object)
            }
        }
    }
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

fn held_decoding(
    window: &StreamWindow<'_>,
    filters: &[crate::pdf::objects::Filter],
) -> Result<Option<Vec<u8>>, InputError> {
    let mut decoding = window.decoding(filters, Reading::Again);
    Ok(match pull_all(decoding.as_mut(), u64::MAX)? {
        PulledWhole::Held(bytes) => Some(bytes),
        PulledWhole::Measured(_) => None,
    })
}

fn decoded_part<'o>(
    window: &StreamWindow<'o>,
    filters: &[crate::pdf::objects::Filter],
    length: u64,
    held: Option<Vec<u8>>,
    wants_page_text: bool,
    context: &ModuleContext,
) -> Extracted<'o> {
    if let Some(bytes) = held {
        let doubled = u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        let page_text = if !wants_page_text {
            PageText::NotWanted
        } else if doubled <= context.room_to_produce() {
            PageText::Held(page_text_of(&bytes))
        } else {
            regenerated_page_text(window, filters)
        };
        return Extracted::Part {
            bytes: PartBytes::Produced(bytes),
            page_text,
        };
    }
    let page_text = if wants_page_text {
        regenerated_page_text(window, filters)
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: PartBytes::Regenerable(Box::new(Regenerated::new(
            window.regenerating(filters),
            length,
        ))),
        page_text,
    }
}

fn regenerated_page_text<'o>(
    window: &StreamWindow<'o>,
    filters: &[crate::pdf::objects::Filter],
) -> PageText<'o> {
    let decoding = window.regenerating(filters);
    PageText::Regenerated(Box::new(move || Box::new(PageTextOf::new(decoding()))))
}

fn in_an_object_stream<'o>(
    text: ObjectStreamBytes<'o>,
    offset: u64,
    length: u64,
    object: &PdfObject,
) -> Extracted<'o> {
    let reread = match &text {
        ObjectStreamBytes::Held(bytes) => Object::shared(Rc::clone(bytes)),
        ObjectStreamBytes::DecodedAgain(bytes) => bytes.clone(),
    };
    let page_text = if object.marks.has(Mark::Contents) {
        PageText::Regenerated(Box::new(move || {
            Box::new(PageTextOf::new(Box::new(WindowSource::new(
                reread.clone(),
                offset,
                length,
                Reading::Again,
            ))))
        }))
    } else {
        PageText::NotWanted
    };
    let bytes = match text {
        ObjectStreamBytes::Held(bytes) => PartBytes::HeldElsewhere {
            bytes,
            offset,
            length,
        },
        ObjectStreamBytes::DecodedAgain(bytes) => match bytes.window(offset, length) {
            Some(window) => PartBytes::Regenerable(Box::new(window)),
            None => return Extracted::Nothing,
        },
    };
    Extracted::Part { bytes, page_text }
}

#[derive(Clone)]
enum ScriptText<'o> {
    Document(Object<'o>),
    ObjectStream(Rc<Vec<u8>>),
}

fn regenerated_scripts<'o>(
    text: &ScriptText<'o>,
    object: &PdfObject,
    length: u64,
    pieces: u64,
) -> Extracted<'o> {
    if length == 0 {
        return Extracted::Nothing;
    }
    let page_text = if object.marks.has(Mark::Contents) {
        let scripts = scripts_pulled(text.clone(), object.start, object.size, pieces);
        PageText::Regenerated(Box::new(move || Box::new(PageTextOf::new(scripts()))))
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: PartBytes::Regenerable(Box::new(Regenerated::new(
            scripts_pulled(text.clone(), object.start, object.size, pieces),
            length,
        ))),
        page_text,
    }
}

fn scripts_pulled(text: ScriptText<'_>, start: u64, size: u64, pieces: u64) -> PullFactory<'_> {
    Box::new(move || {
        let source = match &text {
            ScriptText::Document(document) => {
                ScriptSource::Document(DocumentBytes::reading_again(document.clone()))
            }
            ScriptText::ObjectStream(bytes) => ScriptSource::ObjectStream(Rc::clone(bytes)),
        };
        Box::new(ScriptsPull {
            source,
            walk: ScriptWalk::new(start, size),
            pieces_left: pieces,
            current: None,
        })
    })
}

enum ScriptSource<'o> {
    Document(DocumentBytes<'o>),
    ObjectStream(Rc<Vec<u8>>),
}

struct ScriptsPull<'o> {
    source: ScriptSource<'o>,
    walk: ScriptWalk,
    pieces_left: u64,
    current: Option<(ScriptPiece, u64)>,
}

impl Pull for ScriptsPull<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let pulled = match &self.source {
            ScriptSource::Document(document) => {
                let pulled = pull_scripts(
                    document,
                    &mut self.walk,
                    &mut self.pieces_left,
                    &mut self.current,
                    into,
                );
                document.take_failure()?;
                pulled
            }
            ScriptSource::ObjectStream(bytes) => pull_scripts(
                bytes.as_slice(),
                &mut self.walk,
                &mut self.pieces_left,
                &mut self.current,
                into,
            ),
        };
        Ok(pulled)
    }
}

fn pull_scripts<T: Searchable + ?Sized>(
    text: &T,
    walk: &mut ScriptWalk,
    pieces_left: &mut u64,
    current: &mut Option<(ScriptPiece, u64)>,
    into: &mut Vec<u8>,
) -> bool {
    loop {
        if let Some((piece, written)) = current
            && *written < piece.length()
        {
            let most = piece
                .length()
                .saturating_sub(*written)
                .min(SCRIPT_BYTES_PER_PULL);
            piece.write(text, *written, most, into);
            *written = written.saturating_add(most);
            return true;
        }
        if *pieces_left == 0 {
            return false;
        }
        let Some(piece) = walk.next_piece(text) else {
            return false;
        };
        *pieces_left = pieces_left.saturating_sub(1);
        *current = Some((piece, 0));
    }
}

fn held_part<'o>(bytes: Vec<u8>, object: &PdfObject, context: &ModuleContext) -> Extracted<'o> {
    if bytes.is_empty()
        || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > context.room_to_produce()
    {
        return Extracted::Nothing;
    }
    let page_text = if object.marks.has(Mark::Contents) {
        PageText::Held(page_text_of(&bytes))
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: PartBytes::Produced(bytes),
        page_text,
    }
}

pub fn page_text_bytes(
    page_text: PageText<'_>,
    most_held: u64,
) -> Result<Option<PartBytes<'_>>, InputError> {
    Ok(match page_text {
        PageText::NotWanted => None,
        PageText::Held(bytes) => Some(PartBytes::Produced(bytes)),
        PageText::Regenerated(factory) => {
            let mut text = factory();
            match pull_all(text.as_mut(), most_held)? {
                PulledWhole::Held(bytes) => Some(PartBytes::Produced(bytes)),
                PulledWhole::Measured(length) => Some(PartBytes::Regenerable(Box::new(
                    Regenerated::new(factory, length),
                ))),
            }
        }
    })
}
