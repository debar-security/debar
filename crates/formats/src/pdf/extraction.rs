use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::held_bytes::HeldBytes;
use crate::module::PartBytes;
use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::{Content, StreamWindow, measure};
use crate::pdf::javascript::{ScriptPiece, ScriptWalk, gathered_scripts};
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_streams::{
    Decoding, FoundObjects, ObjectStreamLayout, ObjectStreams, ObjectText, object_stream_layout,
    pulls_of,
};
use crate::pdf::objects::{Home, Mark, ObjectTable, PdfObject, StreamBounds};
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
    Held(HeldBytes),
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
            _ => self.whole_object(&object, context),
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
        let layout = layout.filter(|_| {
            matches!(
                measured.verdict.object_stream,
                Some(Content::Raw | Content::Decoded { .. })
            )
        });
        let wants_page_text = object.marks.has(Mark::Contents);
        Ok(match measured.verdict.scanned {
            Content::Nothing => {
                let _ = context.admit(0);
                Extracted::Nothing
            }
            Content::Raw => {
                if let Some(layout) = layout {
                    let held = (window.length <= context.room_to_produce())
                        .then(|| self.held_window(&window))
                        .and_then(|bytes| context.hold(bytes).ok())
                        .map(Rc::new);
                    self.keep_object_stream(
                        held,
                        window.decoded_again(&[]),
                        window.length,
                        layout,
                        context.work(),
                    )?;
                }
                if context.admit(length).is_err() {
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
                let mut held = measured.held;
                let mut kept = None;
                if let Some(layout) = layout {
                    if held.is_none() && length <= context.room_to_produce() {
                        held = held_decoding(&window, through_filters)?;
                    }
                    match held.take().map(|bytes| context.hold(bytes)) {
                        Some(Ok(charged)) => kept = Some(Rc::new(charged)),
                        Some(Err(bytes)) => held = Some(bytes),
                        None => {}
                    }
                    self.keep_object_stream(
                        kept.clone(),
                        window.decoded_again(through_filters),
                        length,
                        layout,
                        context.work(),
                    )?;
                }
                if context.admit(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                if kept.is_none() && held.is_none() && length <= context.room_to_produce_a_part() {
                    held = held_decoding(&window, through_filters)?;
                }
                let held = match (kept, held) {
                    (Some(bytes), _) => Held::Kept(bytes),
                    (None, Some(bytes)) => Held::ForThePart(bytes),
                    (None, None) => Held::Not,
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

    fn keep_object_stream(
        &mut self,
        held: Option<Rc<HeldBytes>>,
        decoding: Decoding<'o>,
        length: u64,
        layout: ObjectStreamLayout,
        work: WorkMeter,
    ) -> Result<(), InputError> {
        let mut found = FoundObjects {
            table: self.table,
            signs: self.signs,
            work,
        };
        match held {
            Some(bytes) => self.streams.add_held(bytes, layout, &mut found),
            None => self
                .streams
                .add_decoded_again(decoding, length, layout, &mut found),
        }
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
        let (text, start, size) = match object.home {
            Home::Document => (
                ScriptText::Document(self.document.object().clone()),
                object.start,
                object.size,
            ),
            Home::ObjectStream(stream) => {
                match self.streams.text_of(
                    stream,
                    object.start,
                    object.size,
                    context.room_to_produce(),
                    context,
                )? {
                    None => return Ok(Extracted::Nothing),
                    Some(ObjectText::InAHeldStream { bytes, .. }) => {
                        (ScriptText::ObjectStream(bytes), object.start, object.size)
                    }
                    Some(ObjectText::Copied { bytes, .. }) => {
                        let length = bytes.length();
                        (ScriptText::ObjectStream(Rc::new(bytes)), 0, length)
                    }
                    Some(ObjectText::DecodedAgain { decoding, length }) => (
                        ScriptText::DecodedAgain {
                            decoding,
                            length,
                            work: context.work(),
                        },
                        0,
                        length,
                    ),
                }
            }
        };
        let room = context.room_to_produce_a_part();
        let mut admitted = |so_far: u64| context.admit(so_far).is_ok();
        let gathered = match &text {
            ScriptText::Document(_) => {
                gathered_scripts(self.document, start, size, room, &mut admitted)
            }
            ScriptText::DecodedAgain {
                decoding,
                length,
                work,
            } => {
                let produced = DocumentBytes::new(decoded_again(decoding, *length, work));
                let gathered = gathered_scripts(&produced, start, size, room, &mut admitted);
                produced.take_failure()?;
                gathered
            }
            ScriptText::ObjectStream(bytes) => {
                gathered_scripts(bytes.as_slice(), start, size, room, &mut admitted)
            }
        };
        Ok(match gathered.held {
            Some(bytes) => {
                held_scripts(bytes, &text, object, start, size, gathered.pieces, context)
            }
            None => {
                regenerated_scripts(&text, object, start, size, gathered.length, gathered.pieces)
            }
        })
    }

    fn whole_object(
        &mut self,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, InputError> {
        if context.admit(0).is_err() {
            return Ok(Extracted::Nothing);
        }
        let Home::ObjectStream(stream) = object.home else {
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
            return Ok(Extracted::Part {
                bytes: PartBytes::Window {
                    offset: self.header.saturating_add(object.start),
                    length: object.size,
                },
                page_text,
            });
        };
        let text = self.streams.text_of(
            stream,
            object.start,
            object.size,
            context.room_to_produce_a_part(),
            context,
        )?;
        Ok(match text {
            None => Extracted::Nothing,
            Some(ObjectText::InAHeldStream {
                bytes,
                start,
                length,
            }) => held_elsewhere(bytes, start, length, object, context.work()),
            Some(ObjectText::Copied { bytes, decoding }) => Extracted::Part {
                bytes: PartBytes::Produced(bytes.into_vec()),
                page_text: decoded_again_page_text(&decoding, object),
            },
            Some(ObjectText::DecodedAgain { decoding, length }) => {
                let page_text = decoded_again_page_text(&decoding, object);
                Extracted::Part {
                    bytes: PartBytes::Regenerable(Box::new(Regenerated::new(
                        pulls_of(&decoding),
                        length,
                    ))),
                    page_text,
                }
            }
        })
    }
}

fn decoded_again_page_text<'o>(decoding: &Decoding<'o>, object: &PdfObject) -> PageText<'o> {
    if !object.marks.has(Mark::Contents) {
        return PageText::NotWanted;
    }
    let text = pulls_of(decoding);
    PageText::Regenerated(Box::new(move || Box::new(PageTextOf::new(text()))))
}

fn stored_page_text<'o>(window: &StreamWindow<'o>, wanted: bool) -> PageText<'o> {
    if !wanted {
        return PageText::NotWanted;
    }
    let reread = window.clone();
    PageText::Regenerated(Box::new(move || {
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

enum Held {
    Kept(Rc<HeldBytes>),
    ForThePart(Vec<u8>),
    Not,
}

fn decoded_part<'o>(
    window: &StreamWindow<'o>,
    filters: &[crate::pdf::objects::Filter],
    length: u64,
    held: Held,
    wants_page_text: bool,
    context: &ModuleContext,
) -> Extracted<'o> {
    match held {
        Held::Kept(bytes) => {
            let page_text = if wants_page_text {
                page_text_read_again(Object::shared(Rc::clone(&bytes), context.work()), 0, length)
            } else {
                PageText::NotWanted
            };
            Extracted::Part {
                bytes: PartBytes::HeldElsewhere {
                    bytes,
                    offset: 0,
                    length,
                },
                page_text,
            }
        }
        Held::ForThePart(bytes) => {
            let held_text = (wants_page_text
                && length <= context.room_to_produce_a_part()
                && length.saturating_mul(2) <= context.room_to_produce())
            .then(|| context.hold(page_text_of(&bytes)).ok())
            .flatten();
            let page_text = match held_text {
                Some(text) => PageText::Held(text),
                None if wants_page_text => regenerated_page_text(window, filters),
                None => PageText::NotWanted,
            };
            Extracted::Part {
                bytes: PartBytes::Produced(bytes),
                page_text,
            }
        }
        Held::Not => {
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
    }
}

fn regenerated_page_text<'o>(
    window: &StreamWindow<'o>,
    filters: &[crate::pdf::objects::Filter],
) -> PageText<'o> {
    let decoding = window.regenerating(filters);
    PageText::Regenerated(Box::new(move || Box::new(PageTextOf::new(decoding()))))
}

fn page_text_read_again(text: Object<'_>, offset: u64, length: u64) -> PageText<'_> {
    PageText::Regenerated(Box::new(move || {
        Box::new(PageTextOf::new(Box::new(WindowSource::new(
            text.clone(),
            offset,
            length,
            Reading::Again,
        ))))
    }))
}

fn held_elsewhere<'o>(
    text: Rc<HeldBytes>,
    offset: u64,
    length: u64,
    object: &PdfObject,
    work: WorkMeter,
) -> Extracted<'o> {
    let page_text = if object.marks.has(Mark::Contents) {
        page_text_read_again(Object::shared(Rc::clone(&text), work), offset, length)
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: PartBytes::HeldElsewhere {
            bytes: text,
            offset,
            length,
        },
        page_text,
    }
}

#[derive(Clone)]
enum ScriptText<'o> {
    Document(Object<'o>),
    ObjectStream(Rc<HeldBytes>),
    DecodedAgain {
        decoding: Decoding<'o>,
        length: u64,
        work: WorkMeter,
    },
}

fn decoded_again<'o>(decoding: &Decoding<'o>, length: u64, work: &WorkMeter) -> Object<'o> {
    Object::regenerable(
        Box::new(Regenerated::new(pulls_of(decoding), length)),
        work.clone(),
    )
}

fn regenerated_scripts<'o>(
    text: &ScriptText<'o>,
    object: &PdfObject,
    start: u64,
    size: u64,
    length: u64,
    pieces: u64,
) -> Extracted<'o> {
    if length == 0 {
        return Extracted::Nothing;
    }
    let page_text = if object.marks.has(Mark::Contents) {
        let scripts = scripts_pulled(text.clone(), start, size, pieces);
        PageText::Regenerated(Box::new(move || Box::new(PageTextOf::new(scripts()))))
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: PartBytes::Regenerable(Box::new(Regenerated::new(
            scripts_pulled(text.clone(), start, size, pieces),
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
            ScriptText::DecodedAgain {
                decoding,
                length,
                work,
            } => ScriptSource::Document(DocumentBytes::reading_again(decoded_again(
                decoding, *length, work,
            ))),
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
    ObjectStream(Rc<HeldBytes>),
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

fn held_scripts<'o>(
    bytes: Vec<u8>,
    text: &ScriptText<'o>,
    object: &PdfObject,
    start: u64,
    size: u64,
    pieces: u64,
    context: &ModuleContext,
) -> Extracted<'o> {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if bytes.is_empty() || length > context.room_to_produce_a_part() {
        return Extracted::Nothing;
    }
    let wants_page_text = object.marks.has(Mark::Contents);
    let held_text = (wants_page_text && length.saturating_mul(2) <= context.room_to_produce())
        .then(|| context.hold(page_text_of(&bytes)).ok())
        .flatten();
    let page_text = match held_text {
        Some(text) => PageText::Held(text),
        None if wants_page_text => {
            let scripts = scripts_pulled(text.clone(), start, size, pieces);
            PageText::Regenerated(Box::new(move || Box::new(PageTextOf::new(scripts()))))
        }
        None => PageText::NotWanted,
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
        PageText::Held(bytes) => Some(PartBytes::Produced(bytes.into_vec())),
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
