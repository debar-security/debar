use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::held_bytes::{HeldBytes, Pieces};
use crate::module::{ModuleError, PartBytes};
use crate::object::{Object, ReadingCharged};
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::{Content, StreamWindow, measure};
use crate::pdf::javascript::{ScriptPiece, ScriptWalk, gathered_scripts};
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_streams::{
    Decoding, FoundObjects, ObjectStreamLayout, ObjectStreams, ObjectText, object_stream_layout,
    pulls_of,
};
use crate::pdf::objects::{Home, Mark, ObjectTable, PdfObject, StreamBounds};
use crate::pdf::page_text::PageTextOf;
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::declared_length;
use crate::pulled::{
    Pull, PullFactory, Reading, Regenerated, WindowSource, most_reading_state_bytes_of, pull_into,
};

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
    pub streams: &'d mut ObjectStreams<'o>,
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
        let measured = measure(
            &window,
            filters,
            context.room_to_decode(),
            context.room_to_produce(),
        )?;
        let window = window.resuming_at(measured.retry_points, measured.decoding_holds);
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
                    let held = (window.length <= context.room_to_produce())
                        .then(|| self.held_window(&window))
                        .and_then(|bytes| context.hold(bytes).ok())
                        .map(Rc::new);
                    self.keep_object_stream(
                        held,
                        window.decoded_again(&[]),
                        window.length,
                        layout,
                        context,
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
                let mut held = measured.held;
                let mut kept = None;
                if let Some(layout) = layout {
                    let whole = match held.take() {
                        Some(pieces) => contiguous_within_the_room(pieces, context),
                        None => decoded_within_the_room(&window, through_filters, length, context)?,
                    };
                    kept = whole
                        .and_then(|bytes| context.hold(bytes).ok())
                        .map(Rc::new);
                    self.keep_object_stream(
                        kept.clone(),
                        window.decoded_again(through_filters),
                        length,
                        layout,
                        context,
                    )?;
                }
                if context.admit_a_part(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                if let Some(bytes) = kept {
                    return Ok(held_elsewhere(
                        bytes,
                        0,
                        length,
                        wants_page_text,
                        context.work(),
                    ));
                }
                let decoding_again =
                    || -> Box<dyn Pull + 'o> { window.decoding(through_filters, Reading::Again) };
                let part =
                    kept_from_pieces_or_a_reading_again(held, &decoding_again, length, context)?;
                kept_part(part, wants_page_text, context)
            }
        })
    }

    fn keep_object_stream(
        &mut self,
        held: Option<Rc<HeldBytes>>,
        decoding: Decoding<'o>,
        length: u64,
        layout: ObjectStreamLayout,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let mut found = FoundObjects {
            table: self.table,
            signs: self.signs,
            work: context.work(),
        };
        if let Some(bytes) = held {
            return self.streams.add_held(bytes, layout, &mut found);
        }
        let Some(reading_charged) = context.regenerated_reading_charged(
            most_reading_state_bytes_of(length, decoding.source_holds()),
        ) else {
            return Ok(());
        };
        self.streams
            .add_decoded_again(decoding, length, layout, &mut found, reading_charged)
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
    ) -> Result<Extracted<'o>, ModuleError> {
        let (text, start, size) = match object.home {
            Home::Document => (
                ScriptText::Document(self.document.object().clone()),
                object.start,
                object.size,
            ),
            Home::ObjectStream(stream) => {
                match self
                    .streams
                    .text_of(stream, object.start, object.size, None, context)?
                {
                    None => return Ok(Extracted::Nothing),
                    Some(ObjectText::InAHeldStream { bytes, .. }) => {
                        (ScriptText::ObjectStream(bytes), object.start, object.size)
                    }
                    Some(ObjectText::Copied { bytes, .. }) => {
                        let length = bytes.length();
                        (ScriptText::ObjectStream(Rc::new(bytes)), 0, length)
                    }
                    Some(ObjectText::DecodedAgain { decoding, length }) => {
                        let Some(reading_charged) = context.regenerated_reading_charged(
                            most_reading_state_bytes_of(length, decoding.source_holds()),
                        ) else {
                            return Ok(Extracted::Nothing);
                        };
                        (
                            ScriptText::DecodedAgain {
                                decoding,
                                length,
                                work: context.work(),
                                reading_charged,
                            },
                            0,
                            length,
                        )
                    }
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
                reading_charged,
            } => {
                let produced =
                    DocumentBytes::new(decoded_again(decoding, *length, work, reading_charged));
                let gathered = gathered_scripts(&produced, start, size, room, &mut admitted);
                produced.take_failure()?;
                gathered
            }
            ScriptText::ObjectStream(bytes) => {
                gathered_scripts(bytes.as_slice(), start, size, room, &mut admitted)
            }
        };
        let wants_page_text = object.marks.has(Mark::Contents);
        let length = gathered.held.as_ref().map_or(gathered.length, |bytes| {
            ObjectBytes::length(bytes.as_slice())
        });
        if length == 0 {
            return Ok(Extracted::Nothing);
        }
        if context.admit_a_part(length).is_err() {
            return Ok(Extracted::Nothing);
        }
        let scripts_again = scripts_pulled(text, start, size, gathered.pieces);
        let part = match gathered.held {
            Some(bytes) => {
                kept_from_bytes_or_a_reading_again(bytes, &scripts_again, length, context)?
            }
            None => kept_from_a_reading_again(scripts_again().as_mut(), length, context)?,
        };
        Ok(kept_part(part, wants_page_text, context))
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
                let document = self.document.object().clone();
                let (start, size) = (object.start, object.size);
                PageText::Wanted(Box::new(move || {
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
            context.room_to_decode(),
            context,
        )?;
        let wants_page_text = object.marks.has(Mark::Contents);
        let part = match text {
            None => return Ok(Extracted::Nothing),
            Some(ObjectText::InAHeldStream {
                bytes,
                start,
                length,
            }) => {
                return Ok(held_elsewhere(
                    bytes,
                    start,
                    length,
                    wants_page_text,
                    context.work(),
                ));
            }
            Some(ObjectText::Copied { bytes }) => {
                if context.admit_a_part(bytes.length()).is_err() {
                    return Ok(Extracted::Nothing);
                }
                kept_from_held(bytes, context)?
            }
            Some(ObjectText::DecodedAgain { decoding, length }) => {
                if context.admit_a_part(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                kept_from_a_reading_again(decoding.started().as_mut(), length, context)?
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

fn contiguous_within_the_room(pieces: Pieces, context: &ModuleContext) -> Option<Vec<u8>> {
    let pieces_and_their_copy = pieces.capacity().saturating_add(pieces.length());
    let _charged_while_copied = context.charge(pieces_and_their_copy)?;
    Some(pieces.into_contiguous())
}

fn decoded_within_the_room(
    window: &StreamWindow<'_>,
    filters: &[crate::pdf::objects::Filter],
    length: u64,
    context: &ModuleContext,
) -> Result<Option<Vec<u8>>, InputError> {
    let Some(_charged_while_decoded) = context.charge(length) else {
        return Ok(None);
    };
    let mut decoding = window.decoding(filters, Reading::Again);
    let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
    while decoding.pull(&mut bytes)? {}
    let produced_again = ObjectBytes::length(bytes.as_slice());
    if produced_again != length {
        return Err(InputError::ChangedWhileScanned(
            FileChange::ProducedAgainAtAnotherLength {
                measured: length,
                produced_again,
            },
        ));
    }
    Ok(Some(bytes))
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

fn held_elsewhere<'o>(
    text: Rc<HeldBytes>,
    offset: u64,
    length: u64,
    wants_page_text: bool,
    work: WorkMeter,
) -> Extracted<'o> {
    let page_text = if wants_page_text {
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

enum Kept {
    Part(Rc<dyn ObjectBytes>),
    Refused,
}

fn kept_from_pieces_or_a_reading_again<'o>(
    pieces: Option<Pieces>,
    again: &dyn Fn() -> Box<dyn Pull + 'o>,
    measured_length: u64,
    context: &mut ModuleContext,
) -> Result<Kept, ModuleError> {
    let Some(pieces) = pieces else {
        return kept_from_a_reading_again(again().as_mut(), measured_length, context);
    };
    match context.hold_pieces(pieces) {
        Ok(held) => {
            let length = held.length();
            let mut production = context.produce()?;
            held.moved_into(production.as_mut(), context.most_written_before_admission())?;
            Ok(admitted(production.finished(), length, context))
        }
        Err(not_held) => {
            drop(not_held);
            kept_from_a_reading_again(again().as_mut(), measured_length, context)
        }
    }
}

fn kept_from_bytes_or_a_reading_again<'o>(
    bytes: Vec<u8>,
    again: &dyn Fn() -> Box<dyn Pull + 'o>,
    measured_length: u64,
    context: &mut ModuleContext,
) -> Result<Kept, ModuleError> {
    match context.hold(bytes) {
        Ok(held) => kept_from_held(held, context),
        Err(not_held) => {
            drop(not_held);
            kept_from_a_reading_again(again().as_mut(), measured_length, context)
        }
    }
}

fn kept_from_held(held: HeldBytes, context: &mut ModuleContext) -> Result<Kept, ModuleError> {
    let length = held.length();
    let mut production = context.produce()?;
    held.written_then_freed(production.as_mut(), context.most_written_before_admission())?;
    Ok(admitted(production.finished(), length, context))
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

#[derive(Clone)]
enum ScriptText<'o> {
    Document(Object<'o>),
    ObjectStream(Rc<HeldBytes>),
    DecodedAgain {
        decoding: Decoding<'o>,
        length: u64,
        work: WorkMeter,
        reading_charged: ReadingCharged,
    },
}

fn decoded_again<'o>(
    decoding: &Decoding<'o>,
    length: u64,
    work: &WorkMeter,
    reading_charged: &ReadingCharged,
) -> Object<'o> {
    Object::regenerable(
        Box::new(Regenerated::new(
            pulls_of(decoding),
            length,
            decoding.source_holds(),
        )),
        work.clone(),
        reading_charged.clone(),
    )
}

fn scripts_pulled(text: ScriptText<'_>, start: u64, size: u64, pieces: u64) -> PullFactory<'_> {
    Box::new(move || {
        let source = match &text {
            ScriptText::Document(document) => {
                ScriptSource::Document(Box::new(DocumentBytes::reading_again(document.clone())))
            }
            ScriptText::DecodedAgain {
                decoding,
                length,
                work,
                reading_charged,
            } => ScriptSource::Document(Box::new(DocumentBytes::reading_again(decoded_again(
                decoding,
                *length,
                work,
                reading_charged,
            )))),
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
    Document(Box<DocumentBytes<'o>>),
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
                    document.as_ref(),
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
