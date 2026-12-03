use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::held_bytes::{ChargedRoom, HeldBytes};
use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filters::Decoded;
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_dictionary::read_object;
use crate::pdf::objects::{Home, ObjectTable, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::{ObjectStreamText, length_object_value};
use crate::pdf::tokens::{
    dictionary_int, dictionary_value, is_digit, read_count, structure_space_forward,
};
use crate::pulled::{Pull, PullFactory, Regenerated};

const OBJECT_STREAM_TYPE: &[u8] = b"/Type/ObjStm";
const FIRST_KEY: &[u8] = b"/First";
const LENGTH_KEY: &[u8] = b"/Length";
const COUNT_KEY: &[u8] = b"/N";
const UNREADABLE: i32 = -1;

pub type Decoding<'o> = Rc<dyn Fn() -> Box<dyn Decoded + 'o> + 'o>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectStreamLayout {
    first: u64,
    count: u64,
}

pub fn object_stream_layout<T: Searchable + ?Sized>(
    document: &T,
    dictionary_start: u64,
    dictionary_length: u64,
) -> Option<ObjectStreamLayout> {
    let length = i64::try_from(dictionary_length).ok()?;
    dictionary_value(document, dictionary_start, length, OBJECT_STREAM_TYPE)?;
    let first = dictionary_int(document, dictionary_start, length, FIRST_KEY);
    if first == UNREADABLE {
        return None;
    }
    if dictionary_int(document, dictionary_start, length, LENGTH_KEY) == UNREADABLE {
        return None;
    }
    let count = dictionary_int(document, dictionary_start, length, COUNT_KEY);
    if count == UNREADABLE {
        return None;
    }
    Some(ObjectStreamLayout {
        first: widened(first),
        count: widened(count),
    })
}

fn widened(value: i32) -> u64 {
    u64::from_le_bytes(i64::from(value).to_le_bytes())
}

#[derive(Default)]
pub struct ObjectStreams<'o> {
    streams: Vec<Stream<'o>>,
    serving: Option<KeptServing<'o>>,
}

enum Stream<'o> {
    Held(Rc<HeldBytes>),
    DecodedAgain(DecodedAgain<'o>),
}

struct DecodedAgain<'o> {
    decoding: Decoding<'o>,
    length: u64,
    length_values: Vec<(u64, u64)>,
}

struct Serving<'o> {
    stream: usize,
    decoding: Box<dyn Decoded + 'o>,
    at: u64,
    ahead: Vec<u8>,
}

struct KeptServing<'o> {
    serving: Serving<'o>,
    charged: ChargedRoom,
}

pub enum ObjectText<'o> {
    InAHeldStream {
        bytes: Rc<HeldBytes>,
        start: u64,
        length: u64,
    },
    Copied {
        bytes: HeldBytes,
        decoding: Decoding<'o>,
    },
    DecodedAgain {
        decoding: Decoding<'o>,
        length: u64,
    },
}

impl ObjectStreamText for ObjectStreams<'_> {
    fn length_value(&self, stream: usize, start: u64, size: u64) -> Option<u64> {
        match self.streams.get(stream)? {
            Stream::Held(bytes) => length_object_value(bytes.as_slice(), start, size),
            Stream::DecodedAgain(decoded) => decoded
                .length_values
                .binary_search_by_key(&start, |(object_start, _)| *object_start)
                .ok()
                .and_then(|found| decoded.length_values.get(found))
                .map(|(_, value)| *value),
        }
    }
}

impl<'o> ObjectStreams<'o> {
    pub fn add_held(
        &mut self,
        content: Rc<HeldBytes>,
        layout: ObjectStreamLayout,
        table: &mut ObjectTable,
        signs: &mut DocumentSigns,
    ) {
        let stream = self.streams.len();
        objects_within(
            content.as_slice(),
            layout,
            stream,
            table,
            signs,
            |_, _, _| {},
        );
        self.streams.push(Stream::Held(content));
    }

    pub fn add_decoded_again(
        &mut self,
        decoding: Decoding<'o>,
        length: u64,
        layout: ObjectStreamLayout,
        table: &mut ObjectTable,
        signs: &mut DocumentSigns,
    ) -> Result<(), InputError> {
        let stream = self.streams.len();
        let text = DocumentBytes::new(Object::regenerable(
            Box::new(Regenerated::new(pulls_of(&decoding), length)),
            WorkMeter::unlimited(),
        ));
        let mut length_values = Vec::new();
        objects_within(&text, layout, stream, table, signs, |text, start, size| {
            if let Some(value) = length_object_value(text, start, size) {
                length_values.push((start, value));
            }
        });
        text.take_failure()?;
        self.streams.push(Stream::DecodedAgain(DecodedAgain {
            decoding,
            length,
            length_values,
        }));
        Ok(())
    }

    pub fn text_of(
        &mut self,
        stream: usize,
        start: u64,
        size: u64,
        context: &ModuleContext,
    ) -> Result<Option<ObjectText<'o>>, InputError> {
        let (whole, decoding) = match self.streams.get(stream) {
            None => return Ok(None),
            Some(Stream::Held(bytes)) => (bytes.length(), None),
            Some(Stream::DecodedAgain(decoded)) => {
                (decoded.length, Some(Rc::clone(&decoded.decoding)))
            }
        };
        let length = start.saturating_add(size).min(whole).saturating_sub(start);
        if length == 0 {
            return Ok(None);
        }
        let Some(decoding) = decoding else {
            let Some(Stream::Held(bytes)) = self.streams.get(stream) else {
                return Ok(None);
            };
            return Ok(Some(ObjectText::InAHeldStream {
                bytes: Rc::clone(bytes),
                start,
                length,
            }));
        };
        let serving = self
            .serving
            .take()
            .filter(|kept| kept.serving.stream == stream)
            .map(KeptServing::released);
        let window = window_of(Rc::clone(&decoding), start, length);
        if length > context.room_to_produce() {
            self.serving = serving.and_then(|serving| serving.kept_within(context));
            return Ok(Some(ObjectText::DecodedAgain {
                decoding: window,
                length,
            }));
        }
        let mut serving = serving.unwrap_or_else(|| Serving {
            stream,
            decoding: decoding(),
            at: 0,
            ahead: Vec::new(),
        });
        let copied = context.hold(serving.copy(start, length, &decoding)?);
        self.serving = serving.kept_within(context);
        Ok(Some(match copied {
            Ok(bytes) => ObjectText::Copied {
                bytes,
                decoding: window,
            },
            Err(_) => ObjectText::DecodedAgain {
                decoding: window,
                length,
            },
        }))
    }
}

impl<'o> KeptServing<'o> {
    fn released(self) -> Serving<'o> {
        let Self { serving, charged } = self;
        drop(charged);
        serving
    }
}

impl<'o> Serving<'o> {
    fn kept_within(mut self, context: &ModuleContext) -> Option<KeptServing<'o>> {
        let decoder = self.decoding.kept_bytes();
        let ahead = u64::try_from(self.ahead.capacity()).unwrap_or(u64::MAX);
        if let Some(charged) = context.charge(decoder.saturating_add(ahead)) {
            return Some(KeptServing {
                serving: self,
                charged,
            });
        }
        self.ahead = Vec::new();
        let charged = context.charge(decoder)?;
        Some(KeptServing {
            serving: self,
            charged,
        })
    }

    fn copy(
        &mut self,
        start: u64,
        length: u64,
        decoding: &Decoding<'o>,
    ) -> Result<Vec<u8>, InputError> {
        let end = start.saturating_add(length);
        let mut chunk = std::mem::take(&mut self.ahead);
        let mut chunk_start = self.at.saturating_sub(Searchable::length(chunk.as_slice()));
        if start < chunk_start {
            self.decoding = decoding();
            self.at = 0;
            chunk.clear();
            chunk_start = 0;
        }
        let mut copied = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
        loop {
            let chunk_end = chunk_start.saturating_add(Searchable::length(chunk.as_slice()));
            let from = start
                .saturating_add(Searchable::length(copied.as_slice()))
                .max(chunk_start);
            let to = end.min(chunk_end);
            if from < to {
                copied.extend_from_slice(within(&chunk, chunk_start, from, to));
            }
            if to == end {
                self.ahead = within(&chunk, chunk_start, end, chunk_end).to_vec();
                return Ok(copied);
            }
            chunk.clear();
            chunk_start = self.at;
            if !self.decoding.pull(&mut chunk)? {
                return Err(InputError::BeyondTheEnd {
                    offset: start,
                    wanted: length,
                    length: self.at,
                });
            }
            self.at = self.at.saturating_add(Searchable::length(chunk.as_slice()));
        }
    }
}

fn within(chunk: &[u8], chunk_start: u64, from: u64, to: u64) -> &[u8] {
    let from = usize::try_from(from.saturating_sub(chunk_start)).unwrap_or(usize::MAX);
    let to = usize::try_from(to.saturating_sub(chunk_start)).unwrap_or(usize::MAX);
    chunk.get(from..to).unwrap_or_default()
}

pub fn pulls_of<'o>(decoding: &Decoding<'o>) -> PullFactory<'o> {
    let decoding = Rc::clone(decoding);
    Box::new(move || decoding())
}

fn window_of(decoding: Decoding<'_>, start: u64, length: u64) -> Decoding<'_> {
    Rc::new(move || {
        Box::new(WindowOfTheDecoding {
            decoding: decoding(),
            left_to_skip: start,
            left_to_take: length,
        })
    })
}

struct WindowOfTheDecoding<'o> {
    decoding: Box<dyn Decoded + 'o>,
    left_to_skip: u64,
    left_to_take: u64,
}

impl Decoded for WindowOfTheDecoding<'_> {
    fn kept_bytes(&self) -> u64 {
        self.decoding.kept_bytes()
    }
}

impl Pull for WindowOfTheDecoding<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let mut fresh = Vec::new();
        while self.left_to_take > 0 {
            fresh.clear();
            if !self.decoding.pull(&mut fresh)? {
                return Ok(false);
            }
            let pulled = Searchable::length(fresh.as_slice());
            let skipped = pulled.min(self.left_to_skip);
            self.left_to_skip = self.left_to_skip.saturating_sub(skipped);
            let taken = pulled.saturating_sub(skipped).min(self.left_to_take);
            if taken == 0 {
                continue;
            }
            self.left_to_take = self.left_to_take.saturating_sub(taken);
            let from = usize::try_from(skipped).unwrap_or(usize::MAX);
            let to = from.saturating_add(usize::try_from(taken).unwrap_or(0));
            into.extend_from_slice(fresh.get(from..to).unwrap_or_default());
            return Ok(true);
        }
        Ok(false)
    }
}

fn objects_within<T: Searchable + ?Sized>(
    content: &T,
    layout: ObjectStreamLayout,
    stream: usize,
    table: &mut ObjectTable,
    signs: &mut DocumentSigns,
    mut found_at: impl FnMut(&T, u64, u64),
) {
    let length = Searchable::length(content);
    if layout.first == 0 || length == 0 || layout.count == 0 || layout.first >= length {
        return;
    }
    let mut pair = 0u64;
    let mut found = 0u64;
    for _ in 0..layout.count {
        if table.is_full() {
            return;
        }
        let Some(object) = next_in_stream(content, layout, &mut pair, &mut found) else {
            return;
        };
        let Some(index) = table.push(
            object.id,
            object.start,
            object.size,
            Home::ObjectStream(stream),
        ) else {
            return;
        };
        read_object(content, table, index, signs);
        found_at(content, object.start, object.size);
    }
}

struct InStream {
    id: u32,
    start: u64,
    size: u64,
}

fn next_in_stream<T: Searchable + ?Sized>(
    content: &T,
    layout: ObjectStreamLayout,
    pair: &mut u64,
    found: &mut u64,
) -> Option<InStream> {
    let length = Searchable::length(content);
    let mut at = *pair;
    let number = read_count(content, at, length.saturating_sub(at))?;
    at = digits_end(content, at);
    at = structure_space_forward(content, at, layout.first);
    let offset = read_count(content, at, length.saturating_sub(at))?;
    if layout.first.checked_add(offset)? > length {
        return None;
    }
    let start = layout.first.checked_add(offset)?;
    *found = found.saturating_add(1);
    at = digits_end(content, at);
    *pair = structure_space_forward(content, at, layout.first);
    let size = if *found < layout.count && at < length {
        let mut next = *pair;
        next = digits_end(content, next);
        next = structure_space_forward(content, next, layout.first);
        let next_offset = read_count(content, next, length.saturating_sub(next))?;
        if next_offset <= offset || layout.first.checked_add(next_offset)? > length {
            return None;
        }
        next_offset.checked_sub(offset)?
    } else {
        length.checked_sub(start)?
    };
    Some(InStream {
        id: object_id(number, 0),
        start,
        size,
    })
}

fn digits_end<T: Searchable + ?Sized>(content: &T, from: u64) -> u64 {
    let length = Searchable::length(content);
    let mut at = from;
    while at < length && is_digit(content.byte_or_nul(at)) {
        at = at.saturating_add(1);
    }
    at
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fmt::Write as _;
    use std::rc::Rc;

    use debar_matching::{ByteWork, WorkMeter};
    use debar_platform::input::InputError;

    use debar_image::ObjectKind;

    use super::{Decoding, ObjectStreamLayout, ObjectStreams};
    use crate::context::{ContextOfTheObject, ModuleContext};
    use crate::held_bytes::{HeldBytes, ProducedBytesHeld};
    use crate::limits::Room;
    use crate::pdf::filters::Decoded;
    use crate::pdf::names::DocumentSigns;
    use crate::pdf::objects::Home;
    use crate::pdf::objects::ObjectTable;
    use crate::pdf::stream_length::ObjectStreamText;
    use crate::pulled::Pull;

    const PIECE: usize = 64 * 1024;

    struct Pieces {
        bytes: Rc<Vec<u8>>,
        at: usize,
        work: WorkMeter,
        emitted: Rc<Cell<u64>>,
    }

    impl Decoded for Pieces {
        fn kept_bytes(&self) -> u64 {
            0
        }
    }

    impl Pull for Pieces {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            let end = self.at.saturating_add(PIECE).min(self.bytes.len());
            if self.at == end {
                return Ok(false);
            }
            self.work.charge_bytes_within_the_budget(
                ByteWork::Decoded,
                u64::try_from(end.saturating_sub(self.at)).unwrap(),
            )?;
            into.extend_from_slice(&self.bytes[self.at..end]);
            self.emitted.set(
                self.emitted
                    .get()
                    .saturating_add(u64::try_from(end.saturating_sub(self.at)).unwrap()),
            );
            self.at = end;
            Ok(true)
        }
    }

    fn counted_decoding(
        stream: Vec<u8>,
        decodings: &Rc<Cell<u32>>,
        emitted: &Rc<Cell<u64>>,
        work: &WorkMeter,
    ) -> Decoding<'static> {
        let bytes = Rc::new(stream);
        let decodings = Rc::clone(decodings);
        let emitted = Rc::clone(emitted);
        let work = work.clone();
        Rc::new(move || {
            decodings.set(decodings.get().saturating_add(1));
            Box::new(Pieces {
                bytes: Rc::clone(&bytes),
                at: 0,
                work: work.clone(),
                emitted: Rc::clone(&emitted),
            })
        })
    }

    fn object_stream(bodies: &[Vec<u8>]) -> (Vec<u8>, ObjectStreamLayout) {
        let mut header = String::new();
        let mut offset = 0usize;
        for (number, body) in (1000..).zip(bodies) {
            write!(header, "{number} {offset} ").unwrap();
            offset = offset.saturating_add(body.len());
        }
        let first = u64::try_from(header.len()).unwrap();
        let mut stream = header.into_bytes();
        for body in bodies {
            stream.extend_from_slice(body);
        }
        let count = u64::try_from(bodies.len()).unwrap();
        (stream, ObjectStreamLayout { first, count })
    }

    struct Found {
        outcome: Result<(), InputError>,
        decodings: u32,
        emitted: u64,
        objects: usize,
        work_spent: u64,
    }

    fn found_decoding_again(bodies: &[Vec<u8>], work: &WorkMeter) -> Found {
        let (stream, layout) = object_stream(bodies);
        let length = u64::try_from(stream.len()).unwrap();
        let decodings = Rc::new(Cell::new(0));
        let emitted = Rc::new(Cell::new(0));
        let mut streams = ObjectStreams::default();
        let mut table = ObjectTable::default();
        let outcome = streams.add_decoded_again(
            counted_decoding(stream, &decodings, &emitted, work),
            length,
            layout,
            &mut table,
            &mut DocumentSigns::default(),
        );
        Found {
            outcome,
            decodings: decodings.get(),
            emitted: emitted.get(),
            objects: table.len(),
            work_spent: work.spent(),
        }
    }

    fn ordinary_objects() -> Vec<Vec<u8>> {
        (0..2000)
            .map(|object| {
                format!("<< /Type /Filler /Number {object} >>{}", " ".repeat(400)).into_bytes()
            })
            .collect()
    }

    fn wide_dictionaries() -> Vec<Vec<u8>> {
        (0..12)
            .map(|object| format!("<< /Number {object} {} >>", " ".repeat(400 * 1024)).into_bytes())
            .collect()
    }

    #[test]
    fn every_decoding_that_finds_the_objects_of_a_stream_is_charged() {
        const PARTS_OF_A_WORK_UNIT: u64 = 1024;
        const PARTS_FOR_A_BYTE_DECODED: u64 = 4;
        let bodies = ordinary_objects();
        let stream_length = u64::try_from(object_stream(&bodies).0.len()).unwrap();

        let found = found_decoding_again(&bodies, &WorkMeter::unlimited());

        assert!(found.outcome.is_ok());
        assert_eq!(found.objects, bodies.len());
        assert!(
            found.decodings > 1 && found.emitted > stream_length,
            "{} decodings emitted {} bytes of a {stream_length}-byte stream",
            found.decodings,
            found.emitted
        );
        assert_eq!(
            found.work_spent,
            found.emitted * PARTS_FOR_A_BYTE_DECODED / PARTS_OF_A_WORK_UNIT,
            "{} decodings emitted {} bytes",
            found.decodings,
            found.emitted
        );
    }

    #[test]
    fn a_stream_decoded_again_many_times_to_find_its_objects_gives_every_object() {
        let bodies = wide_dictionaries();

        let found = found_decoding_again(&bodies, &WorkMeter::unlimited());

        assert!(found.outcome.is_ok());
        assert!(found.decodings > 2, "{} decodings", found.decodings);
        assert_eq!(found.objects, bodies.len());
    }

    #[test]
    fn decodings_to_find_objects_stop_at_the_scan_time_limit() {
        let bodies = ordinary_objects();

        let found = found_decoding_again(&bodies, &WorkMeter::allowing(1));

        assert!(matches!(found.outcome, Err(InputError::WorkSpent)));
    }

    fn length_value_of_the_first_member(bodies: &[&[u8]]) -> [Option<u64>; 2] {
        let bodies: Vec<Vec<u8>> = bodies.iter().map(|body| body.to_vec()).collect();
        let (stream, layout) = object_stream(&bodies);
        let length = u64::try_from(stream.len()).unwrap();
        let mut held = ObjectStreams::default();
        let mut decoded_again = ObjectStreams::default();
        let mut held_table = ObjectTable::default();
        let mut table = ObjectTable::default();
        held.add_held(
            Rc::new(HeldBytes::charged_to(
                &ProducedBytesHeld::default(),
                stream.clone(),
            )),
            layout,
            &mut held_table,
            &mut DocumentSigns::default(),
        );
        let work = WorkMeter::unlimited();
        decoded_again
            .add_decoded_again(
                counted_decoding(
                    stream,
                    &Rc::new(Cell::new(0)),
                    &Rc::new(Cell::new(0)),
                    &work,
                ),
                length,
                layout,
                &mut table,
                &mut DocumentSigns::default(),
            )
            .unwrap();
        [(&held, &held_table), (&decoded_again, &table)].map(|(streams, table)| {
            let member = table.get(0).unwrap();
            assert_eq!(member.home, Home::ObjectStream(0));
            streams.length_value(0, member.start, member.size)
        })
    }

    #[test]
    fn an_indirect_length_in_an_object_stream_is_read_past_the_members_first_token_to_the_streams_end()
     {
        assert_eq!(
            length_value_of_the_first_member(&[b"1 ", b"77 0 R"]),
            [Some(77); 2]
        );
        assert_eq!(length_value_of_the_first_member(&[b"1 "]), [None; 2]);
        assert_eq!(length_value_of_the_first_member(&[b" 1 "]), [Some(1); 2]);
    }

    fn room_of(room_to_produce: u64) -> ModuleContext {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                current_kind: ObjectKind::Pdf,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            &ProducedBytesHeld::default(),
        )
    }

    #[test]
    fn an_object_whose_decoding_ends_before_its_recorded_end_is_a_read_error_never_a_shorter_object()
     {
        let bodies = vec![b"<< /First 1 >>".to_vec(), b"<< /Second 2 >>".to_vec()];
        let (stream, layout) = object_stream(&bodies);
        let measured = u64::try_from(stream.len()).unwrap();
        let shortened = Rc::new(stream[..stream.len() - 8].to_vec());
        let whole = Rc::new(stream);
        let ends_short = Rc::new(Cell::new(false));
        let work = WorkMeter::unlimited();
        let decoding: Decoding<'static> = {
            let ends_short = Rc::clone(&ends_short);
            let work = work.clone();
            Rc::new(move || {
                let bytes = if ends_short.get() { &shortened } else { &whole };
                Box::new(Pieces {
                    bytes: Rc::clone(bytes),
                    at: 0,
                    work: work.clone(),
                    emitted: Rc::new(Cell::new(0)),
                })
            })
        };
        let mut streams = ObjectStreams::default();
        let mut table = ObjectTable::default();
        streams
            .add_decoded_again(
                decoding,
                measured,
                layout,
                &mut table,
                &mut DocumentSigns::default(),
            )
            .unwrap();
        ends_short.set(true);
        let last = table.get(1).unwrap();

        let past_the_decoding = streams.text_of(0, last.start, last.size, &room_of(1 << 20));

        assert!(
            matches!(
                past_the_decoding,
                Err(InputError::BeyondTheEnd { length, .. }) if length == measured - 8
            ),
            "{:?}",
            past_the_decoding.map(|text| text.is_some())
        );
    }
}
