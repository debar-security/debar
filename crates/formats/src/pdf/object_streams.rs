use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::held_bytes::{ChargedRoom, HeldBytes};
use crate::object::{Object, ReadingCharged};
use crate::pdf::document::DocumentBytes;
use crate::pdf::filters::Decoded;
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_dictionary::read_object;
use crate::pdf::objects::{Home, ObjectTable, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::LengthValueWalk;
use crate::pdf::tokens::{
    dictionary_int, dictionary_value, is_digit, read_count, structure_space_forward,
};
use crate::pulled::{Pull, PullFactory, Regenerated, SourceHolds};

const OBJECT_STREAM_TYPE: &[u8] = b"/Type/ObjStm";
const FIRST_KEY: &[u8] = b"/First";
const LENGTH_KEY: &[u8] = b"/Length";
const COUNT_KEY: &[u8] = b"/N";
const UNREADABLE: i32 = -1;

pub type DecodingStart<'o> = Rc<dyn Fn() -> Box<dyn Decoded + 'o> + 'o>;

#[derive(Clone)]
pub struct Decoding<'o> {
    start: DecodingStart<'o>,
    source: SourceHolds,
}

impl<'o> Decoding<'o> {
    pub fn new(start: DecodingStart<'o>, source: SourceHolds) -> Self {
        Self { start, source }
    }

    pub fn started(&self) -> Box<dyn Decoded + 'o> {
        (self.start)()
    }

    pub const fn source_holds(&self) -> SourceHolds {
        self.source
    }
}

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

struct Stream<'o> {
    content: StreamContent<'o>,
}

enum StreamContent<'o> {
    Held(Rc<HeldBytes>),
    DecodedAgain { decoding: Decoding<'o>, length: u64 },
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
    },
    DecodedAgain {
        decoding: Decoding<'o>,
        length: u64,
    },
}

impl<'o> ObjectStreams<'o> {
    pub fn add_held(
        &mut self,
        content: Rc<HeldBytes>,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_>,
    ) -> Result<(), InputError> {
        let text = DocumentBytes::new(Object::shared(Rc::clone(&content), found.work.clone()));
        objects_found_in(&text, layout, self.streams.len(), found);
        text.take_failure()?;
        self.streams.push(Stream {
            content: StreamContent::Held(content),
        });
        Ok(())
    }

    pub fn add_decoded_again(
        &mut self,
        decoding: Decoding<'o>,
        length: u64,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_>,
        reading_charged: ReadingCharged,
    ) -> Result<(), InputError> {
        let text = DocumentBytes::new(Object::regenerable(
            Box::new(Regenerated::new(
                pulls_of(&decoding),
                length,
                decoding.source_holds(),
            )),
            found.work.clone(),
            reading_charged,
        ));
        objects_found_in(&text, layout, self.streams.len(), found);
        text.take_failure()?;
        self.streams.push(Stream {
            content: StreamContent::DecodedAgain { decoding, length },
        });
        Ok(())
    }

    pub fn text_of(
        &mut self,
        stream: usize,
        start: u64,
        size: u64,
        largest_part: Option<u64>,
        context: &ModuleContext,
    ) -> Result<Option<ObjectText<'o>>, InputError> {
        let (whole, decoding) = match self.streams.get(stream).map(|found| &found.content) {
            None => return Ok(None),
            Some(StreamContent::Held(bytes)) => (bytes.length(), None),
            Some(StreamContent::DecodedAgain { decoding, length }) => {
                (*length, Some(decoding.clone()))
            }
        };
        let length = start.saturating_add(size).min(whole).saturating_sub(start);
        if length == 0 {
            return Ok(None);
        }
        let Some(decoding) = decoding else {
            let Some(StreamContent::Held(bytes)) =
                self.streams.get(stream).map(|found| &found.content)
            else {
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
        let window = window_of(decoding.clone(), start, length);
        let room = context.room_to_produce();
        let most_copied = largest_part.map_or(room, |largest| largest.min(room));
        if length > most_copied {
            self.serving = serving.and_then(|serving| serving.kept_within(context));
            return Ok(Some(ObjectText::DecodedAgain {
                decoding: window,
                length,
            }));
        }
        let mut serving = serving.unwrap_or_else(|| Serving {
            stream,
            decoding: decoding.started(),
            at: 0,
            ahead: Vec::new(),
        });
        let copied = context.hold(serving.copy(start, length, &decoding)?);
        self.serving = serving.kept_within(context);
        Ok(Some(match copied {
            Ok(bytes) => ObjectText::Copied { bytes },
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
            self.decoding = decoding.started();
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
    let decoding = decoding.clone();
    Box::new(move || decoding.started())
}

fn window_of(decoding: Decoding<'_>, start: u64, length: u64) -> Decoding<'_> {
    let source = decoding.source_holds().with_its_pull_kept();
    Decoding::new(
        Rc::new(move || {
            Box::new(WindowOfTheDecoding {
                decoding: decoding.started(),
                left_to_skip: start,
                left_to_take: length,
            })
        }),
        source,
    )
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

pub struct FoundObjects<'f> {
    pub table: &'f mut ObjectTable,
    pub signs: &'f mut DocumentSigns,
    pub work: WorkMeter,
}

fn objects_found_in<T: Searchable + ?Sized>(
    text: &T,
    layout: ObjectStreamLayout,
    stream: usize,
    found: &mut FoundObjects<'_>,
) {
    let length = Searchable::length(text);
    if layout.first == 0 || length == 0 || layout.count == 0 || layout.first >= length {
        return;
    }
    let mut pair = 0u64;
    let mut counted = 0u64;
    let mut length_value_walk = LengthValueWalk::new(text);
    for _ in 0..layout.count {
        if found.table.is_full() {
            break;
        }
        let Some(object) =
            next_in_stream(text, layout, &mut pair, &mut counted).filter(|_| !text.refused())
        else {
            break;
        };
        let Some(index) = found.table.push(
            object.id,
            object.start,
            object.size,
            Home::ObjectStream(stream),
        ) else {
            break;
        };
        read_object(text, found.table, index, found.signs);
        if text.refused() {
            break;
        }
        let Some(object) = found.table.get_mut(index) else {
            break;
        };
        if length_value_walk.record(object).is_err() {
            break;
        }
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

    use super::{Decoding, FoundObjects, ObjectStreamLayout, ObjectStreams, ObjectText};
    use crate::context::{ContextOfTheObject, ModuleContext};
    use crate::held_bytes::{HeldBytes, ProducedBytesHeld};
    use crate::limits::Room;
    use crate::pdf::filters::Decoded;
    use crate::pdf::names::DocumentSigns;
    use crate::pdf::objects::Home;
    use crate::pdf::objects::ObjectTable;
    use crate::pdf::searchable::Searchable;
    use crate::pulled::Pull;
    use crate::pulled::SourceHolds;
    use crate::rtf::DEFAULT_DEEPEST_RTF_OBJECT_DATA;

    const PIECE: usize = 64 * 1024;
    const PARTS_OF_A_WORK_UNIT: u64 = 1024;
    const PARTS_FOR_A_BYTE_DECODED: u64 = 4;
    const PARTS_FOR_A_BYTE_READ: u64 = 1;
    const PAGE_READ_AGAIN_EACH_DECODING: u64 = 16 * 1024;
    const LEAST_PARTS_A_READ_COSTS: u64 = 4352;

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
        Decoding::new(
            Rc::new(move || {
                decodings.set(decodings.get().saturating_add(1));
                Box::new(Pieces {
                    bytes: Rc::clone(&bytes),
                    at: 0,
                    work: work.clone(),
                    emitted: Rc::clone(&emitted),
                })
            }),
            SourceHolds::NOTHING,
        )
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
            &mut FoundObjects {
                table: &mut table,
                signs: &mut DocumentSigns::default(),
                work: work.clone(),
            },
            crate::object::ReadingCharged::of_nothing(),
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
    fn every_decoding_that_finds_the_objects_of_a_stream_is_charged_and_so_is_parsing_it() {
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
        let read = stream_length + u64::from(found.decodings - 1) * PAGE_READ_AGAIN_EACH_DECODING;
        let short_last_page = stream_length % PAGE_READ_AGAIN_EACH_DECODING;
        let short_last_page_raised_to_a_whole_read =
            LEAST_PARTS_A_READ_COSTS.saturating_sub(short_last_page * PARTS_FOR_A_BYTE_READ);
        assert_eq!(
            found.work_spent,
            (found.emitted * PARTS_FOR_A_BYTE_DECODED
                + read * PARTS_FOR_A_BYTE_READ
                + short_last_page_raised_to_a_whole_read)
                / PARTS_OF_A_WORK_UNIT,
            "{} decodings emitted {} bytes, and parsing read the {stream_length}-byte stream once, its short last page at the least a read costs, and one page again for each decoding after the first",
            found.decodings,
            found.emitted
        );
    }

    #[test]
    fn finding_the_objects_of_a_held_stream_charges_reading_it() {
        let bodies = ordinary_objects();
        let (stream, layout) = object_stream(&bodies);
        let stream_length = u64::try_from(stream.len()).unwrap();
        let work = WorkMeter::unlimited();
        let mut table = ObjectTable::default();

        ObjectStreams::default()
            .add_held(
                Rc::new(HeldBytes::charged_to(&ProducedBytesHeld::default(), stream)),
                layout,
                &mut FoundObjects {
                    table: &mut table,
                    signs: &mut DocumentSigns::default(),
                    work: work.clone(),
                },
            )
            .unwrap();

        assert_eq!(table.len(), bodies.len());
        assert!(
            work.spent() >= stream_length * PARTS_FOR_A_BYTE_READ / PARTS_OF_A_WORK_UNIT,
            "{} work units parsing a {stream_length}-byte stream",
            work.spent()
        );
    }

    #[test]
    fn finding_the_objects_of_a_held_stream_stops_at_the_scan_time_limit() {
        let (stream, layout) = object_stream(&ordinary_objects());

        let found = ObjectStreams::default().add_held(
            Rc::new(HeldBytes::charged_to(&ProducedBytesHeld::default(), stream)),
            layout,
            &mut FoundObjects {
                table: &mut ObjectTable::default(),
                signs: &mut DocumentSigns::default(),
                work: WorkMeter::allowing(1),
            },
        );

        assert!(matches!(found, Err(InputError::WorkSpent)));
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

    fn length_values_of_every_member(bodies: &[&[u8]]) -> [Vec<Option<u64>>; 2] {
        let bodies: Vec<Vec<u8>> = bodies.iter().map(|body| body.to_vec()).collect();
        let (stream, layout) = object_stream(&bodies);
        let length = u64::try_from(stream.len()).unwrap();
        let mut held = ObjectStreams::default();
        let mut decoded_again = ObjectStreams::default();
        let mut held_table = ObjectTable::default();
        let mut table = ObjectTable::default();
        let work = WorkMeter::unlimited();
        held.add_held(
            Rc::new(HeldBytes::charged_to(
                &ProducedBytesHeld::default(),
                stream.clone(),
            )),
            layout,
            &mut FoundObjects {
                table: &mut held_table,
                signs: &mut DocumentSigns::default(),
                work: work.clone(),
            },
        )
        .unwrap();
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
                &mut FoundObjects {
                    table: &mut table,
                    signs: &mut DocumentSigns::default(),
                    work: work.clone(),
                },
                crate::object::ReadingCharged::of_nothing(),
            )
            .unwrap();
        [&held_table, &table].map(|table| {
            let members = table.objects();
            assert!(
                members
                    .iter()
                    .all(|member| member.home == Home::ObjectStream(0))
            );
            members
                .iter()
                .map(|member| member.value_as_a_length)
                .collect()
        })
    }

    fn length_value_of_the_first_member(bodies: &[&[u8]]) -> [Option<u64>; 2] {
        length_values_of_every_member(bodies).map(|values| values[0])
    }

    #[test]
    fn every_member_of_an_object_stream_gives_its_own_length_value() {
        let bodies: [&[u8]; 5] = [b"x 11 ", b"<< /Name 4 >> ", b"x 22 ", b"/Name ", b"x 33"];
        let expected = || vec![Some(11), None, Some(22), None, Some(33)];

        assert_eq!(
            length_values_of_every_member(&bodies),
            [expected(), expected()]
        );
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

    fn room_of(room_to_produce: u64) -> ModuleContext<'static> {
        room_within(room_to_produce, None)
    }

    fn room_within(room_to_produce: u64, scan_bytes_left: Option<u64>) -> ModuleContext<'static> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left,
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
                deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Pdf,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            &ProducedBytesHeld::default(),
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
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
            Decoding::new(
                Rc::new(move || {
                    let bytes = if ends_short.get() { &shortened } else { &whole };
                    Box::new(Pieces {
                        bytes: Rc::clone(bytes),
                        at: 0,
                        work: work.clone(),
                        emitted: Rc::new(Cell::new(0)),
                    })
                }),
                SourceHolds::NOTHING,
            )
        };
        let mut streams = ObjectStreams::default();
        let mut table = ObjectTable::default();
        streams
            .add_decoded_again(
                decoding,
                measured,
                layout,
                &mut FoundObjects {
                    table: &mut table,
                    signs: &mut DocumentSigns::default(),
                    work: work.clone(),
                },
                crate::object::ReadingCharged::of_nothing(),
            )
            .unwrap();
        ends_short.set(true);
        let last = table.get(1).unwrap();

        let past_the_decoding = streams.text_of(0, last.start, last.size, None, &room_of(1 << 20));

        assert!(
            matches!(
                past_the_decoding,
                Err(InputError::BeyondTheEnd { length, .. }) if length == measured - 8
            ),
            "{:?}",
            past_the_decoding.map(|text| text.is_some())
        );
    }

    #[test]
    fn a_member_past_the_room_to_produce_a_part_is_decoded_again_never_copied() {
        const MEMBER_BYTES: usize = 4 * 1024;
        let mut member = b"<< /Wide 1 ".to_vec();
        member.resize(MEMBER_BYTES, b' ');
        member.extend_from_slice(b">>");
        let (stream, layout) = object_stream(&[member]);
        let length = u64::try_from(stream.len()).unwrap();
        let work = WorkMeter::unlimited();
        let mut streams = ObjectStreams::default();
        let mut table = ObjectTable::default();
        streams
            .add_decoded_again(
                counted_decoding(
                    stream,
                    &Rc::new(Cell::new(0)),
                    &Rc::new(Cell::new(0)),
                    &work,
                ),
                length,
                layout,
                &mut FoundObjects {
                    table: &mut table,
                    signs: &mut DocumentSigns::default(),
                    work,
                },
                crate::object::ReadingCharged::of_nothing(),
            )
            .unwrap();
        let member = table.get(0).unwrap();
        let scan_size_left = u64::try_from(MEMBER_BYTES / 2).unwrap();

        let room = room_within(1 << 20, Some(scan_size_left));
        let text = streams
            .text_of(0, member.start, member.size, room.room_to_decode(), &room)
            .unwrap();

        assert!(matches!(text, Some(ObjectText::DecodedAgain { .. })));
    }

    fn wide_member(bytes: usize) -> Vec<u8> {
        let mut member = b"<< /Wide 1 ".to_vec();
        member.resize(bytes, b' ');
        member.extend_from_slice(b">>");
        member
    }

    fn two_members_decoded_again(work: &WorkMeter) -> (ObjectStreams<'static>, Vec<(u64, u64)>) {
        let (stream, layout) = object_stream(&[wide_member(1024), wide_member(200 * 1024)]);
        let length = u64::try_from(stream.len()).unwrap();
        let mut streams = ObjectStreams::default();
        let mut table = ObjectTable::default();
        streams
            .add_decoded_again(
                counted_decoding(stream, &Rc::new(Cell::new(0)), &Rc::new(Cell::new(0)), work),
                length,
                layout,
                &mut FoundObjects {
                    table: &mut table,
                    signs: &mut DocumentSigns::default(),
                    work: work.clone(),
                },
                crate::object::ReadingCharged::of_nothing(),
            )
            .unwrap();
        let members = table
            .objects()
            .iter()
            .map(|member| (member.start, member.size))
            .collect();
        (streams, members)
    }

    #[test]
    fn a_member_that_fits_once_the_previous_members_serving_is_released_is_copied() {
        const AMPLE_ROOM: u64 = 1 << 20;
        let work = WorkMeter::unlimited();
        let (mut measuring, members) = two_members_decoded_again(&work);
        let (first_start, first_size) = members[0];
        let (second_start, second_size) = members[1];
        let ample = room_of(AMPLE_ROOM);
        drop(
            measuring
                .text_of(0, first_start, first_size, None, &ample)
                .unwrap(),
        );
        let kept_by_the_serving = AMPLE_ROOM - ample.room_to_produce();
        assert!(kept_by_the_serving > 0, "the serving was not kept");
        let (mut streams, _) = two_members_decoded_again(&work);
        let fits_once_released = room_of(second_size + kept_by_the_serving - 1);

        let first = streams
            .text_of(0, first_start, first_size, None, &fits_once_released)
            .unwrap();
        assert!(matches!(first, Some(ObjectText::Copied { .. })));
        drop(first);
        let second = streams
            .text_of(0, second_start, second_size, None, &fits_once_released)
            .unwrap();

        assert!(matches!(second, Some(ObjectText::Copied { .. })));
    }

    struct RefusingText<'b> {
        bytes: &'b [u8],
        refused_from: u64,
        refused_reads: Cell<u64>,
    }

    impl RefusingText<'_> {
        fn refuse(&self) {
            self.refused_reads
                .set(self.refused_reads.get().saturating_add(1));
        }

        fn found_before_the_refusal(
            &self,
            end: u64,
            found: impl FnOnce(u64) -> Option<u64>,
        ) -> Option<u64> {
            let before = end.min(self.refused_from);
            let found = found(before);
            if found.is_none() && end > self.refused_from {
                self.refuse();
            }
            found
        }
    }

    impl Searchable for RefusingText<'_> {
        fn length(&self) -> u64 {
            self.bytes.length()
        }

        fn byte(&self, at: u64) -> Option<u8> {
            if at >= self.refused_from {
                self.refuse();
                return None;
            }
            self.bytes.byte(at)
        }

        fn find(&self, needle: &[u8], from: u64, end: u64) -> Option<u64> {
            self.found_before_the_refusal(end, |before| self.bytes.find(needle, from, before))
        }

        fn find_byte(&self, byte: u8, from: u64, end: u64) -> Option<u64> {
            self.found_before_the_refusal(end, |before| self.bytes.find_byte(byte, from, before))
        }

        fn copy(&self, from: u64, length: u64, into: &mut Vec<u8>) {
            self.bytes.copy(from, length, into);
        }

        fn refused(&self) -> bool {
            self.refused_reads.get() > 0
        }
    }

    const WIDE: usize = 64 * 1024;
    const READS_THAT_MEET_THE_REFUSAL: u64 = 8;

    #[test]
    fn a_refused_read_in_the_header_or_a_member_dictionary_ends_finding_the_objects() {
        let spaces = " ".repeat(WIDE);
        let wide_member = format!("<< /A 1{spaces} >>");
        let header = format!("1000 0{spaces} 1001 {} ", wide_member.len());
        let first = u64::try_from(header.len()).unwrap();
        let stream = format!("{header}{wide_member}<< /B 2 >>").into_bytes();
        let layout = ObjectStreamLayout { first, count: 2 };
        let in_the_header = u64::try_from(WIDE / 2).unwrap();
        let in_a_member = first + u64::try_from(WIDE / 2).unwrap();
        let reaches_both = RefusingText {
            bytes: &stream,
            refused_from: u64::MAX,
            refused_reads: Cell::new(0),
        };
        let mut table = ObjectTable::default();
        super::objects_found_in(
            &reaches_both,
            layout,
            0,
            &mut FoundObjects {
                table: &mut table,
                signs: &mut DocumentSigns::default(),
                work: WorkMeter::unlimited(),
            },
        );
        assert_eq!(table.len(), 2);

        for (place, refused_from) in [("header", in_the_header), ("member", in_a_member)] {
            let text = RefusingText {
                bytes: &stream,
                refused_from,
                refused_reads: Cell::new(0),
            };

            super::objects_found_in(
                &text,
                layout,
                0,
                &mut FoundObjects {
                    table: &mut ObjectTable::default(),
                    signs: &mut DocumentSigns::default(),
                    work: WorkMeter::unlimited(),
                },
            );

            assert!(
                (1..=READS_THAT_MEET_THE_REFUSAL).contains(&text.refused_reads.get()),
                "{place}: {} reads met the refusal",
                text.refused_reads.get()
            );
        }
    }
}
