use std::cell::RefCell;
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_dictionary::read_object;
use crate::pdf::objects::{Filter, Home, ObjectTable, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::{ObjectStreamText, length_object_value};
use crate::pdf::tokens::{
    dictionary_int, dictionary_value, is_digit, read_count, structure_space_forward,
};
use crate::pulled::Regenerated;

const OBJECT_STREAM_TYPE: &[u8] = b"/Type/ObjStm";
const FIRST_KEY: &[u8] = b"/First";
const LENGTH_KEY: &[u8] = b"/Length";
const COUNT_KEY: &[u8] = b"/N";
const UNREADABLE: i32 = -1;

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

pub struct ObjectStreams<'o> {
    streams: Vec<ObjectStream<'o>>,
    held_bytes: u64,
    most_held: Option<u64>,
    last_decoded_again: RefCell<Option<(usize, Object<'o>)>>,
    failure: RefCell<Option<InputError>>,
}

enum ObjectStream<'o> {
    Held(Rc<Vec<u8>>),
    DecodedAgain(DecodedAgain<'o>),
}

pub struct DecodedAgain<'o> {
    pub window: StreamWindow<'o>,
    pub filters: Vec<Filter>,
    pub length: u64,
}

pub enum ObjectStreamBytes<'o> {
    Held(Rc<Vec<u8>>),
    DecodedAgain(Object<'o>),
}

impl ObjectStreamText for ObjectStreams<'_> {
    fn length_object_value(&self, stream: usize, start: u64, size: u64) -> Option<u64> {
        match self.bytes(stream)? {
            ObjectStreamBytes::Held(bytes) => length_object_value(bytes.as_slice(), start, size),
            ObjectStreamBytes::DecodedAgain(object) => {
                let text = DocumentBytes::reading_again(object);
                let value = length_object_value(&text, start, size);
                self.keep_failure(text.take_failure());
                value
            }
        }
    }
}

impl<'o> ObjectStreams<'o> {
    pub fn new(most_held: Option<u64>) -> Self {
        Self {
            streams: Vec::new(),
            held_bytes: 0,
            most_held,
            last_decoded_again: RefCell::new(None),
            failure: RefCell::new(None),
        }
    }

    pub fn holds(&self, length: u64) -> bool {
        self.most_held
            .is_none_or(|most| self.held_bytes.saturating_add(length) <= most)
    }

    pub fn bytes(&self, stream: usize) -> Option<ObjectStreamBytes<'o>> {
        Some(match self.streams.get(stream)? {
            ObjectStream::Held(bytes) => ObjectStreamBytes::Held(Rc::clone(bytes)),
            ObjectStream::DecodedAgain(decoded) => {
                ObjectStreamBytes::DecodedAgain(self.decoded_again(stream, decoded))
            }
        })
    }

    pub fn take_failure(&self) -> Result<(), InputError> {
        match self.failure.borrow_mut().take() {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }

    pub fn add_held(
        &mut self,
        content: Vec<u8>,
        layout: ObjectStreamLayout,
        table: &mut ObjectTable,
        signs: &mut DocumentSigns,
    ) {
        let stream = self.streams.len();
        self.held_bytes = self
            .held_bytes
            .saturating_add(Searchable::length(content.as_slice()));
        objects_within(content.as_slice(), layout, stream, table, signs);
        self.streams.push(ObjectStream::Held(Rc::new(content)));
    }

    pub fn add_decoded_again(
        &mut self,
        decoded: DecodedAgain<'o>,
        layout: ObjectStreamLayout,
        table: &mut ObjectTable,
        signs: &mut DocumentSigns,
    ) -> Result<(), InputError> {
        let stream = self.streams.len();
        let text = DocumentBytes::reading_again(self.decoded_again(stream, &decoded));
        self.streams.push(ObjectStream::DecodedAgain(decoded));
        objects_within(&text, layout, stream, table, signs);
        text.take_failure()
    }

    fn decoded_again(&self, stream: usize, decoded: &DecodedAgain<'o>) -> Object<'o> {
        let mut last = self.last_decoded_again.borrow_mut();
        if let Some((cached, object)) = last.as_ref()
            && *cached == stream
        {
            return object.clone();
        }
        let object = Object::regenerable(Box::new(Regenerated::new(
            decoded.window.regenerating(&decoded.filters),
            decoded.length,
        )));
        *last = Some((stream, object.clone()));
        object
    }

    fn keep_failure(&self, outcome: Result<(), InputError>) {
        if let Err(failure) = outcome {
            self.failure.borrow_mut().get_or_insert(failure);
        }
    }
}

fn objects_within<T: Searchable + ?Sized>(
    content: &T,
    layout: ObjectStreamLayout,
    stream: usize,
    table: &mut ObjectTable,
    signs: &mut DocumentSigns,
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
