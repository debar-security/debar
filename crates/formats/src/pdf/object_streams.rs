use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::auxiliary_content::AuxiliaryKept;
use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::kept_window::KeptWindow;
use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::object_dictionary::read_object;
use crate::pdf::objects::{Home, ObjectTable, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::security_handler::an_encryption_is_stated_before;
use crate::pdf::stream_length::LengthValueWalk;
mod decoded_again;

pub use decoded_again::{DecodedAgain, READING_THROUGH_EVERY_FILTER_HELD_BYTES};

use crate::pdf::tokens::{
    dictionary_int, dictionary_value, is_digit, read_count, structure_space_forward,
};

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
    streams: ChargedList<StreamText<'o>>,
    held_beside_the_streams: GrowingRoom,
    refused_for_memory: bool,
    left_at_the_count: ChargedList<StreamLeftAtTheCount>,
    next_left_at_the_count: usize,
    one_left_at_the_count_had_no_room: bool,
    reading_again: Option<u32>,
}

#[cfg(test)]
impl Default for ObjectStreams<'_> {
    fn default() -> Self {
        Self::within(&BoundedMemory::bounded_by(None))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLeftAtTheCount {
    holder: usize,
    stream: u32,
    layout: ObjectStreamLayout,
    from: PlaceInAStream,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PlaceInAStream {
    pair: u64,
    counted: u64,
}

pub struct KeptObjectStream {
    unit: Rc<dyn ObjectBytes>,
    _charged: AuxiliaryKept,
}

impl KeptObjectStream {
    pub fn new(unit: Rc<dyn ObjectBytes>, charged: AuxiliaryKept) -> Self {
        Self {
            unit,
            _charged: charged,
        }
    }

    pub fn unit(&self) -> Rc<dyn ObjectBytes> {
        Rc::clone(&self.unit)
    }
}

enum StreamText<'o> {
    InTheDocument { offset: u64, length: u64 },
    Kept(KeptObjectStream),
    DecodedAgain(Rc<DecodedAgain<'o>>),
}

pub enum MemberText<'o> {
    InTheDocument { offset: u64, length: u64 },
    Kept(Rc<dyn ObjectBytes>),
    DecodedAgain(Object<'o>),
}

impl<'o> ObjectStreams<'o> {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            streams: ChargedList::within(memory),
            held_beside_the_streams: memory.growing_room(),
            refused_for_memory: false,
            left_at_the_count: ChargedList::within(memory),
            next_left_at_the_count: 0,
            one_left_at_the_count_had_no_room: false,
            reading_again: None,
        }
    }

    pub const fn refused_for_memory(&self) -> bool {
        self.refused_for_memory
    }

    fn room_for_one_more(&mut self, held_by_its_entry: usize) -> bool {
        let held = u64::try_from(held_by_its_entry).unwrap_or(u64::MAX);
        if !self.refused_for_memory
            && self.streams.room_for_one_more()
            && self.held_beside_the_streams.grown_by(held)
        {
            return true;
        }
        self.refused_for_memory = true;
        false
    }

    fn kept(&mut self, text: StreamText<'o>) {
        if !self.streams.pushed(text) {
            self.refused_for_memory = true;
        }
    }

    fn find_objects_in<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_, '_>,
    ) {
        let Ok(stream) = u32::try_from(self.streams.len()) else {
            self.refused_for_memory = true;
            return;
        };
        self.find_objects_of(stream, text, layout, found);
    }

    fn find_objects_of<T: Searchable + ?Sized>(
        &mut self,
        stream: u32,
        text: &T,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_, '_>,
    ) {
        let left = objects_found_in(text, layout, stream, PlaceInAStream::default(), found);
        if let Some(from) = left {
            let left = StreamLeftAtTheCount {
                holder: found.holder,
                stream,
                layout,
                from,
            };
            self.one_left_at_the_count_had_no_room |= !self.left_at_the_count.pushed(left);
        }
    }

    pub fn one_was_left_at_the_count(&self) -> bool {
        !self.left_at_the_count.is_empty() || self.one_left_at_the_count_had_no_room
    }

    pub const fn one_left_at_the_count_had_no_room(&self) -> bool {
        self.one_left_at_the_count_had_no_room
    }

    pub fn next_left_at_the_count_before(&mut self, index: usize) -> Option<StreamLeftAtTheCount> {
        self.next_left_at_the_count_if(|left| left.holder < index)
    }

    pub fn pass_over_the_one_left_whole_in(&mut self, index: usize) {
        self.next_left_at_the_count_if(|left| {
            left.holder == index && left.from == PlaceInAStream::default()
        });
    }

    fn next_left_at_the_count_if(
        &mut self,
        is_wanted: impl Fn(&StreamLeftAtTheCount) -> bool,
    ) -> Option<StreamLeftAtTheCount> {
        let left = self
            .left_at_the_count
            .as_slice()
            .get(self.next_left_at_the_count)
            .copied()
            .filter(is_wanted)?;
        self.next_left_at_the_count = self.next_left_at_the_count.saturating_add(1);
        Some(left)
    }

    pub fn meter_later_readings_by(&mut self, work: &WorkMeter, reading_memory: &BoundedMemory) {
        self.streams.for_each_mut(|text| match text {
            StreamText::DecodedAgain(decoded) => {
                *decoded = Rc::new(decoded.metered_by(work, reading_memory));
            }
            StreamText::InTheDocument { .. } | StreamText::Kept(_) => {}
        });
    }

    pub fn go_on_past_the_count(
        &self,
        left: StreamLeftAtTheCount,
        document: &Object<'o>,
        found: &mut FoundObjects<'_, '_>,
    ) -> Result<(), InputError> {
        let StreamLeftAtTheCount {
            stream,
            layout,
            from,
            holder: _,
        } = left;
        let Some(text) = self.text_read_again(stream, document, &found.work) else {
            return Ok(());
        };
        let _left_only_where_memory_is_refused =
            objects_found_in(&text.bytes, layout, stream, from, found);
        text.let_go()
    }

    pub fn find_the_members_again(
        &mut self,
        stream: u32,
        layout: ObjectStreamLayout,
        document: &Object<'o>,
        found: &mut FoundObjects<'_, '_>,
    ) -> Result<(), InputError> {
        let Some(text) = self.text_read_again(stream, document, &found.work) else {
            return Ok(());
        };
        self.find_objects_of(stream, &text.bytes, layout, found);
        text.let_go()
    }

    pub fn are_walked_again(&mut self) {
        self.left_at_the_count.clear();
        self.next_left_at_the_count = 0;
        self.one_left_at_the_count_had_no_room = false;
    }

    pub fn latest(&self) -> Option<u32> {
        u32::try_from(self.streams.len().checked_sub(1)?).ok()
    }

    fn text_read_again(
        &self,
        stream: u32,
        document: &Object<'o>,
        work: &WorkMeter,
    ) -> Option<TextReadAgain<'o>> {
        let (text, decoded) = match numbered(&self.streams, stream)? {
            StreamText::InTheDocument { offset, length } => {
                (document.window(*offset, *length)?, None)
            }
            StreamText::Kept(kept) => (Object::kept(kept.unit(), work.clone()), None),
            StreamText::DecodedAgain(decoded) => {
                let read_again: Rc<dyn ObjectBytes + 'o> = Rc::<DecodedAgain<'o>>::clone(decoded);
                (
                    Object::kept(read_again, work.clone()),
                    Some(Rc::clone(decoded)),
                )
            }
        };
        Some(TextReadAgain {
            bytes: DocumentBytes::new(text),
            decoded,
        })
    }

    pub fn add_in_the_document(
        &mut self,
        document: &Object<'_>,
        offset: u64,
        length: u64,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_, '_>,
    ) -> Result<(), InputError> {
        let Some(window) = document.window(offset, length) else {
            return Ok(());
        };
        if !self.room_for_one_more(0) {
            return Ok(());
        }
        let text = DocumentBytes::new(window);
        self.find_objects_in(&text, layout, found);
        text.take_failure()?;
        self.kept(StreamText::InTheDocument { offset, length });
        Ok(())
    }

    pub fn add_kept(
        &mut self,
        kept: KeptObjectStream,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_, '_>,
    ) -> Result<(), InputError> {
        if !self.room_for_one_more(0) {
            return Ok(());
        }
        let text = DocumentBytes::new(Object::kept(kept.unit(), found.work.clone()));
        self.find_objects_in(&text, layout, found);
        text.take_failure()?;
        self.kept(StreamText::Kept(kept));
        Ok(())
    }

    pub fn add_decoded_again(
        &mut self,
        decoded: DecodedAgain<'o>,
        layout: ObjectStreamLayout,
        found: &mut FoundObjects<'_, '_>,
    ) -> Result<(), InputError> {
        if !self.room_for_one_more(decoded.held_by_its_entry()) {
            return Ok(());
        }
        let decoded = Rc::new(decoded);
        let read_again: Rc<dyn ObjectBytes + 'o> = Rc::<DecodedAgain<'o>>::clone(&decoded);
        let text = DocumentBytes::new(Object::kept(read_again, found.work.clone()));
        self.find_objects_in(&text, layout, found);
        decoded.release_reading();
        text.take_failure()?;
        self.kept(StreamText::DecodedAgain(decoded));
        Ok(())
    }

    pub fn text_of(
        &mut self,
        stream: u32,
        start: u64,
        size: u64,
        work: WorkMeter,
    ) -> Option<MemberText<'o>> {
        if self.reading_again != Some(stream)
            && let Some(StreamText::DecodedAgain(released)) = self
                .reading_again
                .take()
                .and_then(|previous| numbered(&self.streams, previous))
        {
            released.release_reading();
        }
        let text = numbered(&self.streams, stream)?;
        let whole = match text {
            StreamText::InTheDocument { length, .. } => *length,
            StreamText::Kept(kept) => kept.unit.length(),
            StreamText::DecodedAgain(decoded) => decoded.length(),
        };
        let length = start.saturating_add(size).min(whole).saturating_sub(start);
        if length == 0 {
            return None;
        }
        match text {
            StreamText::InTheDocument { offset, .. } => Some(MemberText::InTheDocument {
                offset: offset.checked_add(start)?,
                length,
            }),
            StreamText::Kept(kept) => Some(MemberText::Kept(Rc::new(KeptWindow::of(
                &kept.unit, start, length,
            )?))),
            StreamText::DecodedAgain(decoded) => {
                self.reading_again = Some(stream);
                let read_again: Rc<dyn ObjectBytes + 'o> = Rc::<DecodedAgain<'o>>::clone(decoded);
                Object::kept(read_again, work)
                    .window(start, length)
                    .map(MemberText::DecodedAgain)
            }
        }
    }
}

struct TextReadAgain<'o> {
    bytes: DocumentBytes<'o>,
    decoded: Option<Rc<DecodedAgain<'o>>>,
}

impl TextReadAgain<'_> {
    fn let_go(self) -> Result<(), InputError> {
        if let Some(decoded) = self.decoded {
            decoded.release_reading();
        }
        self.bytes.take_failure()
    }
}

fn numbered<'s, 'o>(
    streams: &'s ChargedList<StreamText<'o>>,
    stream: u32,
) -> Option<&'s StreamText<'o>> {
    streams.as_slice().get(usize::try_from(stream).ok()?)
}

pub struct FoundObjects<'f, 'o> {
    pub holder: usize,
    pub table: &'f mut ObjectTable,
    pub flags: &'f mut DocumentFlags,
    pub document: &'f DocumentBytes<'o>,
    pub work: WorkMeter,
}

fn objects_found_in<T: Searchable + ?Sized>(
    text: &T,
    layout: ObjectStreamLayout,
    stream: u32,
    from: PlaceInAStream,
    found: &mut FoundObjects<'_, '_>,
) -> Option<PlaceInAStream> {
    let length = Searchable::length(text);
    if layout.first == 0 || length == 0 || layout.count == 0 || layout.first >= length {
        return None;
    }
    let mut place = from;
    let mut length_value_walk = LengthValueWalk::new(text);
    for _ in from.counted..layout.count {
        if found.table.is_full() {
            if !found.table.is_at_the_count() {
                return None;
            }
            found.flags.set(DocumentFlag::ObjectsPastTheCount);
            return Some(place);
        }
        let Some(object) = next_in_stream(text, layout, &mut place).filter(|_| !text.refused())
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
        if let Some(hint_table) = read_object(text, found.table, index, found.flags)
            && !found.flags.has(DocumentFlag::Encrypted)
            && hint_table.lies_within(found.document.length())
            && an_encryption_is_stated_before(hint_table, found.document)
        {
            found.flags.set(DocumentFlag::Encrypted);
        }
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
    None
}

struct InStream {
    id: u32,
    start: u64,
    size: u64,
}

fn next_in_stream<T: Searchable + ?Sized>(
    content: &T,
    layout: ObjectStreamLayout,
    place: &mut PlaceInAStream,
) -> Option<InStream> {
    let length = Searchable::length(content);
    let mut at = place.pair;
    let number = read_count(content, at, length.saturating_sub(at))?;
    at = digits_end(content, at);
    at = structure_space_forward(content, at, layout.first);
    let offset = read_count(content, at, length.saturating_sub(at))?;
    if layout.first.checked_add(offset)? > length {
        return None;
    }
    let start = layout.first.checked_add(offset)?;
    place.counted = place.counted.saturating_add(1);
    at = digits_end(content, at);
    place.pair = structure_space_forward(content, at, layout.first);
    let size = if place.counted < layout.count && at < length {
        let mut next = place.pair;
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

    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use super::{
        DecodedAgain, FoundObjects, KeptObjectStream, MemberText, ObjectStreamLayout, ObjectStreams,
    };
    use crate::auxiliary_content::AuxiliaryContentKept;
    use crate::held_bytes::BoundedMemory;
    use crate::object::Object;
    use crate::pdf::document::DocumentBytes;
    use crate::pdf::document_flags::DocumentFlags;
    use crate::pdf::objects::{Home, ObjectTable};
    use crate::pdf::searchable::Searchable;

    #[test]
    fn each_stream_decoded_again_is_charged_as_it_is_added_and_refused_once_it_does_not_fit() {
        let filters = [crate::pdf::objects::Filter::RunLength; 64];
        let (stream, layout) = object_stream(&[b"<<>>".to_vec()]);
        let length = u64::try_from(stream.len()).unwrap();
        let decoded = || {
            let object = Object::held(stream.clone(), WorkMeter::unlimited());
            let window = crate::pdf::filter_chain::StreamWindow::new(object, 0, length)
                .resuming_at(vec![None; filters.len()]);
            DecodedAgain::new(window, &filters, length, &BoundedMemory::bounded_by(None))
        };
        let entry = u64::try_from(decoded().held_by_its_entry()).unwrap();
        assert!(
            entry > 1024,
            "{entry} bytes for an entry through 64 filters"
        );
        let room = 8 * entry;
        let memory = BoundedMemory::bounded_by(Some(room));
        let mut streams = ObjectStreams::within(&memory);
        let mut table = ObjectTable::default();
        let mut added = 0u64;
        while !streams.refused_for_memory() {
            let _read_through_filters_its_bytes_do_not_satisfy = streams.add_decoded_again(
                decoded(),
                layout,
                &mut FoundObjects {
                    holder: 0,
                    table: &mut table,
                    flags: &mut DocumentFlags::default(),
                    document: &a_document_of_nothing(),
                    work: WorkMeter::unlimited(),
                },
            );
            added += 1;
            assert!(memory.held() >= (added.min(7)) * entry || streams.refused_for_memory());
            assert!(memory.held() <= room);
        }
        assert!(
            (2..=8).contains(&added),
            "{added} streams added within {room} bytes"
        );
    }

    const PARTS_OF_A_WORK_UNIT: u64 = 1024;
    const PARTS_FOR_A_BYTE_READ: u64 = 1;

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

    fn ordinary_objects() -> Vec<Vec<u8>> {
        (0..2000)
            .map(|object| {
                format!("<< /Type /Filler /Number {object} >>{}", " ".repeat(400)).into_bytes()
            })
            .collect()
    }

    fn a_document_of_nothing() -> DocumentBytes<'static> {
        DocumentBytes::new(Object::held(Vec::new(), WorkMeter::unlimited()))
    }

    fn kept(bytes: Vec<u8>) -> Rc<dyn ObjectBytes> {
        Rc::new(Object::held(bytes, WorkMeter::unlimited()))
    }

    fn found_in_kept(
        stream: Vec<u8>,
        layout: ObjectStreamLayout,
        table: &mut ObjectTable,
        work: &WorkMeter,
    ) -> (ObjectStreams<'static>, Result<(), InputError>) {
        let mut streams = ObjectStreams::default();
        let found = streams.add_kept(
            KeptObjectStream::new(kept(stream), AuxiliaryContentKept::default().keep()),
            layout,
            &mut FoundObjects {
                holder: 0,
                table,
                flags: &mut DocumentFlags::default(),
                document: &a_document_of_nothing(),
                work: work.clone(),
            },
        );
        (streams, found)
    }

    fn found_in_the_document(
        document: &[u8],
        offset: u64,
        layout: ObjectStreamLayout,
        table: &mut ObjectTable,
        work: &WorkMeter,
    ) -> ObjectStreams<'static> {
        let mut streams = ObjectStreams::default();
        let length = Searchable::length(document).saturating_sub(offset);
        streams
            .add_in_the_document(
                &Object::held(document.to_vec(), work.clone()),
                offset,
                length,
                layout,
                &mut FoundObjects {
                    holder: 0,
                    table,
                    flags: &mut DocumentFlags::default(),
                    document: &a_document_of_nothing(),
                    work: work.clone(),
                },
            )
            .unwrap();
        streams
    }

    #[test]
    fn finding_the_objects_of_a_kept_stream_charges_reading_it() {
        let bodies = ordinary_objects();
        let (stream, layout) = object_stream(&bodies);
        let stream_length = u64::try_from(stream.len()).unwrap();
        let work = WorkMeter::unlimited();
        let mut table = ObjectTable::default();

        let (_, found) = found_in_kept(stream, layout, &mut table, &work);

        assert!(found.is_ok());
        assert_eq!(table.len(), bodies.len());
        assert!(
            work.spent() >= stream_length * PARTS_FOR_A_BYTE_READ / PARTS_OF_A_WORK_UNIT,
            "{} work units parsing a {stream_length}-byte stream",
            work.spent()
        );
    }

    #[test]
    fn finding_the_objects_of_a_kept_stream_stops_at_the_scan_work_limit() {
        let (stream, layout) = object_stream(&ordinary_objects());

        let (_, found) = found_in_kept(
            stream,
            layout,
            &mut ObjectTable::default(),
            &WorkMeter::allowing(1),
        );

        assert!(matches!(found, Err(InputError::WorkSpent)));
    }

    fn length_values_of_every_member(bodies: &[&[u8]]) -> [Vec<Option<u64>>; 2] {
        let bodies: Vec<Vec<u8>> = bodies.iter().map(|body| body.to_vec()).collect();
        let (stream, layout) = object_stream(&bodies);
        let mut document = b"%PDF-1.5 ".to_vec();
        let offset = u64::try_from(document.len()).unwrap();
        document.extend_from_slice(&stream);
        let work = WorkMeter::unlimited();
        let mut kept_table = ObjectTable::default();
        let mut document_table = ObjectTable::default();
        found_in_kept(stream, layout, &mut kept_table, &work)
            .1
            .unwrap();
        found_in_the_document(&document, offset, layout, &mut document_table, &work);
        [&kept_table, &document_table].map(|table| {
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

    fn read_whole(bytes: &dyn ObjectBytes) -> Vec<u8> {
        let mut all = vec![0u8; usize::try_from(bytes.length()).unwrap()];
        bytes.read_at(0, &mut all).unwrap();
        all
    }

    #[test]
    fn a_member_of_a_kept_stream_is_a_window_of_it_ending_at_the_streams_end() {
        let bodies = vec![b"<< /First 1 >>".to_vec(), b"<< /Second 2 >>".to_vec()];
        let (stream, layout) = object_stream(&bodies);
        let mut table = ObjectTable::default();
        let (mut streams, _) = found_in_kept(stream, layout, &mut table, &WorkMeter::unlimited());
        let last = table.get(1).unwrap();

        let past_the_end = streams.text_of(
            0,
            last.start,
            last.size.saturating_add(1000),
            WorkMeter::unlimited(),
        );

        let Some(MemberText::Kept(member)) = past_the_end else {
            panic!("the member is a window of the kept stream");
        };
        assert_eq!(read_whole(member.as_ref()), bodies[1]);
    }

    #[test]
    fn a_member_of_a_stream_in_the_document_is_a_span_of_the_document() {
        let bodies = vec![b"<< /First 1 >>".to_vec(), b"<< /Second 2 >>".to_vec()];
        let (stream, layout) = object_stream(&bodies);
        let mut document = b"%PDF-1.5 ".to_vec();
        let offset = u64::try_from(document.len()).unwrap();
        document.extend_from_slice(&stream);
        let mut table = ObjectTable::default();
        let mut streams = found_in_the_document(
            &document,
            offset,
            layout,
            &mut table,
            &WorkMeter::unlimited(),
        );
        let last = table.get(1).unwrap();

        let member = streams.text_of(0, last.start, last.size, WorkMeter::unlimited());

        let Some(MemberText::InTheDocument { offset: at, length }) = member else {
            panic!("the member is a span of the document");
        };
        let at = usize::try_from(at).unwrap();
        let length = usize::try_from(length).unwrap();
        assert_eq!(
            &document[at..at.saturating_add(length)],
            bodies[1].as_slice()
        );
    }

    #[test]
    fn a_member_of_no_stream_found_or_of_no_bytes_has_no_text() {
        let (stream, layout) = object_stream(&[b"<< /Only 1 >>".to_vec()]);
        let length = u64::try_from(stream.len()).unwrap();
        let (mut streams, _) = found_in_kept(
            stream,
            layout,
            &mut ObjectTable::default(),
            &WorkMeter::unlimited(),
        );

        assert!(streams.text_of(1, 0, 1, WorkMeter::unlimited()).is_none());
        assert!(
            streams
                .text_of(0, length, 1, WorkMeter::unlimited())
                .is_none()
        );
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
        fn count_an_object_read(&self) {
            self.bytes.count_an_object_read();
        }

        fn count_bytes_examined(&self, bytes: u64) {
            self.bytes.count_bytes_examined(bytes);
        }

        fn length(&self) -> u64 {
            Searchable::length(self.bytes)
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
            super::PlaceInAStream::default(),
            &mut FoundObjects {
                holder: 0,
                table: &mut table,
                flags: &mut DocumentFlags::default(),
                document: &a_document_of_nothing(),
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
                super::PlaceInAStream::default(),
                &mut FoundObjects {
                    holder: 0,
                    table: &mut ObjectTable::default(),
                    flags: &mut DocumentFlags::default(),
                    document: &a_document_of_nothing(),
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
