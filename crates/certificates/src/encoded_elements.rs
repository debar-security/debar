use debar_matching::{ByteWork, CertificateWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use sha1::{Digest as _, Sha1};

use debar_platform::memory_bounds::ChargedRoom;

const LONGEST_HEADER: u64 = 6;
const SHORTEST_HEADER: u64 = 2;
const LONG_LENGTH: u8 = 0x80;
const INDEFINITE_LENGTH: u8 = 0x80;
const DIGEST_CHUNK: usize = 4096;
pub const SHA1_LENGTH: usize = 20;
pub const LONGEST_FIELD_READ: u64 = 513;

#[derive(Debug)]
pub enum Unread {
    Structure,
    Input(InputError),
}

impl From<InputError> for Unread {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

pub type Reading<T> = Result<T, Unread>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Element {
    pub tag: u8,
    pub contents: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub at: u64,
    pub length: u64,
}

impl Span {
    #[must_use]
    pub const fn end(self) -> u64 {
        self.at.saturating_add(self.length)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub at: u64,
    pub left: u64,
}

impl Cursor {
    #[must_use]
    pub const fn over(span: Span) -> Self {
        Self {
            at: span.at,
            left: span.length,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.left == 0
    }
}

pub trait RoomToHold {
    fn room_for(&self, bytes: u64) -> Option<ChargedRoom>;
}

pub struct HeldStructure {
    at: u64,
    bytes: Vec<u8>,
    _room: ChargedRoom,
}

#[derive(Clone, Copy)]
struct ReadFromHeld<'h> {
    at: u64,
    bytes: &'h [u8],
}

pub struct Encoded<'o> {
    object: &'o dyn ObjectBytes,
    work: &'o WorkMeter,
    room: Option<&'o dyn RoomToHold>,
    read_from_held: Option<ReadFromHeld<'o>>,
}

impl<'o> Encoded<'o> {
    pub fn new(object: &'o dyn ObjectBytes, work: &'o WorkMeter) -> Self {
        Self {
            object,
            work,
            room: None,
            read_from_held: None,
        }
    }

    pub fn holding_within(
        object: &'o dyn ObjectBytes,
        work: &'o WorkMeter,
        room: &'o dyn RoomToHold,
    ) -> Self {
        Self {
            object,
            work,
            room: Some(room),
            read_from_held: None,
        }
    }

    #[must_use]
    pub fn length(&self) -> u64 {
        self.object.length()
    }

    #[must_use]
    pub fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        self.room.and_then(|room| room.room_for(bytes))
    }

    pub fn held(&self, span: Span) -> Reading<HeldStructure> {
        if span.at.checked_add(span.length).is_none() || span.end() > self.object.length() {
            return Err(Unread::Structure);
        }
        let room = self
            .room
            .and_then(|room| room.room_for(span.length))
            .ok_or(Unread::Structure)?;
        let mut bytes = vec![0u8; usize::try_from(span.length).map_err(|_| Unread::Structure)?];
        self.read(span.at, &mut bytes)?;
        Ok(HeldStructure {
            at: span.at,
            bytes,
            _room: room,
        })
    }

    #[must_use]
    pub fn reading_only<'h>(&'h self, held: &'h HeldStructure) -> Encoded<'h> {
        Encoded {
            object: self.object,
            work: self.work,
            room: self.room,
            read_from_held: Some(ReadFromHeld {
                at: held.at,
                bytes: &held.bytes,
            }),
        }
    }

    pub fn read(&self, at: u64, into: &mut [u8]) -> Reading<()> {
        let Some(held) = self.read_from_held else {
            return Ok(self.object.read_at(at, into)?);
        };
        let from = at
            .checked_sub(held.at)
            .and_then(|from| usize::try_from(from).ok())
            .ok_or(Unread::Structure)?;
        let piece = from
            .checked_add(into.len())
            .and_then(|to| held.bytes.get(from..to))
            .ok_or(Unread::Structure)?;
        self.work.charge_bytes_within_the_budget(
            ByteWork::Read,
            u64::try_from(into.len()).map_err(|_| Unread::Structure)?,
        )?;
        into.copy_from_slice(piece);
        Ok(())
    }

    #[must_use]
    pub fn work(&self) -> &'o WorkMeter {
        self.work
    }

    pub fn next(&self, cursor: &mut Cursor) -> Reading<Element> {
        if cursor.left < SHORTEST_HEADER {
            return Err(Unread::Structure);
        }
        let header = self.bytes(cursor.at, cursor.left.min(LONGEST_HEADER))?;
        let (Some(&tag), Some(&first_length)) = (header.first(), header.get(1)) else {
            return Err(Unread::Structure);
        };
        let (header_length, length) = if first_length & LONG_LENGTH == 0 {
            (SHORTEST_HEADER, u64::from(first_length))
        } else {
            if first_length == INDEFINITE_LENGTH {
                return Err(Unread::Structure);
            }
            let length_bytes = first_length & !LONG_LENGTH;
            let written = header
                .get(2..usize::from(length_bytes).saturating_add(2))
                .ok_or(Unread::Structure)?;
            let length = written
                .iter()
                .fold(0u64, |length, byte| (length << 8) | u64::from(*byte));
            (
                SHORTEST_HEADER.saturating_add(u64::from(length_bytes)),
                length,
            )
        };
        let left_after_header = cursor.left.saturating_sub(header_length);
        if length > left_after_header {
            return Err(Unread::Structure);
        }
        let contents = Span {
            at: cursor.at.saturating_add(header_length),
            length,
        };
        *cursor = Cursor {
            at: contents.end(),
            left: left_after_header.saturating_sub(length),
        };
        Ok(Element { tag, contents })
    }

    pub fn expect(&self, cursor: &mut Cursor, tag: u8) -> Reading<Element> {
        let element = self.next(cursor)?;
        if element.tag == tag {
            Ok(element)
        } else {
            Err(Unread::Structure)
        }
    }

    pub fn expect_exactly(&self, cursor: &mut Cursor, tag: u8, contents: &[u8]) -> Reading<()> {
        let element = self.expect(cursor, tag)?;
        if usize::try_from(element.contents.length).ok() != Some(contents.len()) {
            return Err(Unread::Structure);
        }
        if self.bytes(element.contents.at, element.contents.length)? == contents {
            Ok(())
        } else {
            Err(Unread::Structure)
        }
    }

    pub fn bytes(&self, at: u64, length: u64) -> Reading<Vec<u8>> {
        if length > LONGEST_FIELD_READ {
            return Err(Unread::Structure);
        }
        let end = at.checked_add(length).ok_or(Unread::Structure)?;
        if end > self.object.length() {
            return Err(Unread::Structure);
        }
        let length = usize::try_from(length).map_err(|_| Unread::Structure)?;
        self.work
            .charge_setup_within_the_budget(SetupWork::Certificate(CertificateWork::FieldRead))?;
        let mut bytes = vec![0u8; length];
        self.read(at, &mut bytes)?;
        Ok(bytes)
    }

    pub fn sha1_of(&self, span: Span) -> Reading<[u8; SHA1_LENGTH]> {
        if span.end() > self.object.length() {
            return Err(Unread::Structure);
        }
        let mut digest = Sha1::new();
        let mut chunk = [0u8; DIGEST_CHUNK];
        let mut at = span.at;
        while at < span.end() {
            let wanted = usize::try_from(span.end().saturating_sub(at))
                .map_or(DIGEST_CHUNK, |left| left.min(DIGEST_CHUNK));
            let piece = chunk.get_mut(..wanted).ok_or(Unread::Structure)?;
            self.work.charge_bytes_within_the_budget(
                ByteWork::Digested,
                u64::try_from(wanted).unwrap_or(u64::MAX),
            )?;
            self.read(at, piece)?;
            digest.update(&*piece);
            at = at.saturating_add(u64::try_from(wanted).unwrap_or(u64::MAX));
        }
        Ok(digest.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::{Cursor, Encoded, Reading, RoomToHold, SHA1_LENGTH, Span};
    use crate::algorithms::DigestAlgorithm;
    use debar_platform::memory_bounds::{ChargedRoom, ProducedBytesHeld};

    const OCTET_STRING: u8 = 0x04;
    const LENGTH: usize = 120;

    struct AnyRoom(ProducedBytesHeld);

    impl RoomToHold for AnyRoom {
        fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
            Some(ChargedRoom::charged_to(&self.0, bytes))
        }
    }

    fn octet_strings(count: usize) -> Vec<u8> {
        let each = LENGTH.checked_div(count).unwrap().saturating_sub(2);
        (0..count)
            .flat_map(|_| {
                let mut element = vec![OCTET_STRING, u8::try_from(each).unwrap()];
                element.resize(each.saturating_add(2), 0);
                element
            })
            .collect()
    }

    fn work_to_parse_again_once_held(bytes: &[u8]) -> u64 {
        let work = WorkMeter::unlimited();
        let room = AnyRoom(ProducedBytesHeld::default());
        let encoded = Encoded::holding_within(&bytes, &work, &room);
        let held = encoded
            .held(Span {
                at: 0,
                length: u64::try_from(bytes.len()).unwrap(),
            })
            .unwrap();
        let read_once = work.spent();
        let reading = encoded.reading_only(&held);
        let mut cursor = Cursor {
            at: 0,
            left: u64::try_from(bytes.len()).unwrap(),
        };
        while !cursor.is_empty() {
            reading.next(&mut cursor).unwrap();
        }
        work.spent().saturating_sub(read_once)
    }

    #[test]
    fn parsing_a_held_structure_again_is_charged_for_every_element_it_reads() {
        let one = work_to_parse_again_once_held(&octet_strings(1));
        let many = work_to_parse_again_once_held(&octet_strings(30));

        assert!(one > 0, "a parse of held bytes is charged");
        assert!(
            many > one,
            "thirty elements cost more than one of the same length: {many} against {one}"
        );
    }

    const DIGESTED_LENGTH: usize = 9000;
    const WHOLE_UNIT_ROUNDING: u64 = 1;

    fn whole(bytes: &[u8]) -> Span {
        Span {
            at: 0,
            length: u64::try_from(bytes.len()).unwrap(),
        }
    }

    fn digested_from_the_source<T>(
        bytes: &[u8],
        work: &WorkMeter,
        digesting: impl Fn(&Encoded<'_>, Span) -> Reading<T>,
    ) -> Reading<T> {
        digesting(&Encoded::new(&bytes, work), whole(bytes))
    }

    fn digested_once_held<T>(
        bytes: &[u8],
        work: &WorkMeter,
        digesting: impl Fn(&Encoded<'_>, Span) -> Reading<T>,
    ) -> Reading<T> {
        let room = AnyRoom(ProducedBytesHeld::default());
        let encoded = Encoded::holding_within(&bytes, work, &room);
        let held = encoded.held(whole(bytes))?;
        digesting(&encoded.reading_only(&held), whole(bytes))
    }

    fn spent_on<T>(bytes: &[u8], digested: impl Fn(&[u8], &WorkMeter) -> Reading<T>) -> u64 {
        let work = WorkMeter::unlimited();
        assert!(digested(bytes, &work).is_ok());
        work.spent()
    }

    fn a_digest_of_held_bytes_is_charged_for_copying_them<T>(
        digesting: impl Fn(&Encoded<'_>, Span) -> Reading<T> + Copy,
    ) {
        let bytes = vec![0x5a; DIGESTED_LENGTH];
        let from_the_source = spent_on(&bytes, |bytes, work| {
            digested_from_the_source(bytes, work, digesting)
        });
        let once_held = spent_on(&bytes, |bytes, work| {
            digested_once_held(bytes, work, digesting)
        });

        let enough = once_held.saturating_add(WHOLE_UNIT_ROUNDING);
        let only_digesting = from_the_source.saturating_add(WHOLE_UNIT_ROUNDING);
        assert!(
            once_held > only_digesting,
            "copying held bytes costs work: {once_held} against {from_the_source}"
        );
        assert!(digested_once_held(&bytes, &WorkMeter::allowing(enough), digesting).is_ok());
        assert!(
            digested_once_held(&bytes, &WorkMeter::allowing(only_digesting), digesting).is_err(),
            "a budget that pays only for digesting is refused once the bytes are held"
        );
    }

    fn sha1_of_the_span(encoded: &Encoded<'_>, span: Span) -> Reading<[u8; SHA1_LENGTH]> {
        encoded.sha1_of(span)
    }

    #[test]
    fn a_sha1_of_held_bytes_is_charged_for_copying_them_and_refused_past_the_budget() {
        a_digest_of_held_bytes_is_charged_for_copying_them(sha1_of_the_span);
    }

    #[test]
    fn a_digest_of_held_bytes_is_charged_for_copying_them_and_refused_past_the_budget() {
        a_digest_of_held_bytes_is_charged_for_copying_them(|encoded, span| {
            encoded.digest_of(DigestAlgorithm::Sha256, &[], &[span])
        });
    }
}
