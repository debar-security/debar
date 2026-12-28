use debar_image::{MagicTable, ObjectKind, TypeMagic};
use debar_platform::input::InputError;

use crate::charged_list::{ChargedItems, ChargedList};
use crate::held_bytes::BoundedMemory;
use crate::mail::header_text::{contains, contains_ignoring_case, starts_with_ignoring_case};
use crate::mail::lines::{Reading, charge_work_on};
use crate::mail::output::TextSegment;
use crate::mail::text_lines::{TextLine, TextLines, TextPosition};
use crate::object::Object;

const WORK_OF_LOOKING_AT_A_RULE_IN_BYTES: usize = 2;
const SHORTEST_BOUNCE_START: usize = 6;
const LONGEST_BOUNCE_START: usize = 71;
const MAILBOX_SEPARATOR: &[u8] = b"From ";
const QUOTED_MAILBOX_SEPARATOR: &[u8] = b">From ";
const SEPARATOR_COUNTED_FROM: usize = 4;
const FEWEST_SEPARATOR_SPACES: usize = 6;
const FEWEST_SEPARATOR_DIGITS: usize = 11;
const CONTENT_TYPE: &[u8] = b"Content-Type:";
const PLAIN_TEXT: &[u8] = b"text/plain";
const MULTIPART: &[u8] = b"multipart/";
const ATTACHED_MESSAGE: &[u8] = b"message/rfc822";

#[derive(Clone, Copy)]
pub struct LineTyping<'m> {
    magic: TypeMagic<'m>,
    first_bytes_of_mail: FirstBytes,
}

#[derive(Clone, Copy)]
struct FirstBytes([u64; 4]);

impl FirstBytes {
    const NONE: Self = Self([0; 4]);
    const EVERY_ONE: Self = Self([u64::MAX; 4]);

    fn with(mut self, byte: u8) -> Self {
        if let Some(word) = self.0.get_mut(usize::from(byte / 64)) {
            *word |= 1 << (byte % 64);
        }
        self
    }

    fn contains(&self, byte: u8) -> bool {
        self.0
            .get(usize::from(byte / 64))
            .is_some_and(|word| word & (1 << (byte % 64)) != 0)
    }
}

impl<'m> LineTyping<'m> {
    pub fn charged_to(object: &Object<'_>, magic: TypeMagic<'m>) -> Result<Self, InputError> {
        charge_a_look_at_every_rule(object, magic)?;
        Ok(Self::new(magic))
    }

    fn new(magic: TypeMagic<'m>) -> Self {
        let first_bytes_of_mail = magic
            .rules(MagicTable::Files)
            .filter(|rule| rule.found == ObjectKind::Mail)
            .fold(FirstBytes::NONE, |first_bytes, rule| {
                match (rule.offset, rule.bytes.first()) {
                    (0, Some(first)) => first_bytes.with(*first),
                    _ => FirstBytes::EVERY_ONE,
                }
            });
        Self {
            magic,
            first_bytes_of_mail,
        }
    }

    pub fn knows_a_file_by(
        &self,
        object: &Object<'_>,
        first_bytes: &[u8],
    ) -> Result<bool, InputError> {
        charge_a_look_at_every_rule(object, self.magic)?;
        Ok(self
            .magic
            .rules(MagicTable::Files)
            .any(|rule| rule.holds(first_bytes)))
    }

    pub fn types_as_mail(&self, object: &Object<'_>, line: &[u8]) -> Result<bool, InputError> {
        if !line
            .first()
            .is_some_and(|first| self.first_bytes_of_mail.contains(*first))
        {
            return Ok(false);
        }
        charge_a_look_at_every_rule(object, self.magic)?;
        Ok(self
            .magic
            .rules(MagicTable::Files)
            .find(|rule| rule.holds(line))
            .is_some_and(|rule| rule.found == ObjectKind::Mail))
    }
}

fn charge_a_look_at_every_rule(
    object: &Object<'_>,
    magic: TypeMagic<'_>,
) -> Result<(), InputError> {
    charge_work_on(
        object,
        magic
            .rule_count()
            .saturating_mul(WORK_OF_LOOKING_AT_A_RULE_IN_BYTES),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedBounce {
    pub from: TextPosition,
    pub until: Option<TextPosition>,
    pub lines: u64,
}

pub struct FoundBounces {
    pub bounces: ChargedItems<TypedBounce>,
    pub cut: bool,
}

pub fn typed_bounces(
    object: &Object<'_>,
    text: &[TextSegment],
    typing: Option<&LineTyping<'_>>,
    memory: &BoundedMemory,
) -> Result<FoundBounces, InputError> {
    let mut search = Search {
        object,
        typing,
        outer: Outer::new(object, text),
        starts: Ahead::new(object, text),
        decoded_content: Ahead::new(object, text),
        found: ChargedList::within(memory),
        cut: false,
    };
    search.run()?;
    Ok(FoundBounces {
        bounces: search.found.into_items(),
        cut: search.cut,
    })
}

struct Search<'s, 'o, 't> {
    object: &'s Object<'o>,
    typing: Option<&'s LineTyping<'t>>,
    outer: Outer<'o>,
    starts: Ahead<'o>,
    decoded_content: Ahead<'o>,
    found: ChargedList<TypedBounce>,
    cut: bool,
}

enum Header {
    EndsWithoutNamingContent { blank_line: u64 },
    RunsOut,
    NamesContent { at: u64, blank_line: Option<u64> },
}

impl Search<'_, '_, '_> {
    fn run(&mut self) -> Result<(), InputError> {
        let mut scan_from = 0u64;
        let mut start_known = false;
        loop {
            if self.cut {
                return Ok(());
            }
            let start = if start_known {
                self.outer.first_text_line_from(scan_from)?
            } else {
                match self.first_start_from(scan_from)? {
                    Some(found) => self.outer.line_at(found.index)?,
                    None => None,
                }
            };
            start_known = false;
            let Some(start) = start else {
                return Ok(());
            };
            let after = start.position.index.saturating_add(1);
            let Some(next) = self.outer.next()? else {
                return Ok(());
            };
            if next.text.is_some()
                && self.first_start_from(after)?.map(|found| found.index) == Some(after)
            {
                self.outer.put_back(next);
                scan_from = after;
                start_known = true;
                continue;
            }
            match self.header(next)? {
                Header::EndsWithoutNamingContent { blank_line } => {
                    scan_from = blank_line.saturating_add(1);
                }
                Header::RunsOut => return Ok(()),
                Header::NamesContent { at, blank_line } => {
                    if !self.decoded_content_from(at)? {
                        return Ok(());
                    }
                    let Some(blank_line) = blank_line else {
                        self.save(start.position, None, self.outer.lines_read());
                        return Ok(());
                    };
                    let body_from = blank_line.saturating_add(1);
                    let (until, end) = match self.first_start_from(body_from)? {
                        Some(next_start) => {
                            start_known = true;
                            (Some(next_start), next_start.index)
                        }
                        None => (None, self.starts.lines.lines_read()),
                    };
                    self.save(start.position, until, end);
                    scan_from = body_from;
                }
            }
        }
    }

    fn header(&mut self, first: TextLine) -> Result<Header, InputError> {
        let mut content_type = None;
        let mut line = first;
        loop {
            let Some(text) = &line.text else {
                let blank_line = line.position.index;
                return Ok(match content_type {
                    None => Header::EndsWithoutNamingContent { blank_line },
                    Some(at) => Header::NamesContent {
                        at,
                        blank_line: Some(blank_line),
                    },
                });
            };
            if content_type.is_none() && names_a_content_other_than_plain_text(text) {
                content_type = Some(line.position.index);
            }
            let Some(next) = self.outer.next()? else {
                return Ok(match content_type {
                    None => Header::RunsOut,
                    Some(at) => Header::NamesContent {
                        at,
                        blank_line: None,
                    },
                });
            };
            line = next;
        }
    }

    fn save(&mut self, from: TextPosition, until: Option<TextPosition>, end: u64) {
        let bounce = TypedBounce {
            from,
            until,
            lines: end.saturating_sub(from.index),
        };
        if !self.found.pushed(bounce) {
            self.cut = true;
        }
    }

    fn first_start_from(&mut self, index: u64) -> Result<Option<TextPosition>, InputError> {
        let object = self.object;
        let typing = self.typing;
        self.starts
            .first_from(index, |text| is_bounce_start(object, typing, text))
    }

    fn decoded_content_from(&mut self, index: u64) -> Result<bool, InputError> {
        Ok(self
            .decoded_content
            .first_from(index, |text| Ok(names_content_to_decode(text)))?
            .is_some())
    }
}

fn is_bounce_start(
    object: &Object<'_>,
    typing: Option<&LineTyping<'_>>,
    line: &[u8],
) -> Result<bool, InputError> {
    if !(SHORTEST_BOUNCE_START..=LONGEST_BOUNCE_START).contains(&line.len()) {
        return Ok(false);
    }
    if line.starts_with(MAILBOX_SEPARATOR) || line.starts_with(QUOTED_MAILBOX_SEPARATOR) {
        let counted = line.get(SEPARATOR_COUNTED_FROM..).unwrap_or_default();
        let (spaces, digits) = counted
            .iter()
            .fold((0usize, 0usize), |(spaces, digits), byte| match byte {
                b' ' => (spaces.saturating_add(1), digits),
                b'0'..=b'9' => (spaces, digits.saturating_add(1)),
                _ => (spaces, digits),
            });
        return Ok(spaces >= FEWEST_SEPARATOR_SPACES && digits >= FEWEST_SEPARATOR_DIGITS);
    }
    match typing {
        Some(typing) => typing.types_as_mail(object, line),
        None => Ok(false),
    }
}

fn names_a_content_other_than_plain_text(line: &[u8]) -> bool {
    starts_with_ignoring_case(line, CONTENT_TYPE) && !contains_ignoring_case(line, PLAIN_TEXT)
}

fn names_content_to_decode(line: &[u8]) -> bool {
    starts_with_ignoring_case(line, CONTENT_TYPE)
        && !contains(line, MULTIPART)
        && !contains(line, ATTACHED_MESSAGE)
        && !contains(line, PLAIN_TEXT)
}

struct Outer<'o> {
    lines: TextLines<'o>,
    put_back: Option<TextLine>,
}

impl<'o> Outer<'o> {
    fn new(object: &Object<'o>, text: &[TextSegment]) -> Self {
        Self {
            lines: TextLines::new(object, text, Reading::Again),
            put_back: None,
        }
    }

    fn next(&mut self) -> Result<Option<TextLine>, InputError> {
        if let Some(line) = self.put_back.take() {
            return Ok(Some(line));
        }
        self.lines.next_line()
    }

    fn put_back(&mut self, line: TextLine) {
        self.put_back = Some(line);
    }

    fn line_at(&mut self, index: u64) -> Result<Option<TextLine>, InputError> {
        while let Some(line) = self.next()? {
            if line.position.index >= index {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    fn first_text_line_from(&mut self, index: u64) -> Result<Option<TextLine>, InputError> {
        while let Some(line) = self.line_at(index)? {
            if line.text.is_some() {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    fn lines_read(&self) -> u64 {
        self.lines.lines_read()
    }
}

struct Ahead<'o> {
    lines: TextLines<'o>,
    found: Option<TextPosition>,
    ran_out: bool,
}

impl<'o> Ahead<'o> {
    fn new(object: &Object<'o>, text: &[TextSegment]) -> Self {
        Self {
            lines: TextLines::new(object, text, Reading::Again),
            found: None,
            ran_out: false,
        }
    }

    fn first_from(
        &mut self,
        index: u64,
        mut wanted: impl FnMut(&[u8]) -> Result<bool, InputError>,
    ) -> Result<Option<TextPosition>, InputError> {
        if let Some(found) = self.found
            && found.index >= index
        {
            return Ok(Some(found));
        }
        self.found = None;
        if self.ran_out {
            return Ok(None);
        }
        while let Some(line) = self.lines.next_line()? {
            if line.position.index < index {
                continue;
            }
            if let Some(text) = &line.text
                && wanted(text)?
            {
                self.found = Some(line.position);
                return Ok(self.found);
            }
        }
        self.ran_out = true;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::byte_store::ProducedInMemory;
    use crate::mail::message::{Opened, open_message_file};
    use crate::mail::output::{BOUNCE_HEADER, Output, Planned, produce};
    use crate::mail::walk::Walker;
    use debar_image::{Image, ImageBuilder};
    use debar_platform::input::ObjectBytes;

    const TYPED_AS_MAIL: [&[u8]; 4] = [b"To: ", b"Date: ", b"Received: ", b"Subject: "];

    fn bounces_in(message: &[u8]) -> Vec<Vec<u8>> {
        let object = Object::held(message.to_vec(), debar_matching::WorkMeter::unlimited());
        typed_bounce_outputs(&object)
            .iter()
            .map(|output| {
                let mut production = ProducedInMemory::default();
                produce(&object, output, &mut production, u64::MAX).unwrap();
                production.bytes
            })
            .collect()
    }

    fn typed_bounce_outputs(object: &Object<'_>) -> Vec<Output> {
        let mut builder = ImageBuilder::new();
        for bytes in TYPED_AS_MAIL {
            builder.add_type_magic(MagicTable::Files, 0, bytes, ObjectKind::Mail);
        }
        let compiled = builder.finish().unwrap();
        let image = Image::open(&compiled).unwrap();
        let typing = LineTyping::new(image.type_magic().unwrap().unwrap());
        let Opened::Message(message) = open_message_file(object).unwrap() else {
            panic!("not a message");
        };
        let plan = Walker::new(
            object,
            Some(typing),
            None,
            64,
            crate::context::TextsInMail::NotReadAsPages,
            crate::context::NamesOfMailParts::NotTested,
            &crate::held_bytes::BoundedMemory::bounded_by(None),
        )
        .walk(message, None)
        .unwrap();
        plan.at_once
            .filter_map(|planned| match planned {
                Planned::Output(output @ Output::TypedBounce { .. }) => Some(output),
                _ => None,
            })
            .collect()
    }

    fn bounce(lines: &[u8]) -> Vec<u8> {
        [BOUNCE_HEADER, lines].concat()
    }

    struct CountingSource {
        bytes: Vec<u8>,
        requested: std::cell::Cell<u64>,
    }

    impl ObjectBytes for CountingSource {
        fn length(&self) -> u64 {
            u64::try_from(self.bytes.len()).unwrap()
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.requested.set(
                self.requested
                    .get()
                    .saturating_add(u64::try_from(into.len()).unwrap()),
            );
            let start = usize::try_from(offset).unwrap();
            let read = self
                .bytes
                .get(start..start.saturating_add(into.len()))
                .unwrap();
            into.copy_from_slice(read);
            Ok(())
        }
    }

    #[test]
    fn producing_a_bounce_reads_no_further_than_its_own_last_line() {
        const BOUNCES: usize = 2000;
        let block: &[u8] = b"To: someone\nContent-Type: application/x\n\nbody\n";
        let mut message = b"From: a@b.c\nSubject: g\n\n".to_vec();
        for _ in 0..BOUNCES {
            message.extend_from_slice(block);
        }
        let source = std::rc::Rc::new(CountingSource {
            bytes: message,
            requested: std::cell::Cell::new(0),
        });
        let object = Object::kept(
            std::rc::Rc::<CountingSource>::clone(&source),
            debar_matching::WorkMeter::unlimited(),
        );
        let outputs = typed_bounce_outputs(&object);
        assert_eq!(outputs.len(), BOUNCES);

        let mut most_read_for_one = 0u64;
        let mut read_for_all = 0u64;
        for output in &outputs {
            let before = source.requested.get();
            let mut production = ProducedInMemory::default();
            produce(&object, output, &mut production, u64::MAX).unwrap();
            let read = source.requested.get().saturating_sub(before);
            assert_eq!(production.bytes, bounce(block));
            most_read_for_one = most_read_for_one.max(read);
            read_for_all = read_for_all.saturating_add(read);
        }

        let own_bytes = u64::try_from(block.len()).unwrap();
        assert!(
            most_read_for_one <= own_bytes,
            "{most_read_for_one} bytes read to produce a bounce of {own_bytes} bytes"
        );
        assert!(
            read_for_all <= own_bytes.saturating_mul(u64::try_from(BOUNCES).unwrap()),
            "{read_for_all} bytes read to produce {BOUNCES} bounces of {own_bytes} bytes"
        );
    }

    #[test]
    fn a_line_typed_as_mail_whose_header_names_content_to_decode_starts_a_bounce() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g01\n\nHello\nReceived: from x by y\n\
Content-Type: application/octet-stream\n\nPAYLOAD g01 line\n"
            ),
            [bounce(
                b"Received: from x by y\nContent-Type: application/octet-stream\n\nPAYLOAD g01 line\n"
            )]
        );
    }

    #[test]
    fn a_header_naming_only_plain_text_or_multipart_starts_no_bounce() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g02\n\nHello\nReceived: from x by y\n\
Content-Type: text/plain\n\nPAYLOAD g02 line\n"
            ),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g05\n\nTo: someone\nContent-Type: multipart/mixed\n\nbody g05\n"
            ),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn a_bounce_ends_at_the_next_start_and_the_first_line_after_its_header_starts_the_next() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g03\n\nintro\nTo: someone\nContent-Type: application/x-a\n\n\
body one\nmore body\nSubject: second\nContent-Type: application/x-b\n\nbody two\n"
            ),
            [
                bounce(b"To: someone\nContent-Type: application/x-a\n\nbody one\nmore body\n"),
                bounce(
                    b"body one\nmore body\nSubject: second\nContent-Type: application/x-b\n\nbody two\n"
                ),
            ]
        );
    }

    #[test]
    fn of_consecutive_starts_the_last_starts_the_bounce() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g04\n\nTo: someone\nDate: b\nContent-Type: application/x\n\nbody g04\n"
            ),
            [bounce(b"Date: b\nContent-Type: application/x\n\nbody g04\n")]
        );
    }

    #[test]
    fn a_mailbox_separator_with_six_spaces_and_eleven_digits_starts_a_bounce() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g06\n\nFrom someone Mon Jan  1 00:00:00 2024 12\n\
Content-Type: application/x\n\nbody g06\n"
            ),
            [bounce(
                b"From someone Mon Jan  1 00:00:00 2024 12\nContent-Type: application/x\n\nbody g06\n"
            )]
        );
    }

    #[test]
    fn a_bounce_in_decoded_text_is_cut_from_the_decoded_lines() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
Hello\nTo: q=40p\nContent-Type: application/x\n\nbody =3D g07\n"
            ),
            [bounce(
                b"To: q@p\n\nContent-Type: application/x\n\nbody = g07\n\n"
            )]
        );
    }

    #[test]
    fn content_names_are_tested_for_multipart_with_their_case() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nSubject: g08\n\nTo: someone\ncontent-type: Multipart/x\n\nbody\nTo: other\n\
Content-Type: multipart/y\n\nlast g08\n"
            ),
            [bounce(b"To: someone\ncontent-type: Multipart/x\n\nbody\n")]
        );
    }

    #[test]
    fn a_soft_break_splits_a_decoded_line_as_it_splits_the_encoded_one() {
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
Hello\nTo: someone\nContent-=\nType: application/x\n\nbody g09\n"
            ),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            bounces_in(
                b"From: a@b.c\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
Hello\nTo: someone\nContent-Type: application/x\n\nbody =\nsplit g10\n"
            ),
            [bounce(
                b"To: someone\nContent-Type: application/x\n\nbody \nsplit g10\n"
            )]
        );
    }

    #[test]
    fn a_line_typed_as_mail_away_from_its_first_byte_is_found_too() {
        let object = Object::held(Vec::new(), debar_matching::WorkMeter::unlimited());
        let mut builder = ImageBuilder::new();
        builder.add_type_magic(MagicTable::Files, 2, b"To: ", ObjectKind::Mail);
        let compiled = builder.finish().unwrap();
        let image = Image::open(&compiled).unwrap();
        let typing = LineTyping::new(image.type_magic().unwrap().unwrap());
        assert!(typing.types_as_mail(&object, b"> To: someone").unwrap());
        assert!(!typing.types_as_mail(&object, b"To: someone").unwrap());
    }
}
