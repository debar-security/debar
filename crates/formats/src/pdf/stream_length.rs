use crate::pdf::objects::{ObjectTable, PdfObject, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::{WalkedByte, is_digit, is_line_end, next_object, read_count, walked_byte};

const LENGTH_KEY: &[u8] = b"/Length";
const SHORTEST_DICTIONARY_WITH_LENGTH: u64 = 8;
const KEPT_BEFORE_THE_END: u64 = 5;

pub fn declared_length<T: Searchable + ?Sized>(
    document: &T,
    table: &ObjectTable,
    index: usize,
    dictionary_start: u64,
    dictionary_length: u64,
) -> u64 {
    stated_length(document, dictionary_start, dictionary_length)
        .map_or(0, |stated| stated.among(table.len(), table, index))
}

#[derive(Debug, Clone, Copy)]
enum LengthValue {
    Itself(u64),
    HeldByTheObject(u32),
}

#[derive(Debug, Clone, Copy)]
pub struct StatedLength {
    value_at: u64,
    value: LengthValue,
    size_of_the_document: u64,
}

impl StatedLength {
    pub const fn is_held_by_an_object(self) -> bool {
        matches!(self.value, LengthValue::HeldByTheObject(_))
    }

    pub fn holder(self, table: &ObjectTable, index: usize) -> Option<&PdfObject> {
        match self.value {
            LengthValue::Itself(_) => None,
            LengthValue::HeldByTheObject(id) => table.get(table.find_from(index, id)?),
        }
    }

    pub fn among(self, first_objects: usize, table: &ObjectTable, index: usize) -> u64 {
        let length = match self.value {
            LengthValue::Itself(length) => Some(length),
            LengthValue::HeldByTheObject(id) => table
                .find_from_among(first_objects, index, id)
                .and_then(|target| table.get(target)?.value_as_a_length),
        };
        let Some(length) = length else {
            return 0;
        };
        let size = self.size_of_the_document;
        if self
            .value_at
            .wrapping_add(length)
            .wrapping_add(KEPT_BEFORE_THE_END)
            > size
        {
            return size
                .wrapping_sub(self.value_at)
                .wrapping_sub(KEPT_BEFORE_THE_END);
        }
        length
    }
}

pub fn stated_length<T: Searchable + ?Sized>(
    document: &T,
    dictionary_start: u64,
    dictionary_length: u64,
) -> Option<StatedLength> {
    let stated = |value_at: u64, value: LengthValue| {
        Some(StatedLength {
            value_at,
            value,
            size_of_the_document: document.length(),
        })
    };
    if dictionary_length < SHORTEST_DICTIONARY_WITH_LENGTH {
        return None;
    }
    let key = document.find(
        LENGTH_KEY,
        dictionary_start,
        dictionary_start.saturating_add(dictionary_length),
    )?;
    let mut left = dictionary_length.checked_sub(key.checked_sub(dictionary_start)?)?;
    if left < 1 {
        return None;
    }
    let mut at = key.checked_add(1)?;
    left = left.checked_sub(1)?;
    let value_at = next_object(document, at, left)?;
    left = left.checked_sub(value_at.checked_sub(at)?)?;
    at = value_at;
    let length = read_count(document, at, left)?;
    while left > 0 && is_digit(document.byte_or_nul(at)) {
        at = at.checked_add(1)?;
        left = left.checked_sub(1)?;
    }
    if left == 0 || document.byte(at) != Some(b' ') {
        return stated(value_at, LengthValue::Itself(length));
    }
    at = at.checked_add(1)?;
    left = left.checked_sub(1)?;
    let generation = read_count(document, at, left)?;
    while left > 0 && is_digit(document.byte_or_nul(at)) {
        at = at.checked_add(1)?;
        left = left.checked_sub(1)?;
    }
    if left < 2 {
        return None;
    }
    if document.byte(at) == Some(b' ') && document.byte(at.checked_add(1)?) == Some(b'R') {
        let holder = object_id(length, generation);
        return stated(value_at, LengthValue::HeldByTheObject(holder));
    }
    stated(value_at, LengthValue::Itself(length))
}

fn contained(whole: u64, start: u64, size: u64) -> bool {
    whole > 0
        && size > 0
        && size <= whole
        && start
            .checked_add(size)
            .is_some_and(|end| end <= whole && end > 0)
        && start < whole
}

pub struct LengthValueWalk<'t, T: Searchable + ?Sized> {
    text: &'t T,
    end: u64,
    latest_start: Option<u64>,
    token: Option<TokenRun>,
    line: Option<LineSkipped>,
    chain: Option<Chain>,
    within_a_skip: Option<Walked>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthValueWalkStopped {
    StartBeforeTheLatest { start: u64, latest: u64 },
    ReadRefused { at: u64 },
}

#[derive(Clone, Copy)]
struct TokenRun {
    from: u64,
    to: u64,
}

#[derive(Clone, Copy)]
struct Walked {
    from: u64,
    to: u64,
    value: Option<u64>,
}

#[derive(Clone, Copy)]
struct LineSkipped {
    from: u64,
    to: Option<u64>,
}

struct Chain {
    from: u64,
    stop: Option<u64>,
    value: Option<u64>,
    visited: u64,
}

type Walk<T> = Result<T, LengthValueWalkStopped>;

impl<'t, T: Searchable + ?Sized> LengthValueWalk<'t, T> {
    pub fn new(text: &'t T) -> Self {
        Self {
            text,
            end: text.length(),
            latest_start: None,
            token: None,
            line: None,
            chain: None,
            within_a_skip: None,
        }
    }

    pub fn record(&mut self, object: &mut PdfObject) -> Walk<()> {
        object.value_as_a_length = match self.value_of(object.start, object.size) {
            Ok(value) => value,
            Err(LengthValueWalkStopped::StartBeforeTheLatest { .. }) => None,
            Err(refused @ LengthValueWalkStopped::ReadRefused { .. }) => return Err(refused),
        };
        Ok(())
    }

    pub fn value_of(&mut self, start: u64, size: u64) -> Walk<Option<u64>> {
        if let Some(latest) = self.latest_start.filter(|latest| start < *latest) {
            return Err(LengthValueWalkStopped::StartBeforeTheLatest { start, latest });
        }
        if !contained(self.end, start, size) {
            return Ok(None);
        }
        self.latest_start = Some(start);
        let token_end = self.token_end(start)?;
        if token_end >= self.end {
            return Ok(None);
        }
        match walked_byte(self.byte(token_end)?) {
            WalkedByte::ObjectStart | WalkedByte::InAToken => Ok(self.count_at(token_end)),
            WalkedByte::Separator | WalkedByte::LineSkip => self.value_after(token_end),
        }
    }

    fn byte(&self, at: u64) -> Walk<u8> {
        self.text
            .byte(at)
            .ok_or(LengthValueWalkStopped::ReadRefused { at })
    }

    fn token_end(&mut self, start: u64) -> Walk<u64> {
        if let Some(token) = self
            .token
            .filter(|token| (token.from..=token.to).contains(&start))
        {
            return Ok(token.to);
        }
        let mut at = start;
        while at < self.end && walked_byte(self.byte(at)?) == WalkedByte::InAToken {
            at = at.saturating_add(1);
        }
        self.token = Some(TokenRun {
            from: start,
            to: at,
        });
        Ok(at)
    }

    fn value_after(&mut self, from: u64) -> Walk<Option<u64>> {
        let end = self.end;
        let Some(chain) = self
            .chain
            .as_mut()
            .filter(|chain| chain.from <= from && from <= chain.stop.unwrap_or(end))
        else {
            return self.chain_from(from);
        };
        let (visited, value) = (chain.visited, chain.value);
        let visited = self.visit_up_to(visited, from)?;
        if let Some(chain) = self.chain.as_mut() {
            chain.visited = visited;
        }
        if visited == from || walked_byte(self.byte(from)?) == WalkedByte::LineSkip {
            return Ok(value);
        }
        if let Some(walked) = self
            .within_a_skip
            .filter(|walked| (walked.from..=walked.to).contains(&from))
        {
            return Ok(walked.value);
        }
        let mut at = from;
        loop {
            at = at.saturating_add(1);
            if at >= end {
                self.within_a_skip = Some(Walked {
                    from,
                    to: end,
                    value: None,
                });
                return Ok(None);
            }
            match walked_byte(self.byte(at)?) {
                WalkedByte::Separator => {}
                WalkedByte::LineSkip => {
                    self.within_a_skip = Some(Walked {
                        from,
                        to: at,
                        value,
                    });
                    return Ok(value);
                }
                WalkedByte::ObjectStart | WalkedByte::InAToken => {
                    let found = self.count_at(at);
                    self.within_a_skip = Some(Walked {
                        from,
                        to: at,
                        value: found,
                    });
                    return Ok(found);
                }
            }
        }
    }

    fn chain_from(&mut self, from: u64) -> Walk<Option<u64>> {
        let stop = self.walk_from(from)?;
        let value = stop.and_then(|stop| self.count_at(stop));
        self.chain = Some(Chain {
            from,
            stop,
            value,
            visited: from,
        });
        self.within_a_skip = None;
        Ok(value)
    }

    fn walk_from(&mut self, from: u64) -> Walk<Option<u64>> {
        let mut at = from;
        while at < self.end {
            match walked_byte(self.byte(at)?) {
                WalkedByte::LineSkip => match self.line_skipped(at)? {
                    Some(next_line) => at = next_line,
                    None => return Ok(None),
                },
                WalkedByte::Separator => at = at.saturating_add(1),
                WalkedByte::ObjectStart | WalkedByte::InAToken => return Ok(Some(at)),
            }
        }
        Ok(None)
    }

    fn visit_up_to(&mut self, visited: u64, wanted: u64) -> Walk<u64> {
        let mut at = visited;
        while at < wanted {
            match walked_byte(self.byte(at)?) {
                WalkedByte::LineSkip => at = self.line_skipped(at)?.unwrap_or(self.end),
                WalkedByte::Separator => at = at.saturating_add(1),
                WalkedByte::ObjectStart | WalkedByte::InAToken => return Ok(at),
            }
        }
        Ok(at)
    }

    fn line_skipped(&mut self, from: u64) -> Walk<Option<u64>> {
        let end = self.end;
        if let Some(line) = self
            .line
            .filter(|line| line.from <= from && from < line.to.unwrap_or(end))
        {
            return Ok(line.to);
        }
        let to = self.next_line_start(from)?;
        self.line = Some(LineSkipped { from, to });
        Ok(to)
    }

    fn next_line_start(&self, from: u64) -> Walk<Option<u64>> {
        let mut at = from;
        while !is_line_end(self.byte(at)?) {
            at = at.saturating_add(1);
            if at >= self.end {
                return Ok(None);
            }
        }
        while is_line_end(self.byte(at)?) {
            at = at.saturating_add(1);
            if at >= self.end {
                return Ok(None);
            }
        }
        Ok(Some(at))
    }

    fn count_at(&self, at: u64) -> Option<u64> {
        read_count(self.text, at, self.end.checked_sub(at)?)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::{LengthValueWalk, LengthValueWalkStopped, declared_length};
    use crate::pdf::objects::{ObjectTable, find_objects};
    use crate::pdf::searchable::Searchable;
    use crate::pdf::tokens::{next_object, read_count};

    fn length_object_value<T: Searchable + ?Sized>(text: &T, start: u64, size: u64) -> Option<u64> {
        let whole = text.length();
        if !super::contained(whole, start, size) {
            return None;
        }
        let left = whole.checked_sub(start)?;
        let value = next_object(text, start, left)?;
        let left = left.checked_sub(value.checked_sub(start)?)?;
        read_count(text, value, left)
    }

    struct CountedReads<'b> {
        bytes: &'b [u8],
        reads: Cell<u64>,
        refused_from: Option<u64>,
        refused_reads: Cell<u64>,
    }

    impl<'b> CountedReads<'b> {
        fn of(bytes: &'b [u8]) -> Self {
            Self {
                bytes,
                reads: Cell::new(0),
                refused_from: None,
                refused_reads: Cell::new(0),
            }
        }
    }

    impl Searchable for CountedReads<'_> {
        fn count_an_object_read(&self) {
            self.bytes.count_an_object_read();
        }

        fn count_bytes_examined(&self, bytes: u64) {
            self.bytes.count_bytes_examined(bytes);
        }

        fn length(&self) -> u64 {
            self.bytes.length()
        }

        fn byte(&self, at: u64) -> Option<u8> {
            if self.refused_from.is_some_and(|refused| at >= refused) {
                self.refused_reads
                    .set(self.refused_reads.get().saturating_add(1));
                return None;
            }
            self.reads.set(self.reads.get().saturating_add(1));
            self.bytes.byte(at)
        }

        fn find(&self, needle: &[u8], from: u64, end: u64) -> Option<u64> {
            self.bytes.find(needle, from, end)
        }

        fn find_byte(&self, byte: u8, from: u64, end: u64) -> Option<u64> {
            self.bytes.find_byte(byte, from, end)
        }

        fn copy(&self, from: u64, length: u64, into: &mut Vec<u8>) {
            self.bytes.copy(from, length, into);
        }
    }

    struct Members {
        text: Vec<u8>,
        starts: Vec<u64>,
    }

    impl Members {
        fn spacing(&self) -> u64 {
            match self.starts.as_slice() {
                [first, second, ..] => second.saturating_sub(*first),
                _ => 0,
            }
        }

        fn sized(&self) -> Vec<(u64, u64)> {
            let end = self.text.length();
            self.starts
                .iter()
                .zip(self.starts.iter().skip(1).chain([&end]))
                .map(|(start, next)| (*start, next.saturating_sub(*start)))
                .collect()
        }

        fn walked_once(&self) -> (Vec<Option<u64>>, u64) {
            let text = CountedReads::of(&self.text);
            let mut walker = LengthValueWalk::new(&text);
            let values = self
                .sized()
                .into_iter()
                .map(|(start, size)| walker.value_of(start, size).unwrap())
                .collect();
            (values, text.reads.get())
        }

        fn parsed_one_by_one(&self) -> (Vec<Option<u64>>, u64) {
            let text = CountedReads::of(&self.text);
            let values = self
                .sized()
                .into_iter()
                .map(|(start, size)| length_object_value(&text, start, size))
                .collect();
            (values, text.reads.get())
        }
    }

    struct Xorshift(u64);

    impl Xorshift {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.checked_rem(bound).unwrap_or(0)
        }
    }

    const EVERY_KIND_OF_BYTE: &[u8] = b"a17 \n\r%/(<[\t\x00\x0b\x0c-+R";

    fn random_members(random: &mut Xorshift) -> Members {
        let length = random.below(300).saturating_add(1);
        let alphabet = random.below(EVERY_KIND_OF_BYTE.length()).saturating_add(1);
        let text: Vec<u8> = (0..length)
            .map(|_| {
                EVERY_KIND_OF_BYTE
                    .byte(random.below(alphabet))
                    .unwrap_or(b' ')
            })
            .collect();
        let spacing = random.below(8).saturating_add(1);
        let starts = (0..length).filter(|_| random.below(spacing) == 0).collect();
        Members { text, starts }
    }

    #[test]
    fn walking_members_once_reads_the_same_length_values_as_parsing_each_member_alone() {
        let mut random = Xorshift(0x9e37_79b9_7f4a_7c15);
        for case in 0..20_000 {
            let members = random_members(&mut random);

            assert_eq!(
                members.walked_once().0,
                members.parsed_one_by_one().0,
                "case {case}: {:?} members at {:?}",
                String::from_utf8_lossy(&members.text),
                members.starts
            );
        }
    }

    fn members_before(tail: &[u8], members: u64, spaced: u64) -> Members {
        let mut text = vec![b' '; usize::try_from(members.saturating_mul(spaced)).unwrap()];
        text.extend_from_slice(tail);
        text.extend_from_slice(b" 7");
        Members {
            text,
            starts: (0..members)
                .map(|member| member.saturating_mul(spaced))
                .collect(),
        }
    }

    fn members_within(tail: &[u8], spaced: u64) -> Members {
        let mut text = tail.to_vec();
        text.extend_from_slice(b" 7");
        let starts = (0..tail.length())
            .step_by(usize::try_from(spaced).unwrap())
            .collect();
        Members { text, starts }
    }

    const SPACES: usize = 200 * 1024;
    const READS_OF_EACH_STREAM_BYTE: u64 = 4;
    const READS_FOR_EACH_MEMBER: u64 = 4;

    #[test]
    fn walking_members_once_reads_each_byte_of_the_stream_a_bounded_number_of_times() {
        let spaces = vec![b' '; SPACES];
        let token = vec![b'a'; SPACES];
        let comment = [b"%".as_slice(), &spaces, b"\n"].concat();
        let short_comments = b"%x\n".repeat(SPACES / 3);
        let line_breaks = vec![b'\n'; SPACES];
        let separators_and_comments = b" \t%  \r\n<[".repeat(SPACES / 9);
        let empty_comments = b"% \n".repeat(SPACES / 3);
        let mut cases = vec![(
            "60,000 one-byte members before 200 KiB of spaces",
            members_before(&spaces, 60_000, 1),
        )];
        for (tail, name) in [
            (&spaces, "members in spaces"),
            (&token, "members in one token"),
            (&comment, "members in one comment"),
            (&short_comments, "members in short comments"),
            (&line_breaks, "members in line breaks"),
            (
                &separators_and_comments,
                "members in separators and comments",
            ),
            (&empty_comments, "members in empty comments"),
        ] {
            for spaced in [1, 2, 3] {
                cases.push((name, members_within(tail, spaced)));
            }
        }
        for (name, members) in cases {
            let name = format!("{name}, every {} bytes", members.spacing());
            let (values, reads) = members.walked_once();
            let stream = members.text.length();
            let count = u64::try_from(members.starts.len()).unwrap();

            assert!(
                reads
                    <= READS_OF_EACH_STREAM_BYTE
                        .saturating_mul(stream)
                        .saturating_add(READS_FOR_EACH_MEMBER.saturating_mul(count)),
                "{name}: {reads} bytes read for {count} members of a {stream}-byte stream"
            );
            assert_eq!(values.len(), members.starts.len(), "{name}");
        }
    }

    #[test]
    fn every_member_before_a_long_run_of_spaces_reads_the_count_after_it() {
        let members = members_before(&[b' '; 4096], 2000, 1);

        let (values, _) = members.walked_once();

        assert_eq!(values, members.parsed_one_by_one().0);
        assert!(values.iter().all(|value| *value == Some(7)));
    }

    #[test]
    fn a_refused_read_ends_the_walk_with_no_further_reads() {
        const REFUSED_FROM: u64 = 1000;
        for (name, byte) in [
            ("a token", b'a'),
            ("spaces", b' '),
            ("line breaks", b'\n'),
            ("a comment", b'%'),
        ] {
            let bytes = vec![byte; 64 * 1024];
            let text = CountedReads {
                refused_from: Some(REFUSED_FROM),
                ..CountedReads::of(&bytes)
            };
            let mut walker = LengthValueWalk::new(&text);
            let stopped = (0..bytes.length())
                .map(|start| walker.value_of(start, 1))
                .find_map(Result::err);

            assert_eq!(
                stopped,
                Some(LengthValueWalkStopped::ReadRefused { at: REFUSED_FROM }),
                "{name}"
            );
            assert_eq!(text.refused_reads.get(), 1, "{name}");
            assert!(
                text.reads.get() <= 2 * REFUSED_FROM,
                "{name}: {}",
                text.reads.get()
            );
        }
    }

    #[test]
    fn a_start_before_the_latest_is_refused_and_later_members_still_read_their_values() {
        let text = b"x 11 x 22 x 33";
        let mut walker = LengthValueWalk::new(text.as_slice());

        assert_eq!(walker.value_of(5, 5), Ok(Some(22)));
        assert_eq!(
            walker.value_of(0, 5),
            Err(LengthValueWalkStopped::StartBeforeTheLatest {
                start: 0,
                latest: 5
            })
        );
        assert_eq!(walker.value_of(10, 4), Ok(Some(33)));
    }

    const SPACES_AFTER_THE_FIRST_TOKEN: usize = 200 * 1024;
    const LOOKUPS: usize = 1_000;
    const READS_FOR_A_BYTE_ADDED: u64 = 4;

    fn document_with_lengths_in_one_large_object(lookups: usize) -> Vec<u8> {
        let mut document = b"%PDF-1.5\n1 0 objA".to_vec();
        document.resize(
            document.len().saturating_add(SPACES_AFTER_THE_FIRST_TOKEN),
            b' ',
        );
        document.extend_from_slice(b"9\nendobj\n");
        for object in 2..lookups.saturating_add(2) {
            document.extend_from_slice(
                format!("{object} 0 obj\n<< /Length 1 0 R >>\nstream\nX\nendstream\nendobj\n")
                    .as_bytes(),
            );
        }
        document
    }

    fn bytes_read_for_every_declared_length(document: &[u8]) -> (Vec<u64>, u64) {
        let text = CountedReads::of(document);
        let mut table = ObjectTable::default();
        assert!(find_objects(&text, 0, &mut table).is_none());
        let mut walk = LengthValueWalk::new(&text);
        for index in 0..table.len() {
            walk.record(table.get_mut(index).unwrap()).unwrap();
        }
        let lengths = (1..table.len())
            .map(|index| {
                let object = table.get(index).unwrap();
                declared_length(&text, &table, index, object.start, object.size)
            })
            .collect();
        (lengths, text.reads.get())
    }

    #[test]
    fn more_lengths_pointing_at_one_large_document_object_read_only_the_bytes_they_add() {
        let fewer = document_with_lengths_in_one_large_object(LOOKUPS);
        let more = document_with_lengths_in_one_large_object(LOOKUPS.saturating_mul(2));
        let (fewer_lengths, fewer_reads) = bytes_read_for_every_declared_length(&fewer);
        let (more_lengths, more_reads) = bytes_read_for_every_declared_length(&more);

        assert_eq!(fewer_lengths, vec![9; LOOKUPS]);
        assert_eq!(more_lengths, vec![9; LOOKUPS.saturating_mul(2)]);
        let added = more.length().saturating_sub(fewer.length());
        let read_for_the_lookups_added = more_reads.saturating_sub(fewer_reads);
        assert!(
            read_for_the_lookups_added <= READS_FOR_A_BYTE_ADDED.saturating_mul(added),
            "{LOOKUPS} more lookups read {read_for_the_lookups_added} more bytes for {added} bytes added"
        );
    }
}
