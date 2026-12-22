use crate::pdf::names::{DocumentSigns, NameState, mark_for_reference, name_read};
use crate::pdf::objects::{Home, Mark, ObjectTable, StreamBounds, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::token_walk::{ReadAtTokens, Token, TokenWalk};
use crate::pdf::tokens::{hex_pair, is_digit, next_object, read_count};

const STREAM_KEYWORD: &[u8] = b"stream";
const END_STREAM_KEYWORD: &[u8] = b"endstream";
const LONGEST_NAME: usize = 63;
const BYTES_EXAMINED_RECOGNISING_A_NAME: u64 = 4;

pub fn read_object<T: Searchable + ?Sized>(
    text: &T,
    table: &mut ObjectTable,
    index: usize,
    signs: &mut DocumentSigns,
) {
    text.count_an_object_read();
    let Some(object) = table.get(index) else {
        return;
    };
    let (start, size, home) = (object.start, object.size, object.home);
    if start > text.length() || size == 0 {
        return;
    }
    if home == Home::Document
        && let Some(bounds) = stream_bounds(text, start, size)
        && let Some(object) = table.get_mut(index)
    {
        object.marks.set(Mark::Stream);
        object.stream = Some(bounds);
    }
    let Some(dictionary) = dictionary_bounds(text, start, size) else {
        return;
    };
    if let Some(object) = table.get_mut(index) {
        object.marks.set(Mark::Dictionary);
    }
    read_names(text, table, index, dictionary, signs);
}

fn stream_bounds<T: Searchable + ?Sized>(text: &T, start: u64, size: u64) -> Option<StreamBounds> {
    let keyword = text.find(STREAM_KEYWORD, start, start.saturating_add(size))?;
    let mut at = keyword.checked_add(6)?;
    if at.checked_sub(start)? >= size {
        return None;
    }
    let mut left = size.checked_sub(at.checked_sub(start)?)?;
    if left >= 2 && text.byte(at) == Some(b'\r') && text.byte(at.checked_add(1)?) == Some(b'\n') {
        at = at.checked_add(2)?;
        left = left.checked_sub(2)?;
        if left > 2 && text.byte(at) == Some(b'\n') {
            at = at.checked_add(1)?;
            left = left.checked_sub(1)?;
        }
    } else if left > 0 && text.byte(at) == Some(b'\n') {
        at = at.checked_add(1)?;
        left = left.checked_sub(1)?;
    }
    let end = text
        .find(END_STREAM_KEYWORD, at, at.saturating_add(left))
        .unwrap_or_else(|| start.saturating_add(size));
    Some(StreamBounds {
        start: at,
        size: end.saturating_sub(at),
    })
}

#[derive(Debug, Clone, Copy)]
struct DictionaryBounds {
    start: u64,
    length: i64,
}

impl DictionaryBounds {
    fn end(self) -> u64 {
        self.start.saturating_add(self.length.unsigned_abs())
    }
}

fn dictionary_bounds<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    size: u64,
) -> Option<DictionaryBounds> {
    let open = dictionary_open(text, start, size)?;
    let dictionary = open.checked_add(2)?;
    let left = i64::try_from(size)
        .ok()?
        .checked_sub(i64::try_from(dictionary.checked_sub(start)?).ok()?)?;
    if left < 0 {
        return None;
    }
    let last = i64::try_from(dictionary)
        .ok()?
        .checked_add(left)?
        .checked_sub(1)?;
    let close = dictionary_close(text, dictionary, last)?;
    Some(DictionaryBounds {
        start: dictionary,
        length: i64::try_from(close.checked_sub(dictionary)?).ok()?,
    })
}

fn dictionary_open<T: Searchable + ?Sized>(text: &T, start: u64, size: u64) -> Option<u64> {
    let mut at = start;
    let mut left = i64::try_from(size.min(text.length().saturating_sub(start))).ok()?;
    loop {
        if left < 0 {
            return None;
        }
        let next = next_object(text, at, u64::try_from(left).ok()?)?;
        left = left.checked_sub(i64::try_from(next.checked_sub(at)?).ok()?)?;
        if left < 0 {
            return None;
        }
        let from = if at == 0 { at } else { at.checked_sub(1)? };
        let open = text.find_byte(b'<', from, next);
        at = next.checked_add(1)?;
        left = left.checked_sub(1)?;
        if let Some(open) = open
            && text.byte(open.checked_add(1)?) == Some(b'<')
        {
            return Some(open);
        }
    }
}

fn dictionary_close<T: Searchable + ?Sized>(text: &T, dictionary: u64, last: i64) -> Option<u64> {
    let mut at = dictionary;
    let mut opened = 1u64;
    let mut close = None;
    while i64::try_from(at).ok()? < last.checked_sub(1)? && opened > 0 {
        let last_at = u64::try_from(last).ok()?;
        let Some(found) = text.find_byte(b'>', at, last_at) else {
            break;
        };
        close = Some(found);
        if text.byte(found.checked_add(1)?) == Some(b'>') {
            while let Some(open) = text.find_byte(b'<', at.checked_sub(1)?, found) {
                if text.byte(open.checked_add(1)?) == Some(b'<') {
                    opened = opened.checked_add(1)?;
                }
                at = open.checked_add(2)?;
            }
            opened = opened.checked_sub(1)?;
        }
        at = found.checked_add(2)?;
    }
    if opened > 0 {
        return None;
    }
    close
}

fn read_names<T: Searchable + ?Sized>(
    text: &T,
    table: &mut ObjectTable,
    index: usize,
    dictionary: DictionaryBounds,
    signs: &mut DocumentSigns,
) {
    let mut state = NameState::None;
    let mut at = dictionary.start;
    let mut left = dictionary.length;
    let mut references = References::until(text, dictionary.end());
    while left > 0 {
        let Some(slash) = text.find_byte(b'/', at, at.saturating_add(left.unsigned_abs())) else {
            return;
        };
        left = left.saturating_sub(i64::try_from(slash.saturating_sub(at)).unwrap_or(i64::MAX));
        at = slash;
        let mut name = [0u8; LONGEST_NAME];
        let mut name_length = 0usize;
        let mut escaped = false;
        while left > 0 && name_length < LONGEST_NAME {
            at = at.saturating_add(1);
            left = left.saturating_sub(1);
            let byte = text.byte_or_nul(at);
            if byte == b'#' {
                let Some(value) = hex_pair(
                    text.byte_or_nul(at.saturating_add(1)),
                    text.byte_or_nul(at.saturating_add(2)),
                ) else {
                    break;
                };
                if let Some(slot) = name.get_mut(name_length) {
                    *slot = value;
                }
                at = at.saturating_add(2);
                left = left.saturating_sub(2);
                escaped = true;
                name_length = name_length.saturating_add(1);
                continue;
            }
            if matches!(
                byte,
                b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>' | b'[' | b']' | b'<' | b'('
            ) {
                break;
            }
            if let Some(slot) = name.get_mut(name_length) {
                *slot = byte;
            }
            name_length = name_length.saturating_add(1);
        }
        let Some(object) = table.get_mut(index) else {
            return;
        };
        text.count_bytes_examined(BYTES_EXAMINED_RECOGNISING_A_NAME);
        name_read(
            name.get(..name_length).unwrap_or_default(),
            escaped,
            &mut state,
            object,
            signs,
        );
        match state {
            NameState::Linearized => state = NameState::None,
            NameState::LaunchAction => signs.launches_a_program = true,
            _ => {}
        }
        if left > 0
            && let Some(mark) = mark_for_reference(state)
        {
            if mark == Mark::OpenAction {
                signs.opens_with_an_action = true;
            }
            let reference = references.next_from(at);
            if reference == Reference::Unreadable {
                return;
            }
            follow_reference(reference, table, index, mark);
            state = NameState::None;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reference {
    To(u32),
    Absent,
    Unreadable,
}

struct References<'t, T: Searchable + ?Sized> {
    text: &'t T,
    end: u64,
    tokens: TokenWalk<'t, T>,
    read: ReadAtTokens<Reference>,
}

impl<'t, T: Searchable + ?Sized> References<'t, T> {
    fn until(text: &'t T, end: u64) -> Self {
        Self {
            text,
            end,
            tokens: TokenWalk::until(text, end),
            read: ReadAtTokens::default(),
        }
    }

    fn next_from(&mut self, from: u64) -> Reference {
        let Some(number) = self.tokens.next_object(from) else {
            return Reference::Absent;
        };
        if let Some(reference) = self.read.read(number) {
            return reference;
        }
        let reference = self.read_at(number);
        self.read.keep(number, reference);
        reference
    }

    fn read_at(&mut self, number: Token) -> Reference {
        let number_at = number.at;
        let (text, end) = (self.text, self.end);
        if !is_digit(text.byte_or_nul(number_at)) {
            return Reference::Absent;
        }
        let Some(number) = read_count(text, number_at, end.saturating_sub(number_at)) else {
            return Reference::Unreadable;
        };
        let mut after_number = number_at;
        while after_number < end && is_digit(text.byte_or_nul(after_number)) {
            after_number = after_number.saturating_add(1);
        }
        let Some(generation) = self.tokens.next_object(after_number) else {
            return Reference::Absent;
        };
        let generation_at = generation.at;
        if !is_digit(text.byte_or_nul(generation_at)) {
            return Reference::Absent;
        }
        let Some(generation) = read_count(text, generation_at, end.saturating_sub(generation_at))
        else {
            return Reference::Unreadable;
        };
        let names_an_object = self
            .tokens
            .next_object(generation_at)
            .is_some_and(|keyword| text.byte(keyword.at) == Some(b'R'));
        if names_an_object {
            Reference::To(object_id(number, generation))
        } else {
            Reference::Absent
        }
    }
}

fn follow_reference(reference: Reference, table: &mut ObjectTable, index: usize, mark: Mark) {
    let Reference::To(id) = reference else {
        return;
    };
    let Some(target) = table.find_from(index, id) else {
        return;
    };
    if let Some(object) = table.get_mut(index) {
        object.marks.clear(mark);
    }
    if let Some(object) = table.get_mut(target) {
        object.marks.set(mark);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::{References, read_object};
    use crate::pdf::drawn_texts::{CountedBytes, drawing, drawn_runs, text_of};
    use crate::pdf::names::DocumentSigns;
    use crate::pdf::objects::{Home, ObjectTable};
    use crate::pdf::searchable::Searchable;

    #[test]
    fn a_reference_read_once_for_several_names_is_the_one_each_name_reads_alone() {
        const PIECES: [&[u8]; 11] = [
            b"/Contents",
            b" ",
            b"12",
            b"0",
            b"R",
            b"%",
            b"\n",
            b"[",
            b"99999999999999999999",
            b"(",
            b"x",
        ];
        let mut drawn = drawing(5);
        for _ in 0..200_000 {
            let mut text = Vec::new();
            for _ in 0..=drawn(16) {
                text.extend_from_slice(PIECES.get(drawn(PIECES.len())).unwrap());
            }
            let text = text.as_slice();
            let mut references = References::until(text, text.length());
            for from in (0..text.length())
                .filter(|_| drawn(3) > 0)
                .collect::<Vec<_>>()
            {
                assert_eq!(
                    references.next_from(from),
                    References::until(text, text.length()).next_from(from),
                    "{:?} from {from}",
                    String::from_utf8_lossy(text)
                );
            }
        }
    }

    #[test]
    fn no_repeated_run_in_an_object_is_read_out_of_proportion_to_its_length() {
        const MOST_READS_OF_A_BYTE: u64 = 12;
        const PIECES: [&[u8]; 18] = [
            b"/Contents",
            b"/OpenAction",
            b"/JS",
            b"/",
            b" ",
            b"12",
            b"0",
            b"R",
            b"%",
            b"\n",
            b"<",
            b"<<",
            b">",
            b">>",
            b"(",
            b"#41",
            b"x",
            b"stream",
        ];
        let mut drawn = drawing(13);
        for _ in 0..20_000 {
            let runs = drawn_runs(&PIECES, &mut drawn);
            let text = [b"<<".as_slice(), &text_of(&runs), b">>"].concat();
            let counted = CountedBytes::of(&text);
            let length = text.as_slice().length();
            let mut table = ObjectTable::default();
            let index = table.push(1, 0, length, Home::Document).unwrap();
            read_object(&counted, &mut table, index, &mut DocumentSigns::default());
            let read = counted.read();
            assert!(
                read <= MOST_READS_OF_A_BYTE * length,
                "{read} bytes read of {length}: {:?}",
                runs.iter()
                    .map(|(unit, times)| (String::from_utf8_lossy(unit), times))
                    .collect::<Vec<_>>()
            );
        }
    }
}
