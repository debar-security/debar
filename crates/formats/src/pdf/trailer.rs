use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem;

use crate::object::Object;
use crate::pdf::document::DocumentBytes;
use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::read_count;

const END_WINDOW: u64 = 2048;
const END_OF_FILE_MARK: &[u8] = b"%%EOF";
const START_OF_THE_CROSS_REFERENCE: &[u8] = b"startxref";
const CROSS_REFERENCE_WINDOW: u64 = 4096;
const CROSS_REFERENCE_TABLE: &[u8] = b"xref";
const CROSS_REFERENCE_STREAM: &[u8] = b"/XRef";

pub struct Trailer {
    window: Vec<u8>,
    starts_at: u64,
    after_the_keyword: Option<usize>,
}

impl Trailer {
    pub fn of(file: &Object<'_>, document: &DocumentBytes<'_>) -> Result<Self, InputError> {
        let file_length = file.length();
        if document.length() >= END_WINDOW.min(file_length) {
            return Ok(Self::ending(document, file_length));
        }
        let starts_at = file_length.saturating_sub(END_WINDOW);
        let length = file_length.saturating_sub(starts_at);
        let mut window = vec![0u8; usize::try_from(length).unwrap_or(0)];
        file.read_again_at(starts_at, &mut window)?;
        Ok(Self::read_from(window, file_length))
    }

    pub fn ending<T: Searchable + ?Sized>(document: &T, file_length: u64) -> Self {
        let mut window = Vec::new();
        document.copy(
            document.length().saturating_sub(END_WINDOW),
            END_WINDOW,
            &mut window,
        );
        Self::read_from(window, file_length)
    }

    fn read_from(window: Vec<u8>, file_length: u64) -> Self {
        let after_the_keyword =
            last_found(&window, END_OF_FILE_MARK, window.len()).and_then(|end_of_file| {
                last_found(&window, START_OF_THE_CROSS_REFERENCE, end_of_file)?
                    .checked_add(START_OF_THE_CROSS_REFERENCE.len())
            });
        Self {
            starts_at: file_length.saturating_sub(Searchable::length(window.as_slice())),
            window,
            after_the_keyword,
        }
    }

    pub fn read(&self) -> Option<&[u8]> {
        self.after_the_keyword.map(|_| self.window.as_slice())
    }

    pub fn leads_to_a_cross_reference<T: Searchable + ?Sized>(&self, document: &T) -> bool {
        let Some(place) = self.place_of_the_cross_reference() else {
            return false;
        };
        let mut stated = Vec::new();
        document.copy(place, CROSS_REFERENCE_WINDOW, &mut stated);
        starts_a_cross_reference(&stated)
    }

    fn place_of_the_cross_reference(&self) -> Option<u64> {
        let after_the_keyword = self.after_the_keyword?;
        let number = self
            .window
            .get(after_the_keyword..)?
            .iter()
            .position(|byte| !ends_a_line_or_parts_words(*byte))?
            .checked_add(after_the_keyword)?;
        let number = u64::try_from(number).ok()?;
        let most_digits = self.starts_at.checked_add(number)?;
        read_count(self.window.as_slice(), number, most_digits)
    }
}

fn last_found(window: &[u8], needle: &[u8], end: usize) -> Option<usize> {
    memmem::rfind(window.get(1..end)?, needle)?.checked_add(1)
}

fn starts_a_cross_reference(stated: &[u8]) -> bool {
    let Some(first) = stated
        .iter()
        .position(|byte| !ends_a_line_or_parts_words(*byte))
    else {
        return false;
    };
    let Some((_, all_but_the_last)) = stated.split_last() else {
        return false;
    };
    let from_the_first = all_but_the_last.get(first..).unwrap_or_default();
    from_the_first.len() >= CROSS_REFERENCE_TABLE.len()
        && (from_the_first.starts_with(CROSS_REFERENCE_TABLE)
            || memmem::find(from_the_first, CROSS_REFERENCE_STREAM).is_some())
}

const fn ends_a_line_or_parts_words(byte: u8) -> bool {
    matches!(byte, b' ' | b'\n' | b'\r')
}
