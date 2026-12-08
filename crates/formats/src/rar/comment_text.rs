use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::rar::headers::Format;
use crate::rar::names::{rar4_comment, rar5_comment};

pub fn comment_text(format: Format, stored: &[u8]) -> Vec<u8> {
    let mut text = match format {
        Format::Rar4 => rar4_comment(stored),
        Format::Rar5 => rar5_comment(stored),
    };
    text.push(0);
    text
}

pub struct RegeneratedCommentText<'o> {
    stored: Object<'o>,
    format: Format,
    length: u64,
}

impl<'o> RegeneratedCommentText<'o> {
    pub const fn new(stored: Object<'o>, format: Format, length: u64) -> Self {
        Self {
            stored,
            format,
            length,
        }
    }
}

impl ObjectBytes for RegeneratedCommentText<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let beyond_the_end = || InputError::BeyondTheEnd {
            offset,
            wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
            length: self.length,
        };
        let mut stored =
            vec![0u8; usize::try_from(self.stored.length()).map_err(|_| beyond_the_end())?];
        self.stored.read_at(0, &mut stored)?;
        let text = comment_text(self.format, &stored);
        let start = usize::try_from(offset).map_err(|_| beyond_the_end())?;
        let end = start.checked_add(into.len()).ok_or_else(beyond_the_end)?;
        into.copy_from_slice(text.get(start..end).ok_or_else(beyond_the_end)?);
        Ok(())
    }
}
