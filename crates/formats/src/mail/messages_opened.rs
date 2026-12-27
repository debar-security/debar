use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use debar_platform::input::{InputError, ObjectBytes};
use sha2::{Digest as _, Sha256};

use crate::encoded_lines::lines::{LineReader, Reading, charge_work_on};
use crate::lines_read::OpenedMessage;
use crate::mail::generous_headers::{is_a_content_header, is_a_header};
use crate::mail::mailbox_separator::MAILBOX_SEPARATOR;
use crate::object::Object;

const BYTES_DIGESTED_AT_A_TIME: usize = 64 * 1024;

#[derive(Debug, Default)]
pub struct MessagesOpened {
    contents: RefCell<BTreeMap<[u8; 32], Option<OpenedMessage>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StatedContent {
    digest: [u8; 32],
    from: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenedBefore {
    Not,
    As(Option<OpenedMessage>),
}

impl MessagesOpened {
    pub(crate) fn opened_before_or_now(
        &self,
        content: StatedContent,
        opening: Option<u64>,
    ) -> OpenedBefore {
        match self.contents.borrow_mut().entry(content.digest) {
            Entry::Occupied(before) => OpenedBefore::As(*before.get()),
            Entry::Vacant(place) => {
                place.insert(opening.map(|opening| OpenedMessage {
                    opening,
                    content_from: content.from,
                }));
                OpenedBefore::Not
            }
        }
    }
}

impl StatedContent {
    pub(crate) const fn from(self) -> u64 {
        self.from
    }

    pub(crate) fn of(message: &Object<'_>) -> Result<Self, InputError> {
        let starts = first_content_header_of(message)?;
        let mut from = starts;
        let mut digest = Sha256::new();
        let mut bytes = Vec::new();
        while from < message.length() {
            let left = usize::try_from(message.length().saturating_sub(from)).unwrap_or(usize::MAX);
            bytes.resize(left.min(BYTES_DIGESTED_AT_A_TIME), 0);
            message.read_again_at(from, &mut bytes)?;
            charge_work_on(message, bytes.len())?;
            digest.update(&bytes);
            from = from.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        }
        Ok(Self {
            digest: digest.finalize().into(),
            from: starts,
        })
    }
}

fn first_content_header_of(message: &Object<'_>) -> Result<u64, InputError> {
    let mut lines = LineReader::new(message, 0, message.length(), Reading::Again);
    while let Some(line) = lines.next_line()? {
        if is_a_content_header(&line.text) {
            return Ok(line.start);
        }
        let goes_on = line.start > 0 && matches!(line.text.first(), Some(b' ' | b'\t'));
        let is_of_a_message = is_a_header(&line.text) && !line.text.starts_with(MAILBOX_SEPARATOR);
        if !goes_on && !is_of_a_message {
            break;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    fn content_of(message: &str) -> [u8; 32] {
        let message = Object::held(message.as_bytes().to_vec(), WorkMeter::unlimited());
        StatedContent::of(&message).unwrap().digest
    }

    #[test]
    fn messages_that_differ_only_above_their_first_content_header_state_the_same_content() {
        let stated = "Content-Type: a/b\n\nwords\n";
        let plain = content_of(&format!("From: a\nTo: b\n c\n{stated}"));
        assert_eq!(plain, content_of(&format!("Received: d\n{stated}")));
        assert_ne!(plain, content_of(&format!("From: a\n{stated}.")));
        for read_otherwise in ["From a\n", "stray\n", "To: b\n\n"] {
            let message = content_of(&format!("{read_otherwise}{stated}"));
            assert_ne!(plain, message, "{read_otherwise:?}");
        }
    }
}
