use std::collections::{BTreeMap, BTreeSet};

use md5::{Digest as _, Md5};

use crate::line_text::{lines, without_line_ending};

const UNOFFICIAL_SUFFIX: &[u8] = b".UNOFFICIAL";
const OPEN_BRACE_SUFFIX: &[u8] = b".{";
const MD5_HEX_LENGTH: usize = 32;

#[derive(Debug, Default)]
struct IgnoredLines {
    every_line: bool,
    line_digests: BTreeSet<[u8; 16]>,
}

#[derive(Debug, Default)]
pub struct IgnoreList {
    entries: BTreeMap<Vec<u8>, IgnoredLines>,
}

impl IgnoreList {
    pub fn add_entries_from(&mut self, contents: &[u8]) -> usize {
        let mut entry_lines = 0usize;
        for line in lines(contents) {
            entry_lines = entry_lines.saturating_add(1);
            let fields: Vec<&[u8]> = without_line_ending(line)
                .split(|byte| *byte == b':')
                .collect();
            let (name, digest) = match fields.as_slice() {
                [name, digest] => (*name, md5_from_hex(digest)),
                [name] | [_, _, name, ..] => (*name, None),
                [] => continue,
            };
            let ignored = self.entries.entry(normalised(name).to_vec()).or_default();
            match digest {
                Some(digest) => {
                    ignored.line_digests.insert(digest);
                }
                None => ignored.every_line = true,
            }
        }
        entry_lines
    }

    #[must_use]
    pub fn ignores(&self, name: &[u8], line_without_ending: &[u8]) -> bool {
        self.entries.get(normalised(name)).is_some_and(|ignored| {
            ignored.every_line
                || (!ignored.line_digests.is_empty()
                    && ignored
                        .line_digests
                        .contains(&<[u8; 16]>::from(Md5::digest(line_without_ending))))
        })
    }
}

fn normalised(name: &[u8]) -> &[u8] {
    if let Some(stripped) = name.strip_suffix(UNOFFICIAL_SUFFIX) {
        return stripped;
    }
    if name.ends_with(b"}")
        && let Some(position) = name
            .windows(OPEN_BRACE_SUFFIX.len())
            .rposition(|window| window == OPEN_BRACE_SUFFIX)
    {
        return name.get(..position).unwrap_or(name);
    }
    name
}

fn md5_from_hex(text: &[u8]) -> Option<[u8; 16]> {
    if text.len() != MD5_HEX_LENGTH {
        return None;
    }
    let mut digest = [0u8; 16];
    for (byte, [high, low]) in digest.iter_mut().zip(text.as_chunks::<2>().0) {
        *byte = hex_value(*high)?
            .checked_mul(16)?
            .checked_add(hex_value(*low)?)?;
    }
    Some(digest)
}

pub fn hex_value(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::IgnoreList;

    #[test]
    fn a_name_is_ignored_for_each_line_whose_digest_is_listed_and_for_every_line_once_listed_alone()
    {
        const DIGESTS_OF_ONE_AND_OF_TWO: &[u8] = b"Test.Name:f97c5d29941bfb1b2fdab0874906ab82\n\
            Test.Name:b8a9f715dbb64fd5c56e7783c6820a61\nTest.Name.UNOFFICIAL:B8A9F715DBB64FD5C56E7783C6820A61\n";
        let mut ignored = IgnoreList::default();
        assert_eq!(ignored.add_entries_from(DIGESTS_OF_ONE_AND_OF_TWO), 3);
        assert!(ignored.ignores(b"Test.Name", b"one"));
        assert!(ignored.ignores(b"Test.Name.UNOFFICIAL", b"two"));
        assert!(!ignored.ignores(b"Test.Name", b"three"));
        assert!(!ignored.ignores(b"Test.Other", b"one"));

        ignored.add_entries_from(b"Test.Name\n");
        assert!(ignored.ignores(b"Test.Name", b"three"));
        assert!(!ignored.ignores(b"Test.Other", b"one"));
    }

    #[test]
    fn an_entry_whose_second_field_is_no_digest_or_that_names_its_database_ignores_every_line() {
        let mut ignored = IgnoreList::default();
        ignored.add_entries_from(b"Test.NoDigest:not-a-digest\ndatabase.ndb:12:Test.Third:rest\n");
        assert!(ignored.ignores(b"Test.NoDigest", b"one"));
        assert!(ignored.ignores(b"Test.Third", b"one"));
        assert!(!ignored.ignores(b"database.ndb", b"one"));
        assert!(!ignored.ignores(b"rest", b"one"));
    }
}
