use std::collections::BTreeMap;
use std::fmt;

use md5::{Digest as _, Md5};

use crate::line_text::{lines, without_line_ending};

const UNOFFICIAL_SUFFIX: &[u8] = b".UNOFFICIAL";
const OPEN_BRACE_SUFFIX: &[u8] = b".{";
const MD5_HEX_LENGTH: usize = 32;

const COMMENT_MARK: u8 = b'#';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedIgnoreEntry {
    DigestNotMd5,
    NameAloneAfterADigest,
}

impl fmt::Display for MalformedIgnoreEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DigestNotMd5 => formatter.write_str(
                "what follows the name of the signature to leave out is not the MD5 of one of its lines",
            ),
            Self::NameAloneAfterADigest => formatter.write_str(
                "an entry without a digest follows one with a digest in the same file; put the entries without a digest first, or in a file of their own",
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IgnoredLines {
    Every,
    WithTheDigest([u8; 16]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedIgnoreLine {
    pub line: usize,
    pub reason: MalformedIgnoreEntry,
}

#[derive(Debug, Default)]
pub struct IgnoreList {
    last_entry_of_each_name: BTreeMap<Vec<u8>, IgnoredLines>,
}

impl IgnoreList {
    pub fn add_file(&mut self, contents: &[u8]) -> Result<(), MalformedIgnoreLine> {
        let mut a_digest_was_given = false;
        for (index, line) in lines(contents).enumerate() {
            let line = without_line_ending(line);
            if line.is_empty() || line.first() == Some(&COMMENT_MARK) {
                continue;
            }
            let malformed = |reason| MalformedIgnoreLine {
                line: index.saturating_add(1),
                reason,
            };
            let (name, ignored) = entry(line).map_err(malformed)?;
            match ignored {
                IgnoredLines::WithTheDigest(_) => a_digest_was_given = true,
                IgnoredLines::Every if a_digest_was_given => {
                    return Err(malformed(MalformedIgnoreEntry::NameAloneAfterADigest));
                }
                IgnoredLines::Every => {}
            }
            self.last_entry_of_each_name
                .insert(normalised(name).to_vec(), ignored);
        }
        Ok(())
    }

    #[must_use]
    pub fn ignores(&self, name: &[u8], digested: &[u8]) -> bool {
        self.last_entry_of_each_name
            .get(normalised(name))
            .is_some_and(|ignored| match ignored {
                IgnoredLines::Every => true,
                IgnoredLines::WithTheDigest(digest) => {
                    *digest == <[u8; 16]>::from(Md5::digest(digested))
                }
            })
    }
}

fn entry(line: &[u8]) -> Result<(&[u8], IgnoredLines), MalformedIgnoreEntry> {
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b':').collect();
    match fields.as_slice() {
        [name, digest] => md5_from_hex(digest)
            .map(|digest| (*name, IgnoredLines::WithTheDigest(digest)))
            .ok_or(MalformedIgnoreEntry::DigestNotMd5),
        [_, _, name, ..] => Ok((name, IgnoredLines::Every)),
        _ => Ok((line, IgnoredLines::Every)),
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
    #![allow(clippy::unwrap_used)]

    use super::{IgnoreList, MalformedIgnoreEntry, MalformedIgnoreLine};

    const OF_ONE: &str = "Test.Name:f97c5d29941bfb1b2fdab0874906ab82";
    const OF_TWO: &str = "Test.Name:B8A9F715DBB64FD5C56E7783C6820A61";

    fn ignoring(files: &[&str]) -> IgnoreList {
        let mut ignored = IgnoreList::default();
        for file in files {
            ignored.add_file(file.as_bytes()).unwrap();
        }
        ignored
    }

    #[test]
    fn the_last_entry_of_a_name_says_which_of_its_lines_are_ignored() {
        for (entries, one, two) in [
            (&["Test.Name"][..], true, true),
            (&[OF_ONE], true, false),
            (&[OF_ONE, OF_TWO], false, true),
            (&["Test.Name", OF_TWO], false, true),
            (
                &["Test.Name\nTest.Name:f97c5d29941bfb1b2fdab0874906ab82\r\n"],
                true,
                false,
            ),
            (&[OF_ONE, "Test.Name"], true, true),
            (&[OF_ONE, "Test.Other"], true, false),
            (&["database.ndb:12:Test.Name:rest"], true, true),
            (&["# Test.Name:not-a-digest"], false, false),
        ] {
            let ignored = ignoring(entries);
            assert_eq!(ignored.ignores(b"Test.Name", b"one"), one, "{entries:?}");
            assert_eq!(ignored.ignores(b"Test.Name", b"two"), two, "{entries:?}");
            assert!(!ignored.ignores(b"Test.Another", b"one"), "{entries:?}");
            assert!(!ignored.ignores(b"rest", b"one"), "{entries:?}");
        }
    }

    #[test]
    fn a_name_as_debar_reports_it_ignores_the_signature_it_names() {
        for (entry, name) in [
            ("Test.Name.UNOFFICIAL", "Test.Name"),
            ("Test.Name.{1}", "Test.Name"),
            ("Test.Name.{}", "Test.Name.{2}"),
        ] {
            assert!(ignoring(&[entry]).ignores(name.as_bytes(), b""), "{entry}");
        }
    }

    #[test]
    fn an_entry_whose_second_field_is_no_md5_is_refused() {
        let sha256 = format!("Test.Name:{}", "0".repeat(64));
        for entry in [
            "Test.Name:",
            "Test.Name:not-a-digest",
            "Test.Name:f97c5d29941bfb1b2fdab0874906ab8",
            "Test.Name:f97c5d29941bfb1b2fdab0874906ab82 ",
            "Test.Name:g97c5d29941bfb1b2fdab0874906ab82",
            &sha256,
        ] {
            assert_eq!(
                IgnoreList::default().add_file(format!("# a comment\n{entry}\n").as_bytes()),
                Err(MalformedIgnoreLine {
                    line: 2,
                    reason: MalformedIgnoreEntry::DigestNotMd5
                }),
                "{entry}"
            );
        }
    }

    #[test]
    fn an_entry_without_a_digest_is_refused_after_one_with_a_digest_in_its_file() {
        for entry in ["Test.Name", "T", "database.ndb:12:Test.Name"] {
            let file = format!("Test.First\n{OF_ONE}\n{entry}\n");
            assert_eq!(
                IgnoreList::default().add_file(file.as_bytes()),
                Err(MalformedIgnoreLine {
                    line: 3,
                    reason: MalformedIgnoreEntry::NameAloneAfterADigest
                }),
                "{entry}"
            );
        }
    }
}
