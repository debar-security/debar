use acceptance::help_file::{Entry, HelpFile};

use crate::assembling::FilePart;

const LONGEST_NAME: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagesKept {
    Compressed,
    Stored,
}

#[must_use]
pub fn help_file_of_pages(pages: &[FilePart], kept: PagesKept) -> Vec<u8> {
    let mut help = HelpFile::default();
    for page in pages {
        let (section, bytes) = match kept {
            PagesKept::Stored => (0, &mut help.stored),
            PagesKept::Compressed => (1, &mut help.compressed),
        };
        help.entries.push(Entry {
            name: page.name.iter().take(LONGEST_NAME).copied().collect(),
            section,
            offset: bytes.len(),
            length: page.contents.len(),
        });
        bytes.extend_from_slice(&page.contents);
    }
    help.written().map_or_default(|written| written.bytes)
}
