use std::fmt;

use debar_image::Digest;

use crate::document_text::{TextDamage, text_of};
use crate::hash_lines::read_digest;
use crate::xml_markup::{Markup, MarkupDamage, MarkupReader, StartTag, Stopped, resolved_text};

const INDICATOR: &str = "Indicator";
const ITEM: &str = "IndicatorItem";
const CONTEXT: &str = "Context";
const CONTENT: &str = "Content";
const TYPE: &str = "type";
const DOCUMENT: &str = "document";
const SEARCH: &str = "search";
const FILES: &str = "FileItem";
const SEARCHES_OF_A_HASH: [&str; 3] = ["FileItem/Md5sum", "FileItem/Sha1sum", "FileItem/Sha256sum"];
const TYPES_OF_A_HASH: [&str; 3] = ["md5", "sha1", "sha256"];
const LONGEST_HASH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentNotRead {
    InThisEncoding,
    WithThisTypeDefinition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentDamage {
    Text(TextDamage),
    Markup(MarkupDamage),
}

impl fmt::Display for DocumentDamage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(damage) => write!(formatter, "{damage}"),
            Self::Markup(damage) => write!(formatter, "{damage}"),
        }
    }
}

pub struct FileHash {
    pub digest: Digest,
    pub written: String,
}

pub struct UnreadRest {
    pub from_line: usize,
    pub lines: usize,
    pub damage: DocumentDamage,
}

#[derive(Default)]
pub struct IndicatorDocument {
    pub contents: Vec<Option<FileHash>>,
    pub unread: Option<UnreadRest>,
}

pub fn read_document(document: &[u8]) -> Result<IndicatorDocument, DocumentNotRead> {
    let decoded = text_of(document).map_err(|_| DocumentNotRead::InThisEncoding)?;
    let whole: &str = &decoded.text;
    let readable = decoded
        .damage
        .and_then(|(at, _)| whole.get(..at))
        .unwrap_or(whole);
    let mut read = Items::default();
    let stopped = read.read_all(MarkupReader::of(readable));
    let damage = match (stopped, decoded.damage) {
        (Err(Stopped::DefinitionNotRead), _) => {
            return Err(DocumentNotRead::WithThisTypeDefinition);
        }
        (Err(Stopped::Damaged(_, MarkupDamage::EndsWithin(_))) | Ok(()), Some((at, damage))) => {
            Some((at, DocumentDamage::Text(damage)))
        }
        (Err(Stopped::Damaged(at, damage)), _) => Some((at, DocumentDamage::Markup(damage))),
        (Ok(()), None) => None,
    };
    Ok(IndicatorDocument {
        contents: read.contents,
        unread: damage.map(|(at, damage)| UnreadRest {
            from_line: line_ends(whole.get(..at)).saturating_add(1),
            lines: line_ends(whole.get(at..)).saturating_add(1),
            damage,
        }),
    })
}

fn line_ends(text: Option<&str>) -> usize {
    text.unwrap_or_default().matches('\n').count()
}

#[derive(Clone, Copy)]
enum Within {
    AnIndicator,
    AnItem { of_a_files_hash: bool },
}

#[derive(Default)]
struct Items {
    contents: Vec<Option<FileHash>>,
    indicators_open: u64,
    item: Option<bool>,
}

impl Items {
    fn read_all(&mut self, mut document: MarkupReader<'_>) -> Result<(), Stopped> {
        let mut holds_a_hash_next = false;
        while let Some(markup) = document.next()? {
            if let Markup::Start(tag) = &markup
                && tag.local_name == CONTENT
            {
                self.contents.push(None);
            }
            if std::mem::take(&mut holds_a_hash_next) {
                if let Markup::Text(text) = markup
                    && let Some(content) = self.contents.last_mut()
                {
                    *content = file_hash(text);
                }
                continue;
            }
            holds_a_hash_next = match self.within() {
                None => {
                    if starts(&markup, INDICATOR) {
                        self.indicators_open = 1;
                    }
                    false
                }
                Some(Within::AnIndicator) => {
                    self.read_in_an_indicator(&markup);
                    false
                }
                Some(Within::AnItem { of_a_files_hash }) => {
                    self.read_in_an_item(&mut document, &markup, of_a_files_hash)
                }
            };
        }
        Ok(())
    }

    fn within(&self) -> Option<Within> {
        match self.item {
            Some(of_a_files_hash) => Some(Within::AnItem { of_a_files_hash }),
            None => (self.indicators_open > 0).then_some(Within::AnIndicator),
        }
    }

    fn read_in_an_indicator(&mut self, markup: &Markup<'_>) {
        if starts(markup, INDICATOR) {
            self.indicators_open = self.indicators_open.saturating_add(1);
        } else if ends(markup, INDICATOR) {
            self.indicators_open = self.indicators_open.saturating_sub(1);
        } else if starts(markup, ITEM) {
            self.item = Some(false);
        }
    }

    fn read_in_an_item<'t>(
        &mut self,
        document: &mut MarkupReader<'t>,
        markup: &Markup<'t>,
        of_a_files_hash: bool,
    ) -> bool {
        if ends(markup, ITEM) {
            self.item = None;
            return false;
        }
        let Markup::Start(tag) = markup else {
            return false;
        };
        match tag.local_name {
            CONTEXT => {
                self.item = Some(names_a_files_hash(document, *tag));
                false
            }
            CONTENT => of_a_files_hash || is_typed_as_a_hash(document, *tag),
            _ => false,
        }
    }
}

fn starts(markup: &Markup<'_>, name: &str) -> bool {
    matches!(markup, Markup::Start(tag) if tag.local_name == name)
}

fn ends(markup: &Markup<'_>, name: &str) -> bool {
    matches!(markup, Markup::End(local_name) if *local_name == name)
}

fn names_a_files_hash<'t>(document: &mut MarkupReader<'t>, tag: StartTag<'t>) -> bool {
    document.attribute(tag, DOCUMENT).as_deref() == Some(FILES)
        && document
            .attribute(tag, SEARCH)
            .is_some_and(|search| SEARCHES_OF_A_HASH.contains(&search.as_str()))
}

fn is_typed_as_a_hash<'t>(document: &mut MarkupReader<'t>, tag: StartTag<'t>) -> bool {
    document.attribute(tag, TYPE).is_some_and(|written| {
        TYPES_OF_A_HASH
            .iter()
            .any(|named| named.eq_ignore_ascii_case(&written))
    })
}

fn file_hash(text: &str) -> Option<FileHash> {
    let resolved = resolved_text(text);
    let written = resolved.trim_matches(is_space_in_c);
    if written.len() > LONGEST_HASH {
        return None;
    }
    Some(FileHash {
        digest: read_digest(written.as_bytes()).ok()?,
        written: written.to_owned(),
    })
}

pub const fn is_space_in_c(character: char) -> bool {
    matches!(character, ' ' | '\t'..='\r')
}
