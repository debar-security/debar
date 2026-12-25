use debar_matching::PageStep;

use crate::html::growing::grown_for;
use crate::html::name_table::NameTable;
use crate::html::script_memory::widened;
use crate::html::script_tokeniser::{Keyword, Operator};
use crate::html::view_work::ViewWork;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextRef {
    pub start: u32,
    pub length: u32,
}

impl TextRef {
    pub const fn end(self) -> u32 {
        self.start.saturating_add(self.length)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Token {
    Name(NameId),
    MemberName(TextRef),
    String(TextRef),
    Integer(i64),
    Float(f64),
    Keyword(Keyword),
    Var,
    Function(ScopeId),
    FunctionEnd,
    Punctuation(u8),
    Operator(Operator),
}

impl Token {
    pub const fn is_punctuation(&self, byte: u8) -> bool {
        matches!(self, Self::Punctuation(punctuation) if *punctuation == byte)
    }
}

pub struct ScriptText {
    bytes: Vec<u8>,
    names: NameTable,
    work: ViewWork,
}

impl ScriptText {
    pub fn new(work: ViewWork) -> Self {
        Self {
            bytes: Vec::new(),
            names: NameTable::new(work.clone()),
            work,
        }
    }

    pub fn name(&mut self, name: &[u8]) -> NameId {
        self.names.id_of(name)
    }

    pub fn holds_the_name(&self, name: &[u8]) -> bool {
        self.names.holds(name)
    }

    pub fn name_text(&self, name: NameId) -> &[u8] {
        self.names.text(name)
    }

    pub fn distinct_names(&self) -> usize {
        self.names.count()
    }

    pub fn held(&self) -> u64 {
        widened(self.bytes.capacity()).saturating_add(self.names.held())
    }

    pub fn text(&self, text: TextRef) -> &[u8] {
        let start = usize::try_from(text.start).unwrap_or(usize::MAX);
        let length = usize::try_from(text.length).unwrap_or(0);
        self.bytes
            .get(start..start.saturating_add(length))
            .unwrap_or_default()
    }

    pub fn store(&mut self, bytes: &[u8]) -> TextRef {
        let kept = bytes.len().min(self.addressable_bytes_left());
        let start = self.bytes.len();
        self.work.take(PageStep::ScriptTextByteStored, kept);
        grown_for(&mut self.bytes, kept);
        self.bytes
            .extend_from_slice(bytes.get(..kept).unwrap_or_default());
        TextRef {
            start: u32::try_from(start).unwrap_or(u32::MAX),
            length: u32::try_from(kept).unwrap_or(0),
        }
    }

    pub fn extend(&mut self, text: TextRef, more: &[u8]) -> TextRef {
        let ends_the_store = usize::try_from(text.end()).is_ok_and(|end| end == self.bytes.len());
        if !ends_the_store {
            let whole = self.text(text).to_vec();
            let moved = self.store(&whole);
            return self.extend(moved, more);
        }
        let added = self.store(more);
        TextRef {
            start: text.start,
            length: text.length.saturating_add(added.length),
        }
    }

    fn addressable_bytes_left(&self) -> usize {
        usize::try_from(u32::MAX)
            .unwrap_or(usize::MAX)
            .saturating_sub(self.bytes.len())
    }
}
