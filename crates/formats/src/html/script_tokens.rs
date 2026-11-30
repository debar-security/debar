use std::collections::HashMap;

use crate::html::script_tokeniser::{Keyword, Operator};

pub const MOST_WORKING_BYTES_PER_SCRIPT: usize = 64 * 1024 * 1024;
const TOKEN_BYTES: usize = std::mem::size_of::<Token>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NameId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextRef {
    start: u32,
    length: u32,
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
    names: HashMap<Vec<u8>, NameId>,
    name_texts: Vec<TextRef>,
    working_bytes_left: usize,
}

impl ScriptText {
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            names: HashMap::new(),
            name_texts: Vec::new(),
            working_bytes_left: MOST_WORKING_BYTES_PER_SCRIPT,
        }
    }

    pub fn name(&mut self, name: &[u8]) -> NameId {
        if let Some(&id) = self.names.get(name) {
            return id;
        }
        let id = NameId(u32::try_from(self.name_texts.len()).unwrap_or(u32::MAX));
        let text = self.store(name);
        self.name_texts.push(text);
        self.names.insert(name.to_vec(), id);
        id
    }

    pub fn name_text(&self, name: NameId) -> &[u8] {
        usize::try_from(name.0)
            .ok()
            .and_then(|index| self.name_texts.get(index))
            .map_or(&[][..], |text| self.text(*text))
    }

    pub fn distinct_names(&self) -> usize {
        self.name_texts.len()
    }

    pub fn text(&self, text: TextRef) -> &[u8] {
        let start = usize::try_from(text.start).unwrap_or(usize::MAX);
        let length = usize::try_from(text.length).unwrap_or(0);
        self.bytes
            .get(start..start.saturating_add(length))
            .unwrap_or_default()
    }

    pub fn store(&mut self, bytes: &[u8]) -> TextRef {
        let kept = bytes.len().min(self.room_for_text());
        self.working_bytes_left = self.working_bytes_left.saturating_sub(kept);
        let start = self.bytes.len();
        self.bytes
            .extend_from_slice(bytes.get(..kept).unwrap_or_default());
        TextRef {
            start: u32::try_from(start).unwrap_or(u32::MAX),
            length: u32::try_from(kept).unwrap_or(0),
        }
    }

    pub fn extend(&mut self, text: TextRef, more: &[u8]) -> TextRef {
        let ends_the_store = usize::try_from(text.start)
            .ok()
            .zip(usize::try_from(text.length).ok())
            .is_some_and(|(start, length)| start.saturating_add(length) == self.bytes.len());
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

    pub fn room_for_a_token(&mut self) -> bool {
        if self.working_bytes_left < TOKEN_BYTES {
            return false;
        }
        self.working_bytes_left = self.working_bytes_left.saturating_sub(TOKEN_BYTES);
        true
    }

    fn room_for_text(&self) -> usize {
        let addressable = usize::try_from(u32::MAX)
            .unwrap_or(usize::MAX)
            .saturating_sub(self.bytes.len());
        self.working_bytes_left.min(addressable)
    }
}
