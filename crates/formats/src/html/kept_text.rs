use std::rc::Rc;

use debar_matching::{ByteWork, PageStep, WorkMeter};
use debar_platform::input::ObjectBytes;
use memchr::memmem;
use unicode_segmentation::{GraphemeCursor, GraphemeIncomplete};

use crate::byte_store::{StoreError, StoreFault};
use crate::html::view_work::ViewWork;
use crate::module::ModuleError;

const WINDOW_BYTES: u64 = 4096;
const FIRST_CLUSTER_CHUNK_BYTES: usize = 64;

pub struct KeptText<'o> {
    bytes: Rc<dyn ObjectBytes + 'o>,
    length: u64,
    work: WorkMeter,
    view_work: ViewWork,
    window_start: u64,
    window: String,
}

impl<'o> KeptText<'o> {
    pub fn new(bytes: Rc<dyn ObjectBytes + 'o>, work: WorkMeter) -> Self {
        let length = bytes.length();
        Self {
            bytes,
            length,
            view_work: ViewWork::charged_to(work.clone()),
            work,
            window_start: 0,
            window: String::new(),
        }
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    pub fn read(&self, from: u64, to: u64) -> Result<Vec<u8>, ModuleError> {
        let wanted = to.saturating_sub(from);
        self.work
            .charge_bytes_within_the_budget(ByteWork::Read, wanted)
            .map_err(ModuleError::Input)?;
        self.pay_for(PageStep::StyleByteSearched, as_index(wanted))?;
        let mut bytes = vec![0; usize::try_from(wanted).unwrap_or(0)];
        self.bytes
            .read_at(from, &mut bytes)
            .map_err(ModuleError::Input)?;
        Ok(bytes)
    }

    pub fn pay_for(&self, step: PageStep, count: usize) -> Result<(), ModuleError> {
        self.view_work.take(step, count);
        self.view_work.paid().map_err(ModuleError::Input)
    }

    fn window_end(&self) -> u64 {
        self.window_start
            .saturating_add(as_length(self.window.len()))
    }

    fn text_from(&mut self, at: u64) -> Result<&str, ModuleError> {
        if at < self.window_start || at >= self.window_end() {
            let to = at.saturating_add(WINDOW_BYTES).min(self.length);
            let bytes = self.read(at, to)?;
            let kept = if to == self.length {
                bytes.len()
            } else {
                last_character_start(&bytes)
            };
            self.window =
                String::from_utf8_lossy(bytes.get(..kept).unwrap_or_default()).into_owned();
            self.window_start = at;
        }
        let offset = usize::try_from(at.saturating_sub(self.window_start)).unwrap_or(usize::MAX);
        Ok(self.window.get(offset..).unwrap_or_default())
    }

    fn text_before(&mut self, end: u64, from: u64) -> Result<&str, ModuleError> {
        if end <= self.window_start || end > self.window_end() {
            let start = end.saturating_sub(WINDOW_BYTES).max(from);
            let bytes = self.read(start, end)?;
            let skipped = if start == from {
                0
            } else {
                bytes
                    .iter()
                    .take_while(|&&byte| is_continuation(byte))
                    .count()
            };
            self.window =
                String::from_utf8_lossy(bytes.get(skipped..).unwrap_or_default()).into_owned();
            self.window_start = start.saturating_add(as_length(skipped));
        }
        let first = from
            .max(self.window_start)
            .saturating_sub(self.window_start);
        let last = end.saturating_sub(self.window_start);
        Ok(self
            .window
            .get(as_index(first)..as_index(last))
            .unwrap_or_default())
    }

    pub fn starts_with(&self, at: u64, end: u64, prefix: &str) -> Result<bool, ModuleError> {
        let to = at.saturating_add(as_length(prefix.len()));
        if to > end {
            return Ok(false);
        }
        Ok(self.read(at, to)? == prefix.as_bytes())
    }

    pub fn find(&mut self, from: u64, end: u64, needle: &str) -> Result<Option<u64>, ModuleError> {
        self.pay_for(PageStep::StyleSearch, 1)?;
        let needle = needle.as_bytes();
        let mut at = from;
        let mut carried: Vec<u8> = Vec::new();
        while at < end {
            let window_length = as_length(self.text_from(at)?.len()).min(end.saturating_sub(at));
            if window_length == 0 {
                return Ok(None);
            }
            let window = self
                .text_from(at)?
                .as_bytes()
                .get(..as_index(window_length))
                .unwrap_or_default();
            let head = window
                .get(..needle.len().saturating_sub(1).min(window.len()))
                .unwrap_or_default();
            let across = [carried.as_slice(), head].concat();
            if let Some(found) = memmem::find(&across, needle) {
                return Ok(Some(
                    at.saturating_sub(as_length(carried.len()))
                        .saturating_add(as_length(found)),
                ));
            }
            if let Some(found) = memmem::find(window, needle) {
                return Ok(Some(at.saturating_add(as_length(found))));
            }
            let kept_back = needle.len().saturating_sub(1).min(window.len());
            carried = window
                .get(window.len().saturating_sub(kept_back)..)
                .unwrap_or_default()
                .to_vec();
            at = at.saturating_add(window_length);
        }
        Ok(None)
    }

    pub fn past(
        &mut self,
        from: u64,
        end: u64,
        skipped: impl Fn(char) -> bool,
    ) -> Result<u64, ModuleError> {
        self.pay_for(PageStep::StyleSearch, 1)?;
        let mut at = from;
        while at < end {
            let window = self.text_from(at)?;
            if window.is_empty() {
                return Ok(end);
            }
            for (index, character) in window.char_indices() {
                let position = at.saturating_add(as_length(index));
                if position >= end || !skipped(character) {
                    return Ok(position.min(end));
                }
            }
            at = at.saturating_add(as_length(window.len()));
        }
        Ok(end)
    }

    pub fn back_past(
        &mut self,
        from: u64,
        end: u64,
        skipped: impl Fn(char) -> bool,
    ) -> Result<u64, ModuleError> {
        self.pay_for(PageStep::StyleSearch, 1)?;
        let mut at = end;
        while at > from {
            let window = self.text_before(at, from)?;
            if window.is_empty() {
                return Ok(from);
            }
            let window_start = at.saturating_sub(as_length(window.len()));
            for (index, character) in window.char_indices().rev() {
                if !skipped(character) {
                    return Ok(window_start
                        .saturating_add(as_length(index))
                        .saturating_add(as_length(character.len_utf8())));
                }
            }
            at = window_start;
        }
        Ok(from)
    }
}

pub struct Cluster {
    pub start: u64,
    pub end: u64,
    pub only: Option<char>,
}

pub struct Clusters {
    cursor: GraphemeCursor,
    base: u64,
    length: usize,
    at: usize,
    chunk: String,
    chunk_start: usize,
    previous: String,
    previous_start: usize,
    next_chunk_bytes: usize,
}

impl Clusters {
    pub fn new(base: u64, end: u64) -> Self {
        let length = as_index(end.saturating_sub(base));
        Self {
            cursor: GraphemeCursor::new(0, length, true),
            base,
            length,
            at: 0,
            chunk: String::new(),
            chunk_start: 0,
            previous: String::new(),
            previous_start: 0,
            next_chunk_bytes: FIRST_CLUSTER_CHUNK_BYTES,
        }
    }

    pub fn next(&mut self, text: &mut KeptText<'_>) -> Result<Option<Cluster>, ModuleError> {
        if self.at >= self.length {
            return Ok(None);
        }
        text.pay_for(PageStep::StyleClusterVisited, 1)?;
        if self.chunk.is_empty() {
            self.load_the_chunk_at(self.at, text)?;
            if self.chunk.is_empty() {
                return Ok(None);
            }
        }
        loop {
            match self.cursor.next_boundary(&self.chunk, self.chunk_start) {
                Ok(Some(boundary)) => {
                    let start = self.at;
                    self.at = boundary;
                    return Ok(Some(Cluster {
                        start: self.position(start),
                        end: self.position(boundary),
                        only: self.only_character(start, boundary),
                    }));
                }
                Err(GraphemeIncomplete::NextChunk) => {
                    let next = self.chunk_start.saturating_add(self.chunk.len());
                    if next >= self.length {
                        return Ok(None);
                    }
                    self.previous = std::mem::take(&mut self.chunk);
                    self.previous_start = self.chunk_start;
                    self.load_the_chunk_at(next, text)?;
                    if self.chunk.is_empty() {
                        return Ok(None);
                    }
                }
                Err(GraphemeIncomplete::PreContext(before)) => {
                    let context = text
                        .text_before(self.position(before), self.base)?
                        .to_owned();
                    self.cursor
                        .provide_context(&context, before.saturating_sub(context.len()));
                }
                Ok(None) => return Ok(None),
                Err(GraphemeIncomplete::PrevChunk | GraphemeIncomplete::InvalidOffset) => {
                    return Err(ModuleError::Store(StoreError::Fault(
                        StoreFault::KeptTextReadOutOfPlace,
                    )));
                }
            }
        }
    }

    fn position(&self, virtual_offset: usize) -> u64 {
        self.base.saturating_add(as_length(virtual_offset))
    }

    fn load_the_chunk_at(&mut self, at: usize, text: &mut KeptText<'_>) -> Result<(), ModuleError> {
        let left = self.length.saturating_sub(at);
        let window = text.text_from(self.position(at))?;
        let mut taken = left.min(window.len()).min(self.next_chunk_bytes);
        while !window.is_char_boundary(taken) {
            taken = taken.saturating_sub(1);
        }
        window
            .get(..taken)
            .unwrap_or_default()
            .clone_into(&mut self.chunk);
        self.chunk_start = at;
        self.next_chunk_bytes = self
            .next_chunk_bytes
            .saturating_mul(2)
            .min(as_index(WINDOW_BYTES));
        Ok(())
    }

    fn only_character(&self, start: usize, end: usize) -> Option<char> {
        let held = [
            (self.chunk_start, self.chunk.as_str()),
            (self.previous_start, self.previous.as_str()),
        ];
        let text = held.iter().find_map(|(held_start, held)| {
            held.get(start.checked_sub(*held_start)?..end.checked_sub(*held_start)?)
        })?;
        let mut characters = text.chars();
        let only = characters.next()?;
        characters.next().is_none().then_some(only)
    }
}

fn last_character_start(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .rposition(|&byte| !is_continuation(byte))
        .unwrap_or(0)
}

const fn is_continuation(byte: u8) -> bool {
    byte & 0xc0 == 0x80
}

fn as_length(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn as_index(length: u64) -> usize {
    usize::try_from(length).unwrap_or(usize::MAX)
}
