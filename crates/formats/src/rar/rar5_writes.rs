use crate::module::ModuleError;
use crate::rar::rar5_decoder::Rar5Decoder;
use crate::rar::rar5_filters::{FilterKind, filtered};

pub const MOST_FILTERS_WAITING: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuedKind {
    Known(FilterKind),
    LeftOut,
}

#[derive(Debug, Clone, Copy)]
struct Queued {
    start: u64,
    length: u64,
    kind: QueuedKind,
    next_window: bool,
    done: bool,
}

#[derive(Default)]
pub struct FilterQueue {
    waiting: Vec<Queued>,
}

impl FilterQueue {
    pub fn clear(&mut self) {
        self.waiting.clear();
    }
}

pub struct EntryOutput<'s> {
    written: u64,
    declared: u64,
    sink: &'s mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
}

impl<'s> EntryOutput<'s> {
    pub fn new(declared: u64, sink: &'s mut dyn FnMut(&[u8]) -> Result<(), ModuleError>) -> Self {
        Self {
            written: 0,
            declared,
            sink,
        }
    }

    pub const fn past_the_declared_size(&self) -> bool {
        self.written > self.declared
    }

    fn plain(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        if self.written >= self.declared {
            return Ok(());
        }
        let left = self.declared.saturating_sub(self.written);
        let kept = usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len());
        if let Some(kept) = bytes.get(..kept).filter(|kept| !kept.is_empty()) {
            (self.sink)(kept)?;
        }
        self.count(bytes.len());
        Ok(())
    }

    fn whole(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        if !bytes.is_empty() {
            (self.sink)(bytes)?;
        }
        Ok(())
    }

    fn count(&mut self, length: usize) {
        self.written = self
            .written
            .saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
    }
}

impl Rar5Decoder {
    pub(super) fn add_filter(
        &mut self,
        start: u32,
        length: u32,
        kind: QueuedKind,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        if self.filters.waiting.len() >= MOST_FILTERS_WAITING {
            self.write(output)?;
            if self.filters.waiting.len() >= MOST_FILTERS_WAITING {
                self.filters.clear();
            }
        }
        let mask = self.window.mask();
        let start = u64::from(start);
        let next_window = self.written_up_to != self.position
            && self.written_up_to.wrapping_sub(self.position) & mask <= start;
        self.filters.waiting.push(Queued {
            start: start.wrapping_add(self.position) & mask,
            length: u64::from(length),
            kind,
            next_window,
            done: false,
        });
        Ok(())
    }

    pub(super) fn write(&mut self, output: &mut EntryOutput<'_>) -> Result<(), ModuleError> {
        let mask = self.window.mask();
        let distance_to = |from: u64, to: u64| to.wrapping_sub(from) & mask;
        let whole_range = distance_to(self.written_up_to, self.position);
        let mut border = self.written_up_to;
        let mut left = whole_range;
        let mut waiting_for_a_block = false;
        let mut waiting = std::mem::take(&mut self.filters.waiting);
        for index in 0..waiting.len() {
            let Some(filter) = waiting.get(index).copied() else {
                break;
            };
            if filter.done {
                continue;
            }
            if filter.next_window {
                if distance_to(self.written_up_to, filter.start) <= whole_range
                    && let Some(queued) = waiting.get_mut(index)
                {
                    queued.next_window = false;
                }
                continue;
            }
            if distance_to(border, filter.start) >= left {
                continue;
            }
            if border != filter.start {
                self.write_plain(border, filter.start, output)?;
                border = filter.start;
                left = distance_to(border, self.position);
            }
            if filter.length > left {
                self.written_up_to = border;
                for later in waiting.iter_mut().skip(index) {
                    later.next_window = false;
                }
                waiting_for_a_block = true;
                break;
            }
            if filter.length == 0 {
                continue;
            }
            let block = self.window.bytes(filter.start, filter.length);
            if let QueuedKind::Known(kind) = filter.kind {
                output.whole(&filtered(kind, &block, output.written))?;
            }
            output.count(block.len());
            if let Some(queued) = waiting.get_mut(index) {
                queued.done = true;
            }
            border = filter.start.wrapping_add(filter.length) & mask;
            left = distance_to(border, self.position);
        }
        waiting.retain(|filter| !filter.done);
        self.filters.waiting = waiting;
        if !waiting_for_a_block {
            self.write_plain(border, self.position, output)?;
            self.written_up_to = self.position;
        }
        let ahead = self.window.write_span();
        self.next_write_at = self.position.wrapping_add(ahead) & mask;
        if self.next_write_at == self.position
            || (self.written_up_to != self.position
                && distance_to(self.position, self.written_up_to)
                    < distance_to(self.position, self.next_write_at))
        {
            self.next_write_at = self.written_up_to;
        }
        Ok(())
    }

    fn write_plain(
        &self,
        from: u64,
        to: u64,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        if to < from {
            output.plain(
                &self
                    .window
                    .bytes(from, self.window.size().saturating_sub(from)),
            )?;
            output.plain(&self.window.bytes(0, to))
        } else {
            output.plain(&self.window.bytes(from, to.saturating_sub(from)))
        }
    }
}
