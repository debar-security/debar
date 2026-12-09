use debar_matching::{ByteWork, WorkMeter};

use crate::module::ModuleError;
use crate::rar::rar5_filters::{Emit, FilterKind, emit_filtered};
use crate::rar::rar5_window::Rar5Window;

pub const MOST_FILTERS_WAITING: usize = 8192;
const WRITTEN_AT_THE_LATEST_WITHIN: u64 = 4100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteredBlock {
    Transformed(FilterKind),
    LeftOut,
}

struct WaitingFilter {
    start: u64,
    length: u64,
    block: FilteredBlock,
    waits_for_its_lap: bool,
    applied: bool,
}

pub struct Commits {
    committed_to: u64,
    due_at: u64,
    waiting: Vec<WaitingFilter>,
}

pub struct EntryOutput<'s> {
    work: WorkMeter,
    written: u64,
    declared: u64,
    filtered_bytes_lost: bool,
    sink: &'s mut Emit<'s>,
}

impl<'s> EntryOutput<'s> {
    pub fn new(declared: u64, work: WorkMeter, sink: &'s mut Emit<'s>) -> Self {
        Self {
            work,
            written: 0,
            declared,
            filtered_bytes_lost: false,
            sink,
        }
    }

    pub const fn past_the_declared_size(&self) -> bool {
        self.written > self.declared
    }

    pub const fn filtered_bytes_lost(&self) -> bool {
        self.filtered_bytes_lost
    }

    fn plain(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        let room = self.declared.saturating_sub(self.written);
        let kept = usize::try_from(room).unwrap_or(usize::MAX).min(bytes.len());
        if let Some(kept) = bytes.get(..kept).filter(|kept| !kept.is_empty()) {
            (self.sink)(kept)?;
        }
        self.counted(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn filtered(
        &mut self,
        window: &Rar5Window,
        start: u64,
        length: u64,
        block: FilteredBlock,
    ) -> Result<(), ModuleError> {
        match block {
            FilteredBlock::Transformed(kind) => {
                let source = |at: u64| window.byte(start.wrapping_add(at));
                emit_filtered(kind, &source, length, self.written, &mut *self.sink)?;
            }
            FilteredBlock::LeftOut => self.filtered_bytes_lost = true,
        }
        self.counted(length);
        Ok(())
    }

    const fn counted(&mut self, length: u64) {
        self.written = self.written.saturating_add(length);
    }
}

impl Commits {
    pub const fn new() -> Self {
        Self {
            committed_to: 0,
            due_at: 0,
            waiting: Vec::new(),
        }
    }

    pub fn start_a_stream(&mut self, window: &Rar5Window) {
        self.committed_to = 0;
        self.due_at = window.first_write_border();
    }

    pub fn start_an_entry(&mut self) {
        self.waiting.clear();
    }

    pub const fn holds_back_bytes(&self, decoded_to: u64) -> bool {
        self.committed_to != decoded_to
    }

    pub fn due(&self, window: &Rar5Window, decoded_to: u64) -> bool {
        let ahead = forward(window, decoded_to, self.due_at);
        ahead != 0 && ahead <= WRITTEN_AT_THE_LATEST_WITHIN
    }

    pub fn queue(
        &mut self,
        window: &Rar5Window,
        decoded_to: u64,
        (start, length): (u32, u32),
        block: FilteredBlock,
        entry: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        if self.waiting.len() >= MOST_FILTERS_WAITING {
            self.commit(window, decoded_to, entry)?;
            if self.waiting.len() >= MOST_FILTERS_WAITING {
                self.waiting.clear();
                entry.filtered_bytes_lost = true;
            }
        }
        let lands_on_uncommitted_bytes = self.committed_to != decoded_to
            && forward(window, decoded_to, self.committed_to) <= u64::from(start);
        self.waiting.push(WaitingFilter {
            start: decoded_to.wrapping_add(u64::from(start)) & window.mask(),
            length: u64::from(length),
            block,
            waits_for_its_lap: lands_on_uncommitted_bytes,
            applied: false,
        });
        Ok(())
    }

    pub fn commit(
        &mut self,
        window: &Rar5Window,
        decoded_to: u64,
        entry: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        entry.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(self.waiting.len()).unwrap_or(u64::MAX),
        )?;
        let from = self.committed_to;
        let ready = forward(window, from, decoded_to);
        let mut reached = 0u64;
        let mut held_at = None;
        for index in 0..self.waiting.len() {
            let Some(filter) = self.waiting.get_mut(index) else {
                break;
            };
            let offset = forward(window, from, filter.start);
            if filter.waits_for_its_lap {
                filter.waits_for_its_lap = offset > ready;
                continue;
            }
            if offset < reached || offset >= ready {
                continue;
            }
            window.emit(
                from.wrapping_add(reached),
                offset.saturating_sub(reached),
                &mut |bytes| entry.plain(bytes),
            )?;
            reached = offset;
            if filter.length > ready.saturating_sub(reached) {
                held_at = Some(reached);
                for later in self.waiting.iter_mut().skip(index) {
                    later.waits_for_its_lap = false;
                }
                break;
            }
            if filter.length == 0 {
                continue;
            }
            entry.filtered(window, filter.start, filter.length, filter.block)?;
            filter.applied = true;
            reached = reached.saturating_add(filter.length);
        }
        self.waiting.retain(|filter| !filter.applied);
        if let Some(held_at) = held_at {
            self.committed_to = from.wrapping_add(held_at) & window.mask();
        } else {
            window.emit(
                from.wrapping_add(reached),
                ready.saturating_sub(reached),
                &mut |bytes| entry.plain(bytes),
            )?;
            self.committed_to = decoded_to;
        }
        self.due_at = self.next_due(window, decoded_to);
        Ok(())
    }

    fn next_due(&self, window: &Rar5Window, decoded_to: u64) -> u64 {
        let or_a_window = |ahead: u64| if ahead == 0 { window.size() } else { ahead };
        let one_write_on = or_a_window(window.write_span() & window.mask());
        let before_overwriting = or_a_window(forward(window, decoded_to, self.committed_to));
        decoded_to.wrapping_add(one_write_on.min(before_overwriting)) & window.mask()
    }
}

fn forward(window: &Rar5Window, from: u64, to: u64) -> u64 {
    to.wrapping_sub(from) & window.mask()
}
