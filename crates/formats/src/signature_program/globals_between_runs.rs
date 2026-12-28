use std::cell::RefCell;
use std::ops::Range;

pub const HOLDING_A_PROGRAMS_GLOBALS_BYTES: u64 = 64;

#[derive(Debug, Default)]
pub struct GlobalsBetweenRuns(RefCell<Changed>);

#[derive(Debug, Default)]
pub(super) struct Changed {
    pub(super) from: u32,
    pub(super) bytes: Vec<u8>,
}

impl GlobalsBetweenRuns {
    #[must_use]
    pub fn held_bytes(&self) -> u64 {
        match self.0.borrow().length() {
            0 => 0,
            length => length.saturating_add(HOLDING_A_PROGRAMS_GLOBALS_BYTES),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.borrow().bytes.is_empty()
    }

    pub(super) fn length(&self) -> u64 {
        self.0.borrow().length()
    }

    pub(super) fn read<T>(&self, read: impl FnOnce(&Changed) -> T) -> T {
        read(&self.0.borrow())
    }

    pub(super) fn hold(&self, from: u32, bytes: &[u8]) -> Result<(), NoRoom> {
        let mut changed = self.0.borrow_mut();
        if changed.bytes.len() < bytes.len() {
            let mut larger = Vec::new();
            larger.try_reserve_exact(bytes.len()).map_err(|_| NoRoom)?;
            changed.bytes = larger;
        }
        changed.bytes.clear();
        changed.bytes.extend_from_slice(bytes);
        changed.from = from;
        Ok(())
    }
}

pub(super) struct NoRoom;

impl Changed {
    fn length(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    pub(super) fn range(&self) -> Range<u32> {
        let length = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        self.from..self.from.saturating_add(length)
    }
}

pub(super) struct GlobalsWritten {
    pub(super) held: Range<u32>,
    pub(super) is_written: bool,
}

impl GlobalsWritten {
    pub(super) fn after(changed: &Changed) -> Self {
        Self {
            held: changed.range(),
            is_written: false,
        }
    }

    pub(super) fn growth_for(&self, written: &Range<u32>) -> u64 {
        if self.held.is_empty() {
            return u64::from(written.end.saturating_sub(written.start))
                .saturating_add(HOLDING_A_PROGRAMS_GLOBALS_BYTES);
        }
        let below = self.held.start.saturating_sub(written.start);
        let above = written.end.saturating_sub(self.held.end);
        u64::from(below).saturating_add(u64::from(above))
    }

    pub(super) fn covers(&mut self, written: Range<u32>) {
        self.is_written = true;
        self.held = if self.held.is_empty() {
            written
        } else {
            self.held.start.min(written.start)..self.held.end.max(written.end)
        };
    }
}
