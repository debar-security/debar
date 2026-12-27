use std::ops::Range;

use debar_matching::{DecodingWork, RarFilter, WorkMeter};

use crate::module::ModuleError;
use crate::rar::declared_size::DeclaredSize;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar5_filter_records::FilteredBlock;
use crate::rar::rar5_filters::{Emit, FilterKind, emit_filtered};

pub struct EntryOutput<'s> {
    work: WorkMeter,
    bytes_numbered: u64,
    declared: DeclaredSize,
    filtered_bytes_lost: bool,
    more_than_declared: bool,
    sink: &'s mut Emit<'s>,
}

impl<'s> EntryOutput<'s> {
    pub fn new(declared: DeclaredSize, work: WorkMeter, sink: &'s mut Emit<'s>) -> Self {
        Self {
            work,
            bytes_numbered: 0,
            declared,
            filtered_bytes_lost: false,
            more_than_declared: false,
            sink,
        }
    }

    pub const fn past_the_declared_size(&self) -> bool {
        self.bytes_numbered > self.declared.plain_bytes_written()
    }

    pub const fn held_more_than_declared(&self) -> bool {
        self.more_than_declared
    }

    pub const fn filtered_bytes_lost(&self) -> bool {
        self.filtered_bytes_lost
    }

    pub fn charge_a_walk_over(&self, filters: usize) -> Result<(), ModuleError> {
        self.work
            .charge_decoding_within_the_budget(DecodingWork::RarFiltersWalked {
                filters: u64::try_from(filters).unwrap_or(u64::MAX),
            })?;
        Ok(())
    }

    pub fn plain(&mut self, window: &RarWindow, span: Range<u64>) -> Result<(), ModuleError> {
        let mut at = span.start;
        while at < span.end {
            let next_turn_of_the_window = (at | window.mask()).saturating_add(1);
            let run = at..span.end.min(next_turn_of_the_window);
            at = run.end;
            self.plain_within_a_turn(window, &run)?;
        }
        Ok(())
    }

    fn plain_within_a_turn(
        &mut self,
        window: &RarWindow,
        run: &Range<u64>,
    ) -> Result<(), ModuleError> {
        if !self.declared.plain_bytes_counted_after(self.bytes_numbered) {
            self.more_than_declared = true;
            return Ok(());
        }
        let room = self
            .declared
            .plain_bytes_written()
            .saturating_sub(self.bytes_numbered);
        let length = length_of(run);
        if length > room {
            self.more_than_declared = true;
        }
        window.emit(run.start, length.min(room), &mut *self.sink)?;
        self.number(run);
        Ok(())
    }

    pub fn filtered(
        &mut self,
        window: &RarWindow,
        span: &Range<u64>,
        block: FilteredBlock,
    ) -> Result<(), ModuleError> {
        match block {
            FilteredBlock::LeftOut => self.filtered_bytes_lost = true,
            FilteredBlock::Transformed(kind) => {
                if self.declared.filtered_blocks_written() {
                    self.transformed(window, span, kind)?;
                }
            }
        }
        self.number(span);
        Ok(())
    }

    fn transformed(
        &mut self,
        window: &RarWindow,
        span: &Range<u64>,
        kind: FilterKind,
    ) -> Result<(), ModuleError> {
        let length = length_of(span);
        self.work
            .charge_decoding_within_the_budget(DecodingWork::RarFiltered {
                by: match kind {
                    FilterKind::Delta { .. } => RarFilter::Delta,
                    FilterKind::X86Calls | FilterKind::X86CallsAndJumps | FilterKind::ArmCalls => {
                        RarFilter::Code
                    }
                },
                bytes: length,
            })?;
        let decoded = |at: u64| window.byte(span.start.wrapping_add(at));
        emit_filtered(kind, &decoded, length, self.bytes_numbered, &mut *self.sink)
    }

    fn number(&mut self, span: &Range<u64>) {
        self.bytes_numbered = self.bytes_numbered.saturating_add(length_of(span));
    }
}

const fn length_of(span: &Range<u64>) -> u64 {
    span.end.saturating_sub(span.start)
}
