use std::collections::VecDeque;

use debar_matching::{DecodingWork, RarFilter};

use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::declared_size::DeclaredSize;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar3_filter_records::FilterRecord;
use crate::rar::rar3_transforms::{
    FILTER_MEMORY_BYTES, FILTERED_BLOCK_BYTES, Program, Registers, filtered,
};
use crate::rar::rar5_filters::Emit;

const RELEASED_WITHIN: u64 = 260;
const FIRST_REGISTER: usize = 0;
const SECOND_REGISTER: usize = 1;
const SIZE_REGISTER: usize = 4;
const FILTERS_MOVED_FOR_A_FILTER_WALKED: usize = 8;

pub struct LastWrite {
    pub bytes: Option<Vec<u8>>,
    pub empty: bool,
}

struct WaitingFilter {
    program: Program,
    position: u64,
    length: u32,
    registers: [u32; 7],
    passed_over_once: bool,
}

pub struct Releases {
    released: u64,
    waiting: VecDeque<WaitingFilter>,
    memory: DecoderHistory,
}

pub struct EntryOutput<'s> {
    declared: DeclaredSize,
    written: u64,
    bytes_left_out: bool,
    more_than_declared: bool,
    last_write: Option<Vec<u8>>,
    last_write_empty: bool,
    sink: &'s mut Emit<'s>,
}

impl Releases {
    pub const fn new(memory: DecoderHistory) -> Self {
        Self {
            released: 0,
            waiting: VecDeque::new(),
            memory,
        }
    }

    pub fn start_a_stream(&mut self) {
        self.released = 0;
    }

    pub fn entry_ended(&mut self) {
        self.waiting = VecDeque::new();
    }

    pub fn filters_waiting(&self) -> usize {
        self.waiting.len()
    }

    pub const fn unreleased(&self, window: &RarWindow, position: u64) -> u64 {
        position.wrapping_sub(self.released) & window.mask()
    }

    pub const fn due(&self, window: &RarWindow, position: u64) -> bool {
        self.due_within(window, position, RELEASED_WITHIN)
    }

    pub fn bytes_before_due(&self, window: &RarWindow, position: u64) -> u64 {
        let ahead = self.released.wrapping_sub(position) & window.mask();
        let ahead = if ahead == 0 { window.size() } else { ahead };
        ahead.saturating_sub(RELEASED_WITHIN).max(1)
    }

    pub const fn due_within(&self, window: &RarWindow, position: u64, within: u64) -> bool {
        let ahead = self.released.wrapping_sub(position) & window.mask();
        1 <= ahead && ahead <= within
    }

    pub const fn released_at(&self) -> u64 {
        self.released
    }

    pub fn released_whole(
        &mut self,
        window: &RarWindow,
        position: u64,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        let length = position.wrapping_sub(self.released) & window.mask();
        output.whole(window, self.released, length)?;
        self.released = position;
        Ok(())
    }

    pub fn add(&mut self, record: &FilterRecord, window: &RarWindow, position: u64) {
        if record.discards_the_waiting_filters {
            self.waiting.clear();
        }
        let mask = window.mask();
        let behind = self.released.wrapping_sub(position) & mask;
        self.waiting.push_back(WaitingFilter {
            program: record.program,
            position: position.wrapping_add(u64::from(record.start)) & mask,
            length: record.length,
            registers: record.registers,
            passed_over_once: self.released != position && behind <= u64::from(record.start),
        });
    }

    pub fn release(
        &mut self,
        window: &RarWindow,
        position: u64,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        let mask = window.mask();
        let mut index = 0usize;
        while let Some(filter) = self.waiting.get_mut(index) {
            walked(packed, 1)?;
            if filter.passed_over_once {
                filter.passed_over_once = false;
                index = index.saturating_add(1);
                continue;
            }
            let span = position.wrapping_sub(self.released) & mask;
            let to_the_block = filter.position.wrapping_sub(self.released) & mask;
            if to_the_block >= span {
                index = index.saturating_add(1);
                continue;
            }
            let block_at = filter.position;
            let length = u64::from(filter.length);
            output.plain(window, self.released, to_the_block)?;
            self.released = block_at;
            if length > position.wrapping_sub(block_at) & mask {
                walked(packed, self.waiting.len().saturating_sub(index))?;
                for later in self.waiting.iter_mut().skip(index.saturating_add(1)) {
                    later.passed_over_once = false;
                }
                return Ok(());
            }
            self.applied(index, window, packed, output)?;
            self.released = block_at.wrapping_add(length) & mask;
        }
        output.plain(
            window,
            self.released,
            position.wrapping_sub(self.released) & mask,
        )?;
        self.released = position;
        Ok(())
    }

    fn applied(
        &mut self,
        index: usize,
        window: &RarWindow,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        let Some(first) = taken_out(&mut self.waiting, index, packed)? else {
            return Ok(());
        };
        let Some(memory) = self.memory.bytes_mut(0..FILTER_MEMORY_BYTES) else {
            output.bytes_left_out = true;
            return Ok(());
        };
        let copied = first.length.min(FILTERED_BLOCK_BYTES);
        packed.charge_decoding(DecodingWork::RarFiltered {
            by: RarFilter::Copied,
            bytes: u64::from(copied),
        })?;
        charge_the_transform(packed, &first)?;
        for (offset, byte) in (0..u64::from(copied)).zip(memory.iter_mut()) {
            *byte = window.byte(first.position.wrapping_add(offset));
        }
        let mut result = filtered(
            first.program,
            &registers_of(&first.registers, output.written),
            memory,
        );
        while let Some(range) = result.clone() {
            let chained = self.waiting.get(index).is_some_and(|next| {
                next.position == first.position
                    && !next.passed_over_once
                    && usize::try_from(next.length).ok() == Some(range.len())
            });
            if !chained {
                break;
            }
            let Some(next) = taken_out(&mut self.waiting, index, packed)? else {
                break;
            };
            charge_the_transform(packed, &next)?;
            memory.copy_within(range, 0);
            result = filtered(
                next.program,
                &registers_of(&next.registers, output.written),
                memory,
            );
        }
        let written = result
            .and_then(|range| memory.get(range))
            .unwrap_or_default();
        if first.program == Program::Unknown
            || u64::try_from(written.len()).ok() != Some(u64::from(first.length))
        {
            output.bytes_left_out = true;
        }
        output.filtered(written)
    }
}

fn taken_out(
    waiting: &mut VecDeque<WaitingFilter>,
    index: usize,
    packed: &Object<'_>,
) -> Result<Option<WaitingFilter>, ModuleError> {
    let moved = index.min(waiting.len().saturating_sub(index));
    walked(packed, moved.div_ceil(FILTERS_MOVED_FOR_A_FILTER_WALKED))?;
    Ok(waiting.remove(index))
}

fn walked(packed: &Object<'_>, filters: usize) -> Result<(), ModuleError> {
    packed.charge_decoding(DecodingWork::RarFiltersWalked {
        filters: u64::try_from(filters).unwrap_or(u64::MAX),
    })?;
    Ok(())
}

fn charge_the_transform(packed: &Object<'_>, filter: &WaitingFilter) -> Result<(), ModuleError> {
    let by = match filter.program {
        Program::Audio => RarFilter::Audio,
        Program::Picture => RarFilter::Picture,
        Program::Itanium => RarFilter::Itanium,
        Program::X86Calls | Program::X86CallsAndJumps => RarFilter::Code,
        Program::Delta => RarFilter::Delta,
        Program::Unknown => return Ok(()),
    };
    let size = filter
        .registers
        .get(SIZE_REGISTER)
        .copied()
        .unwrap_or(0)
        .min(FILTERED_BLOCK_BYTES);
    packed.charge_decoding(DecodingWork::RarFiltered {
        by,
        bytes: u64::from(size),
    })?;
    Ok(())
}

fn registers_of(registers: &[u32; 7], written: u64) -> Registers {
    Registers {
        first: registers.get(FIRST_REGISTER).copied().unwrap_or(0),
        second: registers.get(SECOND_REGISTER).copied().unwrap_or(0),
        size: registers.get(SIZE_REGISTER).copied().unwrap_or(0),
        written_count: u32::try_from(written & u64::from(u32::MAX)).unwrap_or(0),
    }
}

impl<'s> EntryOutput<'s> {
    pub fn new(declared: DeclaredSize, sink: &'s mut Emit<'s>) -> Self {
        Self {
            declared,
            written: 0,
            bytes_left_out: false,
            more_than_declared: false,
            last_write: None,
            last_write_empty: false,
            sink,
        }
    }

    pub fn keeping_the_last_write(self) -> Self {
        Self {
            last_write: Some(Vec::new()),
            ..self
        }
    }

    pub const fn past_the_declared_size(&self) -> bool {
        self.declared.passed_by(self.written)
    }

    pub const fn short_of_the_declared_size(&self) -> bool {
        match self.declared {
            DeclaredSize::Stated(size) => self.written < size,
            DeclaredSize::Unknown | DeclaredSize::ReadAsNegative => false,
        }
    }

    pub const fn held_more_than_declared(&self) -> bool {
        self.more_than_declared
    }

    pub const fn bytes_left_out(&self) -> bool {
        self.bytes_left_out
    }

    pub fn last_write(self) -> LastWrite {
        LastWrite {
            bytes: self.last_write,
            empty: self.last_write_empty,
        }
    }

    fn plain(&mut self, window: &RarWindow, from: u64, length: u64) -> Result<(), ModuleError> {
        let to_the_end = window.size().saturating_sub(from & window.mask());
        let first = length.min(to_the_end);
        self.plain_run(window, from, first)?;
        if length > first {
            self.plain_run(
                window,
                from.wrapping_add(first),
                length.saturating_sub(first),
            )?;
        }
        Ok(())
    }

    fn plain_run(&mut self, window: &RarWindow, from: u64, length: u64) -> Result<(), ModuleError> {
        if !self.declared.plain_bytes_counted_after(self.written) {
            self.more_than_declared |= length > 0;
            return Ok(());
        }
        let kept = length.min(
            self.declared
                .plain_bytes_written()
                .saturating_sub(self.written),
        );
        self.more_than_declared |= kept < length;
        self.written = self.written.saturating_add(length);
        self.last_write_empty = kept == 0;
        if kept == 0 {
            return Ok(());
        }
        if let Some(last) = self.last_write.as_mut() {
            last.clear();
        }
        let sink = &mut *self.sink;
        let last_write = &mut self.last_write;
        window.emit(from, kept, &mut |bytes: &[u8]| {
            if let Some(last) = last_write.as_mut() {
                last.extend_from_slice(bytes);
            }
            sink(bytes)
        })
    }

    pub const fn decoded_until(&self) -> u64 {
        self.declared.plain_bytes_written()
    }

    fn whole(&mut self, window: &RarWindow, from: u64, length: u64) -> Result<(), ModuleError> {
        if length == 0 {
            return Ok(());
        }
        self.written = self.written.saturating_add(length);
        self.last_write_empty = false;
        if let Some(last) = self.last_write.as_mut() {
            last.clear();
        }
        let sink = &mut *self.sink;
        let last_write = &mut self.last_write;
        window.emit(from, length, &mut |bytes: &[u8]| {
            if let Some(last) = last_write.as_mut() {
                last.extend_from_slice(bytes);
            }
            sink(bytes)
        })
    }

    fn filtered(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.written = self
            .written
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.last_write_empty = false;
        if let Some(last) = self.last_write.as_mut() {
            last.clear();
            last.extend_from_slice(bytes);
        }
        (self.sink)(bytes)
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{DecodingWork, RarFilter, WorkMeter};

    use super::*;

    const BLOCK: u32 = 30_000;
    const MANY: usize = 2_000;
    const WINDOW: usize = 0x4_0000;

    fn history(length: usize) -> DecoderHistory {
        let Ok(history) = DecoderHistory::held_alone(length) else {
            panic!("a history of its own holds any length");
        };
        history
    }

    fn delta_over(start: u32, length: u32) -> FilterRecord {
        FilterRecord {
            program: Program::Delta,
            start,
            length,
            registers: [1, 0, 0, 0, length, 0, 0],
            discards_the_waiting_filters: false,
        }
    }

    fn walked_over(filters: usize) -> DecodingWork {
        DecodingWork::RarFiltersWalked {
            filters: u64::try_from(filters).unwrap(),
        }
    }

    fn work_of(charges: &[DecodingWork]) -> u64 {
        let work = WorkMeter::unlimited();
        for charge in charges {
            work.charge_decoding(*charge);
        }
        work.spent()
    }

    #[test]
    fn a_release_is_charged_for_the_filters_walked_moved_copied_to_and_run() {
        let filtered = |by| DecodingWork::RarFiltered {
            by,
            bytes: u64::from(BLOCK),
        };
        let applied = [filtered(RarFilter::Copied), filtered(RarFilter::Delta)];
        let later = (100_000, 1);
        let each_walked = |count| vec![walked_over(1); count];
        for (name, records, charges) in [
            ("filters not yet due", vec![later; MANY], each_walked(MANY)),
            (
                "a block not yet whole",
                std::iter::once((0, 50_000))
                    .chain(vec![later; MANY])
                    .collect(),
                vec![walked_over(1), walked_over(MANY + 1)],
            ),
            (
                "one filter",
                vec![(0, BLOCK)],
                [vec![walked_over(1), walked_over(0)], applied.to_vec()].concat(),
            ),
            (
                "a filter taken out from between others",
                [vec![later; MANY], vec![(0, BLOCK)], vec![later; MANY]].concat(),
                [
                    each_walked(MANY + 1),
                    vec![walked_over(MANY / 8)],
                    applied.to_vec(),
                    each_walked(MANY),
                ]
                .concat(),
            ),
            (
                "a filter run over what the one before it left",
                vec![(0, BLOCK), (0, BLOCK)],
                [
                    vec![walked_over(1), walked_over(0)],
                    applied.to_vec(),
                    vec![walked_over(0), filtered(RarFilter::Delta)],
                ]
                .concat(),
            ),
        ] {
            let window = RarWindow::of(history(WINDOW));
            let mut releases = Releases::new(history(FILTER_MEMORY_BYTES));
            for (start, length) in records {
                releases.add(&delta_over(start, length), &window, 0);
            }
            let packed = Object::held(Vec::new(), WorkMeter::unlimited());
            let mut sink = |_: &[u8]| Ok(());
            let mut output = EntryOutput::new(DeclaredSize::Unknown, &mut sink);
            releases
                .release(&window, 40_000, &packed, &mut output)
                .unwrap();
            assert_eq!(packed.work().spent(), work_of(&charges), "{name}");
        }
    }
}
