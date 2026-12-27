use std::collections::VecDeque;

use debar_matching::{DecodingWork, RarFilter};

use crate::decoder_history::DecoderHistory;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::declared_size::DeclaredSize;
use crate::rar::rar_window::RarWindow;
use crate::rar::rar3_filter_records::FilterRecord;
use crate::rar::rar3_programs::Program;
use crate::rar::rar3_transforms::{BLOCK_ROOM, FILTER_MEMORY_BYTES, ProgramRun};
use crate::rar::rar5_filters::Emit;

const RELEASED_WITHIN: u64 = 260;
const FILTERS_MOVED_FOR_A_FILTER_WALKED: usize = 8;

pub struct LastWrite {
    pub bytes: Option<Vec<u8>>,
    pub empty: bool,
}

struct WaitingFilter {
    run: ProgramRun,
    place: u64,
    length: u32,
    first_release: u64,
}

enum BlockAtARelease {
    NotReached,
    CutOff { plain_before: u64 },
    Whole { plain_before: u64 },
}

pub struct Releases {
    released: u64,
    next_release: u64,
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
            next_release: 0,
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
        let start = u64::from(record.start);
        let unreleased = self.unreleased(window, position);
        let past_the_unreleased_bytes =
            unreleased > 0 && start >= window.size().saturating_sub(unreleased);
        self.waiting.push_back(WaitingFilter {
            run: record.run,
            place: position.wrapping_add(start) & window.mask(),
            length: record.length,
            first_release: self
                .next_release
                .wrapping_add(u64::from(past_the_unreleased_bytes)),
        });
    }

    pub fn release(
        &mut self,
        window: &RarWindow,
        position: u64,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        let release = self.next_release;
        self.next_release = release.wrapping_add(1);
        let mut turn = 0usize;
        while let Some(filter) = self.waiting.get(turn) {
            walked(packed, 1)?;
            match self.block_of(filter, release, window, position) {
                BlockAtARelease::NotReached => turn = turn.saturating_add(1),
                BlockAtARelease::CutOff { plain_before } => {
                    self.released_plain(plain_before, window, output)?;
                    return walked(packed, self.waiting.len().saturating_sub(turn));
                }
                BlockAtARelease::Whole { plain_before } => {
                    let length = u64::from(filter.length);
                    self.released_plain(plain_before, window, output)?;
                    self.released_filtered(turn, release, window, packed, output)?;
                    self.released = self.released.wrapping_add(length) & window.mask();
                }
            }
        }
        self.released_plain(self.unreleased(window, position), window, output)?;
        self.released = position;
        Ok(())
    }

    fn block_of(
        &self,
        filter: &WaitingFilter,
        release: u64,
        window: &RarWindow,
        position: u64,
    ) -> BlockAtARelease {
        let unreleased = self.unreleased(window, position);
        let plain_before = filter.place.wrapping_sub(self.released) & window.mask();
        if filter.first_release > release || plain_before >= unreleased {
            return BlockAtARelease::NotReached;
        }
        if u64::from(filter.length) > unreleased.saturating_sub(plain_before) {
            BlockAtARelease::CutOff { plain_before }
        } else {
            BlockAtARelease::Whole { plain_before }
        }
    }

    fn released_plain(
        &mut self,
        bytes: u64,
        window: &RarWindow,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        output.plain(window, self.released, bytes)?;
        self.released = self.released.wrapping_add(bytes) & window.mask();
        Ok(())
    }

    fn released_filtered(
        &mut self,
        turn: usize,
        release: u64,
        window: &RarWindow,
        packed: &Object<'_>,
        output: &mut EntryOutput<'_>,
    ) -> Result<(), ModuleError> {
        let Some(WaitingFilter {
            mut run,
            place,
            length,
            ..
        }) = taken_out(&mut self.waiting, turn, packed)?
        else {
            return Ok(());
        };
        let Some(memory) = self.memory.bytes_mut(0..FILTER_MEMORY_BYTES) else {
            output.bytes_left_out = true;
            return Ok(());
        };
        block_copied(window, place, length.min(BLOCK_ROOM), packed, memory)?;
        let recognised = run.program != Program::Unknown;
        let written_before = u32::try_from(output.written & u64::from(u32::MAX)).unwrap_or(0);
        let yielded = loop {
            charge_the_transform(packed, &run)?;
            let Some(yielded) = run.over(memory, written_before) else {
                break 0..0;
            };
            let chained = self.waiting.get(turn).is_some_and(|next| {
                next.place == place
                    && next.first_release <= release
                    && usize::try_from(next.length).ok() == Some(yielded.len())
            });
            if !chained {
                break yielded;
            }
            let Some(next) = taken_out(&mut self.waiting, turn, packed)? else {
                break yielded;
            };
            memory.copy_within(yielded, 0);
            run = next.run;
        };
        let written = memory.get(yielded).unwrap_or_default();
        if !recognised || u32::try_from(written.len()).ok() != Some(length) {
            output.bytes_left_out = true;
        }
        output.filtered(written)
    }
}

fn block_copied(
    window: &RarWindow,
    place: u64,
    bytes: u32,
    packed: &Object<'_>,
    memory: &mut [u8],
) -> Result<(), ModuleError> {
    packed.charge_decoding(DecodingWork::RarFiltered {
        by: RarFilter::Copied,
        bytes: u64::from(bytes),
    })?;
    let mut room = memory;
    window.emit(place, u64::from(bytes), &mut |run: &[u8]| {
        if let Some((filled, left)) = std::mem::take(&mut room).split_at_mut_checked(run.len()) {
            filled.copy_from_slice(run);
            room = left;
        }
        Ok(())
    })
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

fn charge_the_transform(packed: &Object<'_>, run: &ProgramRun) -> Result<(), ModuleError> {
    let by = match run.program {
        Program::Audio => RarFilter::Audio,
        Program::Picture => RarFilter::Picture,
        Program::Itanium => RarFilter::Itanium,
        Program::X86Calls | Program::X86CallsAndJumps => RarFilter::Code,
        Program::Delta => RarFilter::Delta,
        Program::Unknown => return Ok(()),
    };
    packed.charge_decoding(DecodingWork::RarFiltered {
        by,
        bytes: u64::from(run.bytes.min(BLOCK_ROOM)),
    })?;
    Ok(())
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
            run: ProgramRun {
                program: Program::Delta,
                first_parameter: 1,
                second_parameter: 0,
                bytes: length,
            },
            start,
            length,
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
