use std::collections::BTreeMap;
use std::ops::Range;

use debar_matching::PlacesMarked;

use crate::executable_layout::program_resources::ENTRY_BYTES;
use crate::executable_layout::walk_room::{WalkCutShort, WalkRoom};

const RUN_HELD_BYTES: u64 = 48;

#[derive(Default)]
pub struct EntriesExamined {
    runs: [BTreeMap<u64, u64>; 8],
    room_for_runs: usize,
    data_entries: PlacesMarked,
}

impl EntriesExamined {
    pub fn next_unexamined(&self, within: Range<u64>) -> Option<Range<u64>> {
        let runs = self.runs.get(residue_of(within.start))?;
        let start = runs
            .range(..=within.start)
            .next_back()
            .map_or(within.start, |(_, &run_end)| run_end.max(within.start));
        let end = runs
            .range(start..)
            .next()
            .map_or(within.end, |(&run_start, _)| run_start.min(within.end));
        (start < end).then_some(start..end)
    }

    pub fn record(
        &mut self,
        examined: Range<u64>,
        room: &mut WalkRoom,
    ) -> Result<(), WalkCutShort> {
        if examined.is_empty() {
            return Ok(());
        }
        if let Some(runs) = self.runs.get_mut(residue_of(examined.start)) {
            join(runs, examined);
        }
        let runs_held = self
            .runs
            .iter()
            .map(BTreeMap::len)
            .fold(0, usize::saturating_add);
        if runs_held > self.room_for_runs {
            room.grown_by(RUN_HELD_BYTES)?;
            self.room_for_runs = runs_held;
        }
        Ok(())
    }

    pub fn holds_data_entry(&self, data_entry: u32) -> bool {
        self.data_entries.contains(u64::from(data_entry))
    }

    pub fn record_data_entry(
        &mut self,
        data_entry: u32,
        room: &mut WalkRoom,
    ) -> Result<(), WalkCutShort> {
        room.mark(&mut self.data_entries, u64::from(data_entry))
    }
}

fn residue_of(position: u64) -> usize {
    usize::try_from(position.checked_rem(ENTRY_BYTES).unwrap_or(0)).unwrap_or(0)
}

fn join(runs: &mut BTreeMap<u64, u64>, examined: Range<u64>) {
    let start = runs
        .range(..examined.start)
        .next_back()
        .filter(|&(_, &before_end)| before_end == examined.start)
        .map_or(examined.start, |(&before_start, _)| before_start);
    let end = runs.remove(&examined.end).unwrap_or(examined.end);
    runs.insert(start, end);
}
