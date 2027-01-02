use debar_platform::input::{InputError, ObjectBytes as _};

use crate::charged_list::ChargedList;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::partition_tables::boot_record::SECTOR_BYTES;
use crate::repeated_byte::{
    FirstRun, first_run_before_another_value, holds_more_than_one_byte_value,
};

const UNITS_FOR_A_PIECE: u64 = 8;

pub struct BytesLeftOver {
    scanned: ChargedList<ObjectWindow>,
    cuts: ChargedList<u64>,
    at: u64,
    next_scanned: usize,
    next_cut: usize,
    from_its_first_sector_in_use: Option<ObjectWindow>,
}

impl BytesLeftOver {
    pub fn outside(
        mut scanned: ChargedList<ObjectWindow>,
        tables: ChargedList<ObjectWindow>,
        mut cuts: ChargedList<u64>,
    ) -> Option<Self> {
        joined_where_they_overlap(&mut scanned);
        for table in tables.into_items() {
            if !cuts.pushed(table.offset) || !cuts.pushed(table.end()) {
                return None;
            }
        }
        cuts.sort_by_key(|cut| *cut);
        cuts.join_neighbours(|before, next| before == next);
        Some(Self {
            scanned,
            cuts,
            at: 0,
            next_scanned: 0,
            next_cut: 0,
            from_its_first_sector_in_use: None,
        })
    }

    pub fn next(&mut self, disk: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        if let Some(window) = self.from_its_first_sector_in_use.take() {
            return Ok(Some(window));
        }
        while let Some(piece) = self.next_piece(disk)? {
            if let Some(first_run) = first_run_before_another_value(disk, piece)? {
                self.from_its_first_sector_in_use = behind_sectors_of_zeros(piece, first_run);
                return Ok(Some(piece));
            }
        }
        Ok(None)
    }

    pub fn are_zeros(mut self, disk: &Object<'_>) -> Result<bool, InputError> {
        while let Some(piece) = self.next_piece(disk)? {
            let mut first = [0u8; 1];
            disk.read_at(piece.offset, &mut first)?;
            if first != [0] || holds_more_than_one_byte_value(disk, piece)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn next_piece(&mut self, disk: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
        while self.at < disk.length() {
            disk.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
            let mut end = disk.length();
            if let Some(scanned) = self.scanned.as_slice().get(self.next_scanned) {
                if scanned.offset <= self.at {
                    self.at = self.at.max(scanned.end());
                    self.next_scanned = self.next_scanned.saturating_add(1);
                    continue;
                }
                end = end.min(scanned.offset);
            }
            if let Some(cut) = self.cuts.as_slice().get(self.next_cut) {
                if *cut <= self.at {
                    self.next_cut = self.next_cut.saturating_add(1);
                    continue;
                }
                end = end.min(*cut);
            }
            let piece = ObjectWindow {
                offset: self.at,
                length: end.saturating_sub(self.at),
            };
            self.at = end;
            return Ok(Some(piece));
        }
        Ok(None)
    }
}

fn behind_sectors_of_zeros(piece: ObjectWindow, first_run: FirstRun) -> Option<ObjectWindow> {
    let into_the_sector = first_run.ends_at.checked_rem(SECTOR_BYTES).unwrap_or(0);
    let offset = first_run.ends_at.saturating_sub(into_the_sector);
    (first_run.value == 0 && offset > piece.offset).then(|| ObjectWindow {
        offset,
        length: piece.end().saturating_sub(offset),
    })
}

fn joined_where_they_overlap(windows: &mut ChargedList<ObjectWindow>) {
    windows.sort_by_key(|window| window.offset);
    windows.join_neighbours(|before, next| {
        if next.offset >= before.end() {
            return false;
        }
        before.length = before.end().max(next.end()).saturating_sub(before.offset);
        true
    });
}
