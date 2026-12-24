use debar_platform::input::{InputError, ObjectBytes as _};

use crate::charged_list::ChargedList;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::repeated_byte::holds_more_than_one_byte_value;

const UNITS_FOR_A_PIECE: u64 = 8;

pub struct BytesLeftOver {
    scanned: ChargedList<ObjectWindow>,
    cuts: ChargedList<u64>,
    at: u64,
    next_scanned: usize,
    next_cut: usize,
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
        })
    }

    pub fn next(&mut self, disk: &Object<'_>) -> Result<Option<ObjectWindow>, InputError> {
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
            if holds_more_than_one_byte_value(disk, piece)? {
                return Ok(Some(piece));
            }
        }
        Ok(None)
    }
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
