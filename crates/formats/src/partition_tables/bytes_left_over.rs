use debar_platform::input::{InputError, ObjectBytes as _};

use crate::charged_list::ChargedList;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::repeated_byte::holds_more_than_one_byte_value;

const UNITS_FOR_A_PIECE: u64 = 8;

pub struct BytesLeftOver {
    scanned: ChargedList<ObjectWindow>,
    tables: ChargedList<ObjectWindow>,
    at: u64,
    next_scanned: usize,
    next_table: usize,
}

impl BytesLeftOver {
    pub fn outside(
        mut scanned: ChargedList<ObjectWindow>,
        mut tables: ChargedList<ObjectWindow>,
    ) -> Self {
        joined_where_they_overlap(&mut scanned);
        joined_where_they_overlap(&mut tables);
        Self {
            scanned,
            tables,
            at: 0,
            next_scanned: 0,
            next_table: 0,
        }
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
            if let Some(table) = self.tables.as_slice().get(self.next_table) {
                if table.end() <= self.at {
                    self.next_table = self.next_table.saturating_add(1);
                    continue;
                }
                end = end.min(if table.offset <= self.at {
                    table.end()
                } else {
                    table.offset
                });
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
