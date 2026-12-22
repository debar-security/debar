use debar_formats::{BoundedMemory, GrowingRoom, ObjectWindow};

const FIRST_WINDOWS_KEPT: usize = 4;

#[derive(Debug, Default)]
pub(crate) struct Windows {
    kept: Vec<ObjectWindow>,
    room: Option<GrowingRoom>,
    some_left_out: bool,
}

#[derive(Debug, Default)]
pub(crate) struct AccountOfAnObject {
    pub(crate) handed_on_or_named: Windows,
    pub(crate) structure: Windows,
}

impl Windows {
    pub(crate) fn add_within(&mut self, memory: &BoundedMemory, window: ObjectWindow) {
        if let Some(last) = self.kept.last_mut()
            && last.offset.saturating_add(last.length) == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return;
        }
        if self.kept.len() == self.kept.capacity() && !self.grown_within(memory) {
            self.some_left_out = true;
            return;
        }
        self.kept.push(window);
    }

    fn grown_within(&mut self, memory: &BoundedMemory) -> bool {
        let more = self.kept.capacity().max(FIRST_WINDOWS_KEPT);
        let bytes = more.saturating_mul(size_of::<ObjectWindow>());
        let room = self.room.get_or_insert_with(|| memory.growing_room());
        let grown = u64::try_from(bytes).is_ok_and(|bytes| room.grown_by(bytes));
        if grown {
            self.kept.reserve_exact(more);
        }
        grown
    }

    fn put_in_order(&mut self) {
        self.kept.sort_unstable_by_key(|window| window.offset);
        self.kept.dedup_by(|next, before| {
            let end = before.offset.saturating_add(before.length);
            let joins = next.offset <= end;
            if joins {
                let next_end = next.offset.saturating_add(next.length);
                before.length = end.max(next_end).saturating_sub(before.offset);
            }
            joins
        });
    }

    pub(crate) fn hold(&self, offset: u64) -> bool {
        self.kept.iter().any(|window| {
            offset
                .checked_sub(window.offset)
                .is_some_and(|into| into < window.length)
        })
    }

    pub(crate) fn len(&self) -> u64 {
        u64::try_from(self.kept.len()).unwrap_or(u64::MAX)
    }
}

impl AccountOfAnObject {
    pub(crate) const fn is_kept_whole(&self) -> bool {
        !self.handed_on_or_named.some_left_out && !self.structure.some_left_out
    }

    pub(crate) fn not_accounted_for_in(
        &mut self,
        in_use: impl Iterator<Item = ObjectWindow>,
        mut each: impl FnMut(ObjectWindow) -> Found,
    ) {
        for windows in [&mut self.handed_on_or_named, &mut self.structure] {
            windows.put_in_order();
        }
        let lists = [&self.handed_on_or_named.kept, &self.structure.kept];
        for used in in_use {
            let end = used.offset.saturating_add(used.length);
            let mut at = used.offset;
            while at < end {
                let covered_to = lists
                    .iter()
                    .filter_map(|list| covered_from(list, at))
                    .max()
                    .unwrap_or(at);
                if covered_to > at {
                    at = covered_to;
                    continue;
                }
                let next = lists
                    .iter()
                    .filter_map(|list| next_start_after(list, at))
                    .min()
                    .unwrap_or(end)
                    .min(end);
                let gap = ObjectWindow {
                    offset: at,
                    length: next.saturating_sub(at),
                };
                if each(gap) == Found::Enough {
                    return;
                }
                at = next;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    GoOn,
    Enough,
}

fn covered_from(list: &[ObjectWindow], at: u64) -> Option<u64> {
    let holding = list
        .partition_point(|window| window.offset <= at)
        .checked_sub(1)?;
    list.get(holding)
        .map(|window| window.offset.saturating_add(window.length))
        .filter(|end| *end > at)
}

fn next_start_after(list: &[ObjectWindow], at: u64) -> Option<u64> {
    list.get(list.partition_point(|window| window.offset <= at))
        .map(|window| window.offset)
}
