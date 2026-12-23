use std::cell::Cell;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::ObjectWindow;
use crate::object::Object;

#[derive(Clone)]
pub struct Accounts {
    memory: BoundedMemory,
    work: WorkMeter,
    left_unsaid: Rc<Cell<u64>>,
}

impl Accounts {
    #[must_use]
    pub fn kept_apart(memory: BoundedMemory, work: WorkMeter) -> Self {
        Self {
            memory,
            work,
            left_unsaid: Rc::new(Cell::new(0)),
        }
    }

    #[must_use]
    pub fn of_one_more_object(&self) -> Self {
        Self::kept_apart(self.memory.clone(), self.work.clone())
    }

    #[must_use]
    pub const fn memory(&self) -> &BoundedMemory {
        &self.memory
    }

    #[must_use]
    pub const fn work(&self) -> &WorkMeter {
        &self.work
    }

    #[must_use]
    pub fn read_apart<'o>(&self, object: &Object<'o>) -> Object<'o> {
        object.clone().read_again_and_metered_by(self.work.clone())
    }

    #[must_use]
    pub fn content_was_left_unsaid(&self) -> bool {
        self.left_unsaid.get() > 0
    }

    pub fn content_owed(&self) -> ContentOwed {
        ContentOwed {
            left_unsaid: Some(Rc::clone(&self.left_unsaid)),
        }
    }
}

#[must_use]
pub struct ContentOwed {
    left_unsaid: Option<Rc<Cell<u64>>>,
}

impl ContentOwed {
    pub const fn to_no_one() -> Self {
        Self { left_unsaid: None }
    }

    pub fn handed_on(mut self) {
        self.left_unsaid = None;
    }

    pub fn left_out(mut self, _: Named) {
        self.left_unsaid = None;
    }

    pub fn was_never_of_this_format(mut self) {
        self.left_unsaid = None;
    }
}

impl Drop for ContentOwed {
    fn drop(&mut self) {
        if let Some(left_unsaid) = &self.left_unsaid {
            left_unsaid.set(left_unsaid.get().saturating_add(1));
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Named(());

impl Named {
    pub fn under(limit: Limit, context: &mut ModuleContext) -> Self {
        context.reached_silently(limit);
        Self(())
    }

    pub fn under_where_found(found_by: FoundBy, limit: Limit, context: &mut ModuleContext) -> Self {
        context.reached_silently_where_found(found_by, limit);
        Self(())
    }

    #[must_use]
    pub const fn by_the_context_that_refused(_: Limit) -> Self {
        Self(())
    }

    #[must_use]
    pub const fn by_a_fact_handed_on() -> Self {
        Self(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodingEnd {
    WhereTheFormatEndsIt,
    BeforeIt,
}

const UNITS_FOR_A_WINDOW_ADDED: u64 = 4;
const UNITS_FOR_A_WINDOW_PUT_IN_ORDER: u64 = 4;

pub struct Windows {
    kept: ChargedList<ObjectWindow>,
    work: WorkMeter,
    kept_whole: bool,
}

impl Windows {
    #[must_use]
    pub fn within(accounts: &Accounts) -> Self {
        Self {
            kept: ChargedList::within(&accounts.memory),
            work: accounts.work.clone(),
            kept_whole: true,
        }
    }

    #[must_use]
    pub const fn are_kept_whole(&self) -> bool {
        self.kept_whole
    }

    pub fn add(&mut self, window: ObjectWindow) {
        if window.length == 0 {
            return;
        }
        if let Some(last) = self.kept.last_mut()
            && last.offset.saturating_add(last.length) == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return;
        }
        self.work.charge(UNITS_FOR_A_WINDOW_ADDED);
        if self.kept.is_full() {
            self.put_in_order();
        }
        if !self.kept.pushed(window) {
            self.kept_whole = false;
        }
    }

    pub fn put_in_order(&mut self) {
        let windows = u64::try_from(self.kept.len()).unwrap_or(u64::MAX);
        self.work
            .charge(windows.saturating_mul(UNITS_FOR_A_WINDOW_PUT_IN_ORDER));
        self.kept.sort_by_key(|window| window.offset);
        self.kept.join_neighbours(|before, next| {
            let end = before.offset.saturating_add(before.length);
            if next.offset > end {
                return false;
            }
            let next_end = next.offset.saturating_add(next.length);
            before.length = end.max(next_end).saturating_sub(before.offset);
            true
        });
    }

    pub fn each_gap_in(
        &self,
        used: ObjectWindow,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> AfterTheWindow {
        let kept = self.kept.as_slice();
        let end = used.offset.saturating_add(used.length);
        let mut at = used.offset;
        let mut next = kept.partition_point(|window| window.offset <= at);
        if let Some(holding) = next.checked_sub(1).and_then(|before| kept.get(before)) {
            at = at.max(holding.offset.saturating_add(holding.length));
        }
        while at < end {
            let following = kept.get(next);
            let gap_end = following.map_or(end, |window| window.offset.min(end));
            let gap = ObjectWindow {
                offset: at,
                length: gap_end.saturating_sub(at),
            };
            if gap.length > 0 && each(gap) == AfterTheWindow::Stop {
                return AfterTheWindow::Stop;
            }
            let Some(following) = following else {
                break;
            };
            at = at.max(following.offset.saturating_add(following.length));
            next = next.saturating_add(1);
        }
        AfterTheWindow::GoOn
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    WhatItDeclares,
    LessThanItDeclares,
}

pub struct WhereItLies {
    windows: Windows,
    beside_its_end: Option<ObjectWindow>,
    holds: Holds,
}

impl WhereItLies {
    #[must_use]
    pub const fn in_windows(
        windows: Windows,
        beside_its_end: Option<ObjectWindow>,
        holds: Holds,
    ) -> Self {
        Self {
            windows,
            beside_its_end,
            holds,
        }
    }

    #[must_use]
    pub const fn holds(&self) -> Holds {
        self.holds
    }

    #[must_use]
    pub fn up_to(mut self, read: u64) -> Self {
        let mut left = read;
        self.windows.kept.for_each_mut(|window| {
            window.length = window.length.min(left);
            left = left.saturating_sub(window.length);
        });
        self
    }

    pub fn added_to(self, account: &mut Windows) {
        account.kept_whole &= self.windows.kept_whole;
        for window in self.windows.kept.into_items().chain(self.beside_its_end) {
            account.add(window);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterTheWindow {
    GoOn,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesInUse {
    NotStatedByThisFormat,
    Stated,
    NotLearnedForWantOfRoom,
}

#[must_use]
pub fn everything_in(object: &dyn ObjectBytes) -> ObjectWindow {
    ObjectWindow {
        offset: 0,
        length: object.length(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn window(offset: u64, length: u64) -> ObjectWindow {
        ObjectWindow { offset, length }
    }

    fn accounts_of(bytes: Option<u64>) -> Accounts {
        Accounts::kept_apart(BoundedMemory::bounded_by(bytes), WorkMeter::unlimited())
    }

    fn gaps(covered: &[(u64, u64)], used: (u64, u64)) -> Vec<(u64, u64)> {
        let mut windows = Windows::within(&accounts_of(None));
        for (offset, length) in covered {
            windows.add(window(*offset, *length));
        }
        windows.put_in_order();
        let mut found = Vec::new();
        windows.each_gap_in(window(used.0, used.1), &mut |gap| {
            found.push((gap.offset, gap.length));
            AfterTheWindow::GoOn
        });
        found
    }

    #[test]
    fn what_is_in_use_and_lies_in_no_window_is_a_gap_in_whatever_order_the_windows_came() {
        for (covered, used, expected) in [
            (&[][..], (10, 5), vec![(10, 5)]),
            (&[(10, 5)], (10, 5), vec![]),
            (&[(30, 10), (0, 10)], (0, 50), vec![(10, 20), (40, 10)]),
            (&[(0, 100), (20, 5)], (10, 50), vec![]),
            (&[(5, 10), (12, 10)], (0, 30), vec![(0, 5), (22, 8)]),
            (&[(0, 4)], (4, 4), vec![(4, 4)]),
        ] {
            assert_eq!(gaps(covered, used), expected, "{covered:?} {used:?}");
        }
    }

    #[test]
    fn windows_added_again_take_no_more_room_and_ones_without_room_are_not_forgotten() {
        let accounts = accounts_of(Some(256));
        let mut windows = Windows::within(&accounts);
        for _ in 0..1_000 {
            for at in 0..4 {
                windows.add(window(at * 100, 10));
            }
        }
        assert!(windows.are_kept_whole());
        for at in 0..1_000 {
            windows.add(window(at * 100, 10));
        }
        assert!(!windows.are_kept_whole());
        drop(windows);
        assert_eq!(accounts.memory().held(), 0);
    }

    #[test]
    fn content_read_up_to_a_point_lies_in_the_windows_before_it_and_beside_its_end() {
        let accounts = accounts_of(None);
        let mut windows = Windows::within(&accounts);
        windows.add(window(100, 50));
        windows.add(window(0, 50));
        let lies =
            WhereItLies::in_windows(windows, Some(window(50, 14)), Holds::WhatItDeclares).up_to(70);
        let mut account = Windows::within(&accounts);
        lies.added_to(&mut account);
        account.put_in_order();
        let mut found = Vec::new();
        account.each_gap_in(window(0, 200), &mut |gap| {
            found.push((gap.offset, gap.length));
            AfterTheWindow::GoOn
        });
        assert_eq!(found, [(20, 30), (64, 36), (150, 50)]);
    }

    #[test]
    fn content_owed_and_dropped_is_left_unsaid_and_content_settled_is_not() {
        let accounts = accounts_of(None);
        accounts.content_owed().handed_on();
        accounts.content_owed().was_never_of_this_format();
        accounts
            .content_owed()
            .left_out(Named::by_a_fact_handed_on());
        assert!(!accounts.content_was_left_unsaid());
        drop(accounts.content_owed());
        assert!(accounts.content_was_left_unsaid());
        assert!(!accounts.of_one_more_object().content_was_left_unsaid());
    }
}
