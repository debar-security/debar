use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::facts::Fact;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleOutput, ObjectWindow, Part};
use crate::object::Object;

const UNITS_FOR_A_WINDOW: u64 = 4;

#[derive(Clone)]
pub struct Accounts(Rc<AccountOfOneObject>);

struct AccountOfOneObject {
    memory: BoundedMemory,
    work: WorkMeter,
    content_left_unsaid: Cell<bool>,
    a_run_was_not_checked: Cell<bool>,
    scanned: RefCell<Covered>,
}

impl Accounts {
    #[must_use]
    pub fn kept_apart(memory: BoundedMemory, work: WorkMeter) -> Self {
        Self(Rc::new(AccountOfOneObject {
            scanned: RefCell::new(Covered::within(&memory)),
            memory,
            work,
            content_left_unsaid: Cell::new(false),
            a_run_was_not_checked: Cell::new(false),
        }))
    }

    #[must_use]
    pub fn of_one_more_object(&self) -> Self {
        Self::kept_apart(self.0.memory.clone(), self.0.work.clone())
    }

    #[must_use]
    pub fn memory(&self) -> &BoundedMemory {
        &self.0.memory
    }

    #[must_use]
    pub fn work(&self) -> &WorkMeter {
        &self.0.work
    }

    #[must_use]
    pub fn read_apart<'o>(&self, object: &Object<'o>) -> Object<'o> {
        object
            .clone()
            .read_again_and_metered_by(self.0.work.clone())
    }

    #[must_use]
    pub fn content_was_left_unsaid(&self) -> bool {
        self.0.content_left_unsaid.get()
    }

    #[must_use]
    pub fn a_run_was_not_checked(&self) -> bool {
        self.0.a_run_was_not_checked.get()
    }

    pub fn scanned(&self, lies: WhereItLies) {
        lies.added_to(&mut self.0.scanned.borrow_mut(), &self.0.work);
    }

    pub fn scanned_window(&self, window: ObjectWindow) {
        self.0.scanned.borrow_mut().add(window, &self.0.work);
    }

    pub fn each_gap_in(
        &self,
        used: ObjectWindow,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<AfterTheWindow, InputError> {
        self.0
            .scanned
            .borrow_mut()
            .each_gap_in(used, &self.0.work, each)
    }

    #[must_use]
    pub fn everything_scanned_was_kept(&self) -> bool {
        self.0.scanned.borrow().kept_whole
    }
}

impl ModuleContext<'_> {
    pub fn content_owed(&self) -> ContentOwed {
        ContentOwed(self.accounts().cloned())
    }

    #[must_use]
    pub fn decoded_run(&self) -> DecodedRun {
        DecodedRun(self.accounts().map(|accounts| {
            Rc::new(AccountOfOneRun {
                in_use: RefCell::new(Covered::within(&accounts.0.memory)),
                scanned: RefCell::new(Covered::within(&accounts.0.memory)),
                accounts: accounts.clone(),
            })
        }))
    }

    pub fn left_out_under(&mut self, limit: Limit) -> Named {
        self.left_out_where_found(FoundBy::TheReference, limit)
    }

    pub fn left_out_where_found(&mut self, found_by: FoundBy, limit: Limit) -> Named {
        if !self.has_recorded(limit) {
            self.reached_silently_where_found(found_by, limit);
        }
        Named(())
    }
}

#[must_use]
pub struct Named(());

impl Named {
    pub fn settles(self, owed: ContentOwed) {
        owed.settled_by_the_scan();
    }
}

#[must_use]
pub struct ContentOwed(Option<Accounts>);

impl ContentOwed {
    #[must_use]
    pub fn handed_on_as(self, part: Part<'_>) -> ModuleOutput<'_> {
        self.settled_with(Settlement::Part(part))
    }

    #[must_use]
    pub fn named_by<'o>(self, fact: Fact) -> ModuleOutput<'o> {
        self.settled_with(Settlement::Fact(fact))
    }

    fn settled_with(self, settlement: Settlement<'_>) -> ModuleOutput<'_> {
        if self.0.is_some() {
            ModuleOutput::Settling {
                owed: self,
                settlement,
            }
        } else {
            settlement.into_output()
        }
    }

    pub fn was_never_of_this_format(self, _because: &'static str) {
        self.settled_by_the_scan();
    }

    pub fn settled_by_the_scan(mut self) {
        self.0 = None;
    }
}

impl Drop for ContentOwed {
    fn drop(&mut self) {
        if let Some(accounts) = &self.0 {
            accounts.0.content_left_unsaid.set(true);
        }
    }
}

pub enum Settlement<'o> {
    Part(Part<'o>),
    Fact(Fact),
}

impl<'o> Settlement<'o> {
    #[must_use]
    pub fn into_output(self) -> ModuleOutput<'o> {
        match self {
            Self::Part(part) => ModuleOutput::Part(part),
            Self::Fact(fact) => ModuleOutput::Fact(fact),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodingEnd {
    WhereTheFormatEndsIt,
    BeforeIt,
}

pub enum DecodedFrom {
    TheObject(Box<WhereItLies>),
    ARun {
        run: DecodedRun,
        window: ObjectWindow,
    },
    BytesOtherPartsHold,
}

pub enum WhereAPartLies {
    NotSaid,
    InItsOwnWindows,
    InTheObject(Box<WhereItLies>),
    InARun {
        run: DecodedRun,
        window: ObjectWindow,
    },
    InOtherParts,
}

impl From<DecodedFrom> for WhereAPartLies {
    fn from(from: DecodedFrom) -> Self {
        match from {
            DecodedFrom::TheObject(lies) => Self::InTheObject(lies),
            DecodedFrom::ARun { run, window } => Self::InARun { run, window },
            DecodedFrom::BytesOtherPartsHold => Self::InOtherParts,
        }
    }
}

#[derive(Clone)]
pub struct DecodedRun(Option<Rc<AccountOfOneRun>>);

struct AccountOfOneRun {
    accounts: Accounts,
    in_use: RefCell<Covered>,
    scanned: RefCell<Covered>,
}

impl DecodedRun {
    pub fn is_in_use(&self, window: ObjectWindow) {
        if let Some(run) = &self.0 {
            run.in_use.borrow_mut().add(window, run.accounts.work());
        }
    }

    pub fn was_scanned(&self, window: ObjectWindow) {
        if let Some(run) = &self.0 {
            run.scanned.borrow_mut().add(window, run.accounts.work());
        }
    }

    pub fn was_decoded_from(&self, lies: WhereItLies, ended: DecodingEnd) {
        if let Some(run) = &self.0 {
            if ended == DecodingEnd::BeforeIt {
                run.accounts.0.content_left_unsaid.set(true);
            }
            run.accounts.scanned(lies);
        }
    }
}

impl AccountOfOneRun {
    fn holds_a_gap(&self) -> Result<bool, InputError> {
        let in_use = self.in_use.borrow();
        let mut scanned = self.scanned.borrow_mut();
        let mut gap = false;
        for used in in_use.windows.as_slice() {
            scanned.each_gap_in(*used, self.accounts.work(), &mut |_| {
                gap = true;
                AfterTheWindow::Stop
            })?;
        }
        if in_use.kept_whole && (scanned.kept_whole || !gap) {
            Ok(gap)
        } else {
            Err(InputError::WorkSpent)
        }
    }
}

impl Drop for AccountOfOneRun {
    fn drop(&mut self) {
        match self.holds_a_gap() {
            Ok(false) => {}
            Ok(true) => self.accounts.0.content_left_unsaid.set(true),
            Err(_) => self.accounts.0.a_run_was_not_checked.set(true),
        }
    }
}

struct Covered {
    windows: ChargedList<ObjectWindow>,
    in_order: bool,
    kept_whole: bool,
}

impl Covered {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            windows: ChargedList::within(memory),
            in_order: true,
            kept_whole: true,
        }
    }

    fn add(&mut self, window: ObjectWindow, work: &WorkMeter) {
        if window.length == 0 || !self.kept_whole {
            return;
        }
        if let Some(last) = self.windows.last_mut()
            && last.end() == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return;
        }
        self.in_order = false;
        self.kept_whole = work.charge_within_the_budget(UNITS_FOR_A_WINDOW).is_ok()
            && (!self.windows.is_full()
                || (self.put_in_order(work).is_ok() && self.half_is_free_or_grown()))
            && self.windows.pushed(window);
        self.in_order = false;
    }

    fn half_is_free_or_grown(&mut self) -> bool {
        self.windows.len() <= self.windows.capacity() / 2 && !self.windows.is_full()
            || self.windows.grown()
    }

    fn put_in_order(&mut self, work: &WorkMeter) -> Result<(), InputError> {
        if self.in_order {
            return Ok(());
        }
        let windows = u64::try_from(self.windows.len()).unwrap_or(u64::MAX);
        let halvings = u64::from(windows.checked_ilog2().unwrap_or(0)).saturating_add(1);
        work.charge_within_the_budget(windows.saturating_mul(halvings))?;
        self.windows.sort_by_key(|window| window.offset);
        self.windows.join_neighbours(|before, next| {
            if next.offset > before.end() {
                return false;
            }
            before.length = before.end().max(next.end()).saturating_sub(before.offset);
            true
        });
        self.in_order = true;
        Ok(())
    }

    fn each_gap_in(
        &mut self,
        used: ObjectWindow,
        work: &WorkMeter,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<AfterTheWindow, InputError> {
        self.put_in_order(work)?;
        let kept = self.windows.as_slice();
        let mut at = used.offset;
        let mut next = kept.partition_point(|window| window.end() <= at);
        while at < used.end() {
            work.charge_within_the_budget(UNITS_FOR_A_WINDOW)?;
            let following = kept.get(next);
            let gap = ObjectWindow {
                offset: at,
                length: following
                    .map_or(used.end(), |window| window.offset.min(used.end()))
                    .saturating_sub(at),
            };
            if gap.length > 0 && each(gap) == AfterTheWindow::Stop {
                return Ok(AfterTheWindow::Stop);
            }
            let Some(following) = following else {
                break;
            };
            at = following.end();
            next = next.saturating_add(1);
        }
        Ok(AfterTheWindow::GoOn)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    WhatItDeclares,
    LessThanItDeclares,
}

pub struct WhereItLies {
    in_the_order_read: Option<ChargedList<ObjectWindow>>,
    work: Option<WorkMeter>,
    beside_its_end: Option<ObjectWindow>,
    holds: Holds,
}

impl WhereItLies {
    #[must_use]
    pub fn noted_in(accounts: Option<&Accounts>) -> Self {
        Self {
            in_the_order_read: accounts.map(|accounts| ChargedList::within(accounts.memory())),
            work: accounts.map(|accounts| accounts.work().clone()),
            beside_its_end: None,
            holds: Holds::WhatItDeclares,
        }
    }

    pub fn read_on_from(&mut self, window: ObjectWindow) {
        if window.length == 0 {
            return;
        }
        let (Some(windows), Some(work)) = (&mut self.in_the_order_read, &self.work) else {
            return;
        };
        if let Some(last) = windows.last_mut()
            && last.end() == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return;
        }
        if work.charge_within_the_budget(UNITS_FOR_A_WINDOW).is_err() || !windows.pushed(window) {
            self.in_the_order_read = None;
        }
    }

    pub const fn ends_beside(&mut self, unused: ObjectWindow) {
        self.beside_its_end = Some(unused);
    }

    pub const fn now_holds(&mut self, holds: Holds) {
        self.holds = holds;
    }

    #[must_use]
    pub const fn holds(&self) -> Holds {
        self.holds
    }

    #[must_use]
    pub fn up_to(mut self, read: u64) -> Self {
        let mut left = read;
        if let Some(windows) = &mut self.in_the_order_read {
            windows.for_each_mut(|window| {
                window.length = window.length.min(left);
                left = left.saturating_sub(window.length);
            });
        }
        self
    }

    fn added_to(self, covered: &mut Covered, work: &WorkMeter) {
        match self.in_the_order_read {
            Some(windows) => {
                for window in windows.into_items().chain(self.beside_its_end) {
                    covered.add(window, work);
                }
            }
            None => covered.kept_whole = false,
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
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;
    use crate::context::ContextOfTheObject;
    use crate::decoder_history::DecoderHistoryHeld;
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::{Reached, Room};

    const fn window(offset: u64, length: u64) -> ObjectWindow {
        ObjectWindow { offset, length }
    }

    fn accounts_of(bytes: Option<u64>, work: WorkMeter) -> Accounts {
        Accounts::kept_apart(BoundedMemory::bounded_by(bytes), work)
    }

    fn unbounded() -> Accounts {
        accounts_of(None, WorkMeter::unlimited())
    }

    fn gaps_in(accounts: &Accounts, used: ObjectWindow) -> Vec<(u64, u64)> {
        let mut found = Vec::new();
        accounts
            .each_gap_in(used, &mut |gap| {
                found.push((gap.offset, gap.length));
                AfterTheWindow::GoOn
            })
            .unwrap();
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
            let accounts = unbounded();
            for (offset, length) in covered {
                accounts.scanned_window(window(*offset, *length));
            }
            assert_eq!(
                gaps_in(&accounts, window(used.0, used.1)),
                expected,
                "{covered:?} {used:?}"
            );
        }
    }

    #[test]
    fn windows_scanned_again_take_no_more_room_and_ones_without_room_are_not_forgotten() {
        let accounts = accounts_of(Some(256), WorkMeter::unlimited());
        for _ in 0..1_000 {
            for at in 0..4 {
                accounts.scanned_window(window(at * 100, 10));
            }
        }
        assert!(accounts.everything_scanned_was_kept());
        for at in 0..1_000 {
            accounts.scanned_window(window(at * 100, 10));
        }
        assert!(!accounts.everything_scanned_was_kept());
        assert!(accounts.memory().held() <= 256);
    }

    #[test]
    fn a_part_whose_windows_had_no_room_leaves_the_account_not_whole() {
        let accounts = accounts_of(Some(64), WorkMeter::unlimited());
        let mut lies = WhereItLies::noted_in(Some(&accounts));
        for at in 0..100 {
            lies.read_on_from(window(at * 100, 10));
        }
        assert!(accounts.everything_scanned_was_kept());
        accounts.scanned(lies);
        assert!(!accounts.everything_scanned_was_kept());
    }

    fn work_for_windows_taken_again(windows: u64, times: u64) -> u64 {
        let accounts = accounts_of(Some(1024 * 1024), WorkMeter::unlimited());
        for _ in 0..times {
            for at in (0..windows).rev() {
                accounts.scanned_window(window(at * 1_000, 512));
            }
        }
        accounts.work().spent()
    }

    #[test]
    fn each_window_costs_a_bounded_share_of_work_however_full_the_account_is() {
        for windows in [1_023, 1_900, 2_047, 32_767, 40_000, 100_000] {
            let spent = work_for_windows_taken_again(windows, 8);
            assert!(
                spent <= windows * 8 * 64,
                "{windows} windows, {spent} units"
            );
        }
    }

    #[test]
    fn putting_windows_in_order_is_charged_beside_adding_them() {
        assert!(work_for_windows_taken_again(2_047, 8) > 2_047 * 8 * UNITS_FOR_A_WINDOW);
    }

    #[test]
    fn a_limit_the_context_already_recorded_is_not_recorded_again() {
        let mut context = ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: 0,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: 0,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: debar_image::ObjectKind::Ole2,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            &ProducedBytesHeld::default(),
            &DecoderHistoryHeld::default(),
            &BoundedMemory::default(),
        );
        context.reached(Limit::LargestFile);
        let _named = context.left_out_under(Limit::LargestFile);
        let _named = context.left_out_where_found(FoundBy::DebarAlone, Limit::ExtraSize);
        assert_eq!(
            context.into_refusals(),
            [
                Reached::Alerting(Limit::LargestFile),
                Reached::BeyondTheReference(Limit::ExtraSize)
            ]
        );
    }

    #[test]
    fn an_account_whose_work_ran_out_does_no_more() {
        let accounts = accounts_of(None, WorkMeter::allowing(10_000));
        for at in 0..100_000 {
            accounts.scanned_window(window(at * 1_000, 512));
        }
        assert!(!accounts.everything_scanned_was_kept());
        assert!(accounts.work().spent() <= 10_000);
        assert!(
            accounts
                .each_gap_in(window(0, 1), &mut |_| AfterTheWindow::GoOn)
                .is_err()
        );
        let mut lies = WhereItLies::noted_in(Some(&accounts));
        lies.read_on_from(window(0, 10));
        lies.read_on_from(window(20, 10));
        assert!(lies.in_the_order_read.is_none());
    }

    #[test]
    fn content_read_up_to_a_point_lies_in_the_windows_read_before_it_and_beside_its_end() {
        let accounts = unbounded();
        let mut lies = WhereItLies::noted_in(Some(&accounts));
        for at in [700, 500, 300, 100, 900, 0] {
            lies.read_on_from(window(at, 50));
        }
        lies.ends_beside(window(50, 14));
        accounts.scanned(lies.up_to(220));
        assert_eq!(
            gaps_in(&accounts, window(0, 1_000)),
            [
                (0, 50),
                (64, 36),
                (150, 150),
                (350, 150),
                (550, 150),
                (750, 150),
                (920, 80)
            ]
        );
    }

    #[test]
    fn content_owed_and_dropped_is_left_unsaid_and_content_settled_is_not() {
        let accounts = unbounded();
        let owed = || ContentOwed(Some(accounts.clone()));
        owed().was_never_of_this_format("a test");
        Named(()).settles(owed());
        assert!(!accounts.content_was_left_unsaid());
        drop(owed());
        assert!(accounts.content_was_left_unsaid());
        assert!(!accounts.of_one_more_object().content_was_left_unsaid());
    }

    #[test]
    fn a_settlement_never_taken_by_the_scan_is_left_unsaid() {
        let accounts = unbounded();
        drop(ContentOwed(Some(accounts.clone())).named_by(Fact::BrokenStructure { at: 0 }));
        assert!(accounts.content_was_left_unsaid());
    }

    fn run_of(accounts: &Accounts) -> DecodedRun {
        DecodedRun(Some(Rc::new(AccountOfOneRun {
            in_use: RefCell::new(Covered::within(accounts.memory())),
            scanned: RefCell::new(Covered::within(accounts.memory())),
            accounts: accounts.clone(),
        })))
    }

    #[test]
    fn a_decoded_run_is_closed_when_its_last_part_is_done_with() {
        for (scanned, left_unsaid) in [(&[(50, 50), (0, 50)][..], false), (&[(0, 50)], true)] {
            let accounts = unbounded();
            let run = run_of(&accounts);
            run.is_in_use(window(0, 100));
            let held_by_a_part = run.clone();
            drop(run);
            assert!(!accounts.content_was_left_unsaid());
            for (offset, length) in scanned {
                held_by_a_part.was_scanned(window(*offset, *length));
            }
            drop(held_by_a_part);
            assert_eq!(accounts.content_was_left_unsaid(), left_unsaid);
            assert!(!accounts.a_run_was_not_checked());
        }
    }

    #[test]
    fn a_run_without_the_room_or_the_work_for_its_account_is_said_not_to_be_checked() {
        for accounts in [
            accounts_of(Some(64), WorkMeter::unlimited()),
            accounts_of(None, WorkMeter::allowing(8)),
        ] {
            let run = run_of(&accounts);
            for at in 0..100 {
                run.is_in_use(window(at * 100, 10));
                run.was_scanned(window(at * 100, 10));
            }
            drop(run);
            assert!(accounts.a_run_was_not_checked());
        }
    }

    #[test]
    fn a_run_whose_data_ended_early_is_left_unsaid_and_the_bytes_it_was_decoded_from_were_read() {
        for (ended, left_unsaid) in [
            (DecodingEnd::WhereTheFormatEndsIt, false),
            (DecodingEnd::BeforeIt, true),
        ] {
            let accounts = unbounded();
            let mut lies = WhereItLies::noted_in(Some(&accounts));
            lies.read_on_from(window(0, 40));
            run_of(&accounts).was_decoded_from(lies, ended);
            assert_eq!(accounts.content_was_left_unsaid(), left_unsaid);
            assert_eq!(gaps_in(&accounts, window(0, 50)), [(40, 10)]);
        }
    }
}
