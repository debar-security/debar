use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::facts::Fact;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::left_beside_structures::LeftBesideStructures;
use crate::limits::Limit;
use crate::module::{ModuleOutput, ObjectWindow, Part};
use crate::object::Object;
use crate::places_handed_on::PlaceOfAPart;

const UNITS_FOR_A_WINDOW: u64 = 4;
const UNITS_FOR_A_RUN: u64 = 128;

#[derive(Clone)]
pub struct Accounts(Rc<AccountOfOneObject>);

struct AccountOfOneObject {
    memory: BoundedMemory,
    work: WorkMeter,
    content_left_unsaid: Cell<bool>,
    debts_and_runs_open: Cell<u64>,
    a_run_was_not_checked: Cell<bool>,
    all_its_bytes_are_in_use: Cell<bool>,
    scanned: Rc<RefCell<Covered>>,
    judged_whole: Rc<Cell<Option<JudgedWhole>>>,
    left_beside_structures: Rc<RefCell<LeftBesideStructures>>,
    parts_read_as_the_format_states: RefCell<ChargedList<u64>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgedWhole {
    pub from: u64,
    pub end: u64,
    pub sectors: Option<RawSectors>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawSectors {
    pub data_starts_at: u64,
    pub data_bytes: u64,
    pub sector_bytes: u64,
}

impl RawSectors {
    pub const OF_AN_IMAGE_OF_DATA_ALONE: Self = Self {
        data_starts_at: 0,
        data_bytes: 2048,
        sector_bytes: 2048,
    };

    #[must_use]
    pub fn data_at_or_after(&self, at: u64) -> Option<ObjectWindow> {
        let ahead_of_the_first = self.data_starts_at.checked_rem(self.sector_bytes)?;
        let into_the_sector = at
            .checked_add(self.sector_bytes)?
            .checked_sub(ahead_of_the_first)?
            .checked_rem(self.sector_bytes)?;
        Some(if into_the_sector < self.data_bytes {
            ObjectWindow {
                offset: at,
                length: self.data_bytes.saturating_sub(into_the_sector),
            }
        } else {
            ObjectWindow {
                offset: at.checked_add(self.sector_bytes.checked_sub(into_the_sector)?)?,
                length: self.data_bytes,
            }
        })
    }
}

impl JudgedWhole {
    fn joined_with(self, other: Self) -> Self {
        Self {
            from: self.from.min(other.from),
            end: self.end.max(other.end),
            sectors: self.sectors.filter(|own| other.sectors == Some(*own)),
        }
    }
}

impl Accounts {
    #[must_use]
    pub fn kept_apart(memory: BoundedMemory, work: WorkMeter) -> Self {
        Self(Rc::new(AccountOfOneObject {
            scanned: Rc::new(RefCell::new(Covered::within(&memory))),
            judged_whole: Rc::new(Cell::new(None)),
            left_beside_structures: Rc::new(RefCell::new(LeftBesideStructures::within(&memory))),
            parts_read_as_the_format_states: RefCell::new(ChargedList::within(&memory)),
            memory,
            work,
            content_left_unsaid: Cell::new(false),
            debts_and_runs_open: Cell::new(0),
            a_run_was_not_checked: Cell::new(false),
            all_its_bytes_are_in_use: Cell::new(false),
        }))
    }

    #[must_use]
    pub fn of_one_more_object(&self) -> Self {
        Self::kept_apart(self.0.memory.clone(), self.0.work.clone())
    }

    #[must_use]
    pub fn of_one_more_run_on_the_object(&self) -> Self {
        let Self(of_the_runs_before) = self;
        Self(Rc::new(AccountOfOneObject {
            memory: of_the_runs_before.memory.clone(),
            work: of_the_runs_before.work.clone(),
            content_left_unsaid: Cell::new(false),
            debts_and_runs_open: Cell::new(0),
            a_run_was_not_checked: Cell::new(false),
            all_its_bytes_are_in_use: Cell::new(false),
            scanned: Rc::clone(&of_the_runs_before.scanned),
            judged_whole: Rc::clone(&of_the_runs_before.judged_whole),
            left_beside_structures: Rc::clone(&of_the_runs_before.left_beside_structures),
            parts_read_as_the_format_states: RefCell::new(ChargedList::within(
                &of_the_runs_before.memory,
            )),
        }))
    }

    pub fn is_to_be_judged_whole(&self, judged: JudgedWhole) {
        let whole = &self.0.judged_whole;
        whole.set(Some(
            whole
                .get()
                .map_or(judged, |before| before.joined_with(judged)),
        ));
    }

    #[must_use]
    pub fn judged_whole(&self) -> Option<JudgedWhole> {
        self.0.judged_whole.get()
    }

    pub(crate) fn left_beside_structures(&self) -> Rc<RefCell<LeftBesideStructures>> {
        Rc::clone(&self.0.left_beside_structures)
    }

    pub fn structures_left_content_across_two_layouts(
        &self,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        self.0
            .left_beside_structures
            .borrow_mut()
            .content_lies_across_two_layouts(object)
    }

    pub fn read_as_structure(&self, window: ObjectWindow) {
        self.scanned_window(window);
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
    pub fn content_is_owed_or_was_left_unsaid(&self) -> bool {
        self.0.content_left_unsaid.get() || self.0.debts_and_runs_open.get() > 0
    }

    pub fn a_decoding_ended_early(&self) {
        self.0.content_left_unsaid.set(true);
    }

    pub fn all_its_bytes_are_in_use(&self) {
        self.0.all_its_bytes_are_in_use.set(true);
    }

    #[must_use]
    pub fn are_all_its_bytes_in_use(&self) -> bool {
        self.0.all_its_bytes_are_in_use.get()
    }

    pub fn content_was_left_out(&self) {
        self.0.content_left_unsaid.set(true);
    }

    fn one_more_is_open(&self) {
        let open = &self.0.debts_and_runs_open;
        open.set(open.get().saturating_add(1));
    }

    fn one_fewer_is_open(&self) {
        let open = &self.0.debts_and_runs_open;
        open.set(open.get().saturating_sub(1));
    }

    fn content_owed(&self) -> ContentOwed {
        self.one_more_is_open();
        ContentOwed::to(Some(self.clone()))
    }

    fn decoded_run(&self, length: u64) -> DecodedRun {
        self.one_more_is_open();
        DecodedRun(Some(Rc::new(AccountOfOneRun {
            accounts: self.clone(),
            length: Cell::new(length),
            scanned_or_free: RefCell::new(Covered::within(&self.0.memory)),
            decoded_from: RefCell::new(None),
        })))
    }

    #[must_use]
    pub fn a_run_was_not_checked(&self) -> bool {
        self.0.a_run_was_not_checked.get()
    }

    pub fn scanned(&self, lies: WhereItLies) {
        lies.added_to(&mut self.0.scanned.borrow_mut(), &self.0.work);
    }

    pub fn a_part_was_read_as_the_format_states(&self, begins_at: u64) {
        if self
            .0
            .work
            .charge_within_the_budget(UNITS_FOR_A_WINDOW)
            .is_ok()
        {
            let _its_names_stay_without_room = self
                .0
                .parts_read_as_the_format_states
                .borrow_mut()
                .pushed(begins_at);
        }
    }

    #[must_use]
    pub fn take_parts_read_as_the_format_states(&self) -> ChargedList<u64> {
        self.0
            .parts_read_as_the_format_states
            .replace(ChargedList::within(&self.0.memory))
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
    pub fn scanned_around(&self, offset: u64) -> Option<ObjectWindow> {
        self.0.scanned.borrow_mut().around(offset, &self.0.work)
    }

    #[must_use]
    pub fn everything_scanned_was_kept(&self) -> bool {
        self.0.scanned.borrow().kept_whole
    }
}

impl ModuleContext<'_> {
    pub fn content_owed(&self) -> ContentOwed {
        self.accounts()
            .map_or(ContentOwed::to(None), Accounts::content_owed)
    }

    #[must_use]
    pub fn decoded_run(&self, length: u64) -> DecodedRun {
        self.accounts()
            .map_or(DecodedRun(None), |accounts| accounts.decoded_run(length))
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
pub struct ContentOwed {
    accounts: Option<Accounts>,
    lies_at: Option<Box<PlaceOfAPart>>,
}

impl ContentOwed {
    const fn to(accounts: Option<Accounts>) -> Self {
        Self {
            accounts,
            lies_at: None,
        }
    }

    pub fn lying_at(mut self, place: PlaceOfAPart) -> Self {
        self.lies_at = Some(Box::new(place));
        self
    }

    #[must_use]
    pub fn handed_on_as(self, part: Part<'_>) -> ModuleOutput<'_> {
        self.settled_with(Settlement::Part(part))
    }

    #[must_use]
    pub fn named_by<'o>(self, fact: Fact) -> ModuleOutput<'o> {
        self.settled_with(Settlement::Fact(fact))
    }

    fn settled_with(self, settlement: Settlement<'_>) -> ModuleOutput<'_> {
        if self.accounts.is_some() || self.lies_at.is_some() {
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
        self.no_longer_open();
    }

    #[must_use]
    pub fn settled_by_a_part_the_scan_took(mut self) -> Option<PlaceOfAPart> {
        self.no_longer_open();
        self.lies_at.take().map(|place| *place)
    }

    fn no_longer_open(&mut self) {
        if let Some(accounts) = self.accounts.take() {
            accounts.one_fewer_is_open();
        }
    }
}

impl Drop for ContentOwed {
    fn drop(&mut self) {
        if let Some(accounts) = &self.accounts {
            accounts.0.content_left_unsaid.set(true);
            accounts.one_fewer_is_open();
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

pub enum ReadFrom {
    TheObject(Box<WhereItLies>),
    ARun {
        run: DecodedRun,
        window: ObjectWindow,
    },
    BytesOtherPartsHold,
}

#[derive(Clone)]
pub struct DecodedRun(Option<Rc<AccountOfOneRun>>);

struct AccountOfOneRun {
    accounts: Accounts,
    length: Cell<u64>,
    scanned_or_free: RefCell<Covered>,
    decoded_from: RefCell<Option<WhereItLies>>,
}

impl DecodedRun {
    pub fn turned_out_to_hold(&self, length: u64) {
        if let Some(run) = &self.0 {
            run.length.set(length);
        }
    }

    pub fn is_free(&self, window: ObjectWindow, _because: &'static str) {
        self.was_scanned(window);
    }

    pub fn was_scanned(&self, window: ObjectWindow) {
        if let Some(run) = &self.0 {
            run.scanned_or_free
                .borrow_mut()
                .add(window, run.accounts.work());
        }
    }

    pub fn was_decoded_from(&self, lies: WhereItLies, ended: DecodingEnd) {
        if let Some(run) = &self.0 {
            if ended == DecodingEnd::BeforeIt {
                run.accounts.a_decoding_ended_early();
            }
            *run.decoded_from.borrow_mut() = Some(lies);
        }
    }
}

impl AccountOfOneRun {
    fn holds_a_gap(&self) -> Result<bool, InputError> {
        let whole = ObjectWindow {
            offset: 0,
            length: self.length.get(),
        };
        self.accounts
            .work()
            .charge_within_the_budget(UNITS_FOR_A_RUN)?;
        let mut scanned_or_free = self.scanned_or_free.borrow_mut();
        let ended = scanned_or_free
            .each_gap_in(whole, self.accounts.work(), &mut |_| AfterTheWindow::Stop)?;
        match ended {
            AfterTheWindow::GoOn => Ok(false),
            AfterTheWindow::Stop if scanned_or_free.kept_whole => Ok(true),
            AfterTheWindow::Stop => Err(InputError::WorkSpent),
        }
    }
}

impl Drop for AccountOfOneRun {
    fn drop(&mut self) {
        self.accounts.one_fewer_is_open();
        match self.holds_a_gap() {
            Ok(false) => {
                if let Some(lies) = self.decoded_from.take() {
                    self.accounts.scanned(lies);
                }
            }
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

    fn around(&mut self, offset: u64, work: &WorkMeter) -> Option<ObjectWindow> {
        self.put_in_order(work).ok()?;
        work.charge_within_the_budget(UNITS_FOR_A_WINDOW).ok()?;
        let kept = self.windows.as_slice();
        kept.get(kept.partition_point(|window| window.end() <= offset))
            .copied()
            .filter(|window| window.offset <= offset)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadBy {
    TheFormat,
    TheReferenceAlone,
}

pub struct WhereItLies {
    in_the_order_read: Option<ChargedList<ObjectWindow>>,
    work: Option<WorkMeter>,
    beside_its_end: Option<ObjectWindow>,
    holds: Holds,
    read_by: ReadBy,
}

impl WhereItLies {
    #[must_use]
    pub fn noted_in(accounts: Option<&Accounts>) -> Self {
        Self {
            in_the_order_read: accounts.map(|accounts| ChargedList::within(accounts.memory())),
            work: accounts.map(|accounts| accounts.work().clone()),
            beside_its_end: None,
            holds: Holds::WhatItDeclares,
            read_by: ReadBy::TheFormat,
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

    pub const fn is_read_by(&mut self, read_by: ReadBy) {
        self.read_by = read_by;
    }

    #[must_use]
    pub const fn read_by(&self) -> ReadBy {
        self.read_by
    }

    pub const fn now_holds(&mut self, holds: Holds) {
        self.holds = holds;
    }

    #[must_use]
    pub fn in_the_order_read(&self) -> &[ObjectWindow] {
        self.in_the_order_read
            .as_ref()
            .map_or(&[], ChargedList::as_slice)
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

pub enum AccountsForItself<'m> {
    NotYet { listed_as: &'static str },
    ByItsParts,
    ByItsPartsAndItsBytesInUse(&'m dyn StatesBytesInUse),
    ByItsPartsAndAllThatLiesBesideThem,
}

pub trait StatesBytesInUse {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesInUse {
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

    #[test]
    fn the_runs_on_one_object_share_what_was_scanned_and_nothing_that_is_owed() {
        let first = unbounded();
        let second = first.of_one_more_run_on_the_object();

        first.read_as_structure(window(0, 10));
        second.scanned_window(window(20, 10));
        first.a_decoding_ended_early();

        assert_eq!(gaps_in(&second, window(0, 40)), [(10, 10), (30, 10)]);
        assert!(!second.content_is_owed_or_was_left_unsaid());
        assert!(Rc::ptr_eq(
            &first.left_beside_structures(),
            &second.left_beside_structures()
        ));
    }

    #[test]
    fn what_two_runs_judge_whole_is_judged_from_the_first_byte_of_either_to_the_last() {
        let raw = RawSectors {
            data_starts_at: 16,
            data_bytes: 2048,
            sector_bytes: 2352,
        };
        let judged = |from, end, sectors| JudgedWhole { from, end, sectors };
        let first = unbounded();
        let second = first.of_one_more_run_on_the_object();
        assert_eq!(first.judged_whole(), None);

        first.is_to_be_judged_whole(judged(10, 20, Some(raw)));
        second.is_to_be_judged_whole(judged(15, 40, Some(raw)));
        assert_eq!(first.judged_whole(), Some(judged(10, 40, Some(raw))));

        let of_data_alone = Some(RawSectors::OF_AN_IMAGE_OF_DATA_ALONE);
        second.is_to_be_judged_whole(judged(5, 6, of_data_alone));
        assert_eq!(first.judged_whole(), Some(judged(5, 40, None)));
    }

    #[test]
    fn the_data_of_raw_sectors_is_found_from_any_place() {
        let raw = RawSectors {
            data_starts_at: 16 + 3 * 2352,
            data_bytes: 2048,
            sector_bytes: 2352,
        };
        for (at, found) in [
            (0, window(16, 2048)),
            (16, window(16, 2048)),
            (2063, window(2063, 1)),
            (2064, window(2368, 2048)),
            (2352, window(2368, 2048)),
        ] {
            assert_eq!(raw.data_at_or_after(at), Some(found), "{at}");
        }
        let nothing = RawSectors {
            sector_bytes: 0,
            ..raw
        };
        assert_eq!(nothing.data_at_or_after(0), None);
        assert_eq!(raw.data_at_or_after(u64::MAX), None);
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
        let owed = || accounts.content_owed();
        owed().was_never_of_this_format("a test");
        Named(()).settles(owed());
        assert!(!accounts.content_is_owed_or_was_left_unsaid());
        drop(owed());
        assert!(accounts.content_is_owed_or_was_left_unsaid());
        assert!(
            !accounts
                .of_one_more_object()
                .content_is_owed_or_was_left_unsaid()
        );
    }

    #[test]
    fn a_part_that_settles_a_debt_hands_a_part_on_and_a_fact_does_not() {
        let part = Part {
            bytes: crate::module::PartBytes::Window {
                offset: 0,
                length: 1,
            },
            role: crate::module::PartRole::NormalisedChild,
        };
        let fact = Fact::BrokenStructure { at: 0 };
        let accounts = unbounded();
        assert!(ModuleOutput::Part(part).hands_a_part_on());
        assert!(!accounts.content_owed().named_by(fact).hands_a_part_on());
        let part = Part {
            bytes: crate::module::PartBytes::Produced(Vec::new()),
            role: crate::module::PartRole::NormalisedChild,
        };
        assert!(accounts.content_owed().handed_on_as(part).hands_a_part_on());
    }

    #[test]
    fn a_settlement_never_taken_by_the_scan_is_left_unsaid() {
        let accounts = unbounded();
        drop(
            accounts
                .content_owed()
                .named_by(Fact::BrokenStructure { at: 0 }),
        );
        assert!(accounts.content_is_owed_or_was_left_unsaid());
    }

    #[test]
    fn a_debt_or_a_run_still_open_is_content_not_accounted_for() {
        let accounts = unbounded();
        let owed = accounts.content_owed();
        assert!(accounts.content_is_owed_or_was_left_unsaid());
        owed.was_never_of_this_format("a test");
        assert!(!accounts.content_is_owed_or_was_left_unsaid());
        let run = accounts.decoded_run(0);
        assert!(accounts.content_is_owed_or_was_left_unsaid());
        drop(run);
        assert!(!accounts.content_is_owed_or_was_left_unsaid());
    }

    #[test]
    fn a_decoded_run_is_all_in_use_but_what_is_freed_and_is_closed_with_its_last_part() {
        for (scanned, left_unsaid) in [
            (&[(50, 50), (0, 50)][..], false),
            (&[(0, 50)], true),
            (&[(0, 40), (60, 40)], true),
            (&[(50, 50)], true),
            (&[], true),
        ] {
            for whole_but_for in [0, 25] {
                let accounts = unbounded();
                let run = accounts.decoded_run(100 + whole_but_for);
                run.is_free(window(100, whole_but_for), "a test");
                let held_by_a_part = run.clone();
                drop(run);
                for (offset, length) in scanned {
                    held_by_a_part.was_scanned(window(*offset, *length));
                }
                drop(held_by_a_part);
                assert_eq!(
                    accounts.content_is_owed_or_was_left_unsaid(),
                    left_unsaid,
                    "{scanned:?}"
                );
                assert!(!accounts.a_run_was_not_checked());
            }
        }
    }

    #[test]
    fn a_run_without_the_room_or_the_work_for_its_account_is_said_not_to_be_checked() {
        for accounts in [
            accounts_of(Some(64), WorkMeter::unlimited()),
            accounts_of(None, WorkMeter::allowing(8)),
        ] {
            let run = accounts.decoded_run(20_000);
            for at in 0..100 {
                run.was_scanned(window(at * 100, 10));
            }
            drop(run);
            assert!(accounts.a_run_was_not_checked());
        }
    }

    #[test]
    fn what_a_run_was_decoded_from_was_read_once_the_run_was_scanned_whole() {
        for (scanned, ended, left_unsaid, gaps) in [
            (
                100,
                DecodingEnd::WhereTheFormatEndsIt,
                false,
                vec![(40, 10)],
            ),
            (100, DecodingEnd::BeforeIt, true, vec![(40, 10)]),
            (99, DecodingEnd::WhereTheFormatEndsIt, true, vec![(0, 50)]),
        ] {
            let accounts = unbounded();
            let mut lies = WhereItLies::noted_in(Some(&accounts));
            lies.read_on_from(window(0, 40));
            let run = accounts.decoded_run(100);
            run.was_decoded_from(lies, ended);
            run.was_scanned(window(0, scanned));
            drop(run);
            assert_eq!(accounts.content_is_owed_or_was_left_unsaid(), left_unsaid);
            assert_eq!(gaps_in(&accounts, window(0, 50)), gaps);
        }
    }
}
