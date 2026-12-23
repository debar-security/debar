use std::borrow::Cow;
use std::ops::ControlFlow;

use debar_platform::input::{InputError, ObjectBytes};

use crate::backtracking_search::SubjectBytes;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::{ByteWork, WorkMeter};

const PAGE_LENGTH: usize = 128 * 1024;
const PAGES_KEPT_SEARCHING_HELD_BYTES: usize = 2;
pub const DEFAULT_WHOLE_OBJECT_BYTES: u64 = 4 * 1024 * 1024;

pub trait ChargedObjectBytes: ObjectBytes {
    fn meter_each_read_charges(&self) -> &WorkMeter;
}

pub(crate) enum WholeObject<'o> {
    Held(Cow<'o, [u8]>),
    Paged(ObjectPages<'o>),
}

impl<'o> WholeObject<'o> {
    pub(crate) const fn in_memory(bytes: &'o [u8]) -> Self {
        Self::Held(Cow::Borrowed(bytes))
    }

    pub(crate) fn of(
        object: &'o dyn ObjectBytes,
        reads_charged_to: Option<&WorkMeter>,
        bytes_held: Option<u64>,
    ) -> Result<Self, InputError> {
        let length = object.length();
        if bytes_held.is_none_or(|most| length <= most)
            && let Ok(held_length) = usize::try_from(length)
        {
            let mut held = vec![0u8; held_length];
            read_in_steps(object, &mut held)?;
            return Ok(Self::Held(Cow::Owned(held)));
        }
        let mut pages = ObjectPages::new(object, PAGE_LENGTH, pages_held_within(bytes_held));
        if let Some(work) = reads_charged_to {
            charge_reading_whole_in_steps(work, length)?;
            pages.repeats_paid_by = Some(work.clone());
        }
        Ok(Self::Paged(pages))
    }

    pub(crate) fn length(&self) -> u64 {
        match self {
            Self::Held(held) => u64::try_from(held.len()).unwrap_or(u64::MAX),
            Self::Paged(pages) => pages.length,
        }
    }

    pub(crate) fn bytes_at(
        &mut self,
        offset: usize,
        length: usize,
    ) -> Result<Option<Cow<'_, [u8]>>, InputError> {
        match self {
            Self::Held(held) => Ok(held
                .get(offset..offset.saturating_add(length))
                .map(Cow::Borrowed)),
            Self::Paged(pages) => {
                let start = u64::try_from(offset).unwrap_or(u64::MAX);
                let wanted = u64::try_from(length).unwrap_or(u64::MAX);
                if start
                    .checked_add(wanted)
                    .is_none_or(|end| end > pages.length)
                {
                    return Ok(None);
                }
                let mut read = Vec::with_capacity(length);
                pages.visit_forward(start, start.saturating_add(wanted), |bytes| {
                    read.extend_from_slice(bytes);
                    ControlFlow::Continue(())
                })?;
                Ok(Some(Cow::Owned(read)))
            }
        }
    }

    pub(crate) fn start_a_pass(&mut self) {
        match self {
            Self::Held(_) => {}
            Self::Paged(pages) => pages.start_a_pass(),
        }
    }
}

fn read_in_steps(object: &dyn ObjectBytes, held: &mut [u8]) -> Result<(), InputError> {
    let step_length = usize::try_from(bytes_read_in_one_step()).unwrap_or(usize::MAX);
    if held.len() <= step_length {
        return object.read_at(0, held);
    }
    let mut offset = 0u64;
    for step in held.chunks_mut(step_length) {
        object.read_at(offset, step)?;
        offset = offset.saturating_add(u64::try_from(step.len()).unwrap_or(u64::MAX));
    }
    Ok(())
}

fn charge_reading_whole_in_steps(work: &WorkMeter, length: u64) -> Result<(), InputError> {
    let mut charged = 0u64;
    while charged < length {
        let step = bytes_read_in_one_step().min(length.saturating_sub(charged));
        work.charge_bytes_within_the_budget(ByteWork::Read, step)?;
        charged = charged.saturating_add(step);
    }
    Ok(())
}

const fn bytes_read_in_one_step() -> u64 {
    let most = ByteWork::Read.most_bytes_charged_at_once();
    if most == 0 { 1 } else { most }
}

fn pages_held_within(bytes_held: Option<u64>) -> usize {
    bytes_held
        .and_then(|most| most.checked_div(u64::try_from(PAGE_LENGTH).ok()?))
        .map_or(usize::MAX, |pages| {
            usize::try_from(pages).unwrap_or(usize::MAX)
        })
}

pub(crate) struct ObjectPages<'o> {
    object: &'o dyn ObjectBytes,
    length: u64,
    page_length: usize,
    most_pages: usize,
    pages: Vec<HeldPage>,
    last_read: Option<u64>,
    failure: Option<InputError>,
    repeats_paid_by: Option<WorkMeter>,
    read_this_pass: PageSet,
}

#[derive(Default)]
struct PageSet(Vec<u64>);

impl PageSet {
    fn newly_holds(&mut self, index: u64) -> bool {
        let bits_in_a_word = u64::from(u64::BITS);
        let (Some(Ok(word)), Some(bit)) = (
            index.checked_div(bits_in_a_word).map(usize::try_from),
            index.checked_rem(bits_in_a_word),
        ) else {
            return false;
        };
        if self.0.len() <= word {
            self.0.resize(word.saturating_add(1), 0);
        }
        let Some(held) = self.0.get_mut(word) else {
            return false;
        };
        let mask = 1u64 << bit;
        let newly = *held & mask == 0;
        *held |= mask;
        newly
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

#[derive(Clone, Copy)]
enum Reading {
    PaidBefore,
    Charged,
}

struct HeldPage {
    index: u64,
    bytes: Vec<u8>,
}

impl<'o> ObjectPages<'o> {
    pub(crate) fn new(object: &'o dyn ObjectBytes, page_length: usize, most_pages: usize) -> Self {
        Self {
            object,
            length: object.length(),
            page_length: page_length.max(1),
            most_pages: most_pages.max(1),
            pages: Vec::new(),
            last_read: None,
            failure: None,
            repeats_paid_by: None,
            read_this_pass: PageSet::default(),
        }
    }

    pub(crate) fn searching_held_bytes(held: &'o &'o [u8]) -> Self {
        Self::new(held, PAGE_LENGTH, PAGES_KEPT_SEARCHING_HELD_BYTES)
    }

    fn read_again_paid(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let object = self.object;
        match &self.repeats_paid_by {
            Some(work) => work
                .reading_paid_bytes_while(u64::try_from(into.len()).unwrap_or(u64::MAX), || {
                    object.read_again_at(offset, into)
                }),
            None => object.read_again_at(offset, into),
        }
    }

    fn start_a_pass(&mut self) {
        self.read_this_pass.clear();
    }

    pub(crate) fn subject(&mut self, start: u64, end: u64) -> PagedSubject<'_, 'o> {
        self.start_a_pass();
        let end = end.min(self.length);
        PagedSubject {
            pages: self,
            start,
            length: usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX),
        }
    }

    pub(crate) fn length(&self) -> u64 {
        self.length
    }

    pub(crate) fn take_failure(&mut self) -> Result<(), InputError> {
        self.failure.take().map_or(Ok(()), Err)
    }

    fn page_length_u64(&self) -> u64 {
        u64::try_from(self.page_length).unwrap_or(u64::MAX)
    }

    fn byte(&mut self, at: u64) -> Option<u8> {
        let page_length = self.page_length_u64();
        let index = at.checked_div(page_length)?;
        let within = usize::try_from(at.checked_rem(page_length)?).ok()?;
        self.page(index)?.get(within).copied()
    }

    fn page(&mut self, index: u64) -> Option<&[u8]> {
        if self.failure.is_some() {
            return None;
        }
        match self.held_or_read(index) {
            Ok(()) => self.pages.first().map(|page| page.bytes.as_slice()),
            Err(failure) => {
                self.failure = Some(failure);
                None
            }
        }
    }

    fn held_or_read(&mut self, index: u64) -> Result<(), InputError> {
        if self.pages.first().is_some_and(|page| page.index == index) {
            return Ok(());
        }
        if let Some(found) = self.pages.iter().position(|page| page.index == index) {
            if let Some(most_recent_first) = self.pages.get_mut(..=found) {
                most_recent_first.rotate_right(1);
            }
            return Ok(());
        }
        if self.last_read.is_some_and(|last_read| index < last_read) {
            return self.read_back_to(index);
        }
        self.read_page(index)
    }

    fn read_back_to(&mut self, index: u64) -> Result<(), InputError> {
        let most_pages = u64::try_from(self.most_pages).unwrap_or(u64::MAX);
        let first = index.saturating_sub(most_pages.saturating_sub(1));
        for earlier in first..index {
            if !self.pages.iter().any(|page| page.index == earlier) {
                self.read_page(earlier)?;
            }
        }
        self.read_page(index)
    }

    fn read_page(&mut self, index: u64) -> Result<(), InputError> {
        let reading = if self.read_this_pass.newly_holds(index) {
            Reading::PaidBefore
        } else {
            Reading::Charged
        };
        self.read_page_with(index, reading)
    }

    fn read_page_with(&mut self, index: u64, reading: Reading) -> Result<(), InputError> {
        let start = index.saturating_mul(self.page_length_u64());
        let end = start
            .saturating_add(self.page_length_u64())
            .min(self.length);
        let length = usize::try_from(end.saturating_sub(start)).unwrap_or(0);
        let mut reused = if self.pages.len() >= self.most_pages {
            self.pages.pop()
        } else {
            None
        }
        .map_or_else(Vec::new, |page| page.bytes);
        reused.resize(length, 0);
        match reading {
            Reading::PaidBefore => self.read_again_paid(start, &mut reused)?,
            Reading::Charged => self.object.read_again_at(start, &mut reused)?,
        }
        self.last_read = Some(index);
        self.pages.insert(
            0,
            HeldPage {
                index,
                bytes: reused,
            },
        );
        Ok(())
    }

    fn visit_forward(
        &mut self,
        from: u64,
        to: u64,
        mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        let page_length = self.page_length_u64();
        let mut at = from;
        while at < to {
            let Some(index) = at.checked_div(page_length) else {
                return Ok(());
            };
            let page_start = index.saturating_mul(page_length);
            let within = usize::try_from(at.saturating_sub(page_start)).unwrap_or(usize::MAX);
            let until = usize::try_from(to.saturating_sub(page_start)).unwrap_or(usize::MAX);
            let Some(page) = self.page(index) else {
                return self.take_failure();
            };
            let visited = page.get(within..until.min(page.len())).unwrap_or_default();
            if visited.is_empty() {
                return Ok(());
            }
            at = at.saturating_add(u64::try_from(visited.len()).unwrap_or(u64::MAX));
            if visit(visited).is_break() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn visit_backward(
        &mut self,
        from: u64,
        to: u64,
        mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        let page_length = self.page_length_u64();
        let mut at = to;
        while at > from {
            let last = at.saturating_sub(1);
            let Some(index) = last.checked_div(page_length) else {
                return Ok(());
            };
            let page_start = index.saturating_mul(page_length);
            let within = usize::try_from(from.max(page_start).saturating_sub(page_start))
                .unwrap_or(usize::MAX);
            let until = usize::try_from(at.saturating_sub(page_start)).unwrap_or(usize::MAX);
            let Some(page) = self.page(index) else {
                return self.take_failure();
            };
            let visited = page.get(within..until).unwrap_or_default();
            if visited.is_empty() {
                return Ok(());
            }
            at = at.saturating_sub(u64::try_from(visited.len()).unwrap_or(u64::MAX));
            if visit(visited).is_break() {
                return Ok(());
            }
        }
        Ok(())
    }
}

pub(crate) struct PagedSubject<'p, 'o> {
    pages: &'p mut ObjectPages<'o>,
    start: u64,
    length: usize,
}

impl PagedSubject<'_, '_> {
    fn absolute(&self, at: usize) -> u64 {
        self.start
            .saturating_add(u64::try_from(at).unwrap_or(u64::MAX))
    }

    pub(crate) fn take_failure(&mut self) -> Result<(), InputError> {
        self.pages.take_failure()
    }

    pub(crate) fn visit_forward(
        &mut self,
        from: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        let (from, to) = (self.absolute(from), self.absolute(self.length));
        self.pages.visit_forward(from, to, visit)
    }

    pub(crate) fn visit_backward(
        &mut self,
        from: usize,
        to: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        let (from, to) = (self.absolute(from), self.absolute(to.min(self.length)));
        self.pages.visit_backward(from, to, visit)
    }
}

impl SubjectBytes for PagedSubject<'_, '_> {
    fn length(&self) -> usize {
        self.length
    }

    fn byte(&mut self, at: usize) -> Option<u8> {
        if at >= self.length {
            return None;
        }
        let absolute = self.absolute(at);
        self.pages.byte(absolute)
    }

    fn first_between(&mut self, from: usize, to: usize, wanted: WantedBytes) -> Option<usize> {
        let mut found = None;
        let mut at = from;
        let (start, end) = (self.absolute(from), self.absolute(to.min(self.length)));
        let visited = self.pages.visit_forward(start, end, |bytes| {
            if let Some(position) = wanted.first_in(bytes) {
                found = Some(at.saturating_add(position));
                return ControlFlow::Break(());
            }
            at = at.saturating_add(bytes.len());
            ControlFlow::Continue(())
        });
        if let Err(failure) = visited {
            self.pages.failure = Some(failure);
            return None;
        }
        found
    }

    fn last_between(&mut self, from: usize, to: usize, wanted: WantedBytes) -> Option<usize> {
        let mut found = None;
        let mut end = to.min(self.length);
        let visited = self.visit_backward(from, to, |bytes| {
            let start = end.saturating_sub(bytes.len());
            if let Some(position) = wanted.last_in(bytes) {
                found = Some(start.saturating_add(position));
                return ControlFlow::Break(());
            }
            end = start;
            ControlFlow::Continue(())
        });
        if let Err(failure) = visited {
            self.pages.failure = Some(failure);
            return None;
        }
        found
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::cell::Cell;
    use std::ops::ControlFlow;

    use debar_image::{
        BacktrackingProgram, ByteSet, ExpressionTree, Greed, TreeRepetition, compile_backtracking,
    };
    use debar_platform::input::{InputError, ObjectBytes};

    use super::{ObjectPages, PAGE_LENGTH, WholeObject};
    use crate::backtracking_search::{
        BacktrackingBounds, BacktrackingSearch, SubjectBytes, search_subject,
    };
    use crate::work_meter::{ByteWork, WorkMeter};

    const PAGE: usize = 1024;
    const PAGES_HELD: usize = 32;
    const PAGES: usize = 100;

    struct ReadsGoingBackCounted {
        bytes: Vec<u8>,
        last_read_at: Cell<u64>,
        reads_going_back: Cell<u64>,
        pages_read: Cell<u64>,
    }

    impl ObjectBytes for ReadsGoingBackCounted {
        fn length(&self) -> u64 {
            ObjectBytes::length(self.bytes.as_slice())
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.bytes.as_slice().read_at(offset, into)?;
            self.pages_read.set(self.pages_read.get() + 1);
            if offset < self.last_read_at.get() {
                self.reads_going_back.set(self.reads_going_back.get() + 1);
            }
            self.last_read_at.set(offset);
            Ok(())
        }
    }

    #[test]
    fn a_backward_walk_goes_back_once_for_each_cache_of_pages_not_once_for_each_page() {
        let object = ReadsGoingBackCounted {
            bytes: (0..PAGE * PAGES)
                .map(|at| u8::try_from(at % 251).unwrap())
                .collect(),
            last_read_at: Cell::new(0),
            reads_going_back: Cell::new(0),
            pages_read: Cell::new(0),
        };
        let mut pages = ObjectPages::new(&object, PAGE, PAGES_HELD);
        let length = pages.length();
        let mut walked: Vec<u8> = Vec::new();

        pages
            .visit_forward(0, length, |_| ControlFlow::Continue(()))
            .unwrap();
        pages
            .visit_backward(0, length, |bytes| {
                walked.extend(bytes.iter().rev().copied());
                ControlFlow::Continue(())
            })
            .unwrap();

        walked.reverse();
        assert_eq!(walked, object.bytes);
        assert!(
            object.reads_going_back.get() <= u64::try_from(PAGES / PAGES_HELD + 1).unwrap(),
            "{} reads went back over {PAGES} pages",
            object.reads_going_back.get()
        );
    }

    #[test]
    fn a_miss_above_the_page_last_read_reads_only_that_page() {
        let object = ReadsGoingBackCounted {
            bytes: vec![0; PAGE * PAGES],
            last_read_at: Cell::new(0),
            reads_going_back: Cell::new(0),
            pages_read: Cell::new(0),
        };
        let mut pages = ObjectPages::new(&object, PAGE, PAGES_HELD);
        let page_at = |index: usize| u64::try_from(index * PAGE).unwrap();

        for index in [50, 10, 50] {
            pages
                .visit_forward(page_at(index), page_at(index) + 1, |_| {
                    ControlFlow::Break(())
                })
                .unwrap();
        }
        let read_before = object.pages_read.get();
        pages
            .visit_forward(page_at(30), page_at(30) + 1, |_| ControlFlow::Break(()))
            .unwrap();

        assert_eq!(object.pages_read.get() - read_before, 1);
    }

    struct EachReadCharged {
        bytes: Vec<u8>,
        work: WorkMeter,
    }

    impl ObjectBytes for EachReadCharged {
        fn length(&self) -> u64 {
            ObjectBytes::length(self.bytes.as_slice())
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.work.charge_bytes_within_the_budget(
                ByteWork::Read,
                u64::try_from(into.len()).unwrap(),
            )?;
            self.bytes.as_slice().read_at(offset, into)
        }
    }

    fn a_key_then_dots_then_the_key_but_its_last_letter() -> Vec<u8> {
        let key: Vec<u8> = (0..1000u32)
            .map(|at| b'A' + u8::try_from(at % 26).unwrap())
            .collect();
        let mut bytes = vec![b'.'; 4 * PAGE];
        let key_at = PAGE - 1010;
        bytes[key_at..key_at + 4].copy_from_slice(b"key=");
        bytes[key_at + 4..key_at + 1004].copy_from_slice(&key);
        bytes[3 * PAGE..3 * PAGE + 1000].copy_from_slice(&key);
        bytes[3 * PAGE + 999] = b'.';
        bytes
    }

    #[test]
    fn a_search_over_pages_never_runs_past_the_scan_work() {
        let captured_letters = ExpressionTree::Capture {
            group: 1,
            item: Box::new(ExpressionTree::Repetition(Box::new(TreeRepetition {
                min: 1,
                max: None,
                greed: Greed::Greedy,
                item: ExpressionTree::Byte(ByteSet::of(b'A'..=b'Z')),
            }))),
        };
        let any_dots = ExpressionTree::Repetition(Box::new(TreeRepetition {
            min: 0,
            max: None,
            greed: Greed::Greedy,
            item: ExpressionTree::Byte(ByteSet::of(*b".")),
        }));
        let compiled = compile_backtracking(&ExpressionTree::Concat(vec![
            ExpressionTree::literal(b"key="),
            captured_letters,
            any_dots,
            ExpressionTree::Backreference {
                group: 1,
                caseless: false,
            },
        ]))
        .unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        let allowed = 500;
        let mut work = WorkMeter::allowing(allowed);
        let object = EachReadCharged {
            bytes: a_key_then_dots_then_the_key_but_its_last_letter(),
            work: work.clone(),
        };
        let mut pages = ObjectPages::new(&object, PAGE, 1);
        let length = pages.length();
        let mut subject = pages.subject(0, length);

        let searched = search_subject(
            &program,
            &mut subject,
            0,
            false,
            BacktrackingBounds {
                steps_per_start: None,
                ..BacktrackingBounds::DEFAULT
            },
            &mut work,
        )
        .unwrap();

        assert_eq!(searched, BacktrackingSearch::OutOfWork);
        assert!(work.ran_out());
        assert!(
            work.spent() <= allowed,
            "{} work spent of {allowed} allowed",
            work.spent()
        );
    }

    fn key_straddling_the_first_page() -> Vec<u8> {
        let mut bytes = vec![b'.'; 2148];
        bytes[PAGE - 1..PAGE + 2].copy_from_slice(b"KEY");
        bytes
    }

    fn search_for_the_key(
        subject: &mut impl SubjectBytes,
        work: &mut WorkMeter,
    ) -> BacktrackingSearch {
        let compiled = compile_backtracking(&ExpressionTree::literal(b"KEY")).unwrap();
        let program = BacktrackingProgram::read(&compiled).unwrap();
        search_subject(
            &program,
            subject,
            0,
            false,
            BacktrackingBounds::DEFAULT,
            work,
        )
        .unwrap()
    }

    #[test]
    fn a_paged_search_in_its_last_fuel_finds_what_the_held_search_finds() {
        let allowed = 100;
        let bytes = key_straddling_the_first_page();
        let length = u64::try_from(bytes.len()).unwrap();

        let mut held_work = WorkMeter::allowing(allowed);
        held_work.charge_bytes(ByteWork::Read, length);
        let held = search_for_the_key(&mut bytes.as_slice(), &mut held_work);

        let mut paged_work = WorkMeter::allowing(allowed);
        let object = EachReadCharged {
            bytes: bytes.clone(),
            work: paged_work.clone(),
        };
        paged_work.charge_bytes(ByteWork::Read, length);
        let mut object_pages = ObjectPages::new(&object, PAGE, 1);
        object_pages.repeats_paid_by = Some(paged_work.clone());
        let mut subject = object_pages.subject(0, length);
        let paged = search_for_the_key(&mut subject, &mut paged_work);

        assert_eq!(
            held,
            BacktrackingSearch::Found {
                start: PAGE - 1,
                end: PAGE + 2
            }
        );
        assert_eq!(
            paged,
            held,
            "{} of {allowed} spent paged",
            paged_work.spent()
        );
    }

    #[test]
    fn a_paged_object_is_charged_as_reading_it_held_whether_or_not_a_search_reads_it() {
        for length in [7, 5 * PAGE_LENGTH + 7] {
            let charged_held_and_paged = [None, Some(0)].map(|bytes_held| {
                let work = WorkMeter::unlimited();
                let object = EachReadCharged {
                    bytes: vec![b'.'; length],
                    work: work.clone(),
                };
                let mut whole = WholeObject::of(&object, Some(&work), bytes_held).unwrap();
                let charged_before_a_search = work.spent();
                for _ in 0..2 {
                    if let WholeObject::Paged(pages) = &mut whole {
                        pages
                            .subject(0, u64::try_from(length).unwrap())
                            .visit_forward(0, |_| ControlFlow::Continue(()))
                            .unwrap();
                    }
                }
                (charged_before_a_search, work.spent())
            });

            let [(held, _), (paged_before_a_search, paged_after_two_passes)] =
                charged_held_and_paged;
            assert_eq!(paged_before_a_search, held, "{length} bytes");
            assert_eq!(paged_after_two_passes, held, "{length} bytes");
        }
    }

    #[test]
    fn the_first_and_last_wanted_byte_are_where_they_are_whatever_the_pages() {
        let object = b"x..x....x..........";
        let held = object.as_slice();
        let wanted = crate::wanted_bytes::WantedBytes::in_the_set(&debar_image::ByteSet::of(*b"x"));
        for page_length in 1..=held.len() {
            for from in 0..=held.len() {
                for to in from..=held.len() {
                    let mut pages = ObjectPages::new(&held, page_length, 2);
                    let mut through_pages = pages.subject(0, u64::MAX);
                    let mut whole = held;
                    assert_eq!(
                        (
                            through_pages.first_between(from, to, wanted),
                            through_pages.last_between(from, to, wanted)
                        ),
                        (
                            whole.first_between(from, to, wanted),
                            whole.last_between(from, to, wanted)
                        ),
                        "{from}..{to}, pages of {page_length}"
                    );
                }
            }
        }
    }
}
