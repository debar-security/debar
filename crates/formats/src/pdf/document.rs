use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_matching::{ByteWork, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};
use memchr::{memchr, memchr2_iter, memmem};

use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::object::{Object, ReadingCharged};
use crate::pdf::encryption::EncryptKeyWatch;
use crate::pdf::filters::flate::KeptInflater;
use crate::pdf::keyword_finders::finder_of;
use crate::pdf::searchable::Searchable;

const PAGE_BYTES: u64 = 16 * 1024;
const PAGES_KEPT: usize = 16;
const PART_OF_THE_ROOM_LEFT_IT_MAY_TAKE: u64 = 4;
const BYTES_EXAMINED_BETWEEN_CHARGES: u64 = 4_096;
const OBJECTS_READ_BETWEEN_CHARGES: u64 = 64;
const SEARCHES_BETWEEN_CHARGES: u64 = 256;
const BYTES_SEARCHED_BETWEEN_CHARGES: u64 = 1 << 20;

pub struct DocumentBytes<'o> {
    document: Object<'o>,
    pages: Rc<RefCell<PagesKept>>,
    first_unread_page: Cell<u64>,
    failure: RefCell<Option<InputError>>,
    bytes_examined_uncharged: Cell<u64>,
    reads_and_searches_uncharged: Cell<DocumentWalk>,
    encrypt_key_watch: Option<RefCell<EncryptKeyWatch>>,
    kept_inflater: KeptInflater,
}

pub struct RoomForPages {
    pages: usize,
    held: ReadingCharged,
}

impl RoomForPages {
    pub fn of(document: &Object<'_>, context: &mut ModuleContext) -> Option<Self> {
        let memory = context.regenerated_reading();
        let share = share_of_the_room_left_in(memory);
        let pages = usize::try_from(share / PAGE_BYTES)
            .unwrap_or(usize::MAX)
            .clamp(1, PAGES_KEPT);
        let bytes = u64::try_from(pages)
            .unwrap_or(u64::MAX)
            .saturating_mul(PAGE_BYTES)
            .min(document.length());
        Some(Self {
            pages,
            held: context.regenerated_reading_charged(bytes)?,
        })
    }
}

fn share_of_the_room_left_in(memory: &BoundedMemory) -> u64 {
    memory.most().map_or(u64::MAX, |most| {
        most.saturating_sub(memory.held()) / PART_OF_THE_ROOM_LEFT_IT_MAY_TAKE
    })
}

struct PagesKept {
    pages: Vec<Page>,
    most: usize,
    _held: Option<ReadingCharged>,
}

impl PagesKept {
    fn uncharged() -> Self {
        Self {
            pages: Vec::with_capacity(PAGES_KEPT),
            most: PAGES_KEPT,
            _held: None,
        }
    }

    fn within(room: RoomForPages) -> Self {
        Self {
            pages: Vec::with_capacity(room.pages),
            most: room.pages,
            _held: Some(room.held),
        }
    }

    fn latest(&self) -> Option<&Page> {
        self.pages.last()
    }

    fn bytes_of(&mut self, number: u64) -> Option<Rc<[u8]>> {
        let index = self.pages.iter().position(|page| page.number == number)?;
        let page = self.pages.remove(index);
        let bytes = Rc::clone(&page.bytes);
        self.pages.push(page);
        Some(bytes)
    }

    fn let_go(&mut self) {
        self.pages.clear();
    }

    fn keep(&mut self, page: Page) {
        if self.pages.len() >= self.most {
            self.pages.remove(0);
        }
        self.pages.push(page);
    }
}

struct Page {
    number: u64,
    bytes: Rc<[u8]>,
}

impl<'o> DocumentBytes<'o> {
    pub fn new(document: Object<'o>) -> Self {
        Self::keeping(
            Rc::new(RefCell::new(PagesKept::uncharged())),
            KeptInflater::default(),
            document,
        )
    }

    fn keeping(
        pages: Rc<RefCell<PagesKept>>,
        kept_inflater: KeptInflater,
        document: Object<'o>,
    ) -> Self {
        Self {
            document,
            pages,
            first_unread_page: Cell::new(0),
            failure: RefCell::new(None),
            bytes_examined_uncharged: Cell::new(0),
            reads_and_searches_uncharged: Cell::new(DocumentWalk::NONE),
            encrypt_key_watch: None,
            kept_inflater,
        }
    }

    pub fn keep_its_pages_in(&mut self, room: RoomForPages) {
        self.pages = Rc::new(RefCell::new(PagesKept::within(room)));
    }

    pub fn keep_an_inflater_within(&mut self, memory: &BoundedMemory) {
        if share_of_the_room_left_in(memory) >= KeptInflater::bytes_held() {
            self.kept_inflater = KeptInflater::where_there_is_room(memory);
        }
    }

    pub fn let_go_of_its_pages(&self) {
        self.pages.borrow_mut().let_go();
    }

    pub fn watch_for_an_encrypt_key(&mut self) {
        self.encrypt_key_watch = Some(RefCell::new(EncryptKeyWatch::default()));
    }

    pub fn read_beside(&self, document: Object<'o>) -> Self {
        Self::keeping(Rc::clone(&self.pages), self.kept_inflater.clone(), document)
    }

    pub fn read_from_the_start_watching_for_an_encrypt_key(&self, document: Object<'o>) -> Self {
        self.let_go_of_its_pages();
        let mut watching = self.read_beside(document);
        watching.watch_for_an_encrypt_key();
        watching
    }

    pub fn stop_watching_for_an_encrypt_key(&mut self) {
        self.encrypt_key_watch = None;
    }

    pub fn encrypt_key_seen(&self) -> bool {
        self.encrypt_key_watch
            .as_ref()
            .is_some_and(|watch| watch.borrow().seen())
    }

    pub fn kept_inflater(&self) -> KeptInflater {
        self.kept_inflater.clone()
    }

    pub fn object(&self) -> &Object<'o> {
        &self.document
    }

    pub fn take_failure(&self) -> Result<(), InputError> {
        match self.failure.borrow_mut().take() {
            Some(failure) => Err(failure),
            None => Ok(()),
        }
    }

    fn page(&self, number: u64) -> Option<Rc<[u8]>> {
        if self.failure.borrow().is_some() {
            return None;
        }
        let mut pages = self.pages.borrow_mut();
        if let Some(latest) = pages.latest()
            && latest.number == number
        {
            return Some(Rc::clone(&latest.bytes));
        }
        if let Some(bytes) = pages.bytes_of(number) {
            return Some(bytes);
        }
        let start = number.checked_mul(PAGE_BYTES)?;
        let length = self.document.length().checked_sub(start)?.min(PAGE_BYTES);
        if length == 0 {
            return None;
        }
        let mut bytes: Rc<[u8]> = std::iter::repeat_n(0u8, usize::try_from(length).ok()?).collect();
        let unshared = Rc::get_mut(&mut bytes)?;
        let read = if number >= self.first_unread_page.get() {
            self.first_unread_page.set(number.saturating_add(1));
            self.document.read_at(start, unshared)
        } else {
            self.document.read_again_at(start, unshared)
        };
        if let Err(failure) = read {
            drop(pages);
            self.refuse(failure);
            return None;
        }
        if let Some(watch) = &self.encrypt_key_watch {
            if length == self.document.length() {
                watch.borrow_mut().read_whole(&bytes);
            } else {
                watch.borrow_mut().read(number, &bytes);
            }
        }
        pages.keep(Page {
            number,
            bytes: Rc::clone(&bytes),
        });
        Some(bytes)
    }

    fn page_of(at: u64) -> (u64, usize) {
        let number = at.checked_div(PAGE_BYTES).unwrap_or(0);
        let within = at.checked_rem(PAGE_BYTES).unwrap_or(0);
        (number, usize::try_from(within).unwrap_or(0))
    }
}

impl Searchable for DocumentBytes<'_> {
    fn length(&self) -> u64 {
        self.document.length()
    }

    fn byte(&self, at: u64) -> Option<u8> {
        self.count_bytes_examined(1);
        let (number, within) = Self::page_of(at);
        if let Some(latest) = self.pages.borrow().latest()
            && latest.number == number
        {
            return latest.bytes.get(within).copied();
        }
        self.byte_of_another_page(number, within)
    }

    fn find(&self, needle: &[u8], from: u64, end: u64) -> Option<u64> {
        let end = end.min(self.document.length());
        let found = self.find_in_pages(needle, from, end);
        self.count_reads_and_searches(DocumentWalk::searched(from, found.unwrap_or(end)));
        found
    }

    fn find_byte(&self, byte: u8, from: u64, end: u64) -> Option<u64> {
        let end = end.min(self.document.length());
        let found = self.find_byte_in_pages(byte, from, end);
        self.count_reads_and_searches(DocumentWalk::searched(from, found.unwrap_or(end)));
        found
    }

    fn refused(&self) -> bool {
        self.failure.borrow().is_some()
    }

    fn count_an_object_read(&self) {
        self.count_reads_and_searches(DocumentWalk::ONE_OBJECT_READ);
    }

    fn count_bytes_examined(&self, bytes: u64) {
        let examined = self.bytes_examined_uncharged.get().saturating_add(bytes);
        self.bytes_examined_uncharged.set(examined);
        if examined >= BYTES_EXAMINED_BETWEEN_CHARGES {
            self.charge_the_walk_so_far();
        }
    }

    fn copy(&self, from: u64, length: u64, into: &mut Vec<u8>) {
        let end = from.saturating_add(length).min(self.document.length());
        let mut at = from;
        while at < end {
            let (number, within) = Self::page_of(at);
            let Some(page) = self.page(number) else {
                return;
            };
            let page_start = number.saturating_mul(PAGE_BYTES);
            let page_end = page_start.saturating_add(Searchable::length(page.as_ref()));
            let stop = usize::try_from(end.min(page_end).saturating_sub(page_start)).unwrap_or(0);
            if let Some(bytes) = page.get(within..stop) {
                into.extend_from_slice(bytes);
            }
            at = page_end;
        }
    }
}

impl DocumentBytes<'_> {
    #[cold]
    #[inline(never)]
    fn byte_of_another_page(&self, number: u64, within: usize) -> Option<u8> {
        self.page(number)?.get(within).copied()
    }

    fn find_in_pages(&self, needle: &[u8], from: u64, end: u64) -> Option<u64> {
        let needle_length = Searchable::length(needle);
        let mut at = from;
        let built;
        let finder = if let Some(finder) = finder_of(needle) {
            finder
        } else {
            built = memmem::Finder::new(needle);
            &built
        };
        while at.checked_add(needle_length)? <= end {
            let searched = self.search_page(at, end, |bytes| finder.find(bytes))?;
            if let Some(found) = searched.found {
                return Some(found);
            }
            let page_end = searched.page_end;
            let first_spanning = page_end
                .saturating_sub(needle_length.saturating_sub(1))
                .max(at);
            let mut candidate = first_spanning;
            while candidate < page_end && candidate.checked_add(needle_length)? <= end {
                if self.matches_at(needle, candidate) {
                    return Some(candidate);
                }
                candidate = candidate.checked_add(1)?;
            }
            at = page_end;
        }
        None
    }

    pub fn find_either(&self, pairs: [[u8; 2]; 2], from: u64, end: u64) -> Option<u64> {
        let end = end.min(self.document.length());
        let [first, second] = pairs;
        let [[_, first_ends], [_, second_ends]] = pairs;
        let mut at = from;
        let mut found = None;
        while at < end {
            let searched = self.search_page(at, end, |bytes| {
                memchr2_iter(first_ends, second_ends, bytes).find(|ends| {
                    let pair = ends
                        .checked_sub(1)
                        .and_then(|starts| bytes.get(starts..=*ends));
                    pair.is_none_or(|pair| pair == first || pair == second)
                })
            });
            let Some(searched) = searched else { break };
            if searched.found.is_some() {
                found = searched.found;
                break;
            }
            at = searched.page_end;
        }
        self.count_reads_and_searches(DocumentWalk::searched(from, found.unwrap_or(end)));
        found
    }

    fn find_byte_in_pages(&self, byte: u8, from: u64, end: u64) -> Option<u64> {
        let mut at = from;
        while at < end {
            let searched = self.search_page(at, end, |bytes| memchr(byte, bytes))?;
            if let Some(found) = searched.found {
                return Some(found);
            }
            at = searched.page_end;
        }
        None
    }

    fn search_page(
        &self,
        at: u64,
        end: u64,
        search: impl FnOnce(&[u8]) -> Option<usize>,
    ) -> Option<PageSearched> {
        let (number, within) = Self::page_of(at);
        let page_start = number.checked_mul(PAGE_BYTES)?;
        let searched = |page: &[u8]| {
            let page_end = page_start.checked_add(Searchable::length(page))?;
            let stop = usize::try_from(end.min(page_end).checked_sub(page_start)?).ok()?;
            let found = match page.get(within..stop).and_then(search) {
                Some(found) => Some(at.checked_add(u64::try_from(found).ok()?)?),
                None => None,
            };
            Some(PageSearched { found, page_end })
        };
        if let Some(latest) = self.pages.borrow().latest()
            && latest.number == number
        {
            return searched(&latest.bytes);
        }
        searched(&self.page(number)?)
    }

    fn matches_at(&self, needle: &[u8], at: u64) -> bool {
        needle.iter().zip(0u64..).all(|(wanted, offset)| {
            at.checked_add(offset)
                .and_then(|position| self.byte(position))
                == Some(*wanted)
        })
    }

    fn count_reads_and_searches(&self, walked: DocumentWalk) {
        let uncharged = self.reads_and_searches_uncharged.get().and(walked);
        self.reads_and_searches_uncharged.set(uncharged);
        if uncharged.objects_read >= OBJECTS_READ_BETWEEN_CHARGES
            || uncharged.searches >= SEARCHES_BETWEEN_CHARGES
            || uncharged.bytes_searched >= BYTES_SEARCHED_BETWEEN_CHARGES
        {
            self.charge_the_walk_so_far();
        }
    }

    #[inline(never)]
    fn charge_the_walk_so_far(&self) {
        if let Err(refusal) = self.walk_so_far().charge_within_the_budget(&self.document) {
            self.refuse(refusal);
        }
    }

    fn walk_so_far(&self) -> DocumentWalk {
        DocumentWalk {
            bytes_examined: self.bytes_examined_uncharged.replace(0),
            ..self
                .reads_and_searches_uncharged
                .replace(DocumentWalk::NONE)
        }
    }

    fn refuse(&self, refusal: InputError) {
        self.pages.borrow_mut().let_go();
        let mut failure = self.failure.borrow_mut();
        if failure.is_none() {
            *failure = Some(refusal);
        }
    }
}

impl Drop for DocumentBytes<'_> {
    fn drop(&mut self) {
        self.walk_so_far().charge(&self.document);
    }
}

struct PageSearched {
    found: Option<u64>,
    page_end: u64,
}

#[derive(Debug, Clone, Copy)]
struct DocumentWalk {
    objects_read: u64,
    bytes_examined: u64,
    searches: u64,
    bytes_searched: u64,
}

impl DocumentWalk {
    const NONE: Self = Self {
        objects_read: 0,
        bytes_examined: 0,
        searches: 0,
        bytes_searched: 0,
    };

    const ONE_OBJECT_READ: Self = Self {
        objects_read: 1,
        ..Self::NONE
    };

    const fn searched(from: u64, to: u64) -> Self {
        Self {
            searches: 1,
            bytes_searched: to.saturating_sub(from),
            ..Self::NONE
        }
    }

    const fn and(self, more: Self) -> Self {
        Self {
            objects_read: self.objects_read.saturating_add(more.objects_read),
            bytes_examined: self.bytes_examined.saturating_add(more.bytes_examined),
            searches: self.searches.saturating_add(more.searches),
            bytes_searched: self.bytes_searched.saturating_add(more.bytes_searched),
        }
    }

    fn setup(self) -> SetupWork {
        SetupWork::DocumentWalk {
            objects_read: self.objects_read,
            bytes_examined: self.bytes_examined,
            searches: self.searches,
        }
    }

    fn charge_within_the_budget(self, document: &Object<'_>) -> Result<(), InputError> {
        let work = document.work();
        work.charge_setup_within_the_budget(self.setup())?;
        for searched in self.searched_in_pieces() {
            work.charge_bytes_within_the_budget(ByteWork::Searched, searched)?;
        }
        Ok(())
    }

    fn charge(self, document: &Object<'_>) {
        let work = document.work();
        work.charge_setup(self.setup());
        for searched in self.searched_in_pieces() {
            work.charge_bytes(ByteWork::Searched, searched);
        }
    }

    fn searched_in_pieces(self) -> impl Iterator<Item = u64> {
        let most = ByteWork::Searched.most_bytes_charged_at_once();
        let mut left = self.bytes_searched;
        std::iter::from_fn(move || {
            let piece = left.min(most);
            left = left.saturating_sub(piece);
            (piece > 0).then_some(piece)
        })
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{ByteWork, WorkMeter};

    use super::{DocumentBytes, DocumentWalk, PAGE_BYTES};
    use crate::object::Object;
    use crate::pdf::searchable::Searchable;

    const UNITS_FOR_ONE_PAGE_READ_AND_NOT_TWO: u64 = 20;
    const FAR_PAST_THE_END: u64 = 1 << 40;

    fn three_pages() -> Vec<u8> {
        vec![b'a'; usize::try_from(PAGE_BYTES * 3).unwrap()]
    }

    #[test]
    fn a_refused_read_leaves_no_page_to_serve_bytes_from() {
        let document = DocumentBytes::new(Object::held(
            three_pages(),
            WorkMeter::allowing(UNITS_FOR_ONE_PAGE_READ_AND_NOT_TWO),
        ));
        assert_eq!(document.byte(0), Some(b'a'));
        assert_eq!(document.byte(PAGE_BYTES), None);
        assert!(document.refused());
        assert_eq!(document.byte(0), None);
        assert_eq!(document.find_byte(b'a', 0, PAGE_BYTES), None);
        assert_eq!(document.find(b"aa", 0, PAGE_BYTES), None);
        assert!(document.take_failure().is_err());
    }

    #[test]
    fn a_search_past_the_end_is_charged_only_for_the_bytes_that_exist() {
        let work = WorkMeter::unlimited();
        let length = PAGE_BYTES * 3;
        {
            let document = DocumentBytes::new(Object::held(three_pages(), work.clone()));
            assert_eq!(document.find(b"zz", 0, FAR_PAST_THE_END), None);
            assert_eq!(document.find_byte(b'z', 0, FAR_PAST_THE_END), None);
        }
        let a_unit_for_each_byte_of_the_document = length;
        assert!(
            work.spent() <= a_unit_for_each_byte_of_the_document,
            "{} units spent searching {length} bytes",
            work.spent()
        );
    }

    #[test]
    fn bytes_searched_are_charged_in_pieces_the_meter_takes_at_once() {
        let most = ByteWork::Searched.most_bytes_charged_at_once();
        let searched = most * 3 + 7;
        let pieces: Vec<u64> = DocumentWalk::searched(0, searched)
            .searched_in_pieces()
            .collect();
        assert!(pieces.iter().all(|piece| *piece <= most), "{pieces:?}");
        assert_eq!(pieces.iter().sum::<u64>(), searched);
    }
}
