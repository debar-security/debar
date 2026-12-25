use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

#[derive(Clone, Default)]
pub struct TablesRead(Rc<Record>);

#[derive(Default)]
struct Record {
    everything_is_read: Cell<bool>,
    handed_on: RefCell<HandedOn>,
    of_what_it_starts: Option<TablesRead>,
}

#[derive(Default)]
struct HandedOn {
    as_the_reference_reads: Option<ChargedList<ObjectWindow>>,
    in_their_order: Option<ChargedList<ObjectWindow>>,
}

impl TablesRead {
    #[must_use]
    pub fn of_a_part_from_the_start(&self) -> Self {
        Self(Rc::new(Record {
            of_what_it_starts: Some(self.clone()),
            ..Record::default()
        }))
    }

    pub(crate) fn is_everything(&self) -> bool {
        self.0.everything_is_read.get()
    }

    pub(crate) fn is_everything_at_the_start(&self) -> bool {
        self.each_it_starts().any(Self::is_everything)
    }

    pub(crate) fn everything_is_read_now(&self) {
        self.0.everything_is_read.set(true);
    }

    pub(crate) fn hands_on_as_the_reference_reads(
        &self,
        window: ObjectWindow,
        memory: &BoundedMemory,
    ) {
        let mut handed_on = self.0.handed_on.borrow_mut();
        let _is_handed_on_again_for_want_of_room = !handed_on
            .as_the_reference_reads
            .get_or_insert_with(|| ChargedList::within(memory))
            .pushed(window);
    }

    pub(crate) fn hands_on_everything_listed(
        &self,
        in_their_order: &[ObjectWindow],
        memory: &BoundedMemory,
    ) {
        let mut windows = ChargedList::within(memory);
        for window in in_their_order {
            if !windows.pushed(*window) {
                break;
            }
        }
        self.0.handed_on.borrow_mut().in_their_order = Some(windows);
    }

    pub(crate) fn hands_on_already(&self, window: ObjectWindow) -> bool {
        self.0.handed_on.borrow().holds(window)
            || self.hands_on_already_apart_from_everything_listed(window)
    }

    pub(crate) fn hands_on_already_apart_from_everything_listed(
        &self,
        window: ObjectWindow,
    ) -> bool {
        self.0
            .handed_on
            .borrow()
            .holds_as_the_reference_reads(window)
            || self
                .each_it_starts()
                .any(|record| record.0.handed_on.borrow().holds(window))
    }

    pub(crate) fn looks_to_find_a_window(&self) -> u64 {
        self.each_it_starts()
            .fold(self.0.handed_on.borrow().looks(), |looks, record| {
                looks.saturating_add(record.0.handed_on.borrow().looks())
            })
    }

    fn each_it_starts(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(self.0.of_what_it_starts.as_ref(), |record| {
            record.0.of_what_it_starts.as_ref()
        })
    }
}

impl HandedOn {
    fn holds(&self, window: ObjectWindow) -> bool {
        self.holds_as_the_reference_reads(window)
            || self.in_their_order.as_ref().is_some_and(|windows| {
                windows
                    .as_slice()
                    .binary_search_by_key(&(window.offset, window.length), |held| {
                        (held.offset, held.length)
                    })
                    .is_ok()
            })
    }

    fn holds_as_the_reference_reads(&self, window: ObjectWindow) -> bool {
        self.as_the_reference_reads
            .as_ref()
            .is_some_and(|windows| windows.as_slice().contains(&window))
    }

    fn looks(&self) -> u64 {
        let one_by_one = self
            .as_the_reference_reads
            .as_ref()
            .map_or(0, ChargedList::len);
        let halvings = self
            .in_their_order
            .as_ref()
            .and_then(|windows| windows.len().checked_ilog2())
            .unwrap_or(0);
        u64::try_from(one_by_one)
            .unwrap_or(u64::MAX)
            .saturating_add(u64::from(halvings))
            .saturating_add(1)
    }
}
