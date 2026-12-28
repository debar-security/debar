use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, RefusalsToAnswer};
use crate::mail::handed_on::Reading;

#[derive(Debug, Clone, Copy)]
struct PartLeftOut {
    starts: u64,
    ends: Option<u64>,
    reading: Reading,
    was_read_since: bool,
}

pub struct LeftOut {
    parts: ChargedList<PartLeftOut>,
    refusals: RefusalsToAnswer,
}

impl LeftOut {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            parts: ChargedList::within(memory),
            refusals: RefusalsToAnswer::of(memory),
        }
    }

    #[must_use]
    pub fn noted(&mut self, starts: u64, ends: Option<u64>, reading: Reading) -> bool {
        let is_noted = self.parts.pushed(PartLeftOut {
            starts,
            ends,
            reading,
            was_read_since: false,
        });
        if is_noted {
            self.refusals.take_on_the_last();
        }
        is_noted
    }

    pub fn sorted(mut self) -> Self {
        self.parts.sort_by_key(|part| part.starts);
        self
    }

    pub fn is_read_from_between(
        &mut self,
        first: u64,
        last: u64,
        to: u64,
        reading: Reading,
    ) -> Option<u64> {
        let mut last_of_them_ends = None;
        for part in self.starting_from(first, last.saturating_add(1)) {
            let to_its_end = part.ends.is_none_or(|ends| ends <= to);
            if part.reading == reading && to_its_end {
                part.was_read_since = true;
                last_of_them_ends = last_of_them_ends.max(part.ends);
            }
        }
        last_of_them_ends
    }

    pub fn is_read_in_the_object_handed_on(&mut self, from: u64, to: u64) {
        for part in self.starting_from(from, to) {
            part.was_read_since = true;
        }
    }

    pub fn every_line_was_gone_through(&mut self) {
        if !self.any_was_never_read() {
            self.refusals.are_answered();
        }
    }

    fn any_was_never_read(&self) -> bool {
        self.parts
            .as_slice()
            .iter()
            .any(|part| !part.was_read_since)
    }

    fn starting_from(&mut self, first: u64, end: u64) -> impl Iterator<Item = &mut PartLeftOut> {
        let parts = self.parts.as_mut_slice();
        let from = parts.partition_point(|part| part.starts < first);
        parts
            .iter_mut()
            .skip(from)
            .take_while(move |part| part.starts < end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_left_out(ends: Option<u64>) -> LeftOut {
        let mut left_out = LeftOut::within(&BoundedMemory::bounded_by(None));
        assert!(left_out.noted(40, Some(50), Reading::Base64));
        assert!(left_out.noted(12, ends, Reading::Base64));
        left_out.sorted()
    }

    #[test]
    fn a_part_left_out_was_never_read_until_the_same_lines_are_read_the_same_way() {
        let never_read_after = |first, last, to, reading| {
            let mut left_out = one_left_out(Some(30));
            left_out.is_read_in_the_object_handed_on(40, 41);
            left_out.is_read_from_between(first, last, to, reading);
            left_out.any_was_never_read()
        };
        assert!(!never_read_after(10, 12, 30, Reading::Base64));
        assert!(!never_read_after(12, 15, 31, Reading::Base64));
        assert!(never_read_after(10, 12, 29, Reading::Base64));
        assert!(never_read_after(10, 11, 30, Reading::Base64));
        assert!(never_read_after(13, 20, 30, Reading::Base64));
        assert!(never_read_after(10, 12, 30, Reading::QuotedPrintable));
    }

    #[test]
    fn a_part_left_out_whose_end_is_not_known_is_read_from_its_start() {
        let mut left_out = one_left_out(None);
        left_out.is_read_in_the_object_handed_on(40, 41);
        left_out.is_read_from_between(12, 12, 13, Reading::Base64);
        assert!(!left_out.any_was_never_read());
    }

    #[test]
    fn a_part_left_out_is_read_in_the_object_handed_on_around_its_start() {
        for (from, to, is_read) in [(0, 60, true), (0, 40, false), (13, 60, false)] {
            let mut left_out = one_left_out(Some(30));
            left_out.is_read_in_the_object_handed_on(from, to);
            assert_eq!(!left_out.any_was_never_read(), is_read, "{from} {to}");
        }
    }
}
