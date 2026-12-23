use crate::mail::boundaries::may_be_a_delimiter;
use crate::mail::marker_lines::may_be_a_marker;
use crate::mail::stored::{Mark, Storing};

const BYTES_OF_A_STRETCH_AT_FIRST: u64 = 1024;
const STRETCHES_HELD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notable {
    Delimiters,
    Markers,
    DelimitersAndMarkers,
}

#[derive(Debug, Clone, Copy)]
struct Stretch {
    from: Mark,
    any_line: bool,
    may_hold_a_delimiter: bool,
    may_hold_a_marker: bool,
}

pub struct NotableLines {
    stretches: Vec<Stretch>,
    bytes_of_a_stretch: u64,
}

impl Stretch {
    const fn may_hold(&self, notable: Notable) -> bool {
        match notable {
            Notable::Delimiters => self.may_hold_a_delimiter,
            Notable::Markers => self.may_hold_a_marker,
            Notable::DelimitersAndMarkers => self.may_hold_a_delimiter || self.may_hold_a_marker,
        }
    }

    const fn joined_with(self, next: &Self) -> Self {
        Self {
            from: self.from,
            any_line: self.any_line || next.any_line,
            may_hold_a_delimiter: self.may_hold_a_delimiter || next.may_hold_a_delimiter,
            may_hold_a_marker: self.may_hold_a_marker || next.may_hold_a_marker,
        }
    }
}

impl NotableLines {
    pub const fn none_read_yet() -> Self {
        Self {
            stretches: Vec::new(),
            bytes_of_a_stretch: BYTES_OF_A_STRETCH_AT_FIRST,
        }
    }

    pub fn reached(&mut self, mark: Mark) {
        let still_in_the_last = self.stretches.last().is_some_and(|last| {
            mark.position.saturating_sub(last.from.position) < self.bytes_of_a_stretch
        });
        if still_in_the_last {
            return;
        }
        if self.stretches.len() >= STRETCHES_HELD {
            self.join_each_two();
        }
        self.stretches.push(Stretch {
            from: mark,
            any_line: false,
            may_hold_a_delimiter: false,
            may_hold_a_marker: false,
        });
    }

    fn join_each_two(&mut self) {
        self.bytes_of_a_stretch = self.bytes_of_a_stretch.saturating_mul(2);
        self.stretches = self
            .stretches
            .chunks(2)
            .filter_map(|pair| match pair {
                [first, second] => Some(first.joined_with(second)),
                [only] => Some(*only),
                _ => None,
            })
            .collect();
    }

    pub fn holds_a_line(&mut self, text: &[u8]) {
        let marker = may_be_a_marker(text);
        let Some((stretch, before)) = self.stretches.split_last_mut() else {
            return;
        };
        if marker && !stretch.any_line {
            for before in before.iter_mut().rev() {
                before.may_hold_a_marker = true;
                if before.any_line {
                    break;
                }
            }
        }
        stretch.any_line = true;
        stretch.may_hold_a_delimiter |= may_be_a_delimiter(text);
        stretch.may_hold_a_marker |= marker;
    }

    pub fn ends_at_the_line_fold_limit(&mut self) {
        if let Some(stretch) = self.stretches.last_mut() {
            stretch.may_hold_a_delimiter = true;
            stretch.may_hold_a_marker = true;
        }
    }

    pub fn next_after_lines_without(
        &self,
        notable: Notable,
        from: Mark,
        to: u64,
        looked_at: &mut usize,
    ) -> Option<Mark> {
        let ahead = self.stretches.get(*looked_at..).unwrap_or_default();
        let already_there = ahead
            .first()
            .is_some_and(|stretch| stretch.from.position >= from.position);
        let passed = if already_there {
            0
        } else {
            ahead.partition_point(|stretch| stretch.from.position < from.position)
        };
        *looked_at = looked_at.saturating_add(passed);
        let first = self.stretches.get(*looked_at)?;
        if first.from != from || first.may_hold(notable) {
            return None;
        }
        let next = self
            .stretches
            .get(looked_at.saturating_add(1)..)
            .unwrap_or_default()
            .iter()
            .take_while(|stretch| stretch.from.position < to)
            .find(|stretch| stretch.may_hold(notable))
            .map(|stretch| stretch.from);
        Some(next.unwrap_or(Mark {
            position: to,
            storing: Storing::reading_headers(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKER: &[u8] = b"Content-Transfer-Encoding: base64";
    const STRETCH: u64 = BYTES_OF_A_STRETCH_AT_FIRST;

    fn at(position: u64) -> Mark {
        Mark {
            position,
            storing: Storing::reading_headers(),
        }
    }

    fn a_line_in_each_stretch<'l>(lines: impl IntoIterator<Item = &'l [u8]>) -> NotableLines {
        let mut notable = NotableLines::none_read_yet();
        let mut position = 0;
        for line in lines {
            notable.reached(at(position));
            notable.holds_a_line(line);
            position = u64::saturating_add(position, STRETCH);
        }
        notable
    }

    #[test]
    fn lines_are_passed_over_up_to_the_next_stretch_that_may_hold_a_notable_one() {
        let notable = a_line_in_each_stretch([b"a".as_slice(), b"b", b"--q", b"c", b"d"]);
        let next =
            |from, to| notable.next_after_lines_without(Notable::Delimiters, at(from), to, &mut 0);
        assert_eq!(next(0, u64::MAX), Some(at(2 * STRETCH)));
        assert_eq!(next(2 * STRETCH, u64::MAX), None);
        assert_eq!(next(3 * STRETCH, 9 * STRETCH), Some(at(9 * STRETCH)));
        assert_eq!(next(0, STRETCH + 5), Some(at(STRETCH + 5)));
        assert_eq!(next(7, u64::MAX), None);
    }

    #[test]
    fn a_marker_first_in_its_stretch_makes_the_stretch_before_it_notable_too() {
        let notable = a_line_in_each_stretch([b"a", b"b", MARKER]);
        assert_eq!(
            notable.next_after_lines_without(Notable::Markers, at(0), u64::MAX, &mut 0),
            Some(at(STRETCH))
        );
    }

    #[test]
    fn a_marker_makes_the_last_stretch_with_a_line_notable_past_stretches_with_none() {
        let mut notable = NotableLines::none_read_yet();
        notable.reached(at(0));
        notable.holds_a_line(b"a");
        notable.reached(at(STRETCH));
        notable.holds_a_line(b"b");
        notable.reached(at(2 * STRETCH));
        notable.reached(at(3 * STRETCH));
        notable.holds_a_line(MARKER);
        assert_eq!(
            notable.next_after_lines_without(Notable::Markers, at(0), u64::MAX, &mut 0),
            Some(at(STRETCH))
        );
    }

    #[test]
    fn lines_read_in_another_state_are_never_passed_over() {
        let notable = a_line_in_each_stretch([b"a".as_slice(), b"b"]);
        let other = Mark {
            storing: Storing {
                after_a_blank_line: true,
                ..Storing::reading_headers()
            },
            ..at(0)
        };
        assert_eq!(
            notable.next_after_lines_without(Notable::Delimiters, other, u64::MAX, &mut 0),
            None
        );
    }

    #[test]
    fn a_long_message_is_held_in_no_more_stretches_and_loses_no_notable_line() {
        let count = 3 * STRETCHES_HELD;
        let lines = (0..count).map(|number| {
            if number + 1 == count {
                b"--q".as_slice()
            } else {
                b"a"
            }
        });
        let notable = a_line_in_each_stretch(lines);
        assert!(notable.stretches.len() <= STRETCHES_HELD);
        let last = STRETCH * (u64::try_from(count).unwrap_or(0) - 1);
        let next = notable
            .next_after_lines_without(Notable::Delimiters, at(0), u64::MAX, &mut 0)
            .map(|mark| mark.position);
        assert!(next.is_some_and(|next| next > 0 && next <= last));
    }

    #[test]
    fn two_stretches_joined_hold_what_either_of_them_held() {
        const DELIMITER_AT: usize = 5;
        const MARKER_AT: usize = 9;
        let mut notable = NotableLines::none_read_yet();
        let mut position = 0;
        for number in 0..=STRETCHES_HELD {
            notable.reached(at(position));
            notable.holds_a_line(b"a");
            if number == DELIMITER_AT {
                notable.holds_a_line(b"--q");
            }
            if number == MARKER_AT {
                notable.holds_a_line(MARKER);
            }
            position = u64::saturating_add(position, STRETCH);
        }
        let next = |wanted| notable.next_after_lines_without(wanted, at(0), u64::MAX, &mut 0);
        assert_eq!(next(Notable::Delimiters), Some(at(4 * STRETCH)));
        assert_eq!(next(Notable::Markers), Some(at(8 * STRETCH)));
        assert_eq!(next(Notable::DelimitersAndMarkers), Some(at(4 * STRETCH)));
    }

    #[test]
    fn the_stretch_whose_lines_end_at_the_line_fold_limit_is_never_passed_over() {
        let mut notable = a_line_in_each_stretch([b"a".as_slice(), b"b"]);
        notable.ends_at_the_line_fold_limit();
        assert_eq!(
            notable.next_after_lines_without(Notable::Markers, at(0), u64::MAX, &mut 0),
            Some(at(STRETCH))
        );
    }
}
