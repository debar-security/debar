use debar_platform::input::InputError;

use crate::held_bytes::BoundedMemory;
use crate::mail::generous_headers::Encodings;
use crate::mail::header_text::without_comments;
use crate::mail::lines::{RawLine, charge_work_on};
use crate::mail::stated_boundaries::Boundaries;
use crate::object::Object;

const COMPARISONS_WITH_A_BOUNDARY: usize = 4;

pub struct OpenSection {
    boundaries: Boundaries,
    boundary_used: Option<usize>,
    message: u32,
    pub stated: SectionStated,
    pub level: u32,
    pub encodings: Encodings,
    progress: Progress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    BeforeAnyDelimiter,
    TextBeforeAnyDelimiter,
    BetweenDelimiters,
    AfterItsClosingDelimiter,
    ClosedWithNoPartRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionStated {
    Multipart,
    MultipartOfMessages,
    OnlyABoundary,
}

#[derive(Default)]
pub struct OpenSections {
    sections: Vec<OpenSection>,
    message: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Delimiter {
    pub certain: bool,
    exactly_as_stated: bool,
    open: bool,
    length: usize,
    section: usize,
    boundary: usize,
    pub kind: DelimiterKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DelimiterKind {
    Closes,
    StartsAPart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    WithEveryPartRead,
    WithItsDelimiterNeverSeen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBy {
    EveryReader,
    SomeReaders,
}

impl Delimiter {
    pub const fn starting_a_part(self) -> Self {
        Self {
            kind: DelimiterKind::StartsAPart,
            ..self
        }
    }
}

impl OpenSections {
    pub fn open(
        &mut self,
        boundaries: Boundaries,
        stated: SectionStated,
        level: u32,
        encodings: Encodings,
    ) {
        self.sections.push(OpenSection {
            boundaries,
            boundary_used: None,
            message: self.message,
            stated,
            level,
            encodings,
            progress: Progress::BeforeAnyDelimiter,
        });
    }

    pub fn go_on_between_undeclared_delimiters(
        &mut self,
        boundaries: Boundaries,
        level: u32,
        encodings: Encodings,
    ) {
        self.open(boundaries, SectionStated::OnlyABoundary, level, encodings);
        if let Some(section) = self.sections.last_mut() {
            section.progress = Progress::BetweenDelimiters;
        }
    }

    pub fn watch_for_the_delimiters_of(&mut self, interrupted: &Self, memory: &BoundedMemory) {
        if self.sections.is_empty() {
            self.open(
                Boundaries::within(memory),
                SectionStated::OnlyABoundary,
                0,
                Encodings::default(),
            );
        }
        let Some(watched) = self.sections.last_mut() else {
            return;
        };
        let open = interrupted
            .sections
            .iter()
            .filter(|section| section.is_open());
        for boundary in open.flat_map(|section| section.boundaries.all()) {
            watched.boundaries.add(boundary.clone());
        }
    }

    pub fn states_in_its_last_message(&self, delimiter: Delimiter) -> bool {
        self.sections
            .get(delimiter.section)
            .is_some_and(|section| section.message == self.message)
    }

    pub fn any_boundary_did_not_fit(&self) -> bool {
        self.sections
            .iter()
            .any(|section| section.boundaries.any_did_not_fit())
    }

    pub fn another_message(&mut self) -> Vec<Closed> {
        let of_the_last = self
            .sections
            .iter()
            .position(|section| section.message == self.message && section.is_open())
            .unwrap_or(self.sections.len());
        let kept = self.sections.split_off(of_the_last);
        let closed = self.close_every_one();
        self.sections = kept;
        self.message = self.message.saturating_add(1);
        closed
    }

    pub fn innermost(&self) -> Option<&OpenSection> {
        self.sections.last()
    }

    pub fn text_before_a_delimiter(&mut self) {
        let still_open = self
            .sections
            .iter_mut()
            .rev()
            .find(|section| section.is_open());
        if let Some(section) = still_open
            && section.progress == Progress::BeforeAnyDelimiter
            && section.stated != SectionStated::OnlyABoundary
        {
            section.progress = Progress::TextBeforeAnyDelimiter;
        }
    }

    pub fn any_part_may_follow(&self) -> bool {
        self.sections.iter().any(OpenSection::is_open)
    }

    pub fn delimiter(
        &self,
        line: &RawLine,
        object: &Object<'_>,
    ) -> Result<Option<Delimiter>, InputError> {
        if self.sections.is_empty() || !line.text.contains(&b'-') {
            return Ok(None);
        }
        let written = trimmed(&line.text);
        let cleaned = without_comments(written);
        let cleaned = cleaned.as_deref().map(trimmed);
        if ![Some(written), cleaned]
            .into_iter()
            .flatten()
            .any(|text| text.first() == Some(&b'-'))
        {
            return Ok(None);
        }
        let mut best: Option<Delimiter> = None;
        let mut work = written.len();
        for (index, section) in self.sections.iter().enumerate() {
            for text in [Some(written), cleaned].into_iter().flatten() {
                for stated in section.boundaries.that_may_delimit(text, line.cut) {
                    let boundary = section.boundaries.get(stated);
                    section
                        .boundaries
                        .compares(COMPARISONS_WITH_A_BOUNDARY, boundary.len().min(text.len()));
                    if let Some((certain, kind)) = delimiter_of(text, boundary, line.cut) {
                        best = best.max(Some(Delimiter {
                            certain,
                            exactly_as_stated: is_exactly_as_stated(line, boundary),
                            open: section.is_open(),
                            length: boundary.len(),
                            section: index,
                            boundary: stated,
                            kind,
                        }));
                    }
                }
            }
            work = work.saturating_add(section.boundaries.take_work_in_bytes());
        }
        charge_work_on(object, work)?;
        Ok(best)
    }

    pub fn read_by(&self, delimiter: Delimiter) -> ReadBy {
        let another_boundary_used = self
            .sections
            .get(delimiter.section)
            .and_then(|section| section.boundary_used)
            .is_some_and(|used| used != delimiter.boundary);
        if delimiter.exactly_as_stated && !another_boundary_used {
            ReadBy::EveryReader
        } else {
            ReadBy::SomeReaders
        }
    }

    pub fn reached(&mut self, delimiter: Delimiter) -> Vec<Closed> {
        let closed = self.close_down_to(delimiter.section.saturating_add(1));
        if let Some(section) = self.sections.last_mut() {
            section.boundary_used = Some(delimiter.boundary);
            section.progress = match delimiter.kind {
                DelimiterKind::Closes
                    if matches!(
                        section.progress,
                        Progress::TextBeforeAnyDelimiter | Progress::ClosedWithNoPartRead
                    ) =>
                {
                    Progress::ClosedWithNoPartRead
                }
                DelimiterKind::Closes => Progress::AfterItsClosingDelimiter,
                DelimiterKind::StartsAPart => Progress::BetweenDelimiters,
            };
        }
        closed
    }

    pub fn close_every_one(&mut self) -> Vec<Closed> {
        self.close_down_to(0)
    }

    fn close_down_to(&mut self, kept: usize) -> Vec<Closed> {
        let kept = kept.min(self.sections.len());
        self.sections
            .drain(kept..)
            .map(|section| {
                if matches!(
                    section.progress,
                    Progress::TextBeforeAnyDelimiter | Progress::ClosedWithNoPartRead
                ) {
                    Closed::WithItsDelimiterNeverSeen
                } else {
                    Closed::WithEveryPartRead
                }
            })
            .collect()
    }
}

impl OpenSection {
    fn is_open(&self) -> bool {
        !matches!(
            self.progress,
            Progress::AfterItsClosingDelimiter | Progress::ClosedWithNoPartRead
        )
    }
}

pub fn starts_a_part_of(line: &RawLine, boundaries: &Boundaries) -> bool {
    let written = trimmed(&line.text);
    boundaries
        .that_may_delimit(written, line.cut)
        .any(|stated| {
            let boundary = boundaries.get(stated);
            boundaries.compares(
                COMPARISONS_WITH_A_BOUNDARY,
                boundary.len().min(written.len()),
            );
            delimiter_of(written, boundary, line.cut) == Some((true, DelimiterKind::StartsAPart))
        })
}

fn is_exactly_as_stated(line: &RawLine, boundary: &[u8]) -> bool {
    let after = line
        .text
        .strip_prefix(b"--")
        .and_then(|named| named.strip_prefix(boundary));
    let blank = |text: &[u8]| text.iter().all(|byte| matches!(byte, b' ' | b'\t'));
    !line.cut
        && !line.leaves_bytes_out()
        && after.is_some_and(|after| blank(after.strip_prefix(b"--").unwrap_or(after)))
}

fn trimmed(text: &[u8]) -> &[u8] {
    text.trim_ascii()
}

fn delimiter_of(text: &[u8], boundary: &[u8], cut: bool) -> Option<(bool, DelimiterKind)> {
    if let Some(named) = text.strip_prefix(b"--") {
        if let Some((start, after)) = named.split_at_checked(boundary.len()) {
            if start.eq_ignore_ascii_case(boundary) {
                return after_the_boundary(after, boundary.is_empty());
            }
        } else if cut && boundary.starts_with(named) {
            return Some((true, DelimiterKind::StartsAPart));
        }
    }
    let dashes = text.len().checked_sub(boundary.len())?;
    let (before, end) = text.split_at_checked(dashes)?;
    let starts_with_dashes = before.first() == Some(&b'-')
        && before
            .get(2..)
            .unwrap_or_default()
            .iter()
            .all(|byte| *byte == b'-');
    (!boundary.is_empty() && starts_with_dashes && end.eq_ignore_ascii_case(boundary))
        .then_some((true, DelimiterKind::StartsAPart))
}

fn after_the_boundary(after: &[u8], boundary_is_empty: bool) -> Option<(bool, DelimiterKind)> {
    if after.is_empty() {
        return Some((true, DelimiterKind::StartsAPart));
    }
    if boundary_is_empty {
        return (after == b"--").then_some((true, DelimiterKind::Closes));
    }
    match after.strip_prefix(b"--") {
        Some(junk) => Some((junk.is_empty(), DelimiterKind::Closes)),
        None => Some((false, DelimiterKind::StartsAPart)),
    }
}

#[cfg(test)]
mod tests {
    use super::{DelimiterKind, delimiter_of, is_exactly_as_stated, trimmed};
    use crate::held_bytes::BoundedMemory;
    use crate::mail::lines::RawLine;
    use crate::mail::stated_boundaries::Boundaries;

    #[test]
    fn a_delimiter_is_read_however_a_mail_program_writes_it() {
        for line in ["--q", "----q", "-Xq", "-q", "--Q"] {
            assert_eq!(
                delimiter_of(line.as_bytes(), b"q", false),
                Some((true, DelimiterKind::StartsAPart)),
                "{line}"
            );
        }
        assert_eq!(
            delimiter_of(b"--q--", b"q", false),
            Some((true, DelimiterKind::Closes))
        );
        assert_eq!(
            delimiter_of(b"--qjunk", b"q", false),
            Some((false, DelimiterKind::StartsAPart))
        );
        assert_eq!(delimiter_of(b"-- q", b"q", false), None);
        assert_eq!(delimiter_of(b"--ab", b"abc", false), None);
        assert_eq!(
            delimiter_of(b"--ab", b"abc", true),
            Some((true, DelimiterKind::StartsAPart))
        );
    }
    #[test]
    fn a_delimiter_every_reader_takes_for_one_is_written_exactly_as_its_boundary_is_stated() {
        let line = |text: &[u8]| RawLine {
            start: 0,
            ends: u64::try_from(text.len()).unwrap_or_default(),
            cut: false,
            ended_by: b"\n",
            text: text.to_vec(),
        };
        for exact in ["--Q", "--Q ", "--Q\t", "--Q--", "--Q-- "] {
            assert!(
                is_exactly_as_stated(&line(exact.as_bytes()), b"Q"),
                "{exact}"
            );
        }
        for other in [
            "--q", "--Q(c)", "--Q\x0c", " --Q", "---Q", "-Q", "--Q-", "--Q--x",
        ] {
            assert!(
                !is_exactly_as_stated(&line(other.as_bytes()), b"Q"),
                "{other}"
            );
        }
        let cut = RawLine {
            cut: true,
            ..line(b"--Q")
        };
        assert!(!is_exactly_as_stated(&cut, b"Q"));
        let with_a_nul = RawLine {
            ends: 4,
            ..line(b"--Q")
        };
        assert!(!is_exactly_as_stated(&with_a_nul, b"Q"));
    }

    fn text_of(seed: &mut u64, most: u64) -> Vec<u8> {
        let mut next = |below: u64| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            (*seed >> 20).checked_rem(below).unwrap_or(0)
        };
        let length = next(most);
        (0..length)
            .map(|_| match next(5) {
                0 | 1 => b'-',
                2 => b'q',
                3 => b'Q',
                _ => b'z',
            })
            .collect()
    }

    #[test]
    fn of_many_boundaries_the_ones_looked_up_hold_the_one_a_line_delimits_best() {
        let mut seed = 0x9e37_79b9_7f4a_7c15;
        for round in 0..4000_u32 {
            let mut boundaries = Boundaries::within(&BoundedMemory::bounded_by(None));
            for _ in 0..12 {
                boundaries.add(text_of(&mut seed, 7));
            }
            let mut text = text_of(&mut seed, 12);
            if round.is_multiple_of(2) {
                text = [b"--".as_slice(), &text].concat();
            }
            let cut = round.is_multiple_of(3);
            let line = RawLine {
                start: 0,
                ends: u64::try_from(text.len()).unwrap_or_default(),
                cut,
                ended_by: b"\n",
                text,
            };
            let written = trimmed(&line.text);
            let best_of = |places: Vec<usize>| {
                places
                    .into_iter()
                    .filter_map(|place| {
                        let boundary = boundaries.get(place);
                        let (certain, kind) = delimiter_of(written, boundary, cut)?;
                        let exactly = is_exactly_as_stated(&line, boundary);
                        Some((certain, exactly, boundary.len(), kind))
                    })
                    .max()
            };
            assert_eq!(
                best_of(boundaries.that_may_delimit(written, cut).collect()),
                best_of((0..boundaries.all().len()).collect()),
                "{:?} under {:?}",
                String::from_utf8_lossy(&line.text),
                boundaries
                    .all()
                    .iter()
                    .map(|boundary| String::from_utf8_lossy(boundary))
                    .collect::<Vec<_>>()
            );
        }
    }
}
