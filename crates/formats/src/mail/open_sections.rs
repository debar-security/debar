use debar_platform::input::InputError;

use crate::encoded_lines::lines::{RawLine, charge_work_on};
use crate::held_bytes::BoundedMemory;
use crate::mail::generous_headers::Encodings;
use crate::mail::header_text::without_comments;
use crate::mail::stated_boundaries::{Boundaries, CutBoundary};
use crate::object::Object;

const COMPARISONS_WITH_A_BOUNDARY: usize = 4;
const NONE_AS_STATED: usize = usize::MAX;

pub struct OpenSection {
    boundaries: Boundaries,
    boundary_used: Option<usize>,
    cut_to: Option<usize>,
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
    ByNoHeader,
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
pub enum BoundaryTaken {
    AsStated,
    AlsoAsAReaderMayCutIt,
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

    pub const fn is_of_one_of_the_first(self, sections: usize) -> bool {
        self.section < sections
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
            cut_to: None,
            message: self.message,
            stated,
            level,
            encodings,
            progress: Progress::BeforeAnyDelimiter,
        });
    }

    pub fn go_on_between_undeclared_delimiters(
        &mut self,
        boundary: Vec<u8>,
        memory: &BoundedMemory,
    ) -> u32 {
        let (level, encodings) = self
            .sections
            .last()
            .map_or_default(|section| (section.level, section.encodings));
        let one_is_open = self.sections.last().is_some_and(|section| {
            section.stated == SectionStated::ByNoHeader && section.message == self.message
        });
        if !one_is_open {
            self.open(
                Boundaries::within(memory),
                SectionStated::ByNoHeader,
                level,
                encodings,
            );
        }
        if let Some(section) = self.sections.last_mut() {
            section.boundaries.add(boundary);
            section.boundary_used = None;
            section.progress = Progress::BetweenDelimiters;
        }
        level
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

    pub const fn how_many_are_open(&self) -> usize {
        self.sections.len()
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
            && matches!(
                section.stated,
                SectionStated::Multipart | SectionStated::MultipartOfMessages
            )
        {
            section.progress = Progress::TextBeforeAnyDelimiter;
        }
    }

    pub fn is_cut_in_another_way_by(&self, delimiter: Delimiter) -> bool {
        delimiter.boundary == NONE_AS_STATED
            && self.sections.get(delimiter.section).is_some_and(|section| {
                section
                    .cut_to
                    .is_some_and(|length| length != delimiter.length)
            })
    }

    pub fn may_be_cut_to_the_dashes_of(
        &self,
        named: &[u8],
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        if named.iter().any(|byte| *byte != b'-') {
            return Ok(false);
        }
        let may_be_cut_so = self.sections.iter().any(|section| {
            section
                .boundaries
                .a_reader_may_cut_one_to_dashes(named.len())
        });
        charge_work_on(object, self.take_work_in_bytes())?;
        Ok(may_be_cut_so)
    }

    fn take_work_in_bytes(&self) -> usize {
        self.sections
            .iter()
            .map(|section| section.boundaries.take_work_in_bytes())
            .fold(0, usize::saturating_add)
    }

    pub fn delimiter(
        &self,
        line: &RawLine,
        taken: BoundaryTaken,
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
        if taken == BoundaryTaken::AlsoAsAReaderMayCutIt
            && best.is_none_or(|delimiter| !delimiter.certain)
            && !line.cut
        {
            for text in [Some(written), cleaned].into_iter().flatten() {
                best = best.max(self.as_a_reader_may_cut_it(text));
            }
            work = work.saturating_add(self.take_work_in_bytes());
        }
        charge_work_on(object, work)?;
        Ok(best)
    }

    fn as_a_reader_may_cut_it(&self, text: &[u8]) -> Option<Delimiter> {
        let named = text.strip_prefix(b"--")?;
        let section_of = |named: &[u8]| {
            let cut = CutBoundary::named_by(named)?;
            self.sections
                .iter()
                .rposition(|section| section.boundaries.a_reader_may_cut_one_to(&cut))
        };
        let (named, kind, section) = if let Some(section) = section_of(named) {
            (named, DelimiterKind::StartsAPart, section)
        } else {
            let closed = named.strip_suffix(b"--")?;
            (closed, DelimiterKind::Closes, section_of(closed)?)
        };
        Some(Delimiter {
            certain: true,
            exactly_as_stated: false,
            open: self.sections.get(section)?.is_open(),
            length: named.len(),
            section,
            boundary: NONE_AS_STATED,
            kind,
        })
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

    pub fn is_of_an_earlier_message(&self, delimiter: Delimiter) -> bool {
        self.sections
            .get(delimiter.section)
            .is_some_and(|section| section.message != self.message)
    }

    pub fn reached(&mut self, delimiter: Delimiter) -> Vec<Closed> {
        let closed = self.close_down_to(delimiter.section.saturating_add(1));
        if let Some(section) = self.sections.last_mut() {
            section.boundary_used = Some(delimiter.boundary);
            if delimiter.boundary == NONE_AS_STATED {
                section.cut_to = Some(delimiter.length);
            }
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
        let closed = self
            .sections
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
            .collect();
        if kept <= self.sections.capacity() / 4 {
            self.sections.shrink_to(kept.saturating_mul(2));
        }
        closed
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
    use crate::encoded_lines::lines::RawLine;
    use crate::held_bytes::BoundedMemory;
    use crate::mail::stated_boundaries::{Boundaries, CutBoundary};

    fn may_be_cut_to(boundaries: &Boundaries, named: &str) -> bool {
        CutBoundary::named_by(named.as_bytes())
            .is_some_and(|cut| boundaries.a_reader_may_cut_one_to(&cut))
    }

    #[test]
    fn a_boundary_is_cut_only_at_its_start_and_where_a_word_may_end() {
        for (written, named, cut) in [
            ("ab\"", "ab", true),
            ("<ab>", "ab", true),
            ("\"ab;c", "ab", true),
            ("a\\b", "ab", true),
            ("ab=cd", "AB", true),
            ("----=_a", "a", true),
            ("ab", "\"ab", true),
            ("----_=_a", "----_", true),
            ("<_/a>", "_", true),
            ("_-=a", "_-", true),
            ("abc", "ab", false),
            ("_a", "_", false),
            ("ab-c", "ab", false),
            ("ab_c", "ab", false),
            ("ab=cd", "cd", false),
            ("ab=cd", "ab=c", false),
            ("ab\"", " ab", false),
            ("ab\"", "--", false),
            ("--=x", "--", false),
        ] {
            let mut boundaries = Boundaries::within(&BoundedMemory::bounded_by(None));
            for nearly in ["ab0", "abz", "ab~", "b", "zz"] {
                boundaries.add_as_the_header_writes_it(nearly.as_bytes());
            }
            assert!(!may_be_cut_to(&boundaries, "ab"));
            boundaries.add_as_the_header_writes_it(written.as_bytes());
            assert_eq!(
                may_be_cut_to(&boundaries, named),
                cut,
                "{named:?} from {written:?}"
            );
        }
    }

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
