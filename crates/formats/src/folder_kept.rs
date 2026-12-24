use std::rc::Rc;

use debar_matching::{DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::kept_window::KeptWindow;

#[derive(Default)]
pub struct FolderKept {
    stretches: Vec<Stretch>,
    end: u64,
}

struct Stretch {
    start: u64,
    unit: Rc<dyn ObjectBytes>,
}

impl FolderKept {
    pub const fn end(&self) -> u64 {
        self.end
    }

    pub fn extended_by(&mut self, unit: Rc<dyn ObjectBytes>) {
        let length = unit.length();
        if length == 0 {
            return;
        }
        self.stretches.push(Stretch {
            start: self.end,
            unit,
        });
        self.end = self.end.saturating_add(length);
    }

    #[cfg(test)]
    pub const fn stretches(&self) -> usize {
        self.stretches.len()
    }

    pub fn read(&self, offset: u64, into: &mut [u8], work: &WorkMeter) -> Result<(), InputError> {
        let wanted = into.length();
        if offset.checked_add(wanted).is_none_or(|end| end > self.end) {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.end,
            });
        }
        let first = self
            .stretches
            .partition_point(|stretch| stretch.end() <= offset);
        let beyond = self
            .stretches
            .partition_point(|stretch| stretch.start < offset.saturating_add(wanted));
        charge_the_stretches_read(first..beyond, work)?;
        let mut at = offset;
        let mut filled = 0usize;
        for stretch in self.stretches.get(first..).unwrap_or_default() {
            if filled == into.len() {
                break;
            }
            let taken = usize::try_from(stretch.end().saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(into.len().saturating_sub(filled));
            let part = into
                .get_mut(filled..filled.saturating_add(taken))
                .unwrap_or_default();
            stretch
                .unit
                .read_at(at.saturating_sub(stretch.start), part)?;
            filled = filled.saturating_add(taken);
            at = at.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    pub fn window(
        &self,
        offset: u64,
        length: u64,
        work: &WorkMeter,
    ) -> Option<Rc<dyn ObjectBytes>> {
        let end = offset.checked_add(length).filter(|end| *end <= self.end)?;
        let first = self
            .stretches
            .partition_point(|stretch| stretch.end() <= offset);
        let mut windows = Vec::new();
        for stretch in self.stretches.get(first..)? {
            if stretch.start >= end {
                break;
            }
            let from = offset.max(stretch.start);
            let to = end.min(stretch.end());
            windows.push(KeptWindow::of(
                &stretch.unit,
                from.saturating_sub(stretch.start),
                to.saturating_sub(from),
            )?);
        }
        work.charge_decoding(DecodingWork::KeptStretchesJoined {
            stretches: u64::try_from(windows.len()).unwrap_or(u64::MAX),
        });
        if windows.len() == 1 {
            let only = windows.pop()?;
            return Some(Rc::new(only));
        }
        Some(Rc::new(JoinedWindows::of(windows, work.clone())))
    }
}

impl Stretch {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.unit.length())
    }
}

struct JoinedWindows {
    windows: Vec<KeptWindow>,
    ends: Vec<u64>,
    length: u64,
    work: WorkMeter,
}

fn charge_the_stretches_read(
    read: std::ops::Range<usize>,
    work: &WorkMeter,
) -> Result<(), InputError> {
    work.charge_decoding_within_the_budget(DecodingWork::KeptStretchesRead {
        stretches: u64::try_from(read.len()).unwrap_or(u64::MAX),
    })
}

impl JoinedWindows {
    fn of(windows: Vec<KeptWindow>, work: WorkMeter) -> Self {
        let ends: Vec<u64> = windows
            .iter()
            .scan(0u64, |end, window| {
                *end = end.saturating_add(window.length());
                Some(*end)
            })
            .collect();
        let length = ends.last().copied().unwrap_or(0);
        Self {
            windows,
            ends,
            length,
            work,
        }
    }

    fn each_part(
        &self,
        offset: u64,
        into: &mut [u8],
        read: impl Fn(&KeptWindow, u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        let wanted = into.length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        let first = self.ends.partition_point(|end| *end <= offset);
        let last = self
            .ends
            .partition_point(|end| *end < offset.saturating_add(wanted));
        charge_the_stretches_read(first..last.saturating_add(1), &self.work)?;
        let mut window_start = first
            .checked_sub(1)
            .and_then(|before| self.ends.get(before))
            .copied()
            .unwrap_or(0);
        let mut at = offset;
        let mut filled = 0usize;
        let windows = self.windows.get(first..).unwrap_or_default();
        for (window, window_end) in windows
            .iter()
            .zip(self.ends.get(first..).unwrap_or_default())
        {
            if filled == into.len() {
                break;
            }
            let within = at.saturating_sub(window_start);
            let taken = usize::try_from(window_end.saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(into.len().saturating_sub(filled));
            let part = into
                .get_mut(filled..filled.saturating_add(taken))
                .unwrap_or_default();
            read(window, within, part)?;
            filled = filled.saturating_add(taken);
            at = at.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
            window_start = *window_end;
        }
        Ok(())
    }
}

impl ObjectBytes for JoinedWindows {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.each_part(offset, into, KeptWindow::read_at)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.each_part(offset, into, KeptWindow::read_again_at)
    }

    fn start_over(&self) {
        self.work.charge_decoding(DecodingWork::KeptStretchesRead {
            stretches: u64::try_from(self.windows.len()).unwrap_or(u64::MAX),
        });
        for window in &self.windows {
            window.start_over();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::rc::Rc;

    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use super::FolderKept;
    use crate::byte_store::{ProducedInMemory, Production as _};

    fn unit(bytes: &[u8]) -> Rc<dyn ObjectBytes> {
        let mut production = Box::new(ProducedInMemory::default());
        production.write(bytes).unwrap();
        production.finished()
    }

    #[test]
    fn a_window_across_the_units_a_folder_kept_reads_them_as_one_run() {
        let mut kept = FolderKept::default();
        kept.extended_by(unit(b"0123"));
        kept.extended_by(unit(b""));
        kept.extended_by(unit(b"45"));
        kept.extended_by(unit(b"6789"));
        assert_eq!(kept.end(), 10);

        let across = kept.window(2, 7, &WorkMeter::unlimited()).unwrap();
        let mut read = [0u8; 7];
        across.read_at(0, &mut read).unwrap();
        assert_eq!(&read, b"2345678");
        let mut middle = [0u8; 3];
        across.read_at(1, &mut middle).unwrap();
        assert_eq!(&middle, b"345");
        assert!(across.read_at(5, &mut middle).is_err());

        let within = kept.window(6, 4, &WorkMeter::unlimited()).unwrap();
        let mut last = [0u8; 4];
        within.read_at(0, &mut last).unwrap();
        assert_eq!(&last, b"6789");
        assert!(kept.window(8, 3, &WorkMeter::unlimited()).is_none());

        let mut read = [0u8; 6];
        kept.read(3, &mut read, &WorkMeter::unlimited()).unwrap();
        assert_eq!(&read, b"345678");
        assert!(kept.read(5, &mut read, &WorkMeter::unlimited()).is_err());
    }

    #[test]
    fn a_read_far_into_many_kept_units_starts_at_the_unit_holding_it() {
        const UNITS: u8 = 200;
        let mut kept = FolderKept::default();
        for unit_number in 0..UNITS {
            kept.extended_by(unit(&[unit_number, unit_number]));
        }
        let across = kept
            .window(1, u64::from(UNITS) * 2 - 1, &WorkMeter::unlimited())
            .unwrap();

        let mut last_three = [0u8; 3];
        across.read_at(394, &mut last_three).unwrap();
        assert_eq!(last_three, [197, 198, 198]);
        let mut spanning = [0u8; 4];
        across.read_again_at(200, &mut spanning).unwrap();
        assert_eq!(spanning, [100, 101, 101, 102]);
        let mut first = [0u8; 1];
        across.read_at(0, &mut first).unwrap();
        assert_eq!(first, [0]);
        assert!(across.read_at(397, &mut last_three).is_err());
    }

    #[test]
    fn a_window_is_charged_for_every_unit_it_joins() {
        const UNITS: u64 = 200;
        let mut kept = FolderKept::default();
        for _ in 0..UNITS {
            kept.extended_by(unit(b"01"));
        }
        let charged = |units: u64| {
            let work = WorkMeter::unlimited();
            assert!(kept.window(0, units * 2, &work).is_some());
            work.spent()
        };
        assert!(charged(1) > 0);
        assert!(charged(UNITS) > charged(1) * (UNITS - 1));
    }

    #[test]
    fn every_read_is_charged_for_each_unit_it_crosses_and_stops_when_the_work_runs_out() {
        const UNITS: u64 = 200;
        const READS: u64 = 5;
        let mut kept = FolderKept::default();
        for _ in 0..UNITS {
            kept.extended_by(unit(b"01"));
        }
        let work = WorkMeter::unlimited();
        let joined = kept.window(0, UNITS * 2, &work).unwrap();
        let mut whole = vec![0; usize::try_from(UNITS).unwrap() * 2];
        let charged = |read: &mut dyn FnMut()| {
            let before = work.spent();
            read();
            work.spent() - before
        };
        let within_one = charged(&mut || joined.read_at(8, &mut [0; 2]).unwrap());
        assert!(within_one > 0);
        for read in [
            charged(&mut || joined.read_at(0, &mut whole).unwrap()),
            charged(&mut || joined.read_again_at(0, &mut whole).unwrap()),
            charged(&mut || joined.start_over()),
            charged(&mut || kept.read(0, &mut whole, &work).unwrap()),
        ] {
            assert!(read > UNITS * within_one / 2, "{read}");
        }

        let opening = WorkMeter::unlimited();
        assert!(kept.window(0, UNITS * 2, &opening).is_some());
        let little = WorkMeter::allowing(opening.spent() + READS);
        let joined = kept.window(0, UNITS * 2, &little).unwrap();
        assert!(matches!(
            joined.read_at(0, &mut whole),
            Err(InputError::WorkSpent)
        ));
    }
}
