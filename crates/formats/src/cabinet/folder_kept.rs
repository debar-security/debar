use std::rc::Rc;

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

    pub fn window(&self, offset: u64, length: u64) -> Option<Rc<dyn ObjectBytes>> {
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
        if windows.len() == 1 {
            let only = windows.pop()?;
            return Some(Rc::new(only));
        }
        Some(Rc::new(JoinedWindows { windows, length }))
    }
}

impl Stretch {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.unit.length())
    }
}

struct JoinedWindows {
    windows: Vec<KeptWindow>,
    length: u64,
}

impl JoinedWindows {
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
        let mut window_start = 0u64;
        let mut at = offset;
        let mut filled = 0usize;
        for window in &self.windows {
            let window_end = window_start.saturating_add(window.length());
            if filled == into.len() {
                break;
            }
            if at < window_end {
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
            }
            window_start = window_end;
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
        for window in &self.windows {
            window.start_over();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::rc::Rc;

    use debar_platform::input::ObjectBytes;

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

        let across = kept.window(2, 7).unwrap();
        let mut read = [0u8; 7];
        across.read_at(0, &mut read).unwrap();
        assert_eq!(&read, b"2345678");
        let mut middle = [0u8; 3];
        across.read_at(1, &mut middle).unwrap();
        assert_eq!(&middle, b"345");
        assert!(across.read_at(5, &mut middle).is_err());

        let within = kept.window(6, 4).unwrap();
        let mut last = [0u8; 4];
        within.read_at(0, &mut last).unwrap();
        assert_eq!(&last, b"6789");
        assert!(kept.window(8, 3).is_none());
    }
}
