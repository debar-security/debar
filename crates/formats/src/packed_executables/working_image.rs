use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::object::Object;

const CHARGED_EVERY: u64 = 64 * 1024;
const COPIED_BETWEEN_CHARGES: usize = 64 * 1024;

pub enum Searched<T> {
    Found(T),
    NotFound,
    WorkRanOut,
}

pub struct WorkingImage<'w, 'o> {
    bytes: Vec<u8>,
    meter: &'w Object<'o>,
    uncharged: u64,
    stopped_by: Option<InputError>,
    charging_beyond_the_reference: bool,
    stopped_beyond_the_reference: bool,
}

impl<'w, 'o> WorkingImage<'w, 'o> {
    pub fn zeroed(length: usize, meter: &'w Object<'o>) -> Self {
        Self {
            bytes: vec![0; length],
            meter,
            uncharged: 0,
            stopped_by: None,
            charging_beyond_the_reference: false,
            stopped_beyond_the_reference: false,
        }
    }

    pub fn put(&mut self, at: usize, byte: u8) -> Option<()> {
        *self.bytes.get_mut(at)? = byte;
        self.charge(1)
    }

    pub fn byte(&self, at: usize) -> Option<u8> {
        self.bytes.get(at).copied()
    }

    pub const fn length(&self) -> usize {
        self.bytes.len()
    }

    pub fn copy_forward(&mut self, from: usize, to: usize, length: usize) -> Option<()> {
        let mut copied = 0;
        while copied < length {
            let piece = length.saturating_sub(copied).min(COPIED_BETWEEN_CHARGES);
            for step in copied..copied.checked_add(piece)? {
                let byte = *self.bytes.get(from.checked_add(step)?)?;
                *self.bytes.get_mut(to.checked_add(step)?)? = byte;
            }
            self.charge(u64::try_from(piece).ok()?)?;
            copied = copied.checked_add(piece)?;
        }
        Some(())
    }

    pub fn word(&self, at: usize) -> Option<u32> {
        let bytes = self.bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    pub fn moved(&mut self, from: usize, to: usize, length: usize) -> Option<()> {
        if from.checked_add(length)? > self.bytes.len()
            || to.checked_add(length)? > self.bytes.len()
        {
            return None;
        }
        let mut moved = 0;
        while moved < length {
            let piece = length.saturating_sub(moved).min(COPIED_BETWEEN_CHARGES);
            let offset = if to > from {
                length.checked_sub(moved)?.checked_sub(piece)?
            } else {
                moved
            };
            self.charge(u64::try_from(piece).ok()?)?;
            let source = from.checked_add(offset)?;
            self.bytes
                .copy_within(source..source.checked_add(piece)?, to.checked_add(offset)?);
            moved = moved.checked_add(piece)?;
        }
        Some(())
    }

    pub fn first_found<P, T>(
        &mut self,
        places: impl IntoIterator<Item = P>,
        mut found_at: impl FnMut(&[u8], P) -> Option<T>,
    ) -> Searched<T> {
        for place in places {
            if self.charge(1).is_none() {
                return Searched::WorkRanOut;
            }
            if let Some(found) = found_at(&self.bytes, place) {
                return Searched::Found(found);
            }
        }
        Searched::NotFound
    }

    pub fn copied_out(&mut self, from: usize, length: usize, into: &mut Vec<u8>) -> Option<()> {
        let end = from.checked_add(length)?;
        if end > self.bytes.len() {
            return None;
        }
        let mut at = from;
        while at < end {
            let piece = end.saturating_sub(at).min(COPIED_BETWEEN_CHARGES);
            self.charge(u64::try_from(piece).ok()?)?;
            let piece_end = at.checked_add(piece)?;
            into.extend_from_slice(self.bytes.get(at..piece_end)?);
            at = piece_end;
        }
        Some(())
    }

    pub fn rewritten_in_steps(
        &mut self,
        start: usize,
        length: usize,
        steps_before: usize,
        mut step: impl FnMut(&mut [u8], usize) -> usize,
    ) -> Option<()> {
        let end = start.checked_add(length)?;
        if end > self.bytes.len() || steps_before > length {
            return None;
        }
        let mut at = 0usize;
        while at < steps_before {
            let region = self.bytes.get_mut(start..end)?;
            let next = step(region, at).max(at.checked_add(1)?).min(length);
            self.charge(u64::try_from(next.checked_sub(at)?).ok()?)?;
            at = next;
        }
        Some(())
    }

    pub fn start_overwritten(
        &mut self,
        copy: &mut Vec<u8>,
        gathered: impl FnOnce(&[u8], &mut dyn FnMut(&[u8]) -> Option<()>) -> Option<()>,
    ) -> Option<()> {
        let bytes = std::mem::take(&mut self.bytes);
        let gathering = gathered(&bytes, &mut |gathered_bytes| {
            for piece in gathered_bytes.chunks(COPIED_BETWEEN_CHARGES) {
                self.charge(u64::try_from(piece.len()).ok()?)?;
                copy.extend_from_slice(piece);
            }
            Some(())
        });
        self.bytes = bytes;
        gathering?;
        let mut at = 0usize;
        for piece in copy.chunks(COPIED_BETWEEN_CHARGES) {
            self.charge(u64::try_from(piece.len()).ok()?)?;
            let end = at.checked_add(piece.len())?;
            self.bytes.get_mut(at..end)?.copy_from_slice(piece);
            at = end;
        }
        Some(())
    }

    pub fn charge(&mut self, bytes: u64) -> Option<()> {
        if self.stopped_by.is_some() {
            return None;
        }
        self.uncharged = self.uncharged.saturating_add(bytes);
        if self.uncharged >= CHARGED_EVERY {
            self.charge_what_is_due()?;
        }
        Some(())
    }

    pub fn settled(mut self) -> Result<Vec<u8>, InputError> {
        if self.stopped_by.is_none() {
            let _ = self.charge_what_is_due();
        }
        match self.stopped_by {
            Some(error) => Err(error),
            None => Ok(self.bytes),
        }
    }

    pub fn charging_beyond_the_reference<T>(
        &mut self,
        beyond: &WorkMeter,
        attempt: impl FnOnce(&mut Self) -> T,
    ) -> T {
        if self.stopped_by.is_none() {
            let _ = self.charge_what_is_due();
        }
        let required = self.meter.work();
        required.charging_instead_while(beyond, || {
            self.charging_beyond_the_reference = true;
            let done = attempt(self);
            if self.stopped_by.is_none() {
                let _ = self.charge_what_is_due();
            }
            self.charging_beyond_the_reference = false;
            done
        })
    }

    pub fn work_ran_out(&self) -> bool {
        self.stopped_by.is_some()
    }

    pub const fn work_beyond_the_reference_ran_out(&self) -> bool {
        self.stopped_beyond_the_reference
    }

    pub fn lent<T>(
        &mut self,
        borrower: impl FnOnce(Vec<u8>, &mut dyn FnMut(u64) -> Option<()>) -> (Vec<u8>, T),
    ) -> T {
        let bytes = std::mem::take(&mut self.bytes);
        let (bytes, result) = borrower(bytes, &mut |work| self.charge(work));
        self.bytes = bytes;
        result
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn charge_what_is_due(&mut self) -> Option<()> {
        let due = usize::try_from(std::mem::take(&mut self.uncharged)).unwrap_or(usize::MAX);
        match self.meter.charge_decoded(due) {
            Ok(()) => Some(()),
            Err(error) => {
                self.stopped_by = Some(error);
                self.stopped_beyond_the_reference = self.charging_beyond_the_reference;
                None
            }
        }
    }
}
