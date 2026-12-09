use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::object::Object;

const CHARGED_EVERY: u64 = 64 * 1024;
const COPIED_BETWEEN_CHARGES: usize = 64 * 1024;

pub struct WorkingImage<'w, 'o> {
    bytes: Vec<u8>,
    meter: &'w Object<'o>,
    uncharged: u64,
    stopped_by: Option<InputError>,
}

impl<'w, 'o> WorkingImage<'w, 'o> {
    pub fn zeroed(length: usize, meter: &'w Object<'o>) -> Self {
        Self {
            bytes: vec![0; length],
            meter,
            uncharged: 0,
            stopped_by: None,
        }
    }

    pub fn put(&mut self, at: usize, byte: u8) -> Option<()> {
        *self.bytes.get_mut(at)? = byte;
        self.charge(1)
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
            let done = attempt(self);
            if self.stopped_by.is_none() {
                let _ = self.charge_what_is_due();
            }
            done
        })
    }

    pub fn work_ran_out(&self) -> bool {
        self.stopped_by.is_some()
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

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn charge_what_is_due(&mut self) -> Option<()> {
        let due = usize::try_from(std::mem::take(&mut self.uncharged)).unwrap_or(usize::MAX);
        match self.meter.charge_decoded(due) {
            Ok(()) => Some(()),
            Err(error) => {
                self.stopped_by = Some(error);
                None
            }
        }
    }
}
