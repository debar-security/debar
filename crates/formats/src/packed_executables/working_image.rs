use std::ops::Range;

use debar_matching::{DecodingWork, UnpackingStep, UnpackingSteps, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const CHARGED_EVERY: u64 = 64 * 1024;
const COPIED_BETWEEN_CHARGES: usize = 64 * 1024;
const COPIED_ONE_BY_ONE: usize = 8;

pub enum Searched<T> {
    Found(T),
    NotFound,
    WorkRanOut,
}

pub enum Loading {
    Loaded,
    OutsideTheImage,
    WorkRanOut,
}

pub struct WorkingImage<'w, 'o> {
    bytes: Vec<u8>,
    meter: &'w Object<'o>,
    uncharged: u64,
    uncharged_steps: UnpackingSteps,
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
            uncharged_steps: UnpackingSteps::default(),
            stopped_by: None,
            charging_beyond_the_reference: false,
            stopped_beyond_the_reference: false,
        }
    }

    pub fn put(&mut self, at: usize, byte: u8) -> Option<()> {
        *self.bytes.get_mut(at)? = byte;
        self.taken(UnpackingStep::ByteStored, 1)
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
            self.taken(UnpackingStep::CopyBegun, 1)?;
            self.charge(u64::try_from(piece).ok()?)?;
            let end = copied.checked_add(piece)?;
            if piece <= COPIED_ONE_BY_ONE
                || from.max(to).checked_add(end)? > self.bytes.len()
                || self.copied_in_runs(from, to, copied..end).is_none()
            {
                self.copied_one_by_one(from, to, copied..end)?;
            }
            copied = end;
        }
        Some(())
    }

    fn copied_in_runs(&mut self, from: usize, to: usize, steps: Range<usize>) -> Option<()> {
        let source = from.checked_add(steps.start)?;
        let mut at = to.checked_add(steps.start)?;
        let mut left = steps.len();
        while left > 0 {
            let run = match at.checked_sub(source) {
                None | Some(0) => left,
                Some(distance) => left.min(distance),
            };
            self.bytes.copy_within(source..source.checked_add(run)?, at);
            at = at.checked_add(run)?;
            left = left.checked_sub(run)?;
        }
        Some(())
    }

    fn copied_one_by_one(&mut self, from: usize, to: usize, steps: Range<usize>) -> Option<()> {
        for step in steps {
            let byte = *self.bytes.get(from.checked_add(step)?)?;
            *self.bytes.get_mut(to.checked_add(step)?)? = byte;
        }
        Some(())
    }

    pub fn loaded_from_the_object(
        &mut self,
        offset: u64,
        at: usize,
        length: usize,
    ) -> Result<Loading, InputError> {
        let Some(end) = at
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
        else {
            return Ok(Loading::OutsideTheImage);
        };
        let mut loaded = at;
        let mut read_at = offset;
        while loaded < end {
            let piece_end = end.min(loaded.saturating_add(COPIED_BETWEEN_CHARGES));
            let piece = u64::try_from(piece_end.saturating_sub(loaded)).unwrap_or(u64::MAX);
            if self.charge(piece).is_none() {
                return Ok(Loading::WorkRanOut);
            }
            let place = self.bytes.get_mut(loaded..piece_end).unwrap_or_default();
            self.meter.read_at(read_at, place)?;
            read_at = read_at.saturating_add(piece);
            loaded = piece_end;
        }
        Ok(Loading::Loaded)
    }

    pub fn copied_into(&mut self, at: usize, length: usize, copy: &mut Vec<u8>) -> Option<()> {
        let end = at.checked_add(length)?;
        if end > self.bytes.len() {
            return None;
        }
        let mut copied = at;
        while copied < end {
            let piece_end = end.min(copied.checked_add(COPIED_BETWEEN_CHARGES)?);
            self.charge(u64::try_from(piece_end.checked_sub(copied)?).ok()?)?;
            copy.extend_from_slice(self.bytes.get(copied..piece_end)?);
            copied = piece_end;
        }
        Some(())
    }

    pub fn copied_from(&mut self, source: &[u8], at: usize) -> Option<()> {
        if at.checked_add(source.len())? > self.bytes.len() {
            return None;
        }
        let mut copied_to = at;
        for piece in source.chunks(COPIED_BETWEEN_CHARGES) {
            self.charge(u64::try_from(piece.len()).ok()?)?;
            let piece_end = copied_to.checked_add(piece.len())?;
            self.bytes
                .get_mut(copied_to..piece_end)?
                .copy_from_slice(piece);
            copied_to = piece_end;
        }
        Some(())
    }

    pub fn filled(&mut self, at: usize, length: usize, byte: u8) -> Option<()> {
        let end = at.checked_add(length)?;
        if end > self.bytes.len() {
            return None;
        }
        let mut filled = at;
        while filled < end {
            let piece_end = end.min(filled.checked_add(COPIED_BETWEEN_CHARGES)?);
            self.charge(u64::try_from(piece_end.checked_sub(filled)?).ok()?)?;
            self.bytes.get_mut(filled..piece_end)?.fill(byte);
            filled = piece_end;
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
            self.taken(UnpackingStep::CopyBegun, 1)?;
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
            if self.taken(UnpackingStep::PlaceLookedAt, 1).is_none() {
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
            self.taken(UnpackingStep::PlaceLookedAt, 1)?;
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

    #[inline]
    pub fn taken(&mut self, step: UnpackingStep, times: u64) -> Option<()> {
        if self.stopped_by.is_some() {
            return None;
        }
        self.uncharged_steps.take(step, times);
        if self.uncharged_steps.are_due() {
            self.charge_what_is_due()?;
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
        borrower: impl FnOnce(Vec<u8>, WorkMeter) -> (Vec<u8>, Result<T, InputError>),
    ) -> Option<T> {
        let bytes = std::mem::take(&mut self.bytes);
        let (bytes, result) = borrower(bytes, self.meter.work());
        self.bytes = bytes;
        match result {
            Ok(made) => Some(made),
            Err(error) => self.stopped(error),
        }
    }

    fn stopped<T>(&mut self, by: InputError) -> Option<T> {
        self.stopped_by = Some(by);
        self.stopped_beyond_the_reference = self.charging_beyond_the_reference;
        None
    }

    pub fn work(&self) -> WorkMeter {
        self.meter.work()
    }

    pub fn while_within_the_budget(&mut self, charged: Result<(), InputError>) -> Option<()> {
        match charged {
            Ok(()) => Some(()),
            Err(error) => self.stopped(error),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn charge_what_is_due(&mut self) -> Option<()> {
        let bytes = usize::try_from(std::mem::take(&mut self.uncharged)).unwrap_or(usize::MAX);
        let steps = DecodingWork::Unpacked(std::mem::take(&mut self.uncharged_steps));
        let charged = self
            .meter
            .charge_decoded(bytes)
            .and_then(|()| self.meter.work().charge_decoding_within_the_budget(steps));
        match charged {
            Ok(()) => Some(()),
            Err(error) => self.stopped(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const IMAGE_BYTES: usize = COPIED_BETWEEN_CHARGES;
    const ALLOWED_UNITS: u64 = 0;
    const LOADED: u8 = 0xaa;

    fn object_of_the_image_length() -> Object<'static> {
        Object::held(
            vec![LOADED; IMAGE_BYTES],
            WorkMeter::allowing(ALLOWED_UNITS),
        )
    }

    fn untouched_at_the_end(image: &WorkingImage<'_, '_>) -> bool {
        image.bytes().last() == Some(&0)
    }

    #[test]
    fn loading_from_the_object_stops_before_reading_a_piece_it_cannot_pay_for() {
        let object = object_of_the_image_length();
        let mut image = WorkingImage::zeroed(IMAGE_BYTES, &object);
        let loading = image.loaded_from_the_object(0, 0, IMAGE_BYTES).unwrap();
        assert!(matches!(loading, Loading::WorkRanOut));
        assert!(untouched_at_the_end(&image));
    }

    #[test]
    fn filling_stops_before_a_piece_it_cannot_pay_for() {
        let object = object_of_the_image_length();
        let mut image = WorkingImage::zeroed(IMAGE_BYTES, &object);
        assert!(image.filled(0, IMAGE_BYTES, LOADED).is_none());
        assert!(untouched_at_the_end(&image));
    }

    #[test]
    fn copying_out_stops_before_a_piece_it_cannot_pay_for() {
        let object = object_of_the_image_length();
        let mut image = WorkingImage::zeroed(IMAGE_BYTES, &object);
        let mut copy = Vec::new();
        assert!(image.copied_into(0, IMAGE_BYTES, &mut copy).is_none());
        assert_eq!(copy, Vec::<u8>::new());
    }

    #[test]
    fn copying_forward_stops_before_a_piece_it_cannot_pay_for() {
        let object = object_of_the_image_length();
        let mut image = WorkingImage::zeroed(IMAGE_BYTES + 1, &object);
        image.bytes_mut().get_mut(..1).unwrap().fill(LOADED);
        assert!(image.copy_forward(0, 1, IMAGE_BYTES).is_none());
        assert!(untouched_at_the_end(&image));
    }

    #[test]
    fn copying_forward_repeats_what_it_has_just_copied() {
        let object = Object::held(Vec::new(), WorkMeter::unlimited());
        let filled_with: Vec<u8> = (0..=u8::MAX).collect();
        for from in [0usize, 5, 60, 100] {
            for to in [0usize, 4, 5, 6, 61, 70, 90, 101, 180] {
                for length in [0usize, 1, 8, 9, 40, 76, 77, 200] {
                    let mut image = WorkingImage::zeroed(filled_with.len(), &object);
                    image.bytes_mut().copy_from_slice(&filled_with);
                    let mut expected = filled_with.clone();
                    let mut fits = Some(());
                    for step in 0..length {
                        let (Some(byte), true) = (
                            expected.get(from + step).copied(),
                            to + step < expected.len(),
                        ) else {
                            fits = None;
                            break;
                        };
                        expected[to + step] = byte;
                    }
                    assert_eq!(
                        image.copy_forward(from, to, length),
                        fits,
                        "{from} to {to}, {length} bytes"
                    );
                    assert_eq!(image.bytes(), expected, "{from} to {to}, {length} bytes");
                }
            }
        }
    }

    const LARGE_OBJECT_BYTES: usize = 8 << 20;
    const LARGE_WORK_ALLOWED_UNITS: u64 = 4_096;
    const UNITS_FOR_A_DECODED_PIECE: u64 = 256;
    const UNITS_FOR_A_READ_PIECE: u64 = 64;

    #[test]
    fn loading_past_the_end_of_the_object_stops_within_one_piece_of_its_allowance() {
        let object = Object::held(
            vec![LOADED; LARGE_OBJECT_BYTES],
            WorkMeter::allowing(LARGE_WORK_ALLOWED_UNITS),
        );
        let mut image = WorkingImage::zeroed(LARGE_OBJECT_BYTES + 1, &object);
        let loading = image.loaded_from_the_object(0, 0, LARGE_OBJECT_BYTES + 1);
        assert!(!matches!(loading, Ok(Loading::Loaded)));
        let unspent = LARGE_WORK_ALLOWED_UNITS - object.work().spent();
        assert!(
            unspent < UNITS_FOR_A_DECODED_PIECE + UNITS_FOR_A_READ_PIECE,
            "{unspent} units left unspent"
        );
    }

    #[test]
    fn copying_in_stops_within_one_piece_of_its_allowance() {
        let object = Object::held(Vec::new(), WorkMeter::allowing(LARGE_WORK_ALLOWED_UNITS));
        let mut image = WorkingImage::zeroed(LARGE_OBJECT_BYTES, &object);
        let source = vec![LOADED; LARGE_OBJECT_BYTES];
        assert!(image.copied_from(&source, 0).is_none());
        assert!(untouched_at_the_end(&image));
        let unspent = LARGE_WORK_ALLOWED_UNITS - object.work().spent();
        assert!(
            unspent < UNITS_FOR_A_DECODED_PIECE,
            "{unspent} units left unspent"
        );
    }

    #[test]
    fn copying_in_copies_every_byte() {
        let object = Object::held(Vec::new(), WorkMeter::unlimited());
        let mut image = WorkingImage::zeroed(IMAGE_BYTES * 3, &object);
        let source: Vec<u8> = (0..=u8::MAX).cycle().take(IMAGE_BYTES * 2 + 1).collect();
        assert!(image.copied_from(&source, 1).is_some());
        assert_eq!(
            image.bytes().get(1..=source.len()).unwrap(),
            source.as_slice()
        );
    }
}
