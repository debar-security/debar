use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::decoder_history::{DecoderHistory, DecoderMemory};
use crate::decoding::{Decoding, Filled};
use crate::limits::Limit;
use crate::object::Object;

const HISTORY_BYTES: usize = 0x1_0000;
const INPUT_BYTES: usize = 1024;
const PLAIN: u8 = 0x80;
const FAR: u8 = 0x40;

pub struct Adc<'o> {
    packed: Object<'o>,
    read: u64,
    input: Vec<u8>,
    taken: usize,
    history: DecoderHistory,
    written: u64,
    phrase: Phrase,
    ended: Option<Decoding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phrase {
    None,
    Plain { left: usize },
    Earlier { back: usize, left: usize },
}

impl<'o> Adc<'o> {
    pub fn new(packed: Object<'o>, memory: &DecoderMemory) -> Result<Self, Limit> {
        Ok(Self {
            packed,
            read: 0,
            input: Vec::new(),
            taken: 0,
            history: memory.history(HISTORY_BYTES)?,
            written: 0,
            phrase: Phrase::None,
            ended: None,
        })
    }

    pub fn bytes_taken(&self) -> u64 {
        let waiting = self.input.len().saturating_sub(self.taken);
        self.read
            .saturating_sub(u64::try_from(waiting).unwrap_or(u64::MAX))
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let mut written = 0usize;
        while self.ended.is_none() && written < into.len() {
            let room = into.get_mut(written..).unwrap_or_default();
            match self.phrase {
                Phrase::None => self.phrase = self.next_phrase()?,
                Phrase::Plain { left } => {
                    written = written.saturating_add(self.copy_plain(left, room)?);
                }
                Phrase::Earlier { back, left } => {
                    written = written.saturating_add(self.copy_earlier(back, left, room));
                }
            }
        }
        self.packed
            .work()
            .charge_decoding_within_the_budget(DecodingWork::MadeByAdcPhrases {
                bytes: u64::try_from(written).unwrap_or(u64::MAX),
            })?;
        Ok(Filled {
            written,
            decoding: self.ended.unwrap_or(Decoding::Going),
        })
    }

    fn next_phrase(&mut self) -> Result<Phrase, InputError> {
        self.packed
            .work()
            .charge_decoding_within_the_budget(DecodingWork::AdcPhrase)?;
        let Some(code) = self.byte()? else {
            self.ended = Some(Decoding::Ended);
            return Ok(Phrase::None);
        };
        if code & PLAIN != 0 {
            return Ok(Phrase::Plain {
                left: usize::from(code & 0x7f).saturating_add(1),
            });
        }
        let (length, high, low) = if code & FAR != 0 {
            let length = usize::from(code & 0x3f).saturating_add(4);
            (length, self.byte()?, self.byte()?)
        } else {
            let length = usize::from(code >> 2).saturating_add(3);
            (length, Some(code & 3), self.byte()?)
        };
        let (Some(high), Some(low)) = (high, low) else {
            self.ended = Some(Decoding::CutShort);
            return Ok(Phrase::None);
        };
        let back = usize::from(u16::from_be_bytes([high, low])).saturating_add(1);
        if u64::try_from(back).unwrap_or(u64::MAX) > self.written {
            self.ended = Some(Decoding::Failed);
            return Ok(Phrase::None);
        }
        Ok(Phrase::Earlier { back, left: length })
    }

    fn byte(&mut self) -> Result<Option<u8>, InputError> {
        if self.taken >= self.input.len() && !self.more_input()? {
            return Ok(None);
        }
        let byte = self.input.get(self.taken).copied();
        self.taken = self.taken.saturating_add(1);
        Ok(byte)
    }

    fn more_input(&mut self) -> Result<bool, InputError> {
        let left = self.packed.length().saturating_sub(self.read);
        let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(INPUT_BYTES);
        self.input.clear();
        self.taken = 0;
        if wanted == 0 {
            return Ok(false);
        }
        self.input.resize(wanted, 0);
        self.packed.read_at(self.read, &mut self.input)?;
        self.read = self.read.saturating_add(self.input.as_slice().length());
        Ok(true)
    }

    fn copy_plain(&mut self, left: usize, room: &mut [u8]) -> Result<usize, InputError> {
        if self.taken >= self.input.len() && !self.more_input()? {
            self.ended = Some(Decoding::CutShort);
            return Ok(0);
        }
        let waiting = self.input.get(self.taken..).unwrap_or_default();
        let copied = left.min(room.len()).min(waiting.len());
        for (slot, byte) in room.iter_mut().zip(waiting.iter().take(copied)) {
            *slot = *byte;
        }
        self.taken = self.taken.saturating_add(copied);
        self.remember(room.get(..copied).unwrap_or_default());
        self.phrase = match left.saturating_sub(copied) {
            0 => Phrase::None,
            left => Phrase::Plain { left },
        };
        Ok(copied)
    }

    fn copy_earlier(&mut self, back: usize, left: usize, room: &mut [u8]) -> usize {
        let copied = left.min(room.len());
        let room = room.get_mut(..copied).unwrap_or_default();
        let from = Self::place(self.written)
            .wrapping_add(HISTORY_BYTES)
            .wrapping_sub(back)
            % HISTORY_BYTES;
        self.recall(from, room.get_mut(..back.min(copied)).unwrap_or_default());
        let mut repeated = back;
        while repeated < copied {
            let more = repeated.min(copied.saturating_sub(repeated));
            room.copy_within(..more, repeated);
            repeated = repeated.saturating_add(more);
        }
        self.remember(room);
        self.phrase = match left.saturating_sub(copied) {
            0 => Phrase::None,
            left => Phrase::Earlier { back, left },
        };
        copied
    }

    fn place(written: u64) -> usize {
        usize::try_from(written % 0x1_0000).unwrap_or(0)
    }

    fn recall(&self, from: usize, into: &mut [u8]) {
        let up_to_the_end = into.len().min(HISTORY_BYTES.saturating_sub(from));
        let (before, after) = into.split_at_mut(up_to_the_end);
        for (from, part) in [(from, before), (0, after)] {
            if let Some(earlier) = self.history.bytes(from..from.saturating_add(part.len())) {
                part.copy_from_slice(earlier);
            }
        }
    }

    fn remember(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let place = Self::place(self.written);
            let up_to_the_end = rest.len().min(HISTORY_BYTES.saturating_sub(place));
            let (now, following) = rest.split_at(up_to_the_end);
            if let Some(slots) = self
                .history
                .bytes_mut(place..place.saturating_add(now.len()))
            {
                slots.copy_from_slice(now);
            }
            self.written = self.written.saturating_add(now.length());
            rest = following;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn each_phrase_is_charged_and_goes_back_over_what_was_written() {
        let work = WorkMeter::unlimited();
        let packed = [&[0x81, b'a', b'b'][..], &[0x00, 0x01].repeat(1000)].concat();
        let mut decoder = Adc::new(
            Object::held(packed, work.clone()),
            &DecoderMemory::of_its_own(u64::MAX),
        )
        .unwrap();
        let mut unpacked = vec![0u8; 4000];
        let filled = decoder.fill(&mut unpacked).unwrap();
        assert_eq!(filled.written, 3002);
        assert!(unpacked.starts_with(&b"ab".repeat(1501)));
        let phrases_alone = WorkMeter::unlimited();
        for _ in 0..1001 {
            phrases_alone.charge_decoding(DecodingWork::AdcPhrase);
        }
        assert!(work.spent() > phrases_alone.spent());
    }
}
