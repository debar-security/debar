use debar_platform::input::{InputError, ObjectBytes};

use crate::decoding::{Decoding, Filled};
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::object::Object;

const INPUT_BYTES: usize = 4096;
pub const HELD_BY_A_ZLIB_STREAM_BYTES: u64 = 112 * 1024;

pub struct ZlibStream<'o> {
    packed: Object<'o>,
    read: u64,
    input: Vec<u8>,
    taken: usize,
    decoder: DeflateDecoder,
    fresh: Vec<u8>,
    ended: Option<Decoding>,
}

impl<'o> ZlibStream<'o> {
    pub fn new(packed: Object<'o>) -> Self {
        Self {
            decoder: DeflateDecoder::zlib(packed.work()),
            packed,
            read: 0,
            input: Vec::new(),
            taken: 0,
            fresh: Vec::new(),
            ended: None,
        }
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let mut written = 0usize;
        let mut looks_on = true;
        while looks_on && self.ended.is_none() {
            let nothing_waits = self.taken >= self.input.len();
            let input_ended = nothing_waits && !self.more_input()?;
            let room = into.get_mut(written..).unwrap_or_default();
            self.fresh.clear();
            let waiting = self.input.get(self.taken..).unwrap_or_default();
            let decoded =
                self.decoder
                    .decode(waiting, &mut self.fresh, room.len().min(INPUT_BYTES));
            self.taken = self.taken.saturating_add(decoded.used);
            for (slot, byte) in room.iter_mut().zip(&self.fresh) {
                *slot = *byte;
            }
            written = written.saturating_add(self.fresh.len());
            looks_on = written < into.len() || decoded.stop == DeflateStop::InputShort;
            self.ended = match decoded.stop {
                DeflateStop::InputShort if input_ended => Some(Decoding::CutShort),
                DeflateStop::OutputFull | DeflateStop::InputShort => None,
                DeflateStop::StreamEnd => Some(Decoding::Ended),
                DeflateStop::Corrupt | DeflateStop::NeedsADictionary => Some(Decoding::Failed),
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent),
            };
        }
        Ok(Filled {
            written,
            decoding: self.ended.unwrap_or(Decoding::Going),
        })
    }

    pub fn bytes_taken(&self) -> u64 {
        let waiting = self.input.len().saturating_sub(self.taken);
        self.read
            .saturating_sub(u64::try_from(waiting).unwrap_or(u64::MAX))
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
}
