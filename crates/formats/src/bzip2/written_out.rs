use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::byte_stream::ByteStream;
use crate::bzip2_stream::{Bzip2, Event};
use crate::decoded_child::DecodedStream;
use crate::decoder_history::DecoderMemory;
use crate::object::Object;

const OUTPUT_BUFFER_BYTES: usize = 8192;
const INPUT_READ_BYTES: u64 = 8192;
const LIMITS_CHECKED_EVERY: u64 = 8192;

pub struct WrittenOut<'o> {
    decoder: Bzip2<'o>,
    compressed_length: u64,
    given: u64,
    phase: Phase,
    buffer: Vec<u8>,
    filled: usize,
    handed_out: usize,
    buffer_written: bool,
    finished: bool,
    damaged_at: Option<u64>,
    work: WorkMeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Decoding { taken: u64 },
    Waiting { event: Event, completed_at: u64 },
    Emitting { taken: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Going,
    StreamEnded,
    Failed,
}

impl<'o> ByteStream<'o> for WrittenOut<'o> {
    fn from_the_start(source: &Object<'o>, _decoder_memory: DecoderMemory) -> Self {
        Self {
            decoder: Bzip2::new(source.clone()),
            compressed_length: source.length(),
            given: 0,
            phase: Phase::Decoding { taken: 0 },
            buffer: vec![0u8; OUTPUT_BUFFER_BYTES],
            filled: 0,
            handed_out: 0,
            buffer_written: false,
            finished: false,
            damaged_at: None,
            work: source.work(),
        }
    }

    fn next_bytes(
        &mut self,
        into: &mut [u8],
        _kept_so_far: &dyn Production,
    ) -> Result<usize, InputError> {
        let mut copied = 0usize;
        while copied < into.len() {
            if !self.buffer_written && !self.write_the_next_buffer()? {
                break;
            }
            let waiting = self
                .buffer
                .get(self.handed_out..self.filled)
                .unwrap_or_default();
            let rest = into.get_mut(copied..).unwrap_or_default();
            let count = waiting.len().min(rest.len());
            if let (Some(to), Some(from)) = (rest.get_mut(..count), waiting.get(..count)) {
                to.copy_from_slice(from);
            }
            copied = copied.saturating_add(count);
            self.handed_out = self.handed_out.saturating_add(count);
            if self.handed_out >= self.filled {
                self.buffer_written = false;
                self.filled = 0;
                self.handed_out = 0;
            }
        }
        Ok(copied)
    }
}

impl<'o> DecodedStream<'o> for WrittenOut<'o> {
    const LIMITS_CHECKED_EVERY: u64 = LIMITS_CHECKED_EVERY;

    fn damaged_at(&self) -> Option<u64> {
        self.damaged_at
    }

    fn read_to(&self) -> u64 {
        self.taken()
    }
}

impl WrittenOut<'_> {
    fn write_the_next_buffer(&mut self) -> Result<bool, InputError> {
        while !self.finished {
            if self.taken() >= self.given {
                if self.given >= self.compressed_length {
                    self.damaged_at = Some(self.given);
                    self.finished = true;
                    break;
                }
                self.given = self
                    .given
                    .saturating_add(INPUT_READ_BYTES)
                    .min(self.compressed_length);
            }
            let call = self.call()?;
            if call == Call::Failed {
                self.damaged_at = Some(self.taken());
                self.finished = true;
                break;
            }
            if call == Call::StreamEnded {
                self.finished = true;
            }
            if call == Call::StreamEnded || self.filled == OUTPUT_BUFFER_BYTES {
                self.buffer_written = true;
                return Ok(self.filled > 0);
            }
        }
        Ok(false)
    }

    fn call(&mut self) -> Result<Call, InputError> {
        loop {
            match self.phase {
                Phase::Decoding { .. } => {
                    let event = self.decoder.next_event()?;
                    let completed_at = match event {
                        Event::InputEnded => u64::MAX,
                        Event::BlockDecoded | Event::StreamEnded | Event::Failed => {
                            self.decoder.bytes_taken()
                        }
                    };
                    self.phase = Phase::Waiting {
                        event,
                        completed_at,
                    };
                }
                Phase::Waiting {
                    event,
                    completed_at,
                } => {
                    if completed_at > self.given {
                        return Ok(Call::Going);
                    }
                    match event {
                        Event::BlockDecoded => {
                            self.phase = Phase::Emitting {
                                taken: completed_at,
                            };
                        }
                        Event::StreamEnded => return Ok(Call::StreamEnded),
                        Event::Failed | Event::InputEnded => return Ok(Call::Failed),
                    }
                }
                Phase::Emitting { taken } => {
                    let free = self.buffer.get_mut(self.filled..).unwrap_or_default();
                    let emitted = self.decoder.emit(free);
                    self.work.charge_bytes_within_the_budget(
                        ByteWork::Decoded,
                        u64::try_from(emitted).unwrap_or(u64::MAX),
                    )?;
                    self.filled = self.filled.saturating_add(emitted);
                    if !self.decoder.block_emitted() {
                        return Ok(Call::Going);
                    }
                    if !self.decoder.close_block() {
                        return Ok(Call::Failed);
                    }
                    self.phase = Phase::Decoding { taken };
                }
            }
        }
    }

    fn taken(&self) -> u64 {
        match self.phase {
            Phase::Decoding { taken } | Phase::Emitting { taken } => taken,
            Phase::Waiting { completed_at, .. } => completed_at.min(self.given),
        }
    }
}
