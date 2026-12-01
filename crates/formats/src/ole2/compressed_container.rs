use debar_platform::input::{InputError, ObjectBytes};

use crate::pulled::Reading;

const RING_BYTES: usize = 4096;
const RING_MASK: u64 = 4095;
const SKIPPED_BEFORE_THE_FIRST_FLAG: u64 = 3;
const CHUNK_HEADER_BYTES: u64 = 2;
const COPY_TOKEN_BYTES: u64 = 2;
const SHORTEST_COPY: u64 = 3;
const MOST_LENGTH_BITS: u32 = 12;
const LENGTH_BIT_THRESHOLDS: [u64; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];
const CONTAINER_BYTES_READ_AT_ONCE: usize = 64 * 1024;

pub fn decompressed(container: &[u8], from: usize, most_produced: usize) -> Option<Vec<u8>> {
    let mut bytes = HeldContainer(container);
    let mut decompression = Decompression::from(
        u64::try_from(from).ok()?,
        u64::try_from(most_produced).unwrap_or(u64::MAX),
    )?;
    let mut output = Vec::new();
    loop {
        match decompression.next(&mut bytes).ok()? {
            Decompressed::Chunk(chunk) => output.extend_from_slice(chunk),
            Decompressed::End(tail) => {
                output.extend_from_slice(tail);
                break;
            }
            Decompressed::Damaged | Decompressed::PastTheMost => return None,
        }
        if output.len() > most_produced {
            return None;
        }
    }
    (!output.is_empty() && output.len() <= most_produced).then_some(output)
}

pub trait ContainerBytes {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError>;
}

struct HeldContainer<'c>(&'c [u8]);

impl ContainerBytes for HeldContainer<'_> {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        Ok(usize::try_from(at)
            .ok()
            .and_then(|at| self.0.get(at))
            .copied())
    }
}

pub struct StreamedContainer<S> {
    stream: S,
    reading: Reading,
    read: Vec<u8>,
    read_from: u64,
}

impl<S: ObjectBytes> StreamedContainer<S> {
    pub fn new(stream: S, reading: Reading) -> Self {
        Self {
            stream,
            reading,
            read: Vec::new(),
            read_from: 0,
        }
    }
}

impl<S: ObjectBytes> ContainerBytes for StreamedContainer<S> {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        let within = at
            .checked_sub(self.read_from)
            .and_then(|within| usize::try_from(within).ok())
            .filter(|within| *within < self.read.len());
        if let Some(within) = within {
            return Ok(self.read.get(within).copied());
        }
        let left = self.stream.length().saturating_sub(at);
        if left == 0 {
            return Ok(None);
        }
        let wanted = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(CONTAINER_BYTES_READ_AT_ONCE);
        self.read.resize(wanted, 0);
        match self.reading {
            Reading::First => self.stream.read_at(at, &mut self.read)?,
            Reading::Again => self.stream.read_again_at(at, &mut self.read)?,
        }
        self.read_from = at;
        Ok(self.read.first().copied())
    }
}

pub struct Decompression {
    at: u64,
    ring: [u8; RING_BYTES],
    produced: u64,
    most_produced: u64,
    after_a_token: bool,
}

pub enum Decompressed<'d> {
    Chunk(&'d [u8]),
    End(&'d [u8]),
    Damaged,
    PastTheMost,
}

impl Decompression {
    pub fn from(from: u64, most_produced: u64) -> Option<Self> {
        Some(Self {
            at: from.checked_add(SKIPPED_BEFORE_THE_FIRST_FLAG)?,
            ring: [0u8; RING_BYTES],
            produced: 0,
            most_produced,
            after_a_token: true,
        })
    }

    pub fn next(
        &mut self,
        container: &mut dyn ContainerBytes,
    ) -> Result<Decompressed<'_>, InputError> {
        while let Some(flags) = container.byte(self.at)? {
            self.at = self.at.saturating_add(1);
            for bit in 0..8 {
                let in_ring = self.produced & RING_MASK;
                if (flags >> bit) & 1 == 1 {
                    let (Some(low), Some(high)) = (
                        container.byte(self.at)?,
                        container.byte(self.at.saturating_add(1))?,
                    ) else {
                        return Ok(Decompressed::Damaged);
                    };
                    self.at = self.at.saturating_add(COPY_TOKEN_BYTES);
                    self.copy(u16::from_le_bytes([low, high]), in_ring);
                } else {
                    if self.produced != 0 && in_ring == 0 && self.after_a_token {
                        if container
                            .byte(self.at.saturating_add(CHUNK_HEADER_BYTES - 1))?
                            .is_none()
                        {
                            return Ok(Decompressed::Damaged);
                        }
                        self.at = self.at.saturating_add(CHUNK_HEADER_BYTES);
                        self.after_a_token = false;
                        return Ok(Decompressed::Chunk(&self.ring));
                    }
                    if let Some(byte) = container.byte(self.at)? {
                        self.at = self.at.saturating_add(1);
                        if let Some(slot) = self.ring.get_mut(ring_slot(self.produced)) {
                            *slot = byte;
                        }
                        self.produced = self.produced.saturating_add(1);
                    }
                }
                if self.produced > self.most_produced {
                    return Ok(Decompressed::PastTheMost);
                }
                self.after_a_token = true;
            }
        }
        let tail = ring_slot(self.produced);
        Ok(Decompressed::End(self.ring.get(..tail).unwrap_or_default()))
    }

    pub const fn produced(&self) -> u64 {
        self.produced
    }

    fn copy(&mut self, token: u16, in_ring: u64) {
        let length_bits = MOST_LENGTH_BITS.saturating_sub(
            u32::try_from(
                LENGTH_BIT_THRESHOLDS
                    .iter()
                    .filter(|threshold| in_ring > **threshold)
                    .count(),
            )
            .unwrap_or(0),
        );
        let length_mask = (1u16 << length_bits).wrapping_sub(1);
        let length = u64::from(token & length_mask).saturating_add(SHORTEST_COPY);
        let distance = u64::from(token.checked_shr(length_bits).unwrap_or(0)).saturating_add(1);
        for _ in 0..length {
            let from_slot = ring_slot(self.produced.wrapping_sub(distance));
            let byte = self.ring.get(from_slot).copied().unwrap_or(0);
            if let Some(slot) = self.ring.get_mut(ring_slot(self.produced)) {
                *slot = byte;
            }
            self.produced = self.produced.saturating_add(1);
        }
    }
}

fn ring_slot(position: u64) -> usize {
    usize::try_from(position & RING_MASK).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const ONE_SPACE_THEN_A_COPY_OF_4095: [u8; 7] = [0x01, 0x00, 0xb0, 0x02, b' ', 0xfc, 0x0f];

    #[test]
    fn decompression_stops_at_the_first_token_past_the_most_produced() {
        let mut container = HeldContainer(&ONE_SPACE_THEN_A_COPY_OF_4095);
        let mut decompression = Decompression::from(0, 100).unwrap();

        let decompressed = decompression.next(&mut container).unwrap();

        assert!(matches!(decompressed, Decompressed::PastTheMost));
        assert_eq!(decompression.produced(), 4096);
    }
}
