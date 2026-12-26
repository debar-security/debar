use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::ole2::compressed_container::{
    ContainerBytes, Decompressed, TokenCharge, length_bits_at,
};

const CONTAINER_SIGNATURE_BYTES: u64 = 1;
const CHUNK_HEADER_BYTES: u64 = 2;
const CHUNK_LENGTH_BITS: u16 = 0x0fff;
const CHUNK_BYTES_BEYOND_ITS_LENGTH_FIELD: u64 = 3;
const CHUNK_SIGNATURE_BITS: u16 = 0b0111 << 12;
const CHUNK_SIGNATURE: u16 = 0b0011 << 12;
const COMPRESSED_FLAG: u16 = 1 << 15;
const SOURCE_BYTES_IN_A_CHUNK: usize = 4096;
const SOURCE_BYTES_IN_A_CHUNK_COUNTED: u64 = 4096;
const COPY_TOKEN_BYTES: u64 = 2;
const SHORTEST_COPY: usize = 3;
const PADDING_LOOKED_THROUGH_AT_ONCE: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkHeader {
    Compressed { chunk_bytes: u64 },
    Raw { chunk_bytes: u64 },
    OfNoChunk,
}

impl ChunkHeader {
    pub fn of(field: u16) -> Self {
        let chunk_bytes = chunk_bytes_of(field);
        if field & CHUNK_SIGNATURE_BITS != CHUNK_SIGNATURE {
            Self::OfNoChunk
        } else if field & COMPRESSED_FLAG != 0 {
            Self::Compressed { chunk_bytes }
        } else if chunk_bytes == CHUNK_HEADER_BYTES + SOURCE_BYTES_IN_A_CHUNK_COUNTED {
            Self::Raw { chunk_bytes }
        } else {
            Self::OfNoChunk
        }
    }
}

pub fn chunk_bytes_of(field: u16) -> u64 {
    u64::from(field & CHUNK_LENGTH_BITS).saturating_add(CHUNK_BYTES_BEYOND_ITS_LENGTH_FIELD)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    TheFirstChunk,
    Chunks,
    Padding,
    NothingMore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    More,
    End,
    Damage,
}

pub struct ChunksAsTheFormatDefines {
    at: u64,
    chunk: [u8; SOURCE_BYTES_IN_A_CHUNK],
    produced: usize,
    reads: Reads,
    is_damaged: bool,
    charge: TokenCharge,
}

impl ChunksAsTheFormatDefines {
    pub fn from(from: u64, work: WorkMeter) -> Self {
        Self {
            at: from.saturating_add(CONTAINER_SIGNATURE_BYTES),
            chunk: [0; SOURCE_BYTES_IN_A_CHUNK],
            produced: 0,
            reads: Reads::TheFirstChunk,
            is_damaged: false,
            charge: TokenCharge::to_start(work),
        }
    }

    pub const fn position(&self) -> u64 {
        self.at
    }

    pub const fn is_damaged(&self) -> bool {
        self.is_damaged
    }

    pub const fn read_no_further(&mut self) {
        self.reads = Reads::NothingMore;
    }

    pub fn goes_on_as(&self, other: &Self) -> bool {
        self.at == other.at && self.reads == other.reads && self.reads != Reads::TheFirstChunk
    }

    pub fn next(
        &mut self,
        container: &mut dyn ContainerBytes,
    ) -> Result<Decompressed<'_>, InputError> {
        self.charge.stop_if_the_work_ran_out()?;
        self.produced = 0;
        let reached = match self.reads {
            Reads::TheFirstChunk | Reads::Chunks => self.next_chunk(container)?,
            Reads::Padding => self.look_through_padding(container)?,
            Reads::NothingMore => {
                self.charge.charge_what_is_not_yet_charged()?;
                return Ok(Decompressed::End(&[]));
            }
        };
        if reached != Reached::More {
            self.is_damaged = reached == Reached::Damage;
            self.reads = Reads::NothingMore;
        }
        Ok(Decompressed::Chunk(
            self.chunk.get(..self.produced).unwrap_or_default(),
        ))
    }

    fn next_chunk(&mut self, container: &mut dyn ContainerBytes) -> Result<Reached, InputError> {
        self.charge.a_chunk_taken_up()?;
        let low = container.byte(self.at)?;
        let high = container.byte(self.at.saturating_add(1))?;
        let (low, high) = match (low, high) {
            (None, _) if self.reads == Reads::TheFirstChunk => return Ok(Reached::Damage),
            (None, _) => return Ok(Reached::End),
            (Some(0), Some(0) | None) => {
                self.reads = Reads::Padding;
                return Ok(Reached::More);
            }
            (Some(_), None) => return Ok(Reached::Damage),
            (Some(low), Some(high)) => (low, high),
        };
        self.reads = Reads::Chunks;
        let data_at = self.at.saturating_add(CHUNK_HEADER_BYTES);
        match ChunkHeader::of(u16::from_le_bytes([low, high])) {
            ChunkHeader::Compressed { chunk_bytes } => {
                self.at = self.at.saturating_add(chunk_bytes);
                self.tokens_between(data_at, self.at, container)
            }
            ChunkHeader::Raw { chunk_bytes } => {
                self.at = self.at.saturating_add(chunk_bytes);
                self.raw_from(data_at, container)
            }
            ChunkHeader::OfNoChunk => Ok(Reached::Damage),
        }
    }

    fn look_through_padding(
        &mut self,
        container: &mut dyn ContainerBytes,
    ) -> Result<Reached, InputError> {
        let up_to = self
            .at
            .saturating_add(1)
            .next_multiple_of(PADDING_LOOKED_THROUGH_AT_ONCE);
        while self.at < up_to {
            match container.byte(self.at)? {
                Some(0) => self.at = self.at.saturating_add(1),
                Some(_) => return Ok(Reached::Damage),
                None => return Ok(Reached::End),
            }
            self.charge.tokens_read(1, 0)?;
        }
        Ok(Reached::More)
    }

    fn raw_from(
        &mut self,
        data_at: u64,
        container: &mut dyn ContainerBytes,
    ) -> Result<Reached, InputError> {
        for (place, at) in self.chunk.iter_mut().zip(data_at..) {
            let Some(byte) = container.byte(at)? else {
                return Ok(Reached::Damage);
            };
            *place = byte;
            self.produced = self.produced.saturating_add(1);
            self.charge.tokens_read(1, 1)?;
        }
        Ok(Reached::More)
    }

    fn tokens_between(
        &mut self,
        data_at: u64,
        ends_at: u64,
        container: &mut dyn ContainerBytes,
    ) -> Result<Reached, InputError> {
        let mut at = data_at;
        while at < ends_at {
            let Some(flags) = container.byte(at)? else {
                return Ok(Reached::Damage);
            };
            at = at.saturating_add(1);
            for bit in 0..u8::BITS {
                if at >= ends_at {
                    break;
                }
                let Some(low) = container.byte(at)? else {
                    return Ok(Reached::Damage);
                };
                let produced = if (flags >> bit) & 1 == 0 {
                    at = at.saturating_add(1);
                    self.literal(low)
                } else {
                    let high_at = at.saturating_add(1);
                    at = at.saturating_add(COPY_TOKEN_BYTES);
                    match container.byte(high_at)? {
                        Some(high) if at <= ends_at => self.copy(u16::from_le_bytes([low, high])),
                        Some(_) | None => None,
                    }
                };
                let Some(produced) = produced else {
                    return Ok(Reached::Damage);
                };
                self.charge.tokens_read(1, produced)?;
            }
        }
        Ok(Reached::More)
    }

    fn literal(&mut self, byte: u8) -> Option<u64> {
        *self.chunk.get_mut(self.produced)? = byte;
        self.produced = self.produced.saturating_add(1);
        Some(1)
    }

    fn copy(&mut self, token: u16) -> Option<u64> {
        let length_bits = length_bits_at(u64::try_from(self.produced).ok()?);
        let length_mask = (1u16 << length_bits).wrapping_sub(1);
        let length = usize::from(token & length_mask).saturating_add(SHORTEST_COPY);
        let distance = usize::from(token.checked_shr(length_bits).unwrap_or(0)).saturating_add(1);
        let from = self.produced.checked_sub(distance)?;
        let ends_at = self.produced.saturating_add(length);
        if ends_at > SOURCE_BYTES_IN_A_CHUNK {
            return None;
        }
        while self.produced < ends_at {
            let copied =
                (ends_at.saturating_sub(self.produced)).min(self.produced.saturating_sub(from));
            self.chunk
                .copy_within(from..from.saturating_add(copied), self.produced);
            self.produced = self.produced.saturating_add(copied);
        }
        u64::try_from(length).ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;

    use super::{ChunksAsTheFormatDefines, PADDING_LOOKED_THROUGH_AT_ONCE};
    use crate::ole2::compressed_container::{Decompressed, HeldContainer};

    const ONE_LETTER: [u8; 4] = [0x01, 0xb0, 0, b'a'];

    fn read(chunks: &[u8]) -> (Vec<u8>, bool) {
        let container = [&[1], chunks].concat();
        let mut reading = ChunksAsTheFormatDefines::from(0, WorkMeter::unlimited());
        let mut source = Vec::new();
        while let Decompressed::Chunk(chunk) = reading.next(&mut HeldContainer(&container)).unwrap()
        {
            source.extend_from_slice(chunk);
        }
        (source, reading.is_damaged())
    }

    #[test]
    fn a_source_is_read_up_to_the_first_chunk_its_format_does_not_allow() {
        let after_a_letter = |chunks: &[u8]| read(&[&ONE_LETTER, chunks].concat());
        for (case, chunks, text) in [
            ("wrong signature", vec![0x01, 0xd0, 0, b'b'], "a"),
            (
                "a stored chunk that is not full",
                vec![0x01, 0x30, 0, b'b'],
                "a",
            ),
            ("a stored chunk cut", vec![0xff, 0x3f, b'b', b'c'], "abc"),
            ("half a header", vec![0x01], "a"),
            ("tokens cut", vec![0x04, 0xb0, 0, b'b'], "ab"),
            ("no flags", vec![0x04, 0xb0], "a"),
            ("a copy of nothing", vec![0x02, 0xb0, 1, 0, 0], "a"),
            (
                "a copy that takes its second byte from the next chunk",
                [&[0x02, 0xb0, 0b10, b'b', 0][..], &ONE_LETTER].concat(),
                "ab",
            ),
            (
                "more than a chunk of text",
                vec![0x03, 0xb0, 0b10, b'b', 0xfe, 0x0f],
                "ab",
            ),
            ("text past zeros", vec![0, 0, 0, b'b'], "a"),
        ] {
            assert_eq!(
                after_a_letter(&chunks),
                (text.as_bytes().to_vec(), true),
                "{case}"
            );
        }
        assert_eq!(read(&[]), (Vec::new(), true));
    }

    #[test]
    fn a_source_whose_every_chunk_its_format_allows_is_read_whole() {
        let full = [&[0x03, 0xb0, 0b10, b'b'][..], &4092u16.to_le_bytes()].concat();
        let stored = [&[0xff, 0x3f][..], &[b'c'; 4096]].concat();
        for (case, chunks, length) in [
            ("one chunk", ONE_LETTER.to_vec(), 1),
            ("a full chunk last", full.clone(), 4096),
            ("a stored chunk last", stored.clone(), 4096),
            (
                "short chunks first",
                [&ONE_LETTER, full.as_slice(), &stored, &ONE_LETTER].concat(),
                8194,
            ),
            ("a zero", [&ONE_LETTER[..], &[0]].concat(), 1),
            ("zeros", [&ONE_LETTER[..], &[0; 9000]].concat(), 1),
            ("nothing but zeros", vec![0; 9000], 0),
        ] {
            let (source, is_damaged) = read(&chunks);
            assert_eq!((source.len(), is_damaged), (length, false), "{case}");
        }
    }

    #[test]
    fn each_chunk_and_each_zero_past_the_last_is_charged() {
        const CHUNKS: u16 = 1000;
        const ZEROS: u32 = 100_000;
        let charged = |chunks: &[u8]| {
            let container = [&[1], chunks].concat();
            let work = WorkMeter::unlimited();
            let mut reading = ChunksAsTheFormatDefines::from(0, work.clone());
            while let Decompressed::Chunk(_) = reading.next(&mut HeldContainer(&container)).unwrap()
            {
            }
            work.spent()
        };
        let of_empty_chunks = charged(&[0, 0xb0, 0].repeat(usize::from(CHUNKS)));
        let of_zeros = charged(&vec![0; usize::try_from(ZEROS).unwrap()]);
        assert!(of_empty_chunks >= u64::from(CHUNKS), "{of_empty_chunks}");
        assert!(of_zeros >= u64::from(ZEROS), "{of_zeros}");
    }

    #[test]
    fn readings_of_one_stretch_of_zeros_go_on_as_one() {
        let container = [0; 3 * 4096];
        let after_two_steps = |from: u64| {
            let mut reading = ChunksAsTheFormatDefines::from(from, WorkMeter::unlimited());
            for _ in 0..2 {
                reading.next(&mut HeldContainer(&container)).unwrap();
            }
            reading
        };
        let reading = after_two_steps(0);
        assert_eq!(reading.position(), PADDING_LOOKED_THROUGH_AT_ONCE);
        assert!(reading.goes_on_as(&after_two_steps(1000)));
    }
}
