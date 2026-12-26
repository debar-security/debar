use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::ole2::chunks_as_the_format_defines::ChunksAsTheFormatDefines;
use crate::ole2::compressed_container::{ContainerBytes, Decompressed, Decompression};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceReading {
    AsTheReference,
    AsTheFormatDefines,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Damaged,
    NotCut,
    Whole,
}

pub enum SourceDecompression {
    AsTheReference(Decompression),
    AsTheFormatDefines(ChunksAsTheFormatDefines),
}

impl SourceDecompression {
    pub fn from(reading: SourceReading, from: u64, work: WorkMeter) -> Self {
        match reading {
            SourceReading::AsTheReference => Self::AsTheReference(Decompression::from(from, work)),
            SourceReading::AsTheFormatDefines => {
                Self::AsTheFormatDefines(ChunksAsTheFormatDefines::from(from, work))
            }
        }
    }

    pub fn next(
        &mut self,
        container: &mut dyn ContainerBytes,
    ) -> Result<Decompressed<'_>, InputError> {
        match self {
            Self::AsTheReference(reading) => reading.next(container),
            Self::AsTheFormatDefines(reading) => reading.next(container),
        }
    }

    pub const fn position(&self) -> u64 {
        match self {
            Self::AsTheReference(reading) => reading.position(),
            Self::AsTheFormatDefines(reading) => reading.position(),
        }
    }

    pub const fn keep_no_more_bytes(&mut self) {
        match self {
            Self::AsTheReference(reading) => reading.keep_positions_only(),
            Self::AsTheFormatDefines(reading) => reading.read_no_further(),
        }
    }

    pub const fn copied_from_before_its_start(&self) -> bool {
        match self {
            Self::AsTheReference(reading) => reading.copied_from_before_its_start(),
            Self::AsTheFormatDefines(_) => false,
        }
    }

    pub const fn took_a_chunk_otherwise(&self) -> bool {
        match self {
            Self::AsTheReference(reading) => reading.took_a_chunk_otherwise(),
            Self::AsTheFormatDefines(_) => false,
        }
    }

    pub const fn forget_the_chunks_taken_otherwise(&mut self) {
        match self {
            Self::AsTheReference(reading) => reading.forget_the_chunks_taken_otherwise(),
            Self::AsTheFormatDefines(_) => {}
        }
    }

    pub const fn began_after(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::AsTheReference(own), Self::AsTheReference(its)) => own.began_after(its),
            (Self::AsTheReference(_) | Self::AsTheFormatDefines(_), _) => false,
        }
    }

    pub fn ending(&self, stream_ends_at: u64) -> Ending {
        match self {
            Self::AsTheReference(reading) if reading.last_chunk_is_cut(stream_ends_at) => {
                Ending::Damaged
            }
            Self::AsTheReference(_) => Ending::NotCut,
            Self::AsTheFormatDefines(reading) if reading.is_damaged() => Ending::Damaged,
            Self::AsTheFormatDefines(_) => Ending::Whole,
        }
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

    use super::{Ending, SourceDecompression, SourceReading};
    use crate::ole2::compressed_container::{Decompressed, HeldContainer, length_bits_at};

    const CHUNK_BYTES: usize = 4096;

    struct Picks(u64);

    impl Picks {
        fn below(&mut self, most: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % u64::try_from(most).unwrap()).unwrap()
        }
    }

    fn random_chunk(picks: &mut Picks, source_bytes: usize, pads: bool) -> Vec<u8> {
        let mut tokens = Vec::new();
        let mut produced = 0;
        let mut count = 0;
        let mut flags_at = 0;
        while produced < source_bytes {
            if count % 8 == 0 {
                flags_at = tokens.len();
                tokens.push(0);
            }
            let left = source_bytes - produced;
            if produced == 0 || left < 3 || picks.below(4) == 0 {
                tokens.push(b'a' + u8::try_from(picks.below(3)).unwrap());
                produced += 1;
            } else {
                let length_bits = length_bits_at(u64::try_from(produced).unwrap());
                let longest = ((1 << length_bits) + 2).min(left);
                let length = [longest, 3 + picks.below(longest - 2)][picks.below(2)];
                let distance = 1 + picks.below(produced.min(1 << (16 - length_bits)));
                let token = ((distance - 1) << length_bits) | (length - 3);
                tokens.extend_from_slice(&u16::try_from(token).unwrap().to_le_bytes());
                tokens[flags_at] |= 1 << (count % 8);
                produced += length;
            }
            count += 1;
        }
        if count % 8 == 0 && pads {
            tokens.push(0);
        }
        let header = 0xb000 | u16::try_from(tokens.len() - 1).unwrap();
        [&header.to_le_bytes()[..], &tokens].concat()
    }

    fn random_container(picks: &mut Picks) -> Vec<u8> {
        let mut container = vec![1];
        let pads = picks.below(3) > 0;
        for _ in 0..picks.below(4) {
            container.extend(random_chunk(picks, CHUNK_BYTES, pads));
        }
        let last = [1 + picks.below(300), CHUNK_BYTES][usize::from(picks.below(4) == 0)];
        container.extend(random_chunk(picks, last, pads));
        for _ in 0..[0, 0, 1, 3][picks.below(4)] {
            let at = [
                picks.below(container.len()),
                picks.below(container.len().min(8)),
            ][picks.below(2)];
            container[at] = u8::try_from(picks.below(256)).unwrap();
        }
        if picks.below(8) == 0 {
            container.truncate(picks.below(container.len()) + 1);
        }
        container
    }

    struct SourceRead {
        source: Option<Vec<u8>>,
        took_a_chunk_otherwise: bool,
        ending: Ending,
    }

    fn read(reading: SourceReading, container: &[u8]) -> SourceRead {
        let mut decompression = SourceDecompression::from(reading, 0, WorkMeter::unlimited());
        let mut source = Vec::new();
        let is_whole = loop {
            match decompression.next(&mut HeldContainer(container)).unwrap() {
                Decompressed::Chunk(chunk) => source.extend_from_slice(chunk),
                Decompressed::End(tail) => {
                    source.extend_from_slice(tail);
                    break true;
                }
                Decompressed::Damaged => break false,
            }
        };
        SourceRead {
            source: is_whole.then_some(source),
            took_a_chunk_otherwise: decompression.took_a_chunk_otherwise(),
            ending: decompression.ending(u64::try_from(container.len()).unwrap()),
        }
    }

    #[test]
    fn a_source_the_reference_reads_otherwise_is_known_without_reading_it_twice() {
        let mut picks = Picks(0x9e37_79b9_7f4a_7c15);
        let (mut alike, mut otherwise) = (0, 0);
        for case in 0..20_000 {
            let container = random_container(&mut picks);
            let as_the_reference = read(SourceReading::AsTheReference, &container);
            let as_the_format_defines = read(SourceReading::AsTheFormatDefines, &container);
            if as_the_reference.took_a_chunk_otherwise {
                otherwise += 1;
                continue;
            }
            alike += 1;
            assert_eq!(as_the_format_defines.ending, Ending::Whole, "case {case}");
            assert_eq!(as_the_reference.ending, Ending::NotCut, "case {case}");
            assert!(
                as_the_reference.source == as_the_format_defines.source,
                "case {case}: a source read otherwise that is not known to be"
            );
        }
        assert!(alike > 4_000, "{alike} alike");
        assert!(otherwise > 4_000, "{otherwise} otherwise");
    }

    #[test]
    fn a_chunk_that_holds_two_chunks_of_text_is_known_to_be_read_otherwise() {
        const LONGEST_COPY: usize = 4098;
        let longest = u16::try_from(LONGEST_COPY - 3).unwrap().to_le_bytes();
        let rest = u16::try_from(2 * CHUNK_BYTES - 1 - LONGEST_COPY - 3)
            .unwrap()
            .to_le_bytes();
        let two_chunks_of_text = [&[0x05, 0xb0, 0b110, b'a'][..], &longest, &rest].concat();
        let container = [&[1][..], &two_chunks_of_text, &[0x01, 0xb0, 0, b'b']].concat();

        let as_the_reference = read(SourceReading::AsTheReference, &container);
        let as_the_format_defines = read(SourceReading::AsTheFormatDefines, &container);

        assert!(as_the_reference.took_a_chunk_otherwise);
        assert_eq!(as_the_format_defines.ending, Ending::Damaged);
    }
}
