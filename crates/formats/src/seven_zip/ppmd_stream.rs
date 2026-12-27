use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::decoder_history::{DecoderMemory, ModelMemory};
use crate::object::Object;
use crate::ppmd_coding::{Charging, CoderStop, Decoding, RangeCoding};
use crate::ppmd_model::PpmdModel;
use crate::pulled::Reading;
use crate::seven_zip::folder_bytes::PackedStream;

const PACK_PIECE_BYTES: u64 = 64 * 1024;
const BEYOND_THE_PACK_PIECE_BYTES: u64 = 16;
const TOP: u32 = 1 << 24;
const BYTE_BITS: u32 = 8;
const CODE_BYTES: usize = 4;
const CODE_THAT_FAILS: u32 = u32::MAX;
const BINARY_SCALE_BITS: u32 = 14;

pub struct PpmdStream<'o> {
    archive: Object<'o>,
    model: PpmdModel,
    memory: ModelMemory,
    coder: SevenZipCoder,
    input: PackedInput<'o>,
    packed_length: u64,
}

pub enum PpmdStep {
    Going,
    Failed,
}

pub enum PpmdStart<'o> {
    Started(Box<PpmdStream<'o>>),
    Failed,
    HistoryOutgrown,
}

#[derive(Clone, Copy)]
struct SevenZipCoder {
    range: u32,
    code: u32,
}

struct CoderOverThePack<'c, 'o> {
    coder: SevenZipCoder,
    input: &'c mut PackedInput<'o>,
}

struct PackedInput<'o> {
    archive: Object<'o>,
    reading: Reading,
    at: u64,
    pack_end: u64,
    held: Vec<u8>,
    taken: usize,
    consumed_before: u64,
}

impl<'o> PpmdStream<'o> {
    pub fn start(
        archive: &Object<'o>,
        packed: PackedStream,
        order: u8,
        memory: u32,
        reading: Reading,
        decoder_memory: &DecoderMemory,
    ) -> Result<PpmdStart<'o>, InputError> {
        let length = usize::try_from(memory).unwrap_or(usize::MAX);
        let Ok(mut held) = decoder_memory.model(length) else {
            return Ok(PpmdStart::HistoryOutgrown);
        };
        let mut input = PackedInput {
            archive: archive.clone(),
            reading,
            at: packed.offset,
            pack_end: packed.offset.saturating_add(packed.length),
            held: Vec::new(),
            taken: 0,
            consumed_before: 0,
        };
        archive
            .work()
            .charge_setup_within_the_budget(SetupWork::PpmdModel)?;
        let coder = match SevenZipCoder::started(&mut input) {
            Ok(coder) => coder,
            Err(CoderStop::Broken) => return Ok(PpmdStart::Failed),
            Err(CoderStop::Input(error)) => return Err(error),
        };
        archive.charge_decoded(length)?;
        let mut model = PpmdModel::new(memory);
        let mut charging = Charging::new(archive);
        let started = model.started(held.bytes_mut(), u32::from(order), &mut charging);
        charging.finished(0)?;
        if started.is_err() {
            return Ok(PpmdStart::Failed);
        }
        Ok(PpmdStart::Started(Box::new(Self {
            archive: archive.clone(),
            model,
            memory: held,
            coder,
            input,
            packed_length: packed.length,
        })))
    }

    pub fn decode(
        &mut self,
        piece: &mut Vec<u8>,
        wanted: usize,
        reaches_the_end: bool,
    ) -> Result<PpmdStep, InputError> {
        let heap = self.memory.bytes_mut();
        let mut decoding = Decoding::new(
            CoderOverThePack {
                coder: self.coder,
                input: &mut self.input,
            },
            &self.archive,
        );
        let before = piece.len();
        piece.resize(wanted.max(before), 0);
        let ended_at = piece
            .get_mut(before..)
            .unwrap_or_default()
            .iter_mut()
            .position(|slot| match self.model.coded(heap, &mut decoding) {
                Ok(Some(symbol)) => {
                    *slot = symbol;
                    false
                }
                Ok(None) | Err(_) => true,
            });
        let decoded = ended_at.map_or(piece.len(), |ended_at| before.saturating_add(ended_at));
        self.coder = decoding.coder.coder;
        decoding.charged_for(decoded.saturating_sub(before))?;
        piece.truncate(decoded);
        let whole =
            decoded >= wanted && (!reaches_the_end || self.input.consumed() == self.packed_length);
        Ok(if whole {
            PpmdStep::Going
        } else {
            PpmdStep::Failed
        })
    }
}

impl SevenZipCoder {
    fn started(input: &mut PackedInput<'_>) -> Result<Self, CoderStop> {
        if input.byte()? != 0 {
            return Err(CoderStop::Broken);
        }
        let mut code = 0u32;
        for _ in 0..CODE_BYTES {
            code = code.wrapping_shl(BYTE_BITS) | u32::from(input.byte()?);
        }
        if code == CODE_THAT_FAILS {
            return Err(CoderStop::Broken);
        }
        Ok(Self {
            range: u32::MAX,
            code,
        })
    }
}

impl CoderOverThePack<'_, '_> {
    #[inline]
    fn normalised_once(&mut self) -> Result<(), CoderStop> {
        let coder = &mut self.coder;
        if coder.range < TOP {
            coder.code = coder.code.wrapping_shl(BYTE_BITS) | u32::from(self.input.byte()?);
            coder.range = coder.range.wrapping_shl(BYTE_BITS);
        }
        Ok(())
    }
}

impl RangeCoding for CoderOverThePack<'_, '_> {
    #[inline]
    fn code_and_range(&mut self) -> (u32, &mut u32) {
        (self.coder.code, &mut self.coder.range)
    }

    #[inline]
    fn narrowed(&mut self, start: u32, size: u32) {
        let coder = &mut self.coder;
        coder.code = coder.code.wrapping_sub(start.wrapping_mul(coder.range));
        coder.range = coder.range.wrapping_mul(size);
    }

    #[inline]
    fn normalised(&mut self) -> Result<(), CoderStop> {
        if self.coder.range < TOP {
            self.normalised_once()?;
            self.normalised_once()?;
        }
        Ok(())
    }

    #[inline]
    fn below_the_bound(&mut self, probability: u32) -> Result<bool, CoderStop> {
        let coder = &mut self.coder;
        let bound = (coder.range >> BINARY_SCALE_BITS).wrapping_mul(probability);
        if coder.code < bound {
            coder.range = bound;
            self.normalised_once()?;
            return Ok(true);
        }
        coder.code = coder.code.wrapping_sub(bound);
        coder.range = coder.range.wrapping_sub(bound);
        Ok(false)
    }
}

impl PackedInput<'_> {
    #[inline]
    fn byte(&mut self) -> Result<u8, CoderStop> {
        if let Some(byte) = self.held.get(self.taken) {
            self.taken = self.taken.wrapping_add(1);
            return Ok(*byte);
        }
        self.refill()?;
        let byte = self.held.first().copied().ok_or(CoderStop::Broken)?;
        self.taken = 1;
        Ok(byte)
    }

    fn consumed(&self) -> u64 {
        self.consumed_before
            .saturating_add(u64::try_from(self.taken).unwrap_or(u64::MAX))
    }

    #[cold]
    #[inline(never)]
    fn refill(&mut self) -> Result<(), InputError> {
        self.consumed_before = self.consumed();
        self.taken = 0;
        let piece = if self.at < self.pack_end {
            self.pack_end.saturating_sub(self.at).min(PACK_PIECE_BYTES)
        } else {
            BEYOND_THE_PACK_PIECE_BYTES
        };
        let piece = piece.min(self.archive.length().saturating_sub(self.at));
        self.held.resize(usize::try_from(piece).unwrap_or(0), 0);
        if self.held.is_empty() {
            return Ok(());
        }
        match self.reading {
            Reading::First => self.archive.read_at(self.at, &mut self.held)?,
            Reading::Again => self.archive.read_again_at(self.at, &mut self.held)?,
        }
        self.at = self.at.saturating_add(piece);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use debar_matching::WorkMeter;
    use debar_platform::filesystem;
    use ppmd_rust::{Ppmd7Decoder, Ppmd7Encoder};

    use super::{PpmdStart, PpmdStep, PpmdStream};
    use crate::decoder_history::DecoderMemory;
    use crate::object::Object;
    use crate::pulled::Reading;
    use crate::seven_zip::folder_bytes::PackedStream;

    const ORDER: u8 = 6;
    const MEMORY: u32 = 1 << 16;
    const FOLLOWING_BYTES: usize = 256 * 1024;
    const UNITS_FOR_A_MODEL: u64 = 2_000;

    #[test]
    fn a_ppmd_pack_followed_by_more_of_the_archive_costs_what_the_pack_alone_does() {
        let contents: Vec<u8> = (0..20_000u32)
            .map(|at| b'a' + u8::try_from(at % 23).unwrap())
            .collect();
        let mut encoder = Ppmd7Encoder::new(Vec::new(), u32::from(ORDER), MEMORY).unwrap();
        encoder.write_all(&contents).unwrap();
        let pack = encoder.finish(false).unwrap();
        let packed = PackedStream {
            offset: 0,
            length: u64::try_from(pack.len()).unwrap(),
        };
        let decoded_with = |archive: Vec<u8>, work: WorkMeter| {
            let object = Object::held(archive, work);
            let PpmdStart::Started(mut stream) = PpmdStream::start(
                &object,
                packed,
                ORDER,
                MEMORY,
                Reading::First,
                &DecoderMemory::of_its_own(1 << 20),
            )
            .unwrap() else {
                panic!("the stream did not start");
            };
            let mut decoded = Vec::new();
            let step = stream.decode(&mut decoded, contents.len(), true).unwrap();
            assert!(matches!(step, PpmdStep::Going));
            decoded
        };

        let for_the_pack_alone = WorkMeter::unlimited();
        assert_eq!(
            decoded_with(pack.clone(), for_the_pack_alone.clone()),
            contents
        );

        let mut followed = pack.clone();
        followed.resize(pack.len() + FOLLOWING_BYTES, 0x5a);
        let for_the_pack_followed = WorkMeter::unlimited();
        assert_eq!(
            decoded_with(followed, for_the_pack_followed.clone()),
            contents
        );
        assert_eq!(for_the_pack_followed.spent(), for_the_pack_alone.spent());
    }

    fn resident_bytes() -> usize {
        const PAGE_BYTES: usize = 4096;
        let counts = filesystem::read_file(Path::new("/proc/self/statm")).unwrap();
        String::from_utf8(counts)
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<usize>()
            .unwrap()
            * PAGE_BYTES
    }

    #[test]
    fn a_small_folder_that_declares_a_large_model_touches_little_of_it() {
        const LARGEST_OF_SEVEN_ZIP: u32 = 256 << 20;
        const MOST_TOUCHED: usize = 32 << 20;
        let contents = b"a small file packed at the highest level";
        let mut encoder =
            Ppmd7Encoder::new(Vec::new(), u32::from(ORDER), LARGEST_OF_SEVEN_ZIP).unwrap();
        encoder.write_all(contents).unwrap();
        let pack = encoder.finish(false).unwrap();
        let object = Object::held(pack.clone(), WorkMeter::unlimited());
        let packed = PackedStream {
            offset: 0,
            length: u64::try_from(pack.len()).unwrap(),
        };
        let before = resident_bytes();
        let PpmdStart::Started(mut stream) = PpmdStream::start(
            &object,
            packed,
            ORDER,
            LARGEST_OF_SEVEN_ZIP,
            Reading::First,
            &DecoderMemory::of_its_own(u64::from(LARGEST_OF_SEVEN_ZIP)),
        )
        .unwrap() else {
            panic!("the stream did not start");
        };
        let mut decoded = Vec::new();
        stream.decode(&mut decoded, contents.len(), true).unwrap();
        let touched = resident_bytes().saturating_sub(before);

        assert_eq!(decoded, contents);
        assert!(touched < MOST_TOUCHED, "{touched} bytes of the model");
    }

    struct Drawn(u32);

    impl Drawn {
        fn below(&mut self, end: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 17;
            self.0 ^= self.0 << 5;
            usize::try_from(self.0).unwrap() % end
        }

        fn contents(&mut self) -> Vec<u8> {
            let letters = [1, 2, 5, 20, 60, 256][self.below(6)];
            let runs = 1 + self.below(6);
            let length = self.below(30_000);
            let mut contents = Vec::new();
            while contents.len() < length {
                let copied = self.below(40);
                if contents.len() > copied && self.below(runs) != 0 {
                    let from = self.below(contents.len() - copied);
                    contents.extend_from_within(from..from + copied);
                } else {
                    contents.push(u8::try_from(self.below(letters)).unwrap());
                }
            }
            contents
        }
    }

    fn decoded_by_the_crate(pack: &[u8], order: u32, memory: u32, length: usize) -> Vec<u8> {
        let Ok(mut reader) = Ppmd7Decoder::new(pack, order, memory) else {
            return Vec::new();
        };
        let mut decoded = Vec::new();
        let mut symbol = [0u8];
        while decoded.len() < length && matches!(reader.read(&mut symbol), Ok(1)) {
            decoded.push(symbol[0]);
        }
        decoded
    }

    fn decoded_here(pack: &[u8], order: u8, memory: u32, length: usize, piece: usize) -> Vec<u8> {
        let packed = PackedStream {
            offset: 0,
            length: u64::try_from(pack.len()).unwrap(),
        };
        let object = Object::held(pack.to_vec(), WorkMeter::unlimited());
        let history = DecoderMemory::of_its_own(u64::from(memory));
        let stream = PpmdStream::start(&object, packed, order, memory, Reading::First, &history);
        let PpmdStart::Started(mut stream) = stream.unwrap() else {
            return Vec::new();
        };
        let mut decoded = Vec::new();
        while decoded.len() < length {
            let wanted = (decoded.len() + piece).min(length);
            if matches!(
                stream.decode(&mut decoded, wanted, false).unwrap(),
                PpmdStep::Failed
            ) {
                break;
            }
        }
        decoded
    }

    #[test]
    fn whole_and_damaged_packs_decode_to_what_the_crate_decodes() {
        const MEMORIES: [u32; 8] = [2048, 2049, 2050, 2051, 5000, 1 << 16, 100_003, 1 << 20];
        let mut drawn = Drawn(0x2545_f491);
        let mut stopped_early = 0;
        for case in 0..400 {
            let contents = drawn.contents();
            let order = u8::try_from([2, 3, 6, 16, 64][drawn.below(5)]).unwrap();
            let memory = MEMORIES[drawn.below(MEMORIES.len())];
            let mut encoder = Ppmd7Encoder::new(Vec::new(), u32::from(order), memory).unwrap();
            encoder.write_all(&contents).unwrap();
            let mut pack = encoder.finish(drawn.below(2) == 0).unwrap();
            match drawn.below(4) {
                0 => {
                    let at = drawn.below(pack.len());
                    pack[at] ^= 1 << drawn.below(8);
                }
                1 => pack.truncate(drawn.below(pack.len())),
                2 => {
                    let at = drawn.below(pack.len());
                    for byte in &mut pack[at..] {
                        *byte = u8::try_from(drawn.below(256)).unwrap();
                    }
                }
                _ => {}
            }
            let length = contents.len() + drawn.below(2000);
            let expected = decoded_by_the_crate(&pack, u32::from(order), memory, length);
            stopped_early += usize::from(expected.len() < contents.len());
            let piece = 1 + drawn.below(9000);
            assert!(
                decoded_here(&pack, order, memory, length, piece) == expected,
                "case {case}: order {order}, memory {memory}"
            );
        }
        assert!((50..350).contains(&stopped_early), "{stopped_early}");
    }

    #[test]
    fn a_model_larger_than_the_decoder_memory_left_is_told_apart() {
        let packed = PackedStream {
            offset: 0,
            length: 5,
        };
        let object = Object::held(vec![0; 5], WorkMeter::unlimited());
        let left = DecoderMemory::of_its_own(u64::from(MEMORY) - 1);
        let started = PpmdStream::start(&object, packed, ORDER, MEMORY, Reading::First, &left);
        assert!(matches!(started, Ok(PpmdStart::HistoryOutgrown)));
        assert_eq!(object.work().spent(), 0);
    }

    #[test]
    fn starting_a_ppmd_stream_is_charged_the_setting_up_of_its_model_whatever_its_memory() {
        const SMALLEST_MEMORY: u32 = 2_048;
        const NOTHING_PACKED: [u8; 5] = [0; 5];
        let packed = PackedStream {
            offset: 0,
            length: u64::try_from(NOTHING_PACKED.len()).unwrap(),
        };
        let work = WorkMeter::unlimited();
        let object = Object::held(NOTHING_PACKED.to_vec(), work.clone());
        for started in 1..=3 {
            PpmdStream::start(
                &object,
                packed,
                ORDER,
                SMALLEST_MEMORY,
                Reading::First,
                &DecoderMemory::of_its_own(1 << 20),
            )
            .unwrap();
            assert!(work.spent() >= started * UNITS_FOR_A_MODEL);
        }
    }
}
