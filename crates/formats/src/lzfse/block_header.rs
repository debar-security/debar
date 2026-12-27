use std::ops::Range;

const LITERAL_RUN_SYMBOLS: usize = 20;
const MATCH_LENGTH_SYMBOLS: usize = 20;
const DISTANCE_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
pub const SYMBOLS: usize =
    LITERAL_RUN_SYMBOLS + MATCH_LENGTH_SYMBOLS + DISTANCE_SYMBOLS + LITERAL_SYMBOLS;
const LITERAL_RUN_WEIGHTS: Range<usize> = 0..LITERAL_RUN_SYMBOLS;
const MATCH_LENGTH_WEIGHTS: Range<usize> =
    LITERAL_RUN_WEIGHTS.end..LITERAL_RUN_WEIGHTS.end + MATCH_LENGTH_SYMBOLS;
const DISTANCE_WEIGHTS: Range<usize> =
    MATCH_LENGTH_WEIGHTS.end..MATCH_LENGTH_WEIGHTS.end + DISTANCE_SYMBOLS;
const LITERAL_WEIGHTS: Range<usize> = DISTANCE_WEIGHTS.end..SYMBOLS;
pub const LITERAL_STREAMS: usize = 4;
const PLAIN_HEADER_BYTES: usize = 768;
const PACKED_FIELDS_BYTES: usize = 28;
const PACKED_BYTES_BEFORE_THE_WEIGHTS: u32 = 32;
const LONGEST_PACKED_WEIGHT_BITS: usize = 14;
pub const MOST_PACKED_WEIGHT_BYTES: usize = (SYMBOLS * LONGEST_PACKED_WEIGHT_BITS).div_ceil(8);
const PACKED_UNUSED_BITS_ARE_COUNTED_FROM: u32 = 7;

pub struct BlockHeader {
    pub raw_bytes: u32,
    pub literals: Coded<LITERAL_STREAMS>,
    pub matches: Coded<3>,
    weights: [u16; SYMBOLS],
}

pub struct Coded<const STREAMS: usize> {
    pub count: u32,
    pub payload_bytes: u32,
    pub unused_bits: u32,
    pub states: [u16; STREAMS],
}

struct Fields<'b>(&'b [u8]);

impl Fields<'_> {
    fn next<const BYTES: usize>(&mut self) -> Option<[u8; BYTES]> {
        let (field, rest) = self.0.split_first_chunk::<BYTES>()?;
        self.0 = rest;
        Some(*field)
    }

    fn word(&mut self) -> Option<u32> {
        self.next().map(u32::from_le_bytes)
    }

    fn states<const STREAMS: usize>(&mut self) -> Option<[u16; STREAMS]> {
        let mut states = [0u16; STREAMS];
        for state in &mut states {
            *state = u16::from_le_bytes(self.next()?);
        }
        Some(states)
    }

    fn unused_bits(&mut self) -> Option<u32> {
        let above_a_whole_byte = i32::from_le_bytes(self.next()?);
        (-7..=0)
            .contains(&above_a_whole_byte)
            .then(|| above_a_whole_byte.unsigned_abs())
    }
}

struct PackedFields(u64);

impl PackedFields {
    fn next(&mut self, bits: u32) -> u32 {
        let mask = 1u64.wrapping_shl(bits).wrapping_sub(1);
        let field = self.0 & mask;
        self.0 = self.0.wrapping_shr(bits);
        u32::try_from(field).unwrap_or(0)
    }

    fn states<const STREAMS: usize>(&mut self) -> [u16; STREAMS] {
        std::array::from_fn(|_| u16::try_from(self.next(10)).unwrap_or(0))
    }

    fn unused_bits(&mut self) -> u32 {
        PACKED_UNUSED_BITS_ARE_COUNTED_FROM.saturating_sub(self.next(3))
    }
}

pub struct PackedHeader {
    header: BlockHeader,
    header_bytes: u32,
}

impl PackedHeader {
    pub fn read(fields: &[u8; PACKED_FIELDS_BYTES]) -> Option<Self> {
        let mut fields = Fields(fields);
        let raw_bytes = fields.word()?;
        let mut counts = PackedFields(u64::from_le_bytes(fields.next()?));
        let mut literal_states = PackedFields(u64::from_le_bytes(fields.next()?));
        let mut match_states = PackedFields(u64::from_le_bytes(fields.next()?));
        let literals = counts.next(20);
        let literal_payload_bytes = counts.next(20);
        let matches = counts.next(20);
        let header_bytes = match_states.next(32);
        Some(Self {
            header: BlockHeader {
                raw_bytes,
                literals: Coded {
                    count: literals,
                    payload_bytes: literal_payload_bytes,
                    unused_bits: counts.unused_bits(),
                    states: literal_states.states(),
                },
                matches: Coded {
                    count: matches,
                    payload_bytes: literal_states.next(20),
                    unused_bits: literal_states.unused_bits(),
                    states: match_states.states(),
                },
                weights: [0; SYMBOLS],
            },
            header_bytes,
        })
    }

    pub fn weight_bytes(&self) -> Option<usize> {
        self.header_bytes
            .checked_sub(PACKED_BYTES_BEFORE_THE_WEIGHTS)
            .and_then(|bytes| usize::try_from(bytes).ok())
            .filter(|bytes| *bytes <= MOST_PACKED_WEIGHT_BYTES)
    }

    pub fn with_weights(mut self, packed: &[u8]) -> Option<BlockHeader> {
        if !packed.is_empty() {
            unpack_weights(packed, &mut self.header.weights)?;
        }
        Some(self.header)
    }
}

fn unpack_weights(packed: &[u8], weights: &mut [u16; SYMBOLS]) -> Option<()> {
    let mut unread = packed.iter();
    let mut held = 0u32;
    let mut held_bits = 0u32;
    for weight in weights {
        while held_bits <= 24
            && let Some(byte) = unread.next()
        {
            held |= u32::from(*byte).wrapping_shl(held_bits);
            held_bits = held_bits.wrapping_add(8);
        }
        let (marker_bits, value_bits, base) = match held.trailing_ones() {
            0 => (1, 1, 0),
            1 => (2, 1, 2),
            2 => (3, 2, 4),
            3 => (4, 4, 8),
            _ => (4, 10, 24),
        };
        let value = held.wrapping_shr(marker_bits) & 1u32.wrapping_shl(value_bits).wrapping_sub(1);
        *weight = u16::try_from(value).ok()?.wrapping_add(base);
        let code_bits = marker_bits.wrapping_add(value_bits);
        held = held.wrapping_shr(code_bits);
        held_bits = held_bits.checked_sub(code_bits)?;
    }
    (held_bits < 8 && unread.len() == 0).then_some(())
}

impl BlockHeader {
    pub fn read_plain(fields: &[u8; PLAIN_HEADER_BYTES]) -> Option<Self> {
        let mut fields = Fields(fields);
        let raw_bytes = fields.word()?;
        let _payload_bytes_of_both = fields.word()?;
        let literals = fields.word()?;
        let matches = fields.word()?;
        let literal_payload_bytes = fields.word()?;
        let match_payload_bytes = fields.word()?;
        Some(Self {
            raw_bytes,
            literals: Coded {
                count: literals,
                payload_bytes: literal_payload_bytes,
                unused_bits: fields.unused_bits()?,
                states: fields.states()?,
            },
            matches: Coded {
                count: matches,
                payload_bytes: match_payload_bytes,
                unused_bits: fields.unused_bits()?,
                states: fields.states()?,
            },
            weights: fields.states()?,
        })
    }

    pub fn literal_run_weights(&self) -> &[u16] {
        self.weights.get(LITERAL_RUN_WEIGHTS).unwrap_or_default()
    }

    pub fn match_length_weights(&self) -> &[u16] {
        self.weights.get(MATCH_LENGTH_WEIGHTS).unwrap_or_default()
    }

    pub fn distance_weights(&self) -> &[u16] {
        self.weights.get(DISTANCE_WEIGHTS).unwrap_or_default()
    }

    pub fn literal_weights(&self) -> &[u16] {
        self.weights.get(LITERAL_WEIGHTS).unwrap_or_default()
    }
}
