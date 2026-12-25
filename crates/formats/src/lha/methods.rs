use debar_matching::WorkMeter;

use crate::lha::bit_input::{BitInput, PastTheEnd};
use crate::lha::block_decoder::BlockForm;
use crate::lha::headers::Header;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;
use crate::lha::{adaptive_decoder, block_decoder, dictionary_decoder, pm1_decoder, pm2_decoder};

const SYSTEM_LHARK_NAMES: u8 = b' ';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Stored,
    Packed(Packed),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packed {
    Lzs,
    Lz5,
    Lh1,
    Lh2,
    Lh3,
    Blocks(BlockForm),
    Pm1,
    Pm2,
}

impl Method {
    pub const fn of(header: &Header) -> Self {
        match &header.method {
            b"-lh0-" | b"-lz4-" | b"-pm0-" => Self::Stored,
            b"-lzs-" => Self::Packed(Packed::Lzs),
            b"-lz5-" => Self::Packed(Packed::Lz5),
            b"-lh1-" => Self::Packed(Packed::Lh1),
            b"-lh2-" => Self::Packed(Packed::Lh2),
            b"-lh3-" => Self::Packed(Packed::Lh3),
            b"-lh4-" | b"-lh5-" => Self::Packed(Packed::Blocks(BlockForm::LH4_AND_LH5)),
            b"-lh6-" | b"-lh7-" => Self::Packed(Packed::Blocks(BlockForm::LH6_AND_LH7)),
            b"-lhx-" => Self::Packed(Packed::Blocks(BlockForm::LHX)),
            b"-pm1-" => Self::Packed(Packed::Pm1),
            b"-pm2-" => Self::Packed(Packed::Pm2),
            _ => Self::Unknown,
        }
    }

    pub fn is_unpacked_by_the_reference(self) -> bool {
        match self {
            Self::Stored => true,
            Self::Unknown => false,
            Self::Packed(packed) => match packed {
                Packed::Lzs | Packed::Lz5 | Packed::Lh1 => true,
                Packed::Blocks(form) => form != BlockForm::LHX,
                Packed::Lh2 | Packed::Lh3 | Packed::Pm1 | Packed::Pm2 => false,
            },
        }
    }
}

impl Packed {
    pub fn as_lhark_packs(header: &Header) -> Option<Self> {
        (&header.method == b"-lh7-" && header.level == 1 && header.made_on == SYSTEM_LHARK_NAMES)
            .then_some(Self::Blocks(BlockForm::LH7_OF_LHARK))
    }

    pub const fn window_bits(self) -> u32 {
        match self {
            Self::Lzs => dictionary_decoder::LZS_WINDOW_BITS,
            Self::Lz5 => dictionary_decoder::LZ5_WINDOW_BITS,
            Self::Lh1 => adaptive_decoder::LH1_WINDOW_BITS,
            Self::Lh2 => adaptive_decoder::LH2_WINDOW_BITS,
            Self::Lh3 => adaptive_decoder::LH3_WINDOW_BITS,
            Self::Blocks(form) => form.window_bits,
            Self::Pm1 => pm1_decoder::WINDOW_BITS,
            Self::Pm2 => pm2_decoder::WINDOW_BITS,
        }
    }

    pub const fn units_for_a_command(self) -> u64 {
        match self {
            Self::Lzs | Self::Lz5 => dictionary_decoder::UNITS_FOR_A_COMMAND,
            Self::Lh1 | Self::Lh2 => adaptive_decoder::UNITS_FOR_A_COMMAND,
            Self::Lh3 => adaptive_decoder::UNITS_FOR_AN_LH3_COMMAND,
            Self::Blocks(_) => block_decoder::UNITS_FOR_A_COMMAND,
            Self::Pm1 => pm1_decoder::UNITS_FOR_A_COMMAND,
            Self::Pm2 => pm2_decoder::UNITS_FOR_A_COMMAND,
        }
    }

    pub const fn past_the_end(self) -> PastTheEnd {
        match self {
            Self::Pm1 => PastTheEnd::Zeros,
            Self::Lzs
            | Self::Lz5
            | Self::Lh1
            | Self::Lh2
            | Self::Lh3
            | Self::Blocks(_)
            | Self::Pm2 => PastTheEnd::OneByteOfZeros,
        }
    }

    pub fn decode(
        self,
        input: &mut BitInput<'_>,
        output: &mut SlidingOutput<'_>,
        work: &WorkMeter,
    ) -> Result<(), Stopped> {
        match self {
            Self::Lzs => dictionary_decoder::decode_lzs(input, output),
            Self::Lz5 => dictionary_decoder::decode_lz5(input, output),
            Self::Lh1 => adaptive_decoder::decode_lh1(input, output, work),
            Self::Lh2 => adaptive_decoder::decode_lh2(input, output, work),
            Self::Lh3 => adaptive_decoder::decode_lh3(input, output, work),
            Self::Blocks(form) => block_decoder::decode(form, input, output, work),
            Self::Pm1 => pm1_decoder::decode(input, output),
            Self::Pm2 => pm2_decoder::decode(input, output, work),
        }
    }
}
