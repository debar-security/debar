use debar_platform::input::{InputError, ObjectBytes};

use crate::apple_disk_image::adc::Adc;
use crate::apple_disk_image::block_table::{Holding, Run};
use crate::apple_disk_image::zlib_run::ZlibRun;
use crate::bzip2_stream::Bzip2;
use crate::decoder_history::DecoderMemory;
use crate::decoding::{Decoding, Filled};
use crate::limits::Limit;
use crate::lzfse::Lzfse;
use crate::object::Object;
use crate::xz::Unpacked;

pub struct RunDecoder<'o> {
    held: Object<'o>,
    coded: Coded<'o>,
    taken_and_charged: u64,
}

enum Coded<'o> {
    Zeros { left: u64 },
    Stored { at: u64 },
    Adc(Box<Adc<'o>>),
    Zlib(Box<ZlibRun<'o>>),
    Bzip2(Box<Bzip2<'o>>),
    Lzfse(Box<Lzfse<'o>>),
    Lzma(Box<Unpacked<'o>>),
}

impl Coded<'_> {
    const fn units_for_a_byte_decoded(&self) -> u64 {
        match self {
            Self::Zeros { .. }
            | Self::Stored { .. }
            | Self::Adc(_)
            | Self::Zlib(_)
            | Self::Lzfse(_) => 0,
            Self::Lzma(_) => 1,
            Self::Bzip2(_) => 2,
        }
    }

    const fn units_for_a_byte_taken(&self) -> u64 {
        match self {
            Self::Zeros { .. } | Self::Stored { .. } => 0,
            Self::Adc(_) | Self::Zlib(_) | Self::Lzfse(_) => 1,
            Self::Bzip2(_) => 9,
            Self::Lzma(_) => 14,
        }
    }
}

impl<'o> RunDecoder<'o> {
    pub fn of(run: &Run, held: Object<'o>, memory: &DecoderMemory) -> Result<Option<Self>, Limit> {
        let coded = match run.holding {
            Holding::Zeros | Holding::Ignored => Coded::Zeros {
                left: run.bytes_declared(),
            },
            Holding::Stored => Coded::Stored { at: 0 },
            Holding::Adc => Coded::Adc(Box::new(Adc::new(held.clone(), memory)?)),
            Holding::Zlib => Coded::Zlib(Box::new(ZlibRun::new(held.clone()))),
            Holding::Bzip2 => Coded::Bzip2(Box::new(Bzip2::new(held.clone()))),
            Holding::Lzfse => Coded::Lzfse(Box::new(Lzfse::new(held.clone(), memory)?)),
            Holding::Lzma => Coded::Lzma(Box::new(Unpacked::holding_its_history(
                &held,
                memory.clone(),
            ))),
            Holding::Nothing | Holding::Unknown => return Ok(None),
        };
        Ok(Some(Self {
            held,
            coded,
            taken_and_charged: 0,
        }))
    }

    pub fn bytes_taken(&self) -> u64 {
        match &self.coded {
            Coded::Zeros { .. } => 0,
            Coded::Stored { at } => *at,
            Coded::Adc(decoder) => decoder.bytes_taken(),
            Coded::Zlib(decoder) => decoder.bytes_taken(),
            Coded::Bzip2(decoder) => decoder.bytes_taken(),
            Coded::Lzfse(decoder) => decoder.bytes_taken(),
            Coded::Lzma(decoder) => decoder.bytes_taken(),
        }
        .min(self.held.length())
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let filled = match &mut self.coded {
            Coded::Zeros { left } => {
                let wanted = wanted_of(*left, into.len());
                into.get_mut(..wanted).unwrap_or_default().fill(0);
                *left = left.saturating_sub(u64::try_from(wanted).unwrap_or(u64::MAX));
                return Ok(filled_up_to(wanted, *left));
            }
            Coded::Stored { at } => {
                let wanted = wanted_of(self.held.length().saturating_sub(*at), into.len());
                self.held
                    .read_at(*at, into.get_mut(..wanted).unwrap_or_default())?;
                *at = at.saturating_add(u64::try_from(wanted).unwrap_or(u64::MAX));
                return Ok(filled_up_to(wanted, self.held.length().saturating_sub(*at)));
            }
            Coded::Lzma(decoder) => decoder.fill(into)?,
            Coded::Adc(decoder) => decoder.fill(into)?,
            Coded::Zlib(decoder) => decoder.fill(into)?,
            Coded::Bzip2(decoder) => decoder.fill(into)?,
            Coded::Lzfse(decoder) => decoder.fill(into)?,
        };
        if !matches!(self.coded, Coded::Lzma(_)) {
            self.held.charge_decoded(filled.written)?;
        }
        let taken = match &self.coded {
            Coded::Lzma(decoder) => decoder.entropy_coded_bytes_taken(),
            _ => self.bytes_taken(),
        };
        let for_what_was_taken = taken
            .saturating_sub(self.taken_and_charged)
            .saturating_mul(self.coded.units_for_a_byte_taken());
        let for_what_was_decoded = u64::try_from(filled.written)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.coded.units_for_a_byte_decoded());
        self.held
            .work()
            .charge_within_the_budget(for_what_was_taken.saturating_add(for_what_was_decoded))?;
        self.taken_and_charged = taken;
        Ok(filled)
    }
}

fn wanted_of(left: u64, room: usize) -> usize {
    usize::try_from(left).unwrap_or(usize::MAX).min(room)
}

const fn filled_up_to(written: usize, left: u64) -> Filled {
    Filled {
        written,
        decoding: if left == 0 {
            Decoding::Ended
        } else {
            Decoding::Going
        },
    }
}
