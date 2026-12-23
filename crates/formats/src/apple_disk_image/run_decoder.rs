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

pub enum RunDecoder<'o> {
    Zeros { left: u64 },
    Stored { stored: Object<'o>, at: u64 },
    Adc(Object<'o>, Box<Adc<'o>>),
    Zlib(Object<'o>, Box<ZlibRun<'o>>),
    Bzip2(Object<'o>, Box<Bzip2<'o>>),
    Lzfse(Object<'o>, Box<Lzfse<'o>>),
    Lzma(Box<Unpacked<'o>>),
}

impl<'o> RunDecoder<'o> {
    pub fn of(run: &Run, held: Object<'o>, memory: &DecoderMemory) -> Result<Option<Self>, Limit> {
        Ok(Some(match run.holding {
            Holding::Zeros | Holding::Ignored => Self::Zeros {
                left: run.bytes_declared(),
            },
            Holding::Stored => Self::Stored {
                stored: held,
                at: 0,
            },
            Holding::Adc => Self::Adc(held.clone(), Box::new(Adc::new(held, memory)?)),
            Holding::Zlib => Self::Zlib(held.clone(), Box::new(ZlibRun::new(held))),
            Holding::Bzip2 => Self::Bzip2(held.clone(), Box::new(Bzip2::new(held))),
            Holding::Lzfse => Self::Lzfse(held.clone(), Box::new(Lzfse::new(held, memory)?)),
            Holding::Lzma => Self::Lzma(Box::new(Unpacked::holding_its_history(
                &held,
                memory.clone(),
            ))),
            Holding::Nothing | Holding::Unknown => return Ok(None),
        }))
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let (packed, filled) = match self {
            Self::Zeros { left } => {
                let wanted = wanted_of(*left, into.len());
                into.get_mut(..wanted).unwrap_or_default().fill(0);
                *left = left.saturating_sub(u64::try_from(wanted).unwrap_or(u64::MAX));
                return Ok(filled_up_to(wanted, *left));
            }
            Self::Stored { stored, at } => {
                let wanted = wanted_of(stored.length().saturating_sub(*at), into.len());
                stored.read_at(*at, into.get_mut(..wanted).unwrap_or_default())?;
                *at = at.saturating_add(u64::try_from(wanted).unwrap_or(u64::MAX));
                return Ok(filled_up_to(wanted, stored.length().saturating_sub(*at)));
            }
            Self::Lzma(unpacked) => return unpacked.fill(into),
            Self::Adc(packed, decoder) => (packed, decoder.fill(into)?),
            Self::Zlib(packed, decoder) => (packed, decoder.fill(into)?),
            Self::Bzip2(packed, decoder) => (packed, decoder.fill(into)?),
            Self::Lzfse(packed, decoder) => (packed, decoder.fill(into)?),
        };
        packed.charge_decoded(filled.written)?;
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
