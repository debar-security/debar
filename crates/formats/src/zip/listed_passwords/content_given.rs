use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;
use std::rc::Rc;

use crate::byte_store::{Production, StoreError, StoreFault, released_unfinished, write_within};
use crate::limits::Extent;
use crate::module::ModuleError;
use crate::object::Object;
use crate::zip::decoded::{Decoded, DecodedMember, decode};
use crate::zip::listed_passwords::readings::HowPacked;

const BYTES_COPIED_AT_ONCE: usize = 16 * 1024;

pub struct ContentGiven {
    production: Summed,
    pub decoded: Decoded,
    pub extent: Extent,
    pub read: u64,
}

impl ContentGiven {
    pub fn of(
        how: HowPacked,
        deciphered: &Object<'_>,
        largest_file: Option<u64>,
        production: Box<dyn Production>,
        most_written: u64,
    ) -> Result<Self, ModuleError> {
        let work = deciphered.work();
        work.charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        let mut production = Summed {
            written_to: production,
            sum: Crc::new(),
            work,
        };
        let member = match how {
            HowPacked::By(method) => decode(
                method,
                deciphered,
                largest_file,
                &mut production,
                most_written,
            ),
            HowPacked::Stored => copied(deciphered, largest_file, &mut production, most_written),
        };
        match member {
            Ok(DecodedMember {
                decoded,
                extent,
                read,
            }) => Ok(Self {
                production,
                decoded,
                extent,
                read,
            }),
            Err(error) => {
                released_unfinished(production.written_to);
                Err(error)
            }
        }
    }

    pub const fn length(&self) -> u64 {
        match self.decoded {
            Decoded::Failed { length }
            | Decoded::CutShort { length }
            | Decoded::Whole { length } => length,
        }
    }

    pub fn check(&self) -> u32 {
        self.production.sum.sum()
    }

    pub fn is_whole(&self) -> bool {
        matches!(self.decoded, Decoded::Whole { length } if length == self.production.length())
            && matches!(self.extent, Extent::Whole)
    }

    pub fn kept(self) -> Rc<dyn ObjectBytes> {
        self.production.written_to.finished()
    }

    pub fn released(self) {
        released_unfinished(self.production.written_to);
    }
}

fn copied(
    deciphered: &Object<'_>,
    largest_file: Option<u64>,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<DecodedMember, ModuleError> {
    let whole = deciphered.length();
    let length = largest_file.map_or(whole, |largest| whole.min(largest));
    let mut at = 0u64;
    let mut piece = vec![0u8; BYTES_COPIED_AT_ONCE];
    while at < length {
        let left = usize::try_from(length.saturating_sub(at)).unwrap_or(usize::MAX);
        let now = left.min(piece.len());
        let Some(piece) = piece.get_mut(..now) else {
            break;
        };
        deciphered.read_at(at, piece)?;
        write_within(production, piece, most_written)?;
        at = at.saturating_add(u64::try_from(now).unwrap_or(u64::MAX));
    }
    Ok(DecodedMember {
        decoded: Decoded::Whole { length },
        extent: if length < whole {
            Extent::Cut {
                dropped_bytes_end_at: whole,
            }
        } else {
            Extent::Whole
        },
        read: length,
    })
}

struct Summed {
    written_to: Box<dyn Production>,
    sum: Crc,
    work: WorkMeter,
}

impl Production for Summed {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.work.charge_bytes(
            ByteWork::Digested,
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        );
        self.sum.update(bytes);
        self.written_to.write(bytes)
    }

    fn length(&self) -> u64 {
        self.written_to.length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.written_to.read_back(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.written_to.kept_whole()
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        self.written_to.finished()
    }
}
