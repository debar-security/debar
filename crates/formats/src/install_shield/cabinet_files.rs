use crate::byte_store::{Production, write_within};
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::install_shield::cabinet_volumes::{FileData, Volumes};
use crate::install_shield::inflated_bytes::charge_inflated;
use crate::install_shield::kept_cabinets::KeptCabinets;
use crate::module::ModuleError;
use crate::object::Object;
use debar_platform::input::InputError;

const LENGTH_BYTES: usize = 2;
const PIECE_BYTES: usize = 8192;
const OUTPUT_AT_ONCE: usize = 65_536;
const UNITS_FOR_A_CHUNK: u64 = 8;
const A_LONG_CHUNK_IS_READ_BY: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileEnd {
    AsItsTablesSay,
    BeforeItsEnd,
    PastTheMostWritten,
    WhereItsLastChunkIsShort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRead {
    pub end: FileEnd,
    pub data_used: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Whole,
    InputShort,
    Damaged,
    PastTheMostWritten,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extent {
    AsListed,
    UpToAShortChunk,
}

pub struct FileReader<'o> {
    object: Object<'o>,
    inflating: DeflateDecoder,
    piece: Vec<u8>,
    output: Vec<u8>,
    most_written: u64,
}

impl<'o> FileReader<'o> {
    pub fn of(object: Object<'o>) -> Self {
        Self {
            inflating: DeflateDecoder::raw(object.work()),
            object,
            piece: Vec::new(),
            output: Vec::new(),
            most_written: u64::MAX,
        }
    }

    pub const fn write_at_most(&mut self, most_written: u64) {
        self.most_written = most_written;
    }

    pub fn stored(
        &mut self,
        data: &mut FileData<'_>,
        volumes: &mut Volumes<'_>,
        cabinets: &mut KeptCabinets,
        production: &mut dyn Production,
    ) -> Result<FileRead, ModuleError> {
        loop {
            data.read(PIECE_BYTES, &mut self.piece, volumes, cabinets)?;
            if self.piece.is_empty() {
                return Ok(ended(data, production));
            }
            self.object.charge_decoded(self.piece.len())?;
            write_within(production, &self.piece, self.most_written)?;
            if production.length() >= self.most_written {
                return Ok(past_the_most_written(data));
            }
        }
    }

    pub fn in_chunks(
        &mut self,
        data: &mut FileData<'_>,
        volumes: &mut Volumes<'_>,
        cabinets: &mut KeptCabinets,
        production: &mut dyn Production,
        extent: Extent,
    ) -> Result<Option<FileRead>, ModuleError> {
        let mut data_used = 0;
        let mut length_before = None;
        while data.left() > 0 {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_CHUNK)?;
            data.read(LENGTH_BYTES, &mut self.piece, volumes, cabinets)?;
            let length = match self.piece.as_slice() {
                [low, high] => usize::from(u16::from_le_bytes([*low, *high])),
                _ => break,
            };
            if length == 0 {
                if length_before.is_none() {
                    return Ok(None);
                }
                data_used = data.read_so_far();
                continue;
            }
            if length_before.is_none()
                && u64::try_from(length).is_ok_and(|length| length > data.left())
            {
                return Ok(None);
            }
            data.read(length, &mut self.piece, volumes, cabinets)?;
            let is_cut_short = self.piece.len() < length;
            let written_before = production.length();
            match self.chunk_written(production)? {
                Chunk::Whole => data_used = data.read_so_far(),
                Chunk::InputShort if is_cut_short => {
                    data_used = data.read_so_far();
                    length_before = Some(0);
                    break;
                }
                Chunk::InputShort | Chunk::Damaged if length_before.is_none() => return Ok(None),
                Chunk::InputShort | Chunk::Damaged => break,
                Chunk::PastTheMostWritten => return Ok(Some(past_the_most_written(data))),
            }
            let written = production.length().saturating_sub(written_before);
            if extent == Extent::UpToAShortChunk
                && (!written.is_multiple_of(A_LONG_CHUNK_IS_READ_BY)
                    || length_before.is_some_and(|before| written < before))
            {
                return Ok(Some(FileRead {
                    end: FileEnd::WhereItsLastChunkIsShort,
                    data_used,
                }));
            }
            length_before = Some(written);
        }
        if length_before.is_none() {
            return Ok(None);
        }
        if extent == Extent::UpToAShortChunk && data_used == data.read_so_far() {
            return Ok(Some(FileRead {
                end: FileEnd::WhereItsLastChunkIsShort,
                data_used,
            }));
        }
        let read = ended(data, production);
        Ok(Some(FileRead { data_used, ..read }))
    }

    fn chunk_written(&mut self, production: &mut dyn Production) -> Result<Chunk, ModuleError> {
        self.inflating.start_the_next_raw_stream();
        let mut left = self.piece.as_slice();
        loop {
            self.output.clear();
            let inflated = self
                .inflating
                .decode(left, &mut self.output, OUTPUT_AT_ONCE);
            left = left.get(inflated.used..).unwrap_or_default();
            charge_inflated(&self.object, self.output.len())?;
            write_within(production, &self.output, self.most_written)?;
            if production.length() >= self.most_written {
                return Ok(Chunk::PastTheMostWritten);
            }
            match inflated.stop {
                DeflateStop::OutputFull => {}
                DeflateStop::StreamEnd if left.is_empty() => return Ok(Chunk::Whole),
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
                DeflateStop::InputShort => return Ok(Chunk::InputShort),
                DeflateStop::StreamEnd | DeflateStop::Corrupt | DeflateStop::NeedsADictionary => {
                    return Ok(Chunk::Damaged);
                }
            }
        }
    }

    pub fn as_one_stream(
        &mut self,
        data: &mut FileData<'_>,
        volumes: &mut Volumes<'_>,
        cabinets: &mut KeptCabinets,
        production: &mut dyn Production,
    ) -> Result<FileRead, ModuleError> {
        self.inflating.start_the_next_raw_stream();
        loop {
            data.read(PIECE_BYTES, &mut self.piece, volumes, cabinets)?;
            if self.piece.is_empty() {
                return Ok(ended(data, production));
            }
            let mut left = self.piece.as_slice();
            loop {
                self.output.clear();
                let inflated = self
                    .inflating
                    .decode(left, &mut self.output, OUTPUT_AT_ONCE);
                left = left.get(inflated.used..).unwrap_or_default();
                charge_inflated(&self.object, self.output.len())?;
                write_within(production, &self.output, self.most_written)?;
                if production.length() >= self.most_written {
                    return Ok(past_the_most_written(data));
                }
                match inflated.stop {
                    DeflateStop::OutputFull => {}
                    DeflateStop::InputShort => break,
                    DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
                    DeflateStop::StreamEnd
                    | DeflateStop::Corrupt
                    | DeflateStop::NeedsADictionary => {
                        let unused = u64::try_from(left.len()).unwrap_or(u64::MAX);
                        let read = ended(data, production);
                        return Ok(FileRead {
                            data_used: data.read_so_far().saturating_sub(unused),
                            ..read
                        });
                    }
                }
            }
        }
    }
}

fn ended(data: &FileData<'_>, production: &dyn Production) -> FileRead {
    FileRead {
        end: if data.left() == 0
            && data
                .file
                .expanded
                .is_none_or(|expanded| expanded == production.length())
        {
            FileEnd::AsItsTablesSay
        } else {
            FileEnd::BeforeItsEnd
        },
        data_used: data.read_so_far(),
    }
}

const fn past_the_most_written(data: &FileData<'_>) -> FileRead {
    FileRead {
        end: FileEnd::PastTheMostWritten,
        data_used: data.read_so_far(),
    }
}
