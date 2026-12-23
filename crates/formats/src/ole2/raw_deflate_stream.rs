use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::limits::Extent;
use crate::module::ModuleError;
use crate::object::Object;
use crate::ole2::zlib_stream::{InflatedStream, Inflation};

const BYTES_READ_AT_ONCE: u64 = 8192;
const BYTES_INFLATED_AT_ONCE: usize = 8192;

pub struct RawDeflateStream<'c, 'o> {
    compressed: &'c Object<'o>,
    decoder: DeflateDecoder,
    input: Vec<u8>,
    used: usize,
    read: u64,
    inflated: Vec<u8>,
    stops_at: StopsAt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopsAt {
    TheLastByteRead,
    TheEndOfWhatWasRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterTheStep {
    More,
    Ended,
    CutShort,
    Damaged,
}

impl<'c, 'o> RawDeflateStream<'c, 'o> {
    pub fn of(compressed: &'c Object<'o>, stops_at: StopsAt) -> Result<Self, InputError> {
        compressed
            .work()
            .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
        Ok(Self {
            compressed,
            decoder: DeflateDecoder::raw(compressed.work()),
            input: Vec::new(),
            used: 0,
            read: 0,
            inflated: Vec::with_capacity(BYTES_INFLATED_AT_ONCE),
            stops_at,
        })
    }

    pub fn next_step(&mut self) -> Result<(&[u8], AfterTheStep), ModuleError> {
        self.inflated.clear();
        let all_is_read = self.used >= self.input.len() && !self.refilled()?;
        if all_is_read && self.stops_at == StopsAt::TheLastByteRead {
            return Ok((&self.inflated, AfterTheStep::CutShort));
        }
        let decoded = self.decoder.decode(
            self.input.get(self.used..).unwrap_or_default(),
            &mut self.inflated,
            BYTES_INFLATED_AT_ONCE,
        );
        self.used = self.used.saturating_add(decoded.used);
        self.compressed.charge_decoded(self.inflated.len())?;
        let after = match decoded.stop {
            DeflateStop::InputShort if all_is_read => AfterTheStep::CutShort,
            DeflateStop::OutputFull | DeflateStop::InputShort => AfterTheStep::More,
            DeflateStop::StreamEnd => AfterTheStep::Ended,
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => AfterTheStep::Damaged,
            DeflateStop::WorkSpent => return Err(ModuleError::Input(InputError::WorkSpent)),
        };
        Ok((&self.inflated, after))
    }

    fn end_of_what_was_read(&mut self) -> Result<EndOfWhatWasRead, ModuleError> {
        self.stops_at = StopsAt::TheEndOfWhatWasRead;
        let (inflated, after) = self.next_step()?;
        Ok(match after {
            _ if !inflated.is_empty() => EndOfWhatWasRead::HoldsMore,
            AfterTheStep::Ended => EndOfWhatWasRead::IsTheStreams,
            AfterTheStep::More | AfterTheStep::CutShort | AfterTheStep::Damaged => {
                EndOfWhatWasRead::HoldsNothing
            }
        })
    }

    pub fn compressed_bytes_used(&self) -> u64 {
        let not_used = self.input.get(self.used..).unwrap_or_default();
        self.read.saturating_sub(not_used.length())
    }

    fn refilled(&mut self) -> Result<bool, InputError> {
        let left = self.compressed.length().saturating_sub(self.read);
        let take = left.min(BYTES_READ_AT_ONCE);
        self.used = 0;
        self.input.resize(usize::try_from(take).unwrap_or(0), 0);
        self.compressed.read_at(self.read, &mut self.input)?;
        self.read = self.read.saturating_add(take);
        Ok(take > 0)
    }
}

enum EndOfWhatWasRead {
    HoldsMore,
    IsTheStreams,
    HoldsNothing,
}

pub fn inflate(
    compressed: &Object<'_>,
    stops_at: StopsAt,
    largest_file: Option<u64>,
    production: &mut dyn Production,
) -> Result<InflatedStream, ModuleError> {
    let mut stream = RawDeflateStream::of(compressed, stops_at)?;
    let mut produced = 0u64;
    let (inflation, extent) = loop {
        let (inflated, after) = stream.next_step()?;
        let inflated_up_to = produced.saturating_add(inflated.length());
        if largest_file.is_some_and(|largest| inflated_up_to > largest) {
            let dropped_bytes_end_at = inflated_up_to;
            break (
                Inflation::Whole,
                Extent::Cut {
                    dropped_bytes_end_at,
                },
            );
        }
        production.write(inflated)?;
        produced = inflated_up_to;
        let inflation = match after {
            AfterTheStep::More => continue,
            AfterTheStep::Ended => Inflation::Whole,
            AfterTheStep::CutShort if stops_at == StopsAt::TheLastByteRead && produced > 0 => {
                match stream.end_of_what_was_read()? {
                    EndOfWhatWasRead::HoldsMore => Inflation::WithoutItsEnd,
                    EndOfWhatWasRead::IsTheStreams => Inflation::Whole,
                    EndOfWhatWasRead::HoldsNothing => Inflation::InPart,
                }
            }
            AfterTheStep::CutShort | AfterTheStep::Damaged if produced == 0 => Inflation::Failed,
            AfterTheStep::CutShort | AfterTheStep::Damaged => Inflation::InPart,
        };
        break (inflation, Extent::Whole);
    };
    Ok(InflatedStream {
        inflation,
        extent,
        read: stream.compressed_bytes_used(),
    })
}
