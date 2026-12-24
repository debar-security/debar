use crate::context::ModuleContext;
use crate::held_bytes::GrowingRoom;
use crate::little_endian::Fields;
use crate::module::ModuleError;
use crate::ole2::findings::DocumentInformation;
use crate::ole2::raw_deflate_stream::{AfterTheStep, RawDeflateStream, StopsAt};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::ChainedStream;
use std::rc::Rc;

const NUMBERS_OF_BINARY_ITEMS: usize = 0x1_0000;
const NUMBERS_IN_A_WORD: usize = 64;
const KIND_MASK: u16 = 0xf;
const LINK_TO_ANOTHER_FILE: u16 = 0;
const RECORD_HEADER_BYTES: usize = 4;
const LONG_RECORD_HEADER_BYTES: usize = 8;
const LONG_RECORD: u32 = 0xfff;
const TAG_MASK: u32 = 0x3ff;
const LENGTH_SHIFT: u32 = 20;
const BINARY_ITEM: u32 = 0x12;
const FIRST_RECORDS: std::ops::RangeInclusive<u32> = 0x10..=BINARY_ITEM;
const BYTES_OF_AN_ITEM_READ: usize = 4;
const COMPRESSION_MASK: u16 = 0x30;
const NEVER_COMPRESSED: u16 = 0x20;

pub struct ItemsNeverCompressed {
    never_compressed: Vec<u64>,
    otherwise: Vec<u64>,
    _held: Option<GrowingRoom>,
}

impl ItemsNeverCompressed {
    const fn none() -> Self {
        Self {
            never_compressed: Vec::new(),
            otherwise: Vec::new(),
            _held: None,
        }
    }

    pub fn listed_in(
        document_information: DocumentInformation,
        sectors: &Rc<Sectors<'_>>,
        context: &ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let DocumentInformation::In(chain) = document_information else {
            return Ok(Some(Self::none()));
        };
        let words = NUMBERS_OF_BINARY_ITEMS.div_ceil(NUMBERS_IN_A_WORD);
        let mut held = context.regenerated_reading().growing_room();
        let bytes = u64::try_from(words.saturating_mul(size_of::<[u64; 2]>())).unwrap_or(u64::MAX);
        if !held.grown_by(bytes) {
            sectors.note_reading_refused();
            return Ok(None);
        }
        let mut items = Self {
            never_compressed: vec![0; words],
            otherwise: vec![0; words],
            _held: Some(held),
        };
        let Some(document) = ChainedStream::measured(Rc::clone(sectors), chain)?
            .and_then(ChainedStream::into_an_object)
        else {
            return Ok(Some(items));
        };
        let mut stream = RawDeflateStream::of(&document, StopsAt::TheEndOfWhatWasRead)?;
        let mut records = Records::default();
        loop {
            let (inflated, after) = stream.next_step()?;
            if !records.note(inflated, &mut items) || after != AfterTheStep::More {
                return Ok(Some(items));
            }
        }
    }

    pub fn list(&self, number: u16) -> bool {
        let number = usize::from(number);
        let is_in = |numbers: &[u64]| {
            numbers
                .get(number / NUMBERS_IN_A_WORD)
                .is_some_and(|word| word & (1u64 << (number % NUMBERS_IN_A_WORD)) != 0)
        };
        is_in(&self.never_compressed) && !is_in(&self.otherwise)
    }

    fn add(&mut self, item: BinaryItem) {
        let number = usize::from(item.number);
        let numbers = if item.never_compressed {
            &mut self.never_compressed
        } else {
            &mut self.otherwise
        };
        if let Some(word) = numbers.get_mut(number / NUMBERS_IN_A_WORD) {
            *word |= 1u64 << (number % NUMBERS_IN_A_WORD);
        }
    }
}

#[derive(Default)]
struct Records {
    held: Vec<u8>,
    to_pass_over: usize,
}

impl Records {
    fn note(&mut self, inflated: &[u8], items: &mut ItemsNeverCompressed) -> bool {
        let passed_over = self.to_pass_over.min(inflated.len());
        self.to_pass_over = self.to_pass_over.saturating_sub(passed_over);
        self.held
            .extend_from_slice(inflated.get(passed_over..).unwrap_or_default());
        let mut at = 0usize;
        while let Some(record) = self.held.get(at..).and_then(Record::read_from) {
            if !FIRST_RECORDS.contains(&record.tag) {
                return false;
            }
            if let Some(item) = record.item {
                items.add(item);
            }
            at = at.saturating_add(record.length);
        }
        self.to_pass_over = self
            .to_pass_over
            .saturating_add(at.saturating_sub(self.held.len()));
        self.held.drain(..at.min(self.held.len()));
        true
    }
}

struct Record {
    tag: u32,
    length: usize,
    item: Option<BinaryItem>,
}

#[derive(Clone, Copy)]
struct BinaryItem {
    number: u16,
    never_compressed: bool,
}

impl Record {
    fn read_from(bytes: &[u8]) -> Option<Self> {
        let fields = Fields::of(bytes.get(..RECORD_HEADER_BYTES)?);
        let header = fields.u32_at(0);
        let short_length = header.wrapping_shr(LENGTH_SHIFT);
        let (body_at, body_length) = if short_length == LONG_RECORD {
            let long = bytes.get(..LONG_RECORD_HEADER_BYTES)?;
            (
                LONG_RECORD_HEADER_BYTES,
                Fields::of(long).u32_at(RECORD_HEADER_BYTES),
            )
        } else {
            (RECORD_HEADER_BYTES, short_length)
        };
        let tag = header & TAG_MASK;
        let body_length = usize::try_from(body_length).unwrap_or(usize::MAX);
        let item = if tag == BINARY_ITEM && body_length >= BYTES_OF_AN_ITEM_READ {
            let read = Fields::of(bytes.get(body_at..body_at.checked_add(BYTES_OF_AN_ITEM_READ)?)?);
            let kind = read.u16_at(0);
            (kind & KIND_MASK != LINK_TO_ANOTHER_FILE).then(|| BinaryItem {
                number: read.u16_at(2),
                never_compressed: kind & COMPRESSION_MASK == NEVER_COMPRESSED,
            })
        } else {
            None
        };
        Some(Self {
            tag,
            length: body_at.saturating_add(body_length),
            item,
        })
    }
}
