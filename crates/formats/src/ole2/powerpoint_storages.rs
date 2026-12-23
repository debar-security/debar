use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom};
use crate::byte_store::released_unfinished;
use crate::charged_list::ChargedList;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::limits::Limit;
use crate::little_endian::{Fields, read_within};
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;
use crate::ole2::stream_bytes::InsideAStream;

const RECORD_HEADER_BYTES: u64 = 8;
const STORAGE: u16 = 0x1011;
const INSTANCE_SHIFT: u16 = 4;
const COMPRESSED: u16 = 1;
const INFLATED_LENGTH_BYTES: u64 = 4;
const REFERENCE_READ_BYTES: u64 = 8192;
const COMPRESSED_READ_BYTES: u64 = 16 * 1024;
const INFLATED_STEP_BYTES: usize = 64 * 1024;

pub struct StoragesTheReferenceReads<'o> {
    document: Object<'o>,
    at: u64,
    the_reference_is_at: Option<u64>,
}

pub struct StoragesLeftOut<'o> {
    document: Object<'o>,
    next_record: Option<u64>,
    listed: ChargedList<u32>,
    read_by_the_reference: ChargedList<u64>,
    to_inflate: Option<Record>,
    last_was_listed: bool,
    furthest_end: u64,
    bytes_that_may_be_read_again: u64,
}

pub struct Record {
    instance: u16,
    pub kind: u16,
    pub body: u64,
    pub length: u64,
}

impl Record {
    const fn end(&self) -> u64 {
        self.body.saturating_add(self.length)
    }
}

pub struct StorageRead<'o> {
    pub at: u64,
    pub bytes: Option<PartBytes<'o>>,
}

enum InflatedAs {
    Whole,
    OutOfInput,
    Damaged,
    PastTheMostKept { at: u64 },
}

struct Inflated {
    compressed_bytes_used: u64,
    ended: InflatedAs,
}

impl<'o> StoragesTheReferenceReads<'o> {
    pub fn of(document: Object<'o>, context: &ModuleContext) -> Result<Self, ModuleError> {
        let the_reference_is_at =
            the_reference_keeps_the_storages(&document, most_kept_of_a_file(context))?.then_some(0);
        Ok(Self {
            document,
            at: 0,
            the_reference_is_at,
        })
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<StorageRead<'o>>, ModuleError> {
        while self.the_reference_is_at.is_some() {
            let at = self.at;
            let Some(record) = record_at(&self.document, at)? else {
                return Ok(None);
            };
            self.at = record.end();
            self.move_the_reference_up_to(at)?;
            if self.the_reference_is_at != Some(at) {
                continue;
            }
            self.the_reference_is_at = Some(record.end());
            if record.kind != STORAGE {
                continue;
            }
            let most_kept = most_kept_of_a_file(context);
            let read = storage_inflated(&self.document, &record, most_kept, context)?;
            if let Some(inflated) = &read.inflated {
                self.the_reference_is_at = Some(where_the_reference_goes_on(&record, inflated));
            }
            return Ok(Some(StorageRead {
                at,
                bytes: read.bytes,
            }));
        }
        Ok(None)
    }

    fn move_the_reference_up_to(&mut self, at: u64) -> Result<(), InputError> {
        while let Some(reached) = self.the_reference_is_at
            && reached < at
        {
            self.the_reference_is_at = record_at(&self.document, reached)?
                .filter(|record| record.length > 0)
                .map(|record| record.end());
        }
        Ok(())
    }
}

impl<'o> StoragesLeftOut<'o> {
    pub fn of(
        document: Object<'o>,
        listed_highest_first: ChargedList<u32>,
        read_by_the_reference_highest_first: ChargedList<u64>,
    ) -> Self {
        Self {
            bytes_that_may_be_read_again: document.length(),
            document,
            next_record: Some(0),
            listed: listed_highest_first,
            read_by_the_reference: read_by_the_reference_highest_first,
            to_inflate: None,
            last_was_listed: false,
            furthest_end: 0,
        }
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        loop {
            if let Some(record) = self.to_inflate.take()
                && let Some(bytes) = storage_inflated(&self.document, &record, None, context)?.bytes
            {
                return Ok(Some(bytes));
            }
            let Some(at) = self.next_place() else {
                return Ok(None);
            };
            let record = record_at(&self.document, at)?;
            if self.next_record == Some(at) {
                self.next_record = record.as_ref().map(Record::end);
            }
            if record.is_none() && self.last_was_listed {
                name_damage(context);
            }
            let Some(record) = record.filter(|record| record.kind == STORAGE) else {
                continue;
            };
            if record.length > LARGEST_OBJECT_LEFT_UNSCANNED
                && let Some(limit) = context.no_place_beyond_the_reference()
            {
                context.reached_beyond_the_reference(limit);
                return Ok(None);
            }
            if !self.may_read(at, &record) {
                context.reached_beyond_the_reference(Limit::ExtraSize);
                continue;
            }
            let stored = (record.instance != COMPRESSED)
                .then(|| body_of(&self.document, &record))
                .flatten();
            if !self.was_read_by_the_reference(at) {
                self.to_inflate = Some(record);
            }
            if let Some(stored) = stored {
                return Ok(Some(PartBytes::Regenerable(Box::new(
                    InsideAStream::of_a_stream_handed_on(stored, context.accounts()),
                ))));
            }
        }
    }

    fn may_read(&mut self, at: u64, record: &Record) -> bool {
        let end = record.end().min(self.document.length());
        let read_again = self.furthest_end.min(end).saturating_sub(at);
        self.furthest_end = self.furthest_end.max(end);
        let left = self.bytes_that_may_be_read_again.checked_sub(read_again);
        self.bytes_that_may_be_read_again = left.unwrap_or(0);
        left.is_some()
    }

    fn next_place(&mut self) -> Option<u64> {
        let listed = self.next_listed();
        let at = match (self.next_record, listed) {
            (Some(record), Some(listed)) => record.min(listed),
            (record, listed) => record.or(listed)?,
        };
        self.last_was_listed = listed == Some(at);
        while self.next_listed().is_some_and(|listed| listed <= at) {
            self.listed.pop();
        }
        Some(at)
    }

    fn next_listed(&self) -> Option<u64> {
        self.listed.as_slice().last().map(|at| u64::from(*at))
    }

    fn was_read_by_the_reference(&mut self, at: u64) -> bool {
        let read = &mut self.read_by_the_reference;
        while read.as_slice().last().is_some_and(|read| *read < at) {
            read.pop();
        }
        read.as_slice().last() == Some(&at)
    }
}

struct ReadStorage<'o> {
    bytes: Option<PartBytes<'o>>,
    inflated: Option<Inflated>,
}

fn body_of<'o>(document: &Object<'o>, record: &Record) -> Option<Object<'o>> {
    let present = record
        .length
        .min(document.length().saturating_sub(record.body));
    document.window(record.body, present)
}

fn storage_inflated<'o>(
    document: &Object<'o>,
    record: &Record,
    most_kept: Option<u64>,
    context: &mut ModuleContext,
) -> Result<ReadStorage<'o>, ModuleError> {
    let nothing = |inflated| ReadStorage {
        bytes: None,
        inflated,
    };
    let Some(body) = body_of(document, record) else {
        return Ok(nothing(None));
    };
    if body.length() < record.length {
        name_damage(context);
    }
    let (Some(declared), Some(compressed)) = (
        read_within(&body, 0, INFLATED_LENGTH_BYTES)?,
        body.onward_from(INFLATED_LENGTH_BYTES),
    ) else {
        if record.instance == COMPRESSED {
            name_damage(context);
        }
        return Ok(nothing(None));
    };
    let mut production = context.produce()?;
    let inflated = match inflated(&compressed, most_kept, &mut |fresh| {
        production.write(fresh).map_err(ModuleError::Store)
    }) {
        Ok(inflated) => inflated,
        Err(error) => {
            released_unfinished(production);
            return Err(error);
        }
    };
    if let InflatedAs::PastTheMostKept { at } = inflated.ended {
        released_unfinished(production);
        let left = context.scan_bytes_left();
        context.reached(if left.is_some_and(|left| at > left) {
            Limit::LargestScan
        } else {
            Limit::LargestFile
        });
        return Ok(nothing(Some(inflated)));
    }
    let declared = u64::from(Fields::of(&declared).u32_at(0));
    let is_compressed = record.instance == COMPRESSED || production.length() > 0;
    if is_compressed
        && (production.length() != declared
            || inflated.compressed_bytes_used == 0
            || matches!(inflated.ended, InflatedAs::Damaged))
    {
        name_damage(context);
    }
    if production.length() == 0 {
        released_unfinished(production);
        return Ok(nothing(Some(inflated)));
    }
    Ok(ReadStorage {
        bytes: Some(PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::BytesOtherPartsHold,
            ended: DecodingEnd::WhereTheFormatEndsIt,
        }),
        inflated: Some(inflated),
    })
}

fn where_the_reference_goes_on(record: &Record, inflated: &Inflated) -> u64 {
    let start = record.body.saturating_add(INFLATED_LENGTH_BYTES);
    match inflated.ended {
        InflatedAs::PastTheMostKept { .. } => record.end(),
        InflatedAs::Whole | InflatedAs::OutOfInput | InflatedAs::Damaged => inflated
            .compressed_bytes_used
            .div_ceil(REFERENCE_READ_BYTES)
            .max(1)
            .saturating_mul(REFERENCE_READ_BYTES)
            .saturating_add(start)
            .min(record.end().max(start)),
    }
}

fn inflated(
    compressed: &Object<'_>,
    most_kept: Option<u64>,
    keep: &mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
) -> Result<Inflated, ModuleError> {
    let mut produced = 0u64;
    let mut inflater = DeflateDecoder::zlib(compressed.work());
    let mut used = 0u64;
    let mut fresh = Vec::with_capacity(INFLATED_STEP_BYTES);
    let ended = loop {
        let wanted = compressed
            .length()
            .saturating_sub(used)
            .min(COMPRESSED_READ_BYTES);
        if wanted == 0 {
            break InflatedAs::OutOfInput;
        }
        let Some(mut input) = read_within(compressed, used, wanted)? else {
            break InflatedAs::OutOfInput;
        };
        let used_before = used;
        let stop = loop {
            fresh.clear();
            let decoded = inflater.decode(&input, &mut fresh, INFLATED_STEP_BYTES);
            used = used.saturating_add(u64::try_from(decoded.used).unwrap_or(u64::MAX));
            input.drain(..decoded.used.min(input.len()));
            compressed.charge_decoded(fresh.len())?;
            let at = produced.saturating_add(fresh.as_slice().length());
            if most_kept.is_some_and(|most| at > most) {
                return Ok(Inflated {
                    compressed_bytes_used: used,
                    ended: InflatedAs::PastTheMostKept { at },
                });
            }
            keep(&fresh)?;
            produced = at;
            if decoded.stop != DeflateStop::OutputFull {
                break decoded.stop;
            }
        };
        match stop {
            DeflateStop::InputShort if used == used_before => break InflatedAs::OutOfInput,
            DeflateStop::OutputFull | DeflateStop::InputShort => {}
            DeflateStop::StreamEnd => break InflatedAs::Whole,
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => break InflatedAs::Damaged,
            DeflateStop::WorkSpent => return Err(ModuleError::Input(InputError::WorkSpent)),
        }
    };
    Ok(Inflated {
        compressed_bytes_used: used,
        ended,
    })
}

fn most_kept_of_a_file(context: &ModuleContext) -> Option<u64> {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    }
}

fn name_damage(context: &mut ModuleContext) {
    if context.content_the_reference_passes_over_is_scanned() {
        context.reached_beyond_the_reference(Limit::DamagedStructure);
    }
}

fn the_reference_keeps_the_storages(
    document: &Object<'_>,
    most_kept: Option<u64>,
) -> Result<bool, ModuleError> {
    let mut at = 0u64;
    while let Some(record) = record_at(document, at)? {
        if record.length == 0 {
            return Ok(false);
        }
        at = if record.kind == STORAGE {
            match read_through_by_the_reference(document, &record, most_kept)? {
                Some(end) => end,
                None => return Ok(false),
            }
        } else {
            record.end()
        };
    }
    Ok(true)
}

fn read_through_by_the_reference(
    document: &Object<'_>,
    record: &Record,
    most_kept: Option<u64>,
) -> Result<Option<u64>, ModuleError> {
    let start = record.body.saturating_add(INFLATED_LENGTH_BYTES);
    let Some(compressed) = document.window(
        start,
        record.end().min(document.length()).saturating_sub(start),
    ) else {
        return Ok(None);
    };
    let inflated = inflated(&compressed, most_kept, &mut |_| Ok(()))?;
    let end = where_the_reference_goes_on(record, &inflated);
    Ok((end <= document.length()).then_some(end))
}

pub fn record_at(document: &Object<'_>, at: u64) -> Result<Option<Record>, InputError> {
    let Some(header) = read_within(document, at, RECORD_HEADER_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&header);
    Ok(Some(Record {
        instance: fields.u16_at(0) >> INSTANCE_SHIFT,
        kind: fields.u16_at(2),
        body: at.saturating_add(RECORD_HEADER_BYTES),
        length: u64::from(fields.u32_at(4)),
    }))
}
