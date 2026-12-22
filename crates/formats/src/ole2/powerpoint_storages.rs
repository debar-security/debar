use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{StoreError, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::limits::Limit;
use crate::little_endian::{Fields, read_within};
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;

const RECORD_HEADER_BYTES: u64 = 8;
const STORAGE: u16 = 0x1011;
const INSTANCE_SHIFT: u16 = 4;
const COMPRESSED: u16 = 1;
const INFLATED_LENGTH_BYTES: u64 = 4;
const REFERENCE_READ_BYTES: u64 = 8192;
const COMPRESSED_READ_BYTES: u64 = 16 * 1024;
const INFLATED_STEP_BYTES: usize = 64 * 1024;

pub struct PowerPointStorages<'o> {
    read_as_the_reference_reads: Option<Object<'o>>,
    read_beyond_the_reference: Option<Object<'o>>,
    at: u64,
    the_reference_is_at: Option<u64>,
    stored_beside_what_it_inflates_to: Option<Storage<'o>>,
}

struct Record {
    instance: u16,
    kind: u16,
    body: u64,
    length: u64,
}

impl Record {
    const fn end(&self) -> u64 {
        self.body.saturating_add(self.length)
    }
}

pub struct Storage<'o> {
    pub bytes: PartBytes<'o>,
    pub found_by: FoundBy,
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

impl<'o> PowerPointStorages<'o> {
    pub fn of(
        document: Object<'o>,
        read_beyond_the_reference: Option<Object<'o>>,
        context: &ModuleContext,
    ) -> Result<Self, ModuleError> {
        let the_reference_is_at =
            the_reference_keeps_the_storages(&document, most_kept_of_a_file(context))?.then_some(0);
        Ok(Self {
            read_as_the_reference_reads: Some(document),
            read_beyond_the_reference,
            at: 0,
            the_reference_is_at,
            stored_beside_what_it_inflates_to: None,
        })
    }

    pub const fn the_reference_never_reads(document: Object<'o>) -> Self {
        Self {
            read_as_the_reference_reads: None,
            read_beyond_the_reference: Some(document),
            at: 0,
            the_reference_is_at: None,
            stored_beside_what_it_inflates_to: None,
        }
    }

    const fn reads_for(&self) -> FoundBy {
        match self.the_reference_is_at {
            Some(_) => FoundBy::TheReference,
            None => FoundBy::DebarAlone,
        }
    }

    fn read_for(&self, found_by: FoundBy) -> Option<&Object<'o>> {
        match found_by {
            FoundBy::TheReference => self.read_as_the_reference_reads.as_ref(),
            FoundBy::DebarAlone => self.read_beyond_the_reference.as_ref(),
        }
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<Storage<'o>>, ModuleError> {
        loop {
            if let Some(storage) = self.stored_beside_what_it_inflates_to.take() {
                return Ok(Some(storage));
            }
            let working_for = self.reads_for();
            let Some(document) = self.read_for(working_for).cloned() else {
                return Ok(None);
            };
            let record = match record_at(&document, self.at) {
                Ok(Some(record)) => record,
                Ok(None) => return Ok(None),
                Err(error) => {
                    self.stopped_for_want_of_work(working_for, error.into(), context)?;
                    continue;
                }
            };
            self.move_the_reference_up_to(self.at)?;
            let found_by = if self.the_reference_is_at == Some(self.at) {
                self.the_reference_is_at = Some(record.end());
                FoundBy::TheReference
            } else {
                FoundBy::DebarAlone
            };
            self.at = record.end();
            if record.kind != STORAGE {
                continue;
            }
            if found_by == FoundBy::DebarAlone
                && record.length > LARGEST_OBJECT_LEFT_UNSCANNED
                && let Some(limit) = context.no_place_beyond_the_reference()
            {
                if self.read_beyond_the_reference.take().is_some() {
                    context.reached_beyond_the_reference(limit);
                }
                continue;
            }
            if record.instance != COMPRESSED {
                self.stored_beside_what_it_inflates_to = self.stored(&record);
            }
            match self.inflated(&record, found_by, context) {
                Ok(None) => {}
                Ok(found) => return Ok(found),
                Err(error) => self.stopped_for_want_of_work(found_by, error, context)?,
            }
        }
    }

    fn stopped_for_want_of_work(
        &mut self,
        working_for: FoundBy,
        error: ModuleError,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if working_for == FoundBy::TheReference
            || !matches!(error, ModuleError::Input(InputError::WorkSpent))
            || context.scan_stopped()
        {
            return Err(error);
        }
        context.reached_beyond_the_reference(Limit::AddedScanTime);
        self.read_beyond_the_reference = None;
        Ok(())
    }

    fn move_the_reference_up_to(&mut self, at: u64) -> Result<(), InputError> {
        while let (Some(reached), Some(document)) =
            (self.the_reference_is_at, &self.read_as_the_reference_reads)
            && reached < at
        {
            self.the_reference_is_at = record_at(document, reached)?
                .filter(|record| record.length > 0)
                .map(|record| record.end());
        }
        Ok(())
    }

    fn body_of(&self, record: &Record, found_by: FoundBy) -> Option<Object<'o>> {
        let document = self.read_for(found_by)?;
        let present = record
            .length
            .min(document.length().saturating_sub(record.body));
        document.window(record.body, present)
    }

    fn stored(&self, record: &Record) -> Option<Storage<'o>> {
        let body = self.body_of(record, FoundBy::DebarAlone)?;
        Some(Storage {
            bytes: PartBytes::Regenerable(Box::new(body)),
            found_by: FoundBy::DebarAlone,
        })
    }

    fn inflated(
        &mut self,
        record: &Record,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Option<Storage<'o>>, ModuleError> {
        let Some(body) = self.body_of(record, found_by) else {
            return Ok(None);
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
            return Ok(None);
        };
        let (production, most_kept) = match found_by {
            FoundBy::TheReference => (context.produce(), most_kept_of_a_file(context)),
            FoundBy::DebarAlone => (context.produce_beyond_the_reference(), None),
        };
        let mut production = match production {
            Ok(production) => production,
            Err(refused) => return left_out(found_by, refused, context),
        };
        let inflated = match inflated(&compressed, most_kept, &mut |fresh| {
            production.write(fresh).map_err(ModuleError::Store)
        }) {
            Ok(inflated) => inflated,
            Err(ModuleError::Store(refused)) => {
                released_unfinished(production);
                return left_out(found_by, refused, context);
            }
            Err(error) => return Err(error),
        };
        if found_by == FoundBy::TheReference {
            self.the_reference_is_at = Some(where_the_reference_goes_on(record, &inflated));
        }
        if let InflatedAs::PastTheMostKept { at } = inflated.ended {
            released_unfinished(production);
            let left = context.scan_bytes_left();
            context.reached(if left.is_some_and(|left| at > left) {
                Limit::LargestScan
            } else {
                Limit::LargestFile
            });
            return Ok(None);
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
            return Ok(None);
        }
        Ok(Some(Storage {
            bytes: PartBytes::Kept(production.finished()),
            found_by,
        }))
    }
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

fn left_out<'o>(
    found_by: FoundBy,
    refused: StoreError,
    context: &mut ModuleContext,
) -> Result<Option<Storage<'o>>, ModuleError> {
    match (found_by, refused) {
        (FoundBy::DebarAlone, StoreError::Refused(limit)) => {
            context.reached_beyond_the_reference(limit);
            Ok(None)
        }
        (_, refused) => Err(ModuleError::Store(refused)),
    }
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

fn record_at(document: &Object<'_>, at: u64) -> Result<Option<Record>, InputError> {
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
