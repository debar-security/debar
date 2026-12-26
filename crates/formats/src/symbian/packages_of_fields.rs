use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::everything_in;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::gaps::{Gaps, holds_more_than_padding, scanned_by_debar_alone};
use crate::limits::Limit;
use crate::little_endian::{Fields, read_within};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, PartSource};
use crate::object::Object;
use crate::symbian::IDENTIFIER_BYTES;
use crate::symbian::carried_files::{
    counts_as_read, unpacked_as_the_format_defines, unread_scanned,
};

const THE_PACKAGE: u32 = 0;
const CONTENTS: u32 = 12;
const ARRAY: u32 = 2;
const PACKED: u32 = 3;
const DATA: u32 = 30;
const DATA_UNIT: u32 = 31;
const FILE_DATA: u32 = 32;
const CHECK_OF_THE_CONTROLLER: u32 = 34;
const CHECK_OF_THE_DATA: u32 = 35;
const CHECK_BYTES: u64 = 2;
const DEEPEST_FIELD: usize = 16;
const KIND_BYTES: u64 = 4;
const LENGTH_BYTES: u64 = 4;
const LONG_LENGTH: u32 = 1 << 31;
const PACKED_HEADER_BYTES: u64 = 12;
const PADDED_TO: u64 = 4;
const UNITS_FOR_A_FIELD: u64 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Within {
    at: u64,
    end: u64,
    holder: u32,
    elements_are: Option<u32>,
}

const fn may_hold(holder: u32, kind: u32) -> bool {
    matches!(
        (holder, kind),
        (THE_PACKAGE, CONTENTS)
            | (
                CONTENTS,
                CHECK_OF_THE_CONTROLLER | CHECK_OF_THE_DATA | PACKED | DATA
            )
            | (DATA | DATA_UNIT, ARRAY)
            | (FILE_DATA, PACKED)
    )
}

const fn elements_of_the_array_in(holder: u32) -> u32 {
    if holder == DATA { DATA_UNIT } else { FILE_DATA }
}

struct Field {
    holder: u32,
    kind: u32,
    value: ObjectWindow,
    declared: u64,
}

pub struct PackageOfFields<'o> {
    object: Object<'o>,
    within: Vec<Within>,
    unread: Option<Gaps>,
    handed_on: Option<ObjectWindow>,
}

impl<'o> PackageOfFields<'o> {
    pub fn opened(object: Object<'o>, context: &mut ModuleContext) -> Self {
        let after_the_identifiers = object.length().saturating_sub(IDENTIFIER_BYTES);
        if after_the_identifiers <= LARGEST_OBJECT_LEFT_UNSCANNED {
            context.reached_silently(Limit::DamagedStructure);
        }
        counts_as_read(
            ObjectWindow {
                offset: 0,
                length: IDENTIFIER_BYTES,
            },
            context,
        );
        Self {
            within: vec![Within {
                at: IDENTIFIER_BYTES,
                end: object.length(),
                holder: THE_PACKAGE,
                elements_are: None,
            }],
            object,
            unread: None,
            handed_on: None,
        }
    }

    fn word_at(&self, at: u64, end: u64) -> Result<Option<u32>, InputError> {
        if at.saturating_add(LENGTH_BYTES) > end {
            return Ok(None);
        }
        Ok(read_within(&self.object, at, LENGTH_BYTES)?.map(|word| Fields::of(&word).u32_at(0)))
    }

    fn field_at(&self, within: Within) -> Result<Option<Field>, InputError> {
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_FIELD)?;
        let (kind, length_at) = match within.elements_are {
            Some(kind) => (Some(kind), within.at),
            None => (
                self.word_at(within.at, within.end)?,
                within.at.saturating_add(KIND_BYTES),
            ),
        };
        let (Some(kind), Some(length)) = (kind, self.word_at(length_at, within.end)?) else {
            return Ok(None);
        };
        let mut starts_at = length_at.saturating_add(LENGTH_BYTES);
        let mut declared = u64::from(length);
        if length & LONG_LENGTH != 0 {
            let Some(high) = self.word_at(starts_at, within.end)? else {
                return Ok(None);
            };
            declared = u64::from(length & !LONG_LENGTH) | u64::from(high) << 31;
            starts_at = starts_at.saturating_add(LENGTH_BYTES);
        }
        Ok(Some(Field {
            holder: within.holder,
            kind,
            value: ObjectWindow {
                offset: starts_at,
                length: declared.min(within.end.saturating_sub(starts_at)),
            },
            declared,
        }))
    }

    fn next_field(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(within) = self.within.last().copied() else {
            self.unread = Some(Gaps::in_the_window(everything_in(&self.object)));
            return Ok(None);
        };
        if within.at >= within.end {
            self.within.pop();
            return Ok(None);
        }
        let Some(field) = self
            .field_at(within)?
            .filter(|field| within.elements_are.is_some() || may_hold(field.holder, field.kind))
        else {
            let left = ObjectWindow {
                offset: within.at,
                length: within.end.saturating_sub(within.at),
            };
            if within.holder == THE_PACKAGE && left.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
                counts_as_read(left, context);
            } else {
                context.reached_silently(Limit::DamagedStructure);
            }
            self.within.pop();
            return Ok(None);
        };
        counts_as_read(
            ObjectWindow {
                offset: within.at,
                length: field.value.offset.saturating_sub(within.at),
            },
            context,
        );
        if field.value.length < field.declared {
            context.reached_silently(Limit::DamagedStructure);
        }
        if let Some(last) = self.within.last_mut() {
            last.at = field
                .value
                .end()
                .checked_next_multiple_of(PADDED_TO)
                .unwrap_or(u64::MAX);
        }
        self.value_read(&field, context)
    }

    fn value_read(
        &mut self,
        field: &Field,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let value = field.value;
        match field.kind {
            CONTENTS | DATA | DATA_UNIT | FILE_DATA => {
                self.read_within_the_field(value, field.kind, None, context);
                Ok(None)
            }
            ARRAY => {
                let Some(kind) = self.word_at(value.offset, value.end())? else {
                    return Ok(None);
                };
                counts_as_read(
                    ObjectWindow {
                        offset: value.offset,
                        length: KIND_BYTES,
                    },
                    context,
                );
                if kind != elements_of_the_array_in(field.holder) {
                    context.reached_silently(Limit::DamagedStructure);
                    return Ok(None);
                }
                let elements = ObjectWindow {
                    offset: value.offset.saturating_add(KIND_BYTES),
                    length: value.length.saturating_sub(KIND_BYTES),
                };
                self.read_within_the_field(elements, field.holder, Some(kind), context);
                Ok(None)
            }
            PACKED => self.file_scanned(value, context),
            CHECK_OF_THE_CONTROLLER | CHECK_OF_THE_DATA if field.declared == CHECK_BYTES => {
                counts_as_read(value, context);
                Ok(None)
            }
            _ => {
                context.reached_silently(Limit::DamagedStructure);
                Ok(None)
            }
        }
    }

    fn read_within_the_field(
        &mut self,
        value: ObjectWindow,
        holder: u32,
        elements_are: Option<u32>,
        context: &mut ModuleContext,
    ) {
        if self.within.len() >= DEEPEST_FIELD {
            context.reached_silently(Limit::DamagedStructure);
            return;
        }
        self.within.push(Within {
            at: value.offset,
            end: value.end(),
            holder,
            elements_are,
        });
    }

    fn file_scanned(
        &mut self,
        value: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if value.length < PACKED_HEADER_BYTES {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(None);
        }
        let header = read_within(&self.object, value.offset, PACKED_HEADER_BYTES)?;
        let header = header.unwrap_or_default();
        let fields = Fields::of(&header);
        let declared = u64::from(fields.u32_at(4)) | u64::from(fields.u32_at(8)) << 32;
        counts_as_read(
            ObjectWindow {
                offset: value.offset,
                length: PACKED_HEADER_BYTES,
            },
            context,
        );
        let data = ObjectWindow {
            offset: value.offset.saturating_add(PACKED_HEADER_BYTES),
            length: value.length.saturating_sub(PACKED_HEADER_BYTES),
        };
        if data.length == 0 {
            if declared > 0 {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(None);
        }
        self.handed_on = Some(data);
        match fields.u32_at(0) {
            1 => unpacked_as_the_format_defines(&self.object, data, Some(declared), context)
                .map(Some),
            how => {
                if how != 0 || declared != data.length {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if data.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
                    counts_as_read(data, context);
                    return Ok(None);
                }
                Ok(Some(scanned_by_debar_alone(data)))
            }
        }
    }
}

impl<'o> PartSource<'o> for PackageOfFields<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(refused) = self.handed_on.take()
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            counts_as_read(refused, context);
        }
        loop {
            let output = match &mut self.unread {
                None => self.next_field(context)?,
                Some(gaps) => {
                    let Some(gap) = gaps.next(context)? else {
                        return Ok(None);
                    };
                    if gap.length > LARGEST_OBJECT_LEFT_UNSCANNED
                        && holds_more_than_padding(&self.object, gap)?
                    {
                        context.reached_silently(Limit::DamagedStructure);
                        self.handed_on = Some(gap);
                        Some(unread_scanned(&self.object, gap, context)?)
                    } else {
                        counts_as_read(gap, context);
                        None
                    }
                }
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}
