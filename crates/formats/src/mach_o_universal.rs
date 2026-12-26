use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::context::{ModuleContext, PartOutcome};
use crate::executable_layout::header_fields::{ByteOrder, HeaderFields};
use crate::facts::LeftByASwitch;
use crate::formats::Format;
use crate::little_endian::read_within;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct MachOUniversalBinaries;

pub static MACH_O_UNIVERSAL_BINARIES: MachOUniversalBinaries = MachOUniversalBinaries;

pub const FORMAT: Format = Format {
    name: "mach_o_universal",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&MACH_O_UNIVERSAL_BINARIES],
    ends: WhereItEnds::NotTold {
        because: "a program carries data of its own behind itself",
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::MachOUniversal];

#[expect(clippy::unnecessary_wraps)]
const fn mach_o_universal_binary_left_unopened(
    _: &Object<'_>,
) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::MachOUniversalBinary))
}
const FAT_HEADER_BYTES: u64 = 8;
const SLICE_COUNT_AT: usize = 4;
const MOST_SLICES: u32 = 32;
const SLICE_ENTRY_BYTES: u64 = 20;
const SLICE_OFFSET_AT: usize = 8;
const SLICE_SIZE_AT: usize = 12;
const SIZE_OF_THE_REST: u32 = 0;

impl FormatModule for MachOUniversalBinaries {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "Mach-O universal",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::MachOParsing,
            left_unopened_when_off: mach_o_universal_binary_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Slices {
            object,
            slice_count: None,
            next_slice: 0,
            awaiting_the_slice: false,
            finished: false,
        }))
    }
}

struct Slices<'o> {
    object: Object<'o>,
    slice_count: Option<u32>,
    next_slice: u32,
    awaiting_the_slice: bool,
    finished: bool,
}

enum Entry {
    Slice { offset: u64, length: u64 },
    BeyondTheEnd,
}

impl<'o> PartSource<'o> for Slices<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_slice)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.finished = true;
        }
        if self.finished {
            return Ok(None);
        }
        let result = self.next_slice_bytes();
        if !matches!(result, Ok(Some(_))) {
            self.finished = true;
        }
        Ok(result?.map(|bytes| {
            self.awaiting_the_slice = true;
            ModuleOutput::Part(Part {
                bytes,
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            })
        }))
    }
}

impl<'o> Slices<'o> {
    fn next_slice_bytes(&mut self) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let slice_count = if let Some(count) = self.slice_count {
            count
        } else {
            let count = self.declared_slice_count()?;
            self.slice_count = Some(count);
            count
        };
        while self.next_slice < slice_count {
            let index = self.next_slice;
            self.next_slice = index.saturating_add(1);
            match self.entry(index)? {
                Entry::Slice { offset, length } => {
                    return Ok(Some(PartBytes::Window { offset, length }));
                }
                Entry::BeyondTheEnd => {}
            }
        }
        Ok(None)
    }

    fn declared_slice_count(&self) -> Result<u32, ModuleError> {
        let header = read_within(&self.object, 0, FAT_HEADER_BYTES)?;
        let count = header
            .and_then(|header| HeaderFields::of(&header, ByteOrder::Big).u32_at(SLICE_COUNT_AT));
        count
            .filter(|count| *count <= MOST_SLICES)
            .ok_or(ModuleError::Damaged { at: 0 })
    }

    fn entry(&self, index: u32) -> Result<Entry, ModuleError> {
        let at =
            FAT_HEADER_BYTES.saturating_add(SLICE_ENTRY_BYTES.saturating_mul(u64::from(index)));
        let end_of_the_entry = at.saturating_add(SLICE_ENTRY_BYTES);
        let fields = read_within(&self.object, at, SLICE_ENTRY_BYTES)?;
        let declared = fields.as_deref().and_then(|bytes| {
            let fields = HeaderFields::of(bytes, ByteOrder::Big);
            Some((
                fields.u32_at(SLICE_OFFSET_AT)?,
                fields.u32_at(SLICE_SIZE_AT)?,
            ))
        });
        let Some((offset, size)) = declared else {
            return Err(ModuleError::Damaged { at });
        };
        let offset = u64::from(offset);
        if offset < end_of_the_entry {
            return Err(ModuleError::Damaged { at });
        }
        let Some(rest) = self
            .object
            .length()
            .checked_sub(offset)
            .filter(|rest| *rest > 0)
        else {
            return Ok(Entry::BeyondTheEnd);
        };
        let length = if size == SIZE_OF_THE_REST {
            rest
        } else {
            u64::from(size).min(rest)
        };
        Ok(Entry::Slice { offset, length })
    }
}
