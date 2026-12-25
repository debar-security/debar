use crate::iso_9660::structures_used::StructureRead;
use crate::little_endian::Fields;
use crate::udf::descriptor_tags::{EXTENDED_FILE_ENTRY, FILE_ENTRY};
use crate::udf::extended_attributes::used_among;

pub const DIRECTORY: u8 = 4;
pub const STREAM_DIRECTORY: u8 = 13;
pub const VIRTUAL_TABLE: u8 = 248;

const STRATEGY_AT: usize = 20;
const STRATEGY_OF_ENTRIES_WRITTEN_AGAIN: u16 = 4096;
const KIND_AT: usize = 27;
const FLAGS_AT: usize = 34;
const CONTENT_LENGTH_AT: usize = 56;
const HIGH_HALF_AFTER: usize = 4;
const ATTRIBUTES_AT_IN_AN_ENTRY: usize = 112;
const LENGTHS_AT_IN_AN_ENTRY: usize = 168;
const ATTRIBUTES_AT_IN_AN_EXTENDED_ONE: usize = 136;
const STREAMS_AT_IN_AN_EXTENDED_ONE: usize = 152;
const LENGTHS_AT_IN_AN_EXTENDED_ONE: usize = 208;
const BYTES_OF_THE_TWO_LENGTHS: usize = 8;
const CHECKPOINT_AT_IN_AN_ENTRY: usize = 108;
const CHECKPOINT_AT_IN_AN_EXTENDED_ONE: usize = 128;
const ONLY_CHECKPOINT: u32 = 1;
const LENGTH_BYTES: usize = 4;
const LENGTH_BITS: u32 = 0x3fff_ffff;
const SHORT_DESCRIPTOR_BYTES: usize = 8;
pub const LONG_DESCRIPTOR_BYTES: usize = 16;
const EXTENDED_DESCRIPTOR_BYTES: usize = 20;
const LONG_DESCRIPTOR_IN_AN_EXTENDED_ONE_AT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub block: u32,
    pub partition: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    AsStored,
    NotWritten,
    MoreDescriptors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocationDescriptor {
    pub length: u32,
    pub place: Place,
    pub recorded: Recorded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Short,
    Long,
    Extended,
    ContentItself,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEntry {
    pub kind: u8,
    pub form: Form,
    pub is_followed_by_a_later_one: bool,
    pub content_length: u64,
    pub attributes: AllocationDescriptor,
    pub streams: Option<AllocationDescriptor>,
    attributes_stated_at: usize,
    streams_stated_at: Option<usize>,
    pub attributes_kept_at: usize,
    pub descriptors_at: usize,
    pub descriptors_length: usize,
}

impl Place {
    pub fn key(self) -> u64 {
        u64::from(self.partition) << 32 | u64::from(self.block)
    }
}

impl AllocationDescriptor {
    pub fn long_at(bytes: &[u8], at: usize) -> Self {
        let fields = Fields::of(bytes);
        Self::of(
            fields.u32_at(at),
            Place {
                block: fields.u32_at(at.saturating_add(4)),
                partition: fields.u16_at(at.saturating_add(8)),
            },
        )
    }

    pub const fn of(length: u32, place: Place) -> Self {
        Self {
            length: length & LENGTH_BITS,
            place,
            recorded: match length >> 30 {
                0 => Recorded::AsStored,
                3 => Recorded::MoreDescriptors,
                _ => Recorded::NotWritten,
            },
        }
    }
}

impl Form {
    const fn of(flags: u16) -> Self {
        match flags & 7 {
            0 => Self::Short,
            1 => Self::Long,
            2 => Self::Extended,
            3 => Self::ContentItself,
            _ => Self::Unknown,
        }
    }

    pub const fn descriptor_bytes(self) -> Option<usize> {
        match self {
            Self::Short => Some(SHORT_DESCRIPTOR_BYTES),
            Self::Long => Some(LONG_DESCRIPTOR_BYTES),
            Self::Extended => Some(EXTENDED_DESCRIPTOR_BYTES),
            Self::ContentItself | Self::Unknown => None,
        }
    }

    pub fn descriptor_of(self, stored: &[u8], partition: u16) -> AllocationDescriptor {
        let fields = Fields::of(stored);
        match self {
            Self::Long => AllocationDescriptor::long_at(stored, 0),
            Self::Extended => {
                let place =
                    AllocationDescriptor::long_at(stored, LONG_DESCRIPTOR_IN_AN_EXTENDED_ONE_AT);
                AllocationDescriptor::of(fields.u32_at(0), place.place)
            }
            Self::Short | Self::ContentItself | Self::Unknown => AllocationDescriptor::of(
                fields.u32_at(0),
                Place {
                    block: fields.u32_at(4),
                    partition,
                },
            ),
        }
    }
}

impl FileEntry {
    pub fn of(identifier: u16, stored: &[u8]) -> Option<Self> {
        let fields = Fields::of(stored);
        let (attributes_at, streams_at, lengths_at) = match identifier {
            FILE_ENTRY => (ATTRIBUTES_AT_IN_AN_ENTRY, None, LENGTHS_AT_IN_AN_ENTRY),
            EXTENDED_FILE_ENTRY => (
                ATTRIBUTES_AT_IN_AN_EXTENDED_ONE,
                Some(STREAMS_AT_IN_AN_EXTENDED_ONE),
                LENGTHS_AT_IN_AN_EXTENDED_ONE,
            ),
            _ => return None,
        };
        let low = u64::from(fields.u32_at(CONTENT_LENGTH_AT));
        let high = u64::from(fields.u32_at(CONTENT_LENGTH_AT.saturating_add(HIGH_HALF_AFTER)));
        let stored_length = |at: usize| usize::try_from(fields.u32_at(at)).unwrap_or(usize::MAX);
        Some(Self {
            kind: stored.get(KIND_AT).copied().unwrap_or(0),
            form: Form::of(fields.u16_at(FLAGS_AT)),
            is_followed_by_a_later_one: fields.u16_at(STRATEGY_AT)
                == STRATEGY_OF_ENTRIES_WRITTEN_AGAIN,
            content_length: high << 32 | low,
            attributes: AllocationDescriptor::long_at(stored, attributes_at),
            streams: streams_at.map(|at| AllocationDescriptor::long_at(stored, at)),
            attributes_stated_at: attributes_at,
            streams_stated_at: streams_at,
            attributes_kept_at: lengths_at.saturating_add(BYTES_OF_THE_TWO_LENGTHS),
            descriptors_at: lengths_at
                .saturating_add(BYTES_OF_THE_TWO_LENGTHS)
                .saturating_add(stored_length(lengths_at)),
            descriptors_length: stored_length(lengths_at.saturating_add(4)),
        })
    }

    pub const fn is_a_directory(&self) -> bool {
        matches!(self.kind, DIRECTORY | STREAM_DIRECTORY)
    }

    pub fn structure_read<'b>(&self, stored: &'b [u8]) -> StructureRead<'b> {
        let end = match self.form {
            Form::ContentItself | Form::Unknown => self.descriptors_at,
            Form::Short | Form::Long | Form::Extended => {
                self.descriptors_at.saturating_add(self.descriptors_length)
            }
        }
        .min(stored.len());
        let mut structure = StructureRead::of(stored.get(..end).unwrap_or_default())
            .using(0..FLAGS_AT.saturating_add(2))
            .using(CONTENT_LENGTH_AT..CONTENT_LENGTH_AT.saturating_add(8));
        for at in [self.attributes_stated_at]
            .into_iter()
            .chain(self.streams_stated_at)
        {
            let states_an_extent = Fields::of(stored).u32_at(at) & LENGTH_BITS != 0;
            let used = if states_an_extent {
                LONG_DESCRIPTOR_BYTES
            } else {
                LENGTH_BYTES
            };
            structure.used(at..at.saturating_add(used));
        }
        let checkpoint_at = if self.streams_stated_at.is_some() {
            CHECKPOINT_AT_IN_AN_EXTENDED_ONE
        } else {
            CHECKPOINT_AT_IN_AN_ENTRY
        };
        if Fields::of(stored).u32_at(checkpoint_at) == ONLY_CHECKPOINT {
            structure.used(checkpoint_at..checkpoint_at.saturating_add(LENGTH_BYTES));
        }
        let lengths_at = self
            .attributes_kept_at
            .saturating_sub(BYTES_OF_THE_TWO_LENGTHS);
        structure.used(lengths_at..self.attributes_kept_at);
        let attributes = stored
            .get(self.attributes_kept_at..self.descriptors_at.min(end))
            .unwrap_or_default();
        for used in used_among(attributes) {
            let from = |at: usize| self.attributes_kept_at.saturating_add(at);
            structure.used(from(used.start)..from(used.end));
        }
        structure
    }

    pub fn descriptors_in<'b>(&self, stored: &'b [u8]) -> Option<&'b [u8]> {
        let end = self.descriptors_at.checked_add(self.descriptors_length)?;
        stored.get(self.descriptors_at..end)
    }
}
