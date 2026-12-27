use super::instructions::each;

const INSTRUCTIONS_FOR_A_RESOURCE_FIELD_FOUND: u64 = 250;
const INSTRUCTIONS_FOR_A_RESOURCE_ADDRESS_FOUND: u64 = 100;
const INSTRUCTIONS_FOR_A_RESOURCE_ENTRY_LISTED: u64 = 40;
const INSTRUCTIONS_FOR_A_RESOURCE_RECORD_KEPT: u64 = 240;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_RESOURCE_NAME: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceWork {
    FieldFound,
    AddressFound,
    EntriesListed { entries: u64 },
    RecordsKept { records: usize },
    NameRead { bytes: u64 },
}

impl ResourceWork {
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::FieldFound => INSTRUCTIONS_FOR_A_RESOURCE_FIELD_FOUND,
            Self::AddressFound => INSTRUCTIONS_FOR_A_RESOURCE_ADDRESS_FOUND,
            Self::EntriesListed { entries } => {
                entries.saturating_mul(INSTRUCTIONS_FOR_A_RESOURCE_ENTRY_LISTED)
            }
            Self::RecordsKept { records } => each(records, INSTRUCTIONS_FOR_A_RESOURCE_RECORD_KEPT),
            Self::NameRead { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_RESOURCE_NAME)
            }
        }
    }
}
