use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::mail::lines::up_to_the_first_nul;
use crate::mail::output::Output;
use crate::module::ContainerEntry;

const NAME_OF_A_PART_WITHOUT_ONE: &[u8] = b"attachment";
const BYTE_IN_PLACE_OF_ONE_NO_NAME_KEEPS: u8 = b'_';

#[derive(Debug)]
pub struct NamedOutput {
    pub output: Output,
    pub name: PartName,
}

#[derive(Debug)]
pub enum PartName {
    Fixed(&'static [u8]),
    Stated {
        name: Box<[u8]>,
        _charged: ChargedRoom,
    },
    NotHeld,
}

impl PartName {
    pub fn within(memory: &BoundedMemory, stated: Option<&[u8]>) -> Self {
        let stated = up_to_the_first_nul(stated.unwrap_or_default());
        if stated.is_empty() {
            return Self::Fixed(NAME_OF_A_PART_WITHOUT_ONE);
        }
        let bytes = u64::try_from(stated.len()).unwrap_or(u64::MAX);
        match memory.room_for(bytes) {
            Some(charged) => Self::Stated {
                name: stated.iter().map(|byte| kept_in_a_name(*byte)).collect(),
                _charged: charged,
            },
            None => Self::NotHeld,
        }
    }

    pub fn entry_of(self, length: u64) -> ContainerEntry {
        let name = match self {
            Self::Fixed(name) => Some(name.to_vec()),
            Self::Stated { name, .. } => Some(name.into_vec()),
            Self::NotHeld => None,
        };
        ContainerEntry {
            name,
            compressed_size: length,
            real_size: length,
            encrypted: false,
            position: 0,
            stated_check: None,
        }
    }
}

const fn kept_in_a_name(byte: u8) -> u8 {
    if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_') {
        byte
    } else {
        BYTE_IN_PLACE_OF_ONE_NO_NAME_KEEPS
    }
}
