use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::NamesOfMailParts;
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::module::ContainerEntry;

const NAME_OF_A_PART_WITHOUT_ONE: &[u8] = b"attachment";
const BYTE_IN_PLACE_OF_ONE_NO_NAME_KEEPS: u8 = b'_';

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
    fn within(memory: &BoundedMemory, stated: Option<&[u8]>) -> Self {
        let stated = stated.unwrap_or_default();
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

    fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            Self::Fixed(name) => Some(name.to_vec()),
            Self::Stated { name, .. } => Some(name.into_vec()),
            Self::NotHeld => None,
        }
    }
}

pub struct NamesHeld {
    memory: BoundedMemory,
    names: Option<ChargedList<PartName>>,
    bytes_of_the_names: u64,
    no_place_for_another: bool,
}

impl NamesHeld {
    pub fn within(memory: &BoundedMemory, names: NamesOfMailParts) -> Self {
        Self {
            memory: memory.clone(),
            names: match names {
                NamesOfMailParts::Tested => Some(ChargedList::within(memory)),
                NamesOfMailParts::NotTested => None,
            },
            bytes_of_the_names: 0,
            no_place_for_another: false,
        }
    }

    pub const fn are_wanted(&self) -> bool {
        self.names.is_some()
    }

    #[must_use]
    pub fn held_as_stated(&mut self, stated: Option<&[u8]>) -> bool {
        let name = PartName::within(&self.memory, stated);
        self.held(name)
    }

    #[must_use]
    pub fn held(&mut self, name: PartName) -> bool {
        let Some(names) = &mut self.names else {
            return true;
        };
        let room_for_the_name = !matches!(name, PartName::NotHeld);
        if let PartName::Stated { name, .. } = &name {
            self.bytes_of_the_names = self
                .bytes_of_the_names
                .saturating_add(u64::try_from(name.len()).unwrap_or(u64::MAX));
        }
        self.no_place_for_another = self.no_place_for_another || !names.pushed(name);
        room_for_the_name && !self.no_place_for_another
    }

    #[must_use]
    pub const fn would_give_back(&self, bytes: u64) -> bool {
        self.names.is_some() && self.bytes_of_the_names >= bytes
    }

    #[must_use]
    pub fn give_way(&mut self) -> bool {
        self.names.take().is_some()
    }

    pub fn in_order(self) -> Option<ChargedItems<PartName>> {
        self.names.map(ChargedList::into_items)
    }
}

pub fn entry_of_a_part(name: Option<PartName>, length: u64) -> ContainerEntry {
    ContainerEntry {
        name: name.and_then(PartName::into_bytes),
        compressed_size: length,
        real_size: length,
        encrypted: false,
        position: 0,
        stated_check: None,
    }
}

const fn kept_in_a_name(byte: u8) -> u8 {
    if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_') {
        byte
    } else {
        BYTE_IN_PLACE_OF_ONE_NO_NAME_KEEPS
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{NamesHeld, PartName};
    use crate::context::NamesOfMailParts;
    use crate::held_bytes::BoundedMemory;

    #[test]
    fn no_name_is_held_behind_one_the_list_had_no_place_for() {
        let memory = BoundedMemory::bounded_by(Some(1000));
        let mut names = NamesHeld::within(&memory, NamesOfMailParts::Tested);
        let mut held = 0usize;
        let taken_by_something_else = memory.room_for(1000 - 4 * size_of_name()).unwrap();
        while names.held(PartName::Fixed(b"first")) {
            held += 1;
        }
        assert_eq!(held, 4);
        drop(taken_by_something_else);

        assert!(!names.held(PartName::Fixed(b"later")));

        assert_eq!(names.in_order().unwrap().count(), held);
    }

    fn size_of_name() -> u64 {
        u64::try_from(size_of::<PartName>()).unwrap()
    }
}
