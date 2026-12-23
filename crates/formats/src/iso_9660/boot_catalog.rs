use debar_platform::input::InputError;

use crate::iso_9660::files_listed::{Around, FilesListed};
use crate::iso_9660::placement::Descriptor;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::little_endian::Fields;
use crate::object::Object;

const BOOT_SYSTEM: &[u8] = b"EL TORITO SPECIFICATION";
const BOOT_SYSTEM_AT: usize = 7;
const CATALOG_BLOCK_AT: usize = 71;
const BOOT_RECORD: u8 = 0;
const VALIDATION_ENTRY: u8 = 1;
const VALIDATION_KEY_AT: usize = 30;
const VALIDATION_KEY: [u8; 2] = [0x55, 0xaa];
const CATALOG_BYTES_READ: usize = 2048;
const ENTRY_BYTES: usize = 32;
const EMULATED_MEDIUM_AT: usize = 1;
const SECTORS_AT: usize = 6;
const BLOCK_AT: usize = 8;
const SECTION_HEADERS: [u8; 2] = [0x90, 0x91];
const EXTENSION: u8 = 0x44;
const KIND_OF_MEDIUM: u8 = 0x0f;
const VIRTUAL_SECTOR_BYTES: u64 = 512;
const FLOPPY_BYTES: [(u8, u64); 3] = [(1, 1_228_800), (2, 1_474_560), (3, 2_949_120)];

pub struct BootCatalog {
    entries: [u8; CATALOG_BYTES_READ],
}

#[derive(Debug, Clone, Copy)]
pub struct BootImage {
    pub is_the_first: bool,
    block: u32,
    emulated_medium: u8,
    sectors_loaded: u16,
}

impl BootCatalog {
    pub fn block_named_by(descriptor: &Descriptor) -> Option<u32> {
        let names_the_system = descriptor
            .0
            .get(BOOT_SYSTEM_AT..)
            .is_some_and(|named| named.starts_with(BOOT_SYSTEM));
        let block = Fields::of(&descriptor.0).u32_at(CATALOG_BLOCK_AT);
        (names_the_system || (descriptor.kind() == BOOT_RECORD && block != 0)).then_some(block)
    }

    pub fn read(
        object: &Object<'_>,
        volume: &Volume,
        block: u32,
    ) -> Result<Option<Self>, InputError> {
        let mut entries = [0u8; CATALOG_BYTES_READ];
        let address = volume.address_of(u64::from(block));
        let was_read = volume.read_at_the_address(address, &mut entries, object)?;
        let catalog = Self { entries };
        Ok((was_read && catalog.begins_as_one()).then_some(catalog))
    }

    fn begins_as_one(&self) -> bool {
        let key = self
            .entries
            .get(VALIDATION_KEY_AT..)
            .and_then(|key| key.first_chunk());
        self.entries.first() == Some(&VALIDATION_ENTRY) || key == Some(&VALIDATION_KEY)
    }

    pub fn goes_on_past_what_was_read(&self) -> bool {
        self.entries
            .as_chunks::<ENTRY_BYTES>()
            .0
            .last()
            .is_some_and(|last| last.iter().any(|byte| *byte != 0))
    }

    pub fn images(&self) -> impl Iterator<Item = BootImage> + '_ {
        self.entries
            .as_chunks::<ENTRY_BYTES>()
            .0
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(place, entry)| {
                let kind = entry.first()?;
                let fields = Fields::of(entry);
                let image = BootImage {
                    is_the_first: place == 1,
                    block: fields.u32_at(BLOCK_AT),
                    emulated_medium: entry.get(EMULATED_MEDIUM_AT)? & KIND_OF_MEDIUM,
                    sectors_loaded: fields.u16_at(SECTORS_AT),
                };
                (!SECTION_HEADERS.contains(kind) && *kind != EXTENSION && image.block != 0)
                    .then_some(image)
            })
    }
}

impl BootImage {
    pub fn lies_in(self, volume: &Volume, files: &FilesListed) -> Option<(u64, u64)> {
        let address = volume.address_of(u64::from(self.block));
        if address < SYSTEM_AREA_SECTORS.saturating_mul(SECTOR_DATA_BYTES) {
            return None;
        }
        let place = volume.place_of(address);
        let next_starts_at = match files.around(place) {
            Around::AFileStartsHere => return None,
            Around::NoFileStartsHere { next_starts_at } => next_starts_at,
        };
        let floppy = FLOPPY_BYTES
            .iter()
            .find(|(medium, _)| *medium == self.emulated_medium)
            .map(|(_, bytes)| *bytes);
        let loaded = u64::from(self.sectors_loaded).saturating_mul(VIRTUAL_SECTOR_BYTES);
        let up_to = next_starts_at
            .unwrap_or(volume.object_length)
            .min(volume.object_length);
        let room = volume.run_from(address, u64::MAX).length_before(up_to);
        Some((
            address,
            floppy.map_or(room, |floppy| floppy.min(room)).max(loaded),
        ))
    }
}
