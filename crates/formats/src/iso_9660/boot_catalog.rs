use debar_platform::input::InputError;

use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::placement::Descriptor;
use crate::iso_9660::structures_used::StructureRead;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, Volume};
use crate::little_endian::Fields;
use crate::object::Object;
use crate::strided_bytes::Strided;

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
const VALIDATION_BYTES_USED: usize = 2;
const IMAGE_BYTES_USED: usize = 12;
const SECTION_HEADER_BYTES_USED: usize = 4;
const IMAGES_IN_A_SECTION_AT: usize = 2;
const FIRST_IMAGE: usize = 1;
const EXTENSION: u8 = 0x44;
const KIND_OF_MEDIUM: u8 = 0x0f;
const HARD_DISK: u8 = 4;
const FIRST_SECTOR_OF_A_DISK_BYTES: usize = 512;
const PARTITIONS_AT: [usize; 4] = [446, 462, 478, 494];
const BOOTABLE: u8 = 0x88;
const NOT_BOOTABLE: u8 = 0;
const VIRTUAL_SECTOR_BYTES: u64 = 512;
const FLOPPY_BYTES: [(u8, u64); 3] = [(1, 1_228_800), (2, 1_474_560), (3, 2_949_120)];

pub struct BootCatalog {
    entries: [u8; CATALOG_BYTES_READ],
}

#[derive(Debug, Clone, Copy)]
pub struct BootImage {
    pub is_stated: bool,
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

    pub fn structure_read(&self) -> StructureRead<'_> {
        let filled = self
            .entries
            .as_chunks::<ENTRY_BYTES>()
            .0
            .iter()
            .take_while(|entry| entry.iter().any(|byte| *byte != 0))
            .count()
            .saturating_mul(ENTRY_BYTES);
        let mut structure = StructureRead::of(self.entries.get(..filled).unwrap_or_default())
            .using(0..VALIDATION_BYTES_USED)
            .using(VALIDATION_KEY_AT..ENTRY_BYTES);
        let entries = self.entries.as_chunks::<ENTRY_BYTES>().0;
        let mut use_an_entry = |nth: usize, used: usize| {
            let starts_at = nth.saturating_mul(ENTRY_BYTES);
            structure.used(starts_at..starts_at.saturating_add(used).min(filled));
        };
        let mut nth = FIRST_IMAGE;
        if entries.get(nth).is_some_and(states_an_image_alone) {
            use_an_entry(nth, ENTRY_BYTES);
        }
        nth = nth.saturating_add(1);
        while let Some(images) = entries.get(nth).and_then(images_a_header_states) {
            let first = nth.saturating_add(1);
            let end = first.saturating_add(images);
            let all_follow = entries
                .get(first..end)
                .is_some_and(|section| section.iter().all(states_an_image_alone));
            if !all_follow {
                break;
            }
            use_an_entry(nth, SECTION_HEADER_BYTES_USED);
            for image in first..end {
                use_an_entry(image, ENTRY_BYTES);
            }
            nth = end;
        }
        structure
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
            .filter_map(|(nth, entry)| BootImage::stated_in(nth, entry))
    }
}

fn images_a_header_states(entry: &[u8; ENTRY_BYTES]) -> Option<usize> {
    let [kind, ..] = *entry;
    let images = usize::from(Fields::of(entry).u16_at(IMAGES_IN_A_SECTION_AT));
    let is_one = SECTION_HEADERS.contains(&kind) && images > 0;
    is_one.then_some(images)
}

fn states_an_image_alone(entry: &[u8; ENTRY_BYTES]) -> bool {
    let [kind, medium, ..] = *entry;
    [BOOTABLE, NOT_BOOTABLE].contains(&kind)
        && medium <= HARD_DISK
        && Fields::of(entry).u32_at(BLOCK_AT) != 0
        && entry
            .get(IMAGE_BYTES_USED..)
            .is_some_and(|criteria| criteria.iter().all(|byte| *byte == 0))
}

impl BootImage {
    fn stated_in(nth: usize, entry: &[u8; ENTRY_BYTES]) -> Option<Self> {
        let kind = entry.first()?;
        let fields = Fields::of(entry);
        let image = Self {
            is_stated: nth == 1 || [BOOTABLE, NOT_BOOTABLE].contains(kind),
            block: fields.u32_at(BLOCK_AT),
            emulated_medium: entry.get(EMULATED_MEDIUM_AT)? & KIND_OF_MEDIUM,
            sectors_loaded: fields.u16_at(SECTORS_AT),
        };
        let is_an_image =
            nth > 0 && !SECTION_HEADERS.contains(kind) && *kind != EXTENSION && image.block != 0;
        is_an_image.then_some(image)
    }

    pub fn lies_in(
        self,
        volume: &Volume,
        files: &FilesListed,
        object: &Object<'_>,
    ) -> Result<BootImageThere, InputError> {
        let address = volume.address_of(u64::from(self.block));
        let around = files.around(volume.place_of(address));
        let stated = self.stated_bytes(volume, address, object)?;
        let already_listed = around
            .longest_in_one_piece_starting_here
            .map_or(0, |listed| {
                listed
                    .div_ceil(SECTOR_DATA_BYTES)
                    .saturating_mul(SECTOR_DATA_BYTES)
            });
        let from_there = volume.run_from(address, u64::MAX);
        let there = from_there.length_before(volume.object_length);
        let wanted = match (stated, around.longest_in_one_piece_starting_here) {
            (StatedBytes::Exactly(stated), _) | (StatedBytes::AtLeast(stated), Some(_)) => stated,
            (StatedBytes::AtLeast(stated), None) => stated.max(
                from_there.length_before(
                    around
                        .next_starts_at
                        .unwrap_or(volume.object_length)
                        .min(volume.object_length),
                ),
            ),
        };
        let is_a_disk_of_no_stated_size =
            self.emulated_medium == HARD_DISK && matches!(stated, StatedBytes::AtLeast(_));
        let is_cut_short = there == 0 || there < wanted || is_a_disk_of_no_stated_size;
        Ok(if wanted.min(there) <= already_listed && !is_cut_short {
            BootImageThere::AsAFile
        } else {
            BootImageThere::Beside {
                run: volume.run_from(address, wanted.min(there)),
                is_cut_short,
            }
        })
    }

    fn stated_bytes(
        self,
        volume: &Volume,
        address: u64,
        object: &Object<'_>,
    ) -> Result<StatedBytes, InputError> {
        if let Some((_, floppy)) = FLOPPY_BYTES
            .iter()
            .find(|(medium, _)| *medium == self.emulated_medium)
        {
            return Ok(StatedBytes::Exactly(*floppy));
        }
        if self.emulated_medium == HARD_DISK
            && let Some(disk) = bytes_up_to_its_last_partition(volume, address, object)?
        {
            return Ok(StatedBytes::Exactly(disk));
        }
        Ok(StatedBytes::AtLeast(
            u64::from(self.sectors_loaded).saturating_mul(VIRTUAL_SECTOR_BYTES),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatedBytes {
    Exactly(u64),
    AtLeast(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootImageThere {
    AsAFile,
    Beside { run: Strided, is_cut_short: bool },
}

fn bytes_up_to_its_last_partition(
    volume: &Volume,
    address: u64,
    object: &Object<'_>,
) -> Result<Option<u64>, InputError> {
    let mut first_sector = [0u8; FIRST_SECTOR_OF_A_DISK_BYTES];
    if !volume.read_at_the_address(address, &mut first_sector, object)?
        || !first_sector.ends_with(&VALIDATION_KEY)
    {
        return Ok(None);
    }
    let fields = Fields::of(&first_sector);
    Ok(PARTITIONS_AT
        .iter()
        .map(|partition| {
            let first = fields.u32_at(partition.saturating_add(8));
            let sectors = fields.u32_at(partition.saturating_add(12));
            if sectors == 0 {
                0
            } else {
                u64::from(first).saturating_add(u64::from(sectors))
            }
        })
        .max()
        .filter(|sectors| *sectors > 0)
        .map(|sectors| sectors.saturating_mul(VIRTUAL_SECTOR_BYTES)))
}
