use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, JudgedWhole, RawSectors};
use crate::iso_9660::placement::Descriptor;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::strided_bytes::Strided;

#[derive(Clone)]
pub struct StructuresUsed(Option<Accounts>);

impl StructuresUsed {
    pub fn told_to(accounts: Option<&Accounts>) -> Self {
        Self(accounts.cloned())
    }

    pub fn used(&self, volume: &Volume, address: u64, length: u64) {
        let Some(accounts) = &self.0 else {
            return;
        };
        volume.run_from(address, length).each_window(&mut |window| {
            accounts.read_as_structure(window);
            true
        });
    }

    pub fn the_whole_object_is_judged(&self, object: &Object<'_>) {
        if let Some(accounts) = &self.0 {
            accounts.is_to_be_judged_whole(JudgedWhole {
                from: 0,
                end: object.length(),
                sectors: Some(RawSectors::OF_AN_IMAGE_OF_DATA_ALONE),
            });
        }
    }

    pub fn went_on_to_the_end_of_its_block(&self, volume: &Volume, file: &Strided) {
        if let Some(accounts) = &self.0
            && let Some(rest) = rest_of_the_block_that_ends(volume, file.end())
        {
            accounts.read_as_structure(rest);
        }
    }

    pub fn volume_is_judged(
        &self,
        volume: &Volume,
        stated_blocks: u32,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let Some(accounts) = &self.0 else {
            return Ok(());
        };
        let sectors = RawSectors {
            data_starts_at: volume.starts_at,
            data_bytes: SECTOR_DATA_BYTES,
            sector_bytes: volume.sector_bytes,
        };
        let judged = if the_object_begins_an_image(volume, object)? {
            JudgedWhole {
                from: 0,
                end: object.length(),
                sectors: Some(sectors),
            }
        } else {
            JudgedWhole {
                from: volume.starts_at,
                end: volume.place_of(volume.address_of(u64::from(stated_blocks))),
                sectors: Some(sectors),
            }
        };
        accounts.is_to_be_judged_whole(judged);
        Ok(())
    }
}

fn rest_of_the_block_that_ends(volume: &Volume, end: u64) -> Option<ObjectWindow> {
    let into_the_sector = end
        .checked_sub(volume.starts_at)?
        .checked_rem(volume.sector_bytes)?;
    let into_the_block = into_the_sector.checked_rem(u64::from(volume.block_bytes))?;
    (into_the_sector < SECTOR_DATA_BYTES && into_the_block > 0).then(|| ObjectWindow {
        offset: end,
        length: u64::from(volume.block_bytes).saturating_sub(into_the_block),
    })
}

fn the_object_begins_an_image(volume: &Volume, object: &Object<'_>) -> Result<bool, InputError> {
    let in_sectors_of = |sector_bytes: u64| Volume {
        starts_at: volume
            .starts_at
            .checked_rem(volume.sector_bytes)
            .filter(|_| sector_bytes == volume.sector_bytes)
            .unwrap_or(0),
        sector_bytes,
        ..*volume
    };
    for from_its_start in [volume.sector_bytes, SECTOR_DATA_BYTES].map(in_sectors_of) {
        if from_its_start.starts_at == volume.starts_at {
            return Ok(true);
        }
        let first = Descriptor::read(object, &from_its_start, SYSTEM_AREA_SECTORS)?;
        if first
            .is_some_and(|first| first.is_of_the_standard() || first.belongs_to_another_standard())
        {
            return Ok(true);
        }
    }
    Ok(false)
}
