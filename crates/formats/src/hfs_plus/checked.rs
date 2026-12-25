mod catalog;
mod counts;
mod links;
mod map_of_blocks;
mod names_and_values;
mod pieces;
mod tree_in_order;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::checked::catalog::CatalogChecked;
use crate::hfs_plus::checked::counts::CountsOfAVolume;
use crate::hfs_plus::checked::map_of_blocks::free_blocks_in_the_map;
use crate::hfs_plus::checked::names_and_values::attributes_checked;
use crate::hfs_plus::checked::pieces::Pieces;
use crate::hfs_plus::forks::{Forks, KindOfFork};
use crate::hfs_plus::own_files::{
    THE_ALLOCATION_FILE, THE_ATTRIBUTES_FILE, THE_CATALOG_FILE, THE_EXTENTS_FILE, THE_STARTUP_FILE,
};
use crate::hfs_plus::set_aside::headers_read;
use crate::hfs_plus::tree::WasRead;
use crate::hfs_plus::volume::{Fork, Volume};
use crate::limits::Limit;
use crate::object::Object;

const BYTES_AHEAD_OF_THE_HEADER: usize = 1024;

pub enum Stopped {
    Contradicted,
    NoRoom,
    NotBuilt,
    Reading(InputError),
}

type Checked<T> = Result<T, Stopped>;

impl From<InputError> for Stopped {
    fn from(error: InputError) -> Self {
        Self::Reading(error)
    }
}

fn agreed(holds: bool) -> Checked<()> {
    if holds {
        Ok(())
    } else {
        Err(Stopped::Contradicted)
    }
}

fn held(has_room: bool) -> Checked<()> {
    if has_room {
        Ok(())
    } else {
        Err(Stopped::NoRoom)
    }
}

pub fn what_keeps_it_from_holding_up(
    object: &Object<'_>,
    volume: &Volume,
    forks: &Forks<'_>,
    memory: &BoundedMemory,
) -> Result<Option<Limit>, InputError> {
    match (VolumeChecked {
        object,
        volume,
        forks,
        memory,
    })
    .holds_up()
    {
        Ok(()) => Ok(None),
        Err(Stopped::Contradicted) => Ok(Some(Limit::DamagedStructure)),
        Err(Stopped::NoRoom) => Ok(Some(Limit::ExtraSize)),
        Err(Stopped::NotBuilt) => Ok(Some(Limit::NotBuilt)),
        Err(Stopped::Reading(error)) => Err(error),
    }
}

struct VolumeChecked<'v, 'o> {
    object: &'v Object<'o>,
    volume: &'v Volume,
    forks: &'v Forks<'o>,
    memory: &'v BoundedMemory,
}

impl<'o> VolumeChecked<'_, 'o> {
    fn holds_up(&self) -> Checked<()> {
        let volume = self.volume;
        agreed(volume.is_marked_as_the_reference_reads())?;
        agreed(volume.is_one_macos_opens())?;
        agreed(volume.fills(self.object.length()))?;
        agreed(
            headers_read(self.object, volume)?
                .iter()
                .all(Option::is_some),
        )?;
        let counts = CountsOfAVolume::of(self.object, volume)?;
        let mut pieces = Pieces::of(self.object, volume, self.memory)?;
        pieces.fork(&volume.extents, THE_EXTENTS_FILE, KindOfFork::Data)?;
        pieces.further_extents_read(&self.file(&volume.extents, THE_EXTENTS_FILE)?, self.memory)?;
        for (fork, number) in [
            (&volume.allocation, THE_ALLOCATION_FILE),
            (&volume.catalog, THE_CATALOG_FILE),
            (&volume.attributes, THE_ATTRIBUTES_FILE),
            (&volume.startup, THE_STARTUP_FILE),
        ] {
            pieces.fork(fork, number, KindOfFork::Data)?;
        }
        if counts.has_bad_blocks {
            pieces.bad_blocks()?;
        }
        let mut catalog = CatalogChecked::read(
            &self.file(&volume.catalog, THE_CATALOG_FILE)?,
            volume,
            &mut pieces,
            self.memory,
        )?;
        if volume.attributes.length > 0 {
            attributes_checked(
                &self.file(&volume.attributes, THE_ATTRIBUTES_FILE)?,
                &mut catalog,
                &mut pieces,
                self.memory,
            )?;
        }
        catalog.agrees_with(&counts)?;
        let map = self.file(&volume.allocation, THE_ALLOCATION_FILE)?;
        let free = free_blocks_in_the_map(&map, volume, pieces.every_piece()?)?;
        agreed(free == counts.free_blocks)?;
        self.nothing_else_starts_where_it_does()
    }

    fn nothing_else_starts_where_it_does(&self) -> Checked<()> {
        let mut ahead = [0u8; BYTES_AHEAD_OF_THE_HEADER];
        self.object.read_at(0, &mut ahead)?;
        let [first, others @ ..] = ahead;
        if others.iter().all(|byte| *byte == first) {
            Ok(())
        } else {
            Err(Stopped::NotBuilt)
        }
    }

    fn file(&self, fork: &Fork, number: u32) -> Checked<Object<'o>> {
        let found = self.forks.fork(fork, number, KindOfFork::Data)?;
        match found.read {
            WasRead::ToTheEnd => Ok(found.bytes.into_an_object()),
            WasRead::Damaged => Err(Stopped::Contradicted),
            WasRead::NoRoom => Err(Stopped::NoRoom),
        }
    }
}
