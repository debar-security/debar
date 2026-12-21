mod catalogue;
mod data_blocks;
mod decoder_input;
mod files;
mod folder_bytes;
mod lzx;
mod lzx_calls;
mod lzx_codes;
mod lzx_folder;
mod lzx_window;
mod mszip;

use debar_image::ObjectKind;

use crate::cabinet::catalogue::{CATALOGUE_HELD_BYTES, Damage, catalogue};
use crate::cabinet::files::CabinetFiles;
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleError, PartSource, Stage,
};
use crate::object::Object;

pub struct CabinetArchives;

pub static CABINET_ARCHIVES: CabinetArchives = CabinetArchives;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::MicrosoftCabinet];

impl FormatModule for CabinetArchives {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(CabinetFiles::new(object)))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        Ok(
            match catalogue(from, Damage::Refused, &BoundedMemory::bounded_by(None))? {
                Some(catalogue) => HeaderCheck::Holds {
                    length: u64::from(catalogue.declared_length),
                },
                None => HeaderCheck::Fails,
            },
        )
    }
}

const DECODER_STATE_HELD_BYTES: u64 = 64 * 1024;

pub(crate) const CATALOGUE_CHECKED_BYTES: usize = CATALOGUE_HELD_BYTES;
