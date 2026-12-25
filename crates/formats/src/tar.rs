mod cut_short;
mod entries;
mod header;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, PartSource, Stage};
use crate::object::Object;
use crate::tar::entries::Entries;
use crate::tar::header::{BLOCK_BYTES, Recognised, recognised_header};

pub struct TarArchives;

pub static TAR_ARCHIVES: TarArchives = TarArchives;

pub const FORMAT: Format = Format {
    name: "tar",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&TAR_ARCHIVES],
};

const CLAIMED_KINDS: [ObjectKind; 2] = [ObjectKind::PosixTar, ObjectKind::OldTar];

impl FormatModule for TarArchives {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "tar" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let posix = context.current_kind() == ObjectKind::PosixTar;
        Ok(Box::new(Entries::new(object, posix)))
    }

    fn kind_in_binary_data(&self, first_bytes: &[u8]) -> Option<ObjectKind> {
        let block = first_bytes.first_chunk::<BLOCK_BYTES>()?;
        Some(match recognised_header(block)? {
            Recognised::Standard => ObjectKind::PosixTar,
            Recognised::OldFashioned => ObjectKind::OldTar,
        })
    }
}
