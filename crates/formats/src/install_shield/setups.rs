use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::install_shield::packages::{PACKAGE_MARK, SETUP_STREAM_MARK};
use crate::install_shield::records::{LastRecord, NamedAs, Records};
use crate::little_endian::read_within;
use crate::module::{ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupForm {
    Stream,
    Package,
    Records,
}

pub fn setup_starting_at(object: &Object<'_>, at: u64) -> Result<Option<SetupForm>, InputError> {
    let mark_bytes = u64::try_from(PACKAGE_MARK.len()).unwrap_or(u64::MAX);
    if let Some(start) = read_within(object, at, mark_bytes)? {
        if start == SETUP_STREAM_MARK {
            return Ok(Some(SetupForm::Stream));
        }
        if start == PACKAGE_MARK {
            return Ok(Some(SetupForm::Package));
        }
    }
    let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
    let mut one_was_seen = false;
    while let Some(record) = records.next()? {
        let is_a_file = record.is_named_and_holds_something();
        if record.is_plausibly_a_file()
            || is_a_file && (one_was_seen || record.data.end() == object.length())
            || is_a_file && record.named_as != NamedAs::AnyOtherFile
        {
            return Ok(Some(SetupForm::Records));
        }
        one_was_seen |= is_a_file;
    }
    Ok(None)
}

pub const fn setup_read_by_the_format<'o>(window: ObjectWindow) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: PartRole::Child {
            kind: Some(ObjectKind::InstallShieldMsi),
            found_by: FoundBy::DebarAlone,
        },
    })
}
