use debar_platform::input::InputError;

use crate::object::Object;
use crate::ole1_package;
use crate::rtf::stored_native::KeptNative;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagedFile {
    At { start: u64, declared_length: u64 },
    Absent,
    BeyondWhatIsKept,
}

pub fn packaged_file(
    native: &KeptNative<'_>,
    charged_to: &Object<'_>,
) -> Result<PackagedFile, InputError> {
    Ok(
        match ole1_package::packaged_file(native, 0, Some(charged_to))? {
            Some(ole1_package::PackagedFile {
                start,
                declared_length,
            }) => PackagedFile::At {
                start,
                declared_length,
            },
            None if native.all_written() => PackagedFile::Absent,
            None => PackagedFile::BeyondWhatIsKept,
        },
    )
}
