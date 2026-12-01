mod elf;
mod header_fields;
mod windows_executable;

use debar_image::ObjectKind;
use debar_matching::ExecutableLayout;
use debar_platform::input::{InputError, ObjectBytes};

pub fn executable_layout(
    kind: ObjectKind,
    object: &dyn ObjectBytes,
) -> Result<Option<ExecutableLayout>, InputError> {
    match kind {
        ObjectKind::WindowsExecutable => windows_executable::layout(object),
        ObjectKind::Elf => elf::layout(object),
        _ => Ok(None),
    }
}
