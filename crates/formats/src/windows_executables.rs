use debar_image::ObjectKind;

use crate::formats::Format;
use crate::{
    INSTALL_SHIELD_PROGRAMS, INSTALLER_PAYLOADS, PACKED_EXECUTABLES, WINDOWS_EXECUTABLE_SECTIONS,
    WINDOWS_EXECUTABLE_SIGNATURES,
};

pub const FORMAT: Format = Format {
    name: "windows_executables",
    kinds: &[ObjectKind::WindowsExecutable],
    found_inside: &[],
    opened_by: &[
        &WINDOWS_EXECUTABLE_SECTIONS,
        &WINDOWS_EXECUTABLE_SIGNATURES,
        &PACKED_EXECUTABLES,
        &INSTALL_SHIELD_PROGRAMS,
        &INSTALLER_PAYLOADS,
    ],
};
