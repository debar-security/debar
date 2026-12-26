use debar_image::ObjectKind;

use crate::formats::Format;
use crate::where_it_ends::WhereItEnds;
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
        &INSTALLER_PAYLOADS,
        &INSTALL_SHIELD_PROGRAMS,
    ],
    ends: WhereItEnds::NotTold {
        because: "a program carries data of its own behind itself",
    },
    marked_away_from_its_first_byte: None,
};
