use debar_image::ObjectKind;

use crate::module::FormatModule;
use crate::{
    alz, any_partition, apple_disk_image, arj, autoit, binhex, btrfs, bzip2, cabinet, cpio,
    cryptff, egg, encoded_scripts, flash, gzip, hangul3_documents, help_file, hfs_plus, html,
    install_shield, iso_9660, lha, mach_o_universal, mail, nullsoft_installer, ole2,
    ole2_behind_its_size, onenote, partition_tables, pdf, plain_text, rar, rtf, self_extracting,
    seven_zip, symbian, szdd, tar, tnef, udf, utf_16_pages, uuencoded_files, windows_executables,
    xar_archive, xml_documents, xz, zip,
};

#[derive(Clone, Copy)]
pub struct Format {
    pub name: &'static str,
    pub kinds: &'static [ObjectKind],
    pub found_inside: &'static [ObjectKind],
    pub opened_by: &'static [&'static dyn FormatModule],
}

pub const FORMATS: &[Format] = &[
    zip::FORMAT,
    gzip::FORMAT,
    bzip2::FORMAT,
    xz::FORMAT,
    szdd::FORMAT,
    seven_zip::FORMAT,
    cabinet::FORMAT,
    rar::FORMAT,
    tar::FORMAT,
    cpio::FORMAT,
    arj::FORMAT,
    autoit::FORMAT,
    lha::FORMAT,
    apple_disk_image::FORMAT,
    any_partition::FORMAT,
    tnef::FORMAT,
    alz::FORMAT,
    binhex::FORMAT,
    btrfs::FORMAT,
    egg::FORMAT,
    help_file::FORMAT,
    hfs_plus::FORMAT,
    install_shield::FORMAT,
    iso_9660::FORMAT,
    nullsoft_installer::FORMAT,
    partition_tables::FORMAT,
    self_extracting::FORMAT,
    symbian::FORMAT,
    udf::FORMAT,
    xar_archive::FORMAT,
    mach_o_universal::FORMAT,
    ole2::FORMAT,
    ole2_behind_its_size::FORMAT,
    hangul3_documents::FORMAT,
    cryptff::FORMAT,
    encoded_scripts::FORMAT,
    onenote::FORMAT,
    utf_16_pages::FORMAT,
    uuencoded_files::FORMAT,
    xml_documents::FORMAT,
    pdf::FORMAT,
    flash::FORMAT,
    rtf::FORMAT,
    html::FORMAT,
    mail::FORMAT,
    plain_text::FORMAT,
    windows_executables::FORMAT,
];

pub const BUILT_IN_MODULES: &[&dyn FormatModule] = {
    const HOW_MANY: usize = {
        let mut formats = FORMATS;
        let mut count = 0_usize;
        while let [format, rest @ ..] = formats {
            count = count.saturating_add(format.opened_by.len());
            formats = rest;
        }
        count
    };
    const MODULES: [&dyn FormatModule; HOW_MANY] = {
        let mut modules: [&dyn FormatModule; HOW_MANY] = [&crate::ZIP_ARCHIVES; HOW_MANY];
        let mut places: &mut [&dyn FormatModule] = &mut modules;
        let mut formats = FORMATS;
        while let [format, rest @ ..] = formats {
            places = places_left_after(format.opened_by, places);
            formats = rest;
        }
        modules
    };
    &MODULES
};

const fn places_left_after<'p>(
    mut listed: &[&'static dyn FormatModule],
    mut places: &'p mut [&'static dyn FormatModule],
) -> &'p mut [&'static dyn FormatModule] {
    while let [one, more @ ..] = listed {
        let [place, free @ ..] = places else {
            return &mut [];
        };
        *place = *one;
        listed = more;
        places = free;
    }
    places
}
