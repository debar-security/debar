use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::module::FormatModule;
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub type KindShownByItsMarks = fn(&Object<'_>) -> Result<Option<ObjectKind>, InputError>;

#[derive(Clone, Copy)]
pub struct Format {
    pub name: &'static str,
    pub kinds: &'static [ObjectKind],
    pub found_inside: &'static [ObjectKind],
    pub opened_by: &'static [&'static dyn FormatModule],
    pub ends: WhereItEnds,
    pub marked_away_from_its_first_byte: Option<KindShownByItsMarks>,
}

pub const FORMATS: &[Format] = &[
    crate::zip::FORMAT,
    crate::gzip::FORMAT,
    crate::bzip2::FORMAT,
    crate::xz::FORMAT,
    crate::szdd::FORMAT,
    crate::seven_zip::FORMAT,
    crate::cabinet::FORMAT,
    crate::help_file::FORMAT,
    crate::rar::FORMAT,
    crate::tar::FORMAT,
    crate::cpio::FORMAT,
    crate::egg::FORMAT,
    crate::alz::FORMAT,
    crate::iso_9660::FORMAT,
    crate::udf::FORMAT,
    crate::arj::FORMAT,
    crate::autoit::FORMAT,
    crate::lha::FORMAT,
    crate::apple_disk_image::FORMAT,
    crate::any_partition::FORMAT,
    crate::tnef::FORMAT,
    crate::binhex::FORMAT,
    crate::btrfs::FORMAT,
    crate::hfs_plus::FORMAT,
    crate::install_shield::FORMAT,
    crate::nullsoft_installer::FORMAT,
    crate::partition_tables::FORMAT,
    crate::self_extracting::FORMAT,
    crate::symbian::FORMAT,
    crate::xar_archive::FORMAT,
    crate::mach_o_universal::FORMAT,
    crate::ole2::FORMAT,
    crate::onenote::FORMAT,
    crate::ole2_behind_its_size::FORMAT,
    crate::hangul3_documents::FORMAT,
    crate::cryptff::FORMAT,
    crate::encoded_scripts::FORMAT,
    crate::utf_16_pages::FORMAT,
    crate::uuencoded_files::FORMAT,
    crate::pdf::FORMAT,
    crate::flash::FORMAT,
    crate::rtf::FORMAT,
    crate::xml_documents::FORMAT,
    crate::html::FORMAT,
    crate::mail::FORMAT,
    crate::plain_text::FORMAT,
    crate::windows_executables::FORMAT,
];

type MarkedAway = (&'static [ObjectKind], KindShownByItsMarks);

const MARKED_AWAY_FROM_THE_FIRST_BYTE: &[MarkedAway] = {
    const HOW_MANY: usize = {
        let mut formats = FORMATS;
        let mut count = 0_usize;
        while let [format, rest @ ..] = formats {
            if format.marked_away_from_its_first_byte.is_some() {
                count = count.saturating_add(1);
            }
            formats = rest;
        }
        count
    };
    const MARKED: [MarkedAway; HOW_MANY] = {
        let mut marked: [MarkedAway; HOW_MANY] = [(&[], shows_no_kind); HOW_MANY];
        let mut places: &mut [MarkedAway] = &mut marked;
        let mut formats = FORMATS;
        while let [format, rest @ ..] = formats {
            if let Some(kind_shown_in) = format.marked_away_from_its_first_byte
                && let [place, free @ ..] = places
            {
                *place = (format.kinds, kind_shown_in);
                places = free;
            }
            formats = rest;
        }
        marked
    };
    &MARKED
};

fn shows_no_kind(_: &Object<'_>) -> Result<Option<ObjectKind>, InputError> {
    Ok(None)
}

pub fn formats_marked_away_from_the_first_byte()
-> impl Iterator<Item = (&'static [ObjectKind], KindShownByItsMarks)> {
    MARKED_AWAY_FROM_THE_FIRST_BYTE.iter().copied()
}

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
