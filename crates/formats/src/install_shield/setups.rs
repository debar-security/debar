use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::where_whole_certificates_end;
use crate::install_shield::encoded_files::{EncodedFile, NamesLie, PackageHeader, package_header};
use crate::install_shield::gaps::{holds_more_than_padding, what_follows};
use crate::install_shield::marked_cabinets::check_of_a_cabinet;
use crate::install_shield::packages::{FIRST_FILE_AT, PACKAGE_MARK, SETUP_STREAM_MARK};
use crate::install_shield::records::{EvidenceOfAnInstaller, LastRecord, NamedAs, Records};
use crate::little_endian::read_within;
use crate::module::{HeaderCheck, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const UNITS_FOR_A_MARK: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupForm {
    Stream,
    Package,
    Records,
}

pub fn form_marked_at(object: &Object<'_>, at: u64) -> Result<Option<SetupForm>, InputError> {
    let mark_bytes = u64::try_from(PACKAGE_MARK.len()).unwrap_or(u64::MAX);
    let start = read_within(object, at, mark_bytes)?.unwrap_or_default();
    Ok(if start == SETUP_STREAM_MARK {
        Some(SetupForm::Stream)
    } else if start == PACKAGE_MARK {
        Some(SetupForm::Package)
    } else {
        None
    })
}

fn nothing_but_padding_and_certificates(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    if !holds_more_than_padding(object, window)? {
        return Ok(true);
    }
    Ok(match where_whole_certificates_end(object, window)? {
        Some(end) => !holds_more_than_padding(object, what_follows(end, window.end()))?,
        None => false,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmarkedFiles {
    CountWhereTheyLeadToAMark,
    CountInAnInstaller,
    InAnInstallerWhoseRecordsLead(RecordsLead),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordsLead {
    ToAMarkAt(u64),
    NowhereUpTo(u64),
}

fn where_records_lead(object: &Object<'_>, at: u64) -> Result<RecordsLead, InputError> {
    let mut starts_at = at;
    loop {
        let mut records =
            Records::starting_at(object.clone(), starts_at, LastRecord::MayEndTheObject);
        while let Some(record) = records.next()? {
            if record.holds_a_marked_cabinet(object)? {
                return Ok(RecordsLead::ToAMarkAt(record.data.offset));
            }
        }
        let end = records.next_at();
        if end == at {
            return Ok(RecordsLead::NowhereUpTo(end));
        }
        if form_marked_at(object, end)?.is_some() {
            return Ok(RecordsLead::ToAMarkAt(end));
        }
        let after_them = what_follows(end, object.length());
        match where_whole_certificates_end(object, after_them)? {
            Some(certificates_end_at) if form_marked_at(object, certificates_end_at)?.is_some() => {
                return Ok(RecordsLead::ToAMarkAt(certificates_end_at));
            }
            Some(certificates_end_at) if certificates_end_at > end => {
                starts_at = certificates_end_at;
            }
            _ => return Ok(RecordsLead::NowhereUpTo(end)),
        }
    }
}

fn a_record_starts_at(object: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
    Ok(records.next()?.is_some())
}

fn unmarked_files_count_at(
    object: &Object<'_>,
    at: u64,
    unmarked: UnmarkedFiles,
) -> Result<bool, InputError> {
    let known = match unmarked {
        UnmarkedFiles::InAnInstallerWhoseRecordsLead(lead) => Some(lead),
        _ => None,
    };
    Ok(match known {
        Some(RecordsLead::ToAMarkAt(mark)) if at < mark => a_record_starts_at(object, at)?,
        Some(RecordsLead::NowhereUpTo(end)) if at < end => starts_with_files(object, at)?,
        _ => {
            unmarked != UnmarkedFiles::CountWhereTheyLeadToAMark && starts_with_files(object, at)?
                || matches!(where_records_lead(object, at)?, RecordsLead::ToAMarkAt(_))
        }
    })
}

pub fn setup_starting_at(
    object: &Object<'_>,
    at: u64,
    unmarked: UnmarkedFiles,
) -> Result<Option<SetupForm>, InputError> {
    if let Some(form) = form_marked_at(object, at)? {
        return Ok(Some(form));
    }
    Ok(unmarked_files_count_at(object, at, unmarked)?.then_some(SetupForm::Records))
}

pub fn where_whole_setups_end(
    object: &Object<'_>,
    starts_at: u64,
    form: SetupForm,
) -> Result<Option<u64>, InputError> {
    let (mut at, mut form) = (starts_at, form);
    let mut lead = RecordsLead::NowhereUpTo(0);
    loop {
        let ends_at = match form {
            SetupForm::Package => {
                where_a_whole_package_ends(object, at, NamesLie::InFieldsOfOneLength)?
            }
            SetupForm::Stream => {
                where_a_whole_package_ends(object, at, NamesLie::BehindTheirOwnLength)?
            }
            SetupForm::Records => where_records_end(object, at)?,
        };
        let Some(ends_at) = ends_at else {
            return Ok(None);
        };
        let after_it = what_follows(ends_at, object.length());
        let unmarked = UnmarkedFiles::InAnInstallerWhoseRecordsLead(lead);
        let FollowedBy::ASetup { itself, .. } =
            what_a_setup_is_followed_by(object, after_it, unmarked)?
        else {
            return Ok(Some(ends_at));
        };
        at = itself.offset;
        form = form_marked_at(object, at)?.unwrap_or(SetupForm::Records);
        let (RecordsLead::ToAMarkAt(known_up_to) | RecordsLead::NowhereUpTo(known_up_to)) = lead;
        if form == SetupForm::Records && at >= known_up_to {
            lead = where_records_lead(object, at)?;
        }
    }
}

fn where_records_end(object: &Object<'_>, at: u64) -> Result<Option<u64>, InputError> {
    let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
    while records.next()?.is_some() {}
    Ok(Some(records.next_at()).filter(|end| *end > at))
}

fn where_a_whole_package_ends(
    object: &Object<'_>,
    at: u64,
    names_lie: NamesLie,
) -> Result<Option<u64>, InputError> {
    let (PackageHeader::Counts(count) | PackageHeader::WithFieldsTheReferenceRefuses { count }) =
        package_header(object, at, names_lie)?
    else {
        return Ok(None);
    };
    let mut next_at = at.saturating_add(FIRST_FILE_AT);
    for _ in 0..count {
        let Some(file) = EncodedFile::next_at(object, next_at, names_lie)? else {
            return Ok(None);
        };
        if !file.holds_nothing() && !file.is_whole_in(object) {
            return Ok(None);
        }
        next_at = file.data.end();
    }
    let goes_on = EncodedFile::next_at(object, next_at, names_lie)?
        .is_some_and(|file| file.is_whole_in(object));
    Ok((!goes_on).then_some(next_at))
}

pub fn check_of_a_mark(from: &Object<'_>) -> Result<HeaderCheck, InputError> {
    from.work().charge_within_the_budget(UNITS_FOR_A_MARK)?;
    let (form, names_lie) = match form_marked_at(from, 0)? {
        Some(form @ SetupForm::Package) => (form, NamesLie::InFieldsOfOneLength),
        Some(form) => (form, NamesLie::BehindTheirOwnLength),
        None => return check_of_a_cabinet(from),
    };
    let counts_files = match package_header(from, 0, names_lie)? {
        PackageHeader::Counts(count) | PackageHeader::WithFieldsTheReferenceRefuses { count } => {
            count > 0
        }
        PackageHeader::CutShort => false,
    };
    let starts_with_a_file = counts_files
        && EncodedFile::next_at(from, FIRST_FILE_AT, names_lie)?.is_some_and(|file| {
            file.is_named_plausibly() && file.is_encoded_in_a_known_way && file.is_whole_in(from)
        });
    if !starts_with_a_file {
        return Ok(HeaderCheck::HoldsNothingOfItsFormat {
            because: "a mark of a setup with no file behind it",
        });
    }
    Ok(
        where_whole_setups_end(from, 0, form)?.map_or(HeaderCheck::HoldsToTheEnd, |length| {
            HeaderCheck::Holds { length }
        }),
    )
}

pub fn records_lead_to_the_end(
    object: &Object<'_>,
    at: u64,
    evidence: &mut EvidenceOfAnInstaller,
) -> Result<bool, InputError> {
    let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
    let mut one_was_seen = false;
    while let Some(record) = records.next()? {
        evidence.note(&record, object)?;
        one_was_seen |= record.is_named_and_holds_something();
    }
    let after_them = what_follows(records.next_at(), object.length());
    Ok(one_was_seen && nothing_but_padding_and_certificates(object, after_them)?)
}

fn starts_with_files(object: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
    let mut one_was_seen = false;
    while let Some(record) = records.next()? {
        let is_a_file = record.is_named_and_holds_something();
        if record.is_plausibly_a_file()
            || is_a_file && one_was_seen
            || is_a_file && record.named_as != NamedAs::AnyOtherFile
        {
            return Ok(true);
        }
        one_was_seen |= is_a_file;
    }
    let after_them = what_follows(records.next_at(), object.length());
    Ok(one_was_seen && nothing_but_padding_and_certificates(object, after_them)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowedBy {
    NothingButPaddingAndCertificates,
    ASetup {
        before_it: ObjectWindow,
        itself: ObjectWindow,
    },
    SomethingElse,
}

pub fn what_a_setup_is_followed_by(
    object: &Object<'_>,
    after_it: ObjectWindow,
    unmarked: UnmarkedFiles,
) -> Result<FollowedBy, InputError> {
    if !holds_more_than_padding(object, after_it)? {
        return Ok(FollowedBy::NothingButPaddingAndCertificates);
    }
    let a_setup_at = |at: u64| FollowedBy::ASetup {
        before_it: what_follows(after_it.offset, at),
        itself: what_follows(at, after_it.end()),
    };
    if setup_starting_at(object, after_it.offset, unmarked)?.is_some() {
        return Ok(a_setup_at(after_it.offset));
    }
    let Some(certificates_end_at) = where_whole_certificates_end(object, after_it)? else {
        return Ok(FollowedBy::SomethingElse);
    };
    if !holds_more_than_padding(object, what_follows(certificates_end_at, after_it.end()))? {
        return Ok(FollowedBy::NothingButPaddingAndCertificates);
    }
    Ok(
        if setup_starting_at(object, certificates_end_at, unmarked)?.is_some() {
            a_setup_at(certificates_end_at)
        } else {
            FollowedBy::SomethingElse
        },
    )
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
