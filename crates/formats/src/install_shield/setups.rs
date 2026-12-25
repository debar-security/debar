use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::where_whole_certificates_end;
use crate::install_shield::cabinet_tables::{CABINET_MARK, COMMON_HEADER_BYTES, common_header};
use crate::install_shield::encoded_files::LONGEST_NAME_BYTES;
use crate::install_shield::gaps::{holds_more_than_padding, what_follows};
use crate::install_shield::packages::{PACKAGE_MARK, SETUP_STREAM_MARK};
use crate::install_shield::records::{
    EvidenceOfAnInstaller, LastRecord, NamedAs, Records, STRING_LOOKED_FOR_WITHIN,
};
use crate::little_endian::read_within;
use crate::module::{ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const HEADER_LOOKED_AT_BEHIND_A_MARK: u64 = 64;
const FIRST_NAME_LENGTH_AT: usize = 32;
const LOOKED_AT_FOR_A_UNIT: u64 = 8;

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
}

fn records_lead_to_a_mark(object: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let mut starts_at = at;
    loop {
        let mut records =
            Records::starting_at(object.clone(), starts_at, LastRecord::MayEndTheObject);
        while let Some(record) = records.next()? {
            if record.holds_a_marked_cabinet(object)? {
                return Ok(true);
            }
        }
        let end = records.next_at();
        if end == at {
            return Ok(false);
        }
        if form_marked_at(object, end)?.is_some() {
            return Ok(true);
        }
        let after_them = what_follows(end, object.length());
        match where_whole_certificates_end(object, after_them)? {
            Some(certificates_end_at) if form_marked_at(object, certificates_end_at)?.is_some() => {
                return Ok(true);
            }
            Some(certificates_end_at) if certificates_end_at > end => {
                starts_at = certificates_end_at;
            }
            _ => return Ok(false),
        }
    }
}

pub fn setup_starting_at(
    object: &Object<'_>,
    at: u64,
    unmarked: UnmarkedFiles,
) -> Result<Option<SetupForm>, InputError> {
    if let Some(form) = form_marked_at(object, at)? {
        return Ok(Some(form));
    }
    if unmarked == UnmarkedFiles::CountInAnInstaller && starts_with_files(object, at)?
        || records_lead_to_a_mark(object, at)?
    {
        return Ok(Some(SetupForm::Records));
    }
    Ok(None)
}

pub fn a_mark_lies_in_the_start_of(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    let length = window
        .length
        .min(as_count(STRING_LOOKED_FOR_WITHIN).saturating_add(HEADER_LOOKED_AT_BEHIND_A_MARK));
    object
        .work()
        .charge_within_the_budget(length.div_ceil(LOOKED_AT_FOR_A_UNIT))?;
    let start = read_within(object, window.offset, length)?.unwrap_or_default();
    Ok((0..start.len()).any(|at| {
        let from_there = start.get(at..).unwrap_or_default();
        starts_like_a_setup_stream(from_there)
            || (from_there.starts_with(CABINET_MARK)
                && as_count(from_there.len()) >= COMMON_HEADER_BYTES
                && common_header(from_there).is_some_and(|header| header.is_of_a_known_version))
    }))
}

pub fn a_mark_lies_where_files_end(
    object: &Object<'_>,
    files_start_at: u64,
) -> Result<bool, InputError> {
    let mut at = files_start_at;
    loop {
        if a_mark_lies_in_the_start_of(object, what_follows(at, object.length()))? {
            return Ok(true);
        }
        let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
        while records.next()?.is_some() {}
        let files_end_at = records.next_at();
        let after_them = what_follows(files_end_at, object.length());
        let goes_on_at = where_whole_certificates_end(object, after_them)?.unwrap_or(files_end_at);
        if goes_on_at <= at {
            return Ok(false);
        }
        at = goes_on_at;
    }
}

fn starts_like_a_setup_stream(bytes: &[u8]) -> bool {
    bytes.strip_prefix(SETUP_STREAM_MARK).is_some_and(|header| {
        let counts_a_file = header
            .first_chunk()
            .is_some_and(|count| u16::from_le_bytes(*count) > 0);
        counts_a_file
            && header
                .get(FIRST_NAME_LENGTH_AT..)
                .and_then(|file| file.first_chunk())
                .is_some_and(|length| {
                    (1..=LONGEST_NAME_BYTES).contains(&u64::from(u32::from_le_bytes(*length)))
                })
    })
}

fn as_count(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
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
