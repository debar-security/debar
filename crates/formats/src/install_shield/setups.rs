use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::where_whole_certificates_end;
use crate::install_shield::gaps::{holds_more_than_padding, what_follows};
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

pub fn setup_starting_at(object: &Object<'_>, at: u64) -> Result<Option<SetupForm>, InputError> {
    if let Some(form) = form_marked_at(object, at)? {
        return Ok(Some(form));
    }
    let mut records = Records::starting_at(object.clone(), at, LastRecord::MayEndTheObject);
    let mut one_was_seen = false;
    while let Some(record) = records.next()? {
        let is_a_file = record.is_named_and_holds_something();
        if record.is_plausibly_a_file()
            || is_a_file && one_was_seen
            || is_a_file && record.named_as != NamedAs::AnyOtherFile
        {
            return Ok(Some(SetupForm::Records));
        }
        one_was_seen |= is_a_file;
    }
    let after_them = what_follows(records.next_at(), object.length());
    let ends_like_a_setup = after_them.offset > at
        && (one_was_seen && nothing_but_padding_and_certificates(object, after_them)?
            || form_marked_at(object, after_them.offset)?.is_some());
    Ok(ends_like_a_setup.then_some(SetupForm::Records))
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
) -> Result<FollowedBy, InputError> {
    if !holds_more_than_padding(object, after_it)? {
        return Ok(FollowedBy::NothingButPaddingAndCertificates);
    }
    let a_setup_at = |at: u64| FollowedBy::ASetup {
        before_it: what_follows(after_it.offset, at),
        itself: what_follows(at, after_it.end()),
    };
    if setup_starting_at(object, after_it.offset)?.is_some() {
        return Ok(a_setup_at(after_it.offset));
    }
    let Some(certificates_end_at) = where_whole_certificates_end(object, after_it)? else {
        return Ok(FollowedBy::SomethingElse);
    };
    if !holds_more_than_padding(object, what_follows(certificates_end_at, after_it.end()))? {
        return Ok(FollowedBy::NothingButPaddingAndCertificates);
    }
    Ok(
        if setup_starting_at(object, certificates_end_at)?.is_some() {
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
