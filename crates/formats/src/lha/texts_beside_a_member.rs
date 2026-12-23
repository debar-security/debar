use debar_platform::input::InputError;

use crate::lha::headers::{
    COMMON, Extension, FILE_NAME, FOLDER, Header, LARGE_SIZES, MADE_ON_AN_AMIGA, as_named_on,
};
use crate::little_endian::read_within;
use crate::module::ObjectWindow;
use crate::object::Object;

const COMMON_CHECK_BYTES: u64 = 2;
const DOS_ATTRIBUTES: u8 = 0x40;
const WINDOWS_TIMES: u8 = 0x41;
const UNIX_MODE: u8 = 0x50;
const UNIX_OWNERS: u8 = 0x51;
const UNIX_GROUP_NAME: u8 = 0x52;
const UNIX_USER_NAME: u8 = 0x53;
const UNIX_TIME: u8 = 0x54;
const ACCOUNT_NAME_BYTES: u64 = 32;
const MADE_ON_UNIX: u8 = b'U';
const UNIX_FIELDS_BESIDE_A_NAME: u64 = 11;

pub fn beside_the_base_name(
    archive: &Object<'_>,
    header: &Header,
) -> Result<[Option<ObjectWindow>; 2], InputError> {
    let fields = header.beside_the_name;
    let is_known = header.made_on == MADE_ON_UNIX && fields.length == UNIX_FIELDS_BESIDE_A_NAME;
    Ok([
        comment_behind(archive, header, header.base_name)?,
        (!is_known).then_some(fields).filter(holds_a_byte),
    ])
}

pub fn unread_in(
    archive: &Object<'_>,
    header: &Header,
    extension: &Extension,
) -> Result<Option<ObjectWindow>, InputError> {
    let contents = extension.contents;
    let known = match extension.kind {
        COMMON => return Ok(Some(after(contents, COMMON_CHECK_BYTES)).filter(holds_a_byte)),
        FILE_NAME => return comment_behind(archive, header, contents),
        FOLDER => return Ok(None),
        DOS_ATTRIBUTES | UNIX_MODE => 2,
        UNIX_OWNERS | UNIX_TIME => 4,
        LARGE_SIZES if header.level >= 2 => 16,
        WINDOWS_TIMES => 24,
        UNIX_GROUP_NAME | UNIX_USER_NAME => ACCOUNT_NAME_BYTES,
        _ => 0,
    };
    Ok((contents.length > known).then_some(contents))
}

fn comment_behind(
    archive: &Object<'_>,
    header: &Header,
    name: ObjectWindow,
) -> Result<Option<ObjectWindow>, InputError> {
    if header.made_on != MADE_ON_AN_AMIGA {
        return Ok(None);
    }
    let name_and_comment = read_within(archive, name.offset, name.length)?.unwrap_or_default();
    let named = as_named_on(header.made_on, &name_and_comment).len();
    let read = u64::try_from(named).unwrap_or(u64::MAX).saturating_add(1);
    Ok(Some(after(name, read)).filter(holds_a_byte))
}

const fn after(window: ObjectWindow, read: u64) -> ObjectWindow {
    ObjectWindow {
        offset: window.offset.saturating_add(read),
        length: window.length.saturating_sub(read),
    }
}

const fn holds_a_byte(window: &ObjectWindow) -> bool {
    window.length > 0
}
