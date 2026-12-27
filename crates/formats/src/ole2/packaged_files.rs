use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::ole1_package::{packaged_file, says_it_is_a_package, whole_blocks_of};

const NATIVE_SIZE_BYTES: u64 = 4;

pub struct FileOfAPackage<'o> {
    pub bytes: Option<Object<'o>>,
    pub damaged: bool,
}

pub fn file_packaged_in<'o>(stream: &Object<'o>) -> Result<FileOfAPackage<'o>, InputError> {
    let length = stream.length();
    let Some(native_size) = read_within(stream, 0, NATIVE_SIZE_BYTES)? else {
        return Ok(FileOfAPackage {
            bytes: None,
            damaged: false,
        });
    };
    let native_size = u64::from(Fields::of(&native_size).u32_at(0));
    if native_size.saturating_add(NATIVE_SIZE_BYTES) > length {
        return cut_short(stream, NATIVE_SIZE_BYTES);
    }
    let Some(file) = packaged_file(stream, NATIVE_SIZE_BYTES, stream)? else {
        return Ok(FileOfAPackage {
            bytes: None,
            damaged: says_it_is_a_package(stream, NATIVE_SIZE_BYTES)?,
        });
    };
    Ok(match stream.window(file.start, file.declared_length) {
        Some(bytes) => FileOfAPackage {
            bytes: Some(bytes),
            damaged: false,
        },
        None => cut_short(stream, file.start)?,
    })
}

fn cut_short<'o>(stream: &Object<'o>, start: u64) -> Result<FileOfAPackage<'o>, InputError> {
    let there = stream.length().saturating_sub(start);
    Ok(FileOfAPackage {
        bytes: stream.window(start, whole_blocks_of(there)),
        damaged: says_it_is_a_package(stream, NATIVE_SIZE_BYTES)?,
    })
}
