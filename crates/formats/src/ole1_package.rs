use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const PACKAGE_TYPE_BYTES: u64 = 2;
const PACKAGE_TYPE: [u8; 2] = [2, 0];
const FILE_LINKED: [u8; 4] = [0, 0, 1, 0];
const FILE_EMBEDDED: [u8; 4] = [0, 0, 3, 0];
const UNREAD_FIELDS_BYTES: u64 = 8;
const NAME_SEARCH_BYTES: usize = 4096;
const COPIED_IN_BLOCKS_OF: u64 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackagedFile {
    pub start: u64,
    pub declared_length: u64,
}

pub fn packaged_file(
    native: &dyn ObjectBytes,
    package_at: u64,
    charged_to: &Object<'_>,
) -> Result<Option<PackagedFile>, InputError> {
    let mut reader = Reader {
        native,
        charged_to,
        at: package_at.saturating_add(PACKAGE_TYPE_BYTES),
    };
    Ok(reader.declared_length()?.map(|declared| PackagedFile {
        start: reader.at,
        declared_length: u64::from(declared),
    }))
}

pub fn says_it_is_a_package(native: &Object<'_>, package_at: u64) -> Result<bool, InputError> {
    let mut reader = Reader {
        native,
        charged_to: native,
        at: package_at,
    };
    let is_typed_as_a_package = reader.next_bytes()? == Some(PACKAGE_TYPE);
    if !(reader.skip_past_a_name()? && reader.skip_past_a_name()?) {
        return Ok(false);
    }
    Ok(match reader.next_bytes()? {
        Some(FILE_EMBEDDED) => true,
        Some(FILE_LINKED) => is_typed_as_a_package,
        Some(_) | None => false,
    })
}

pub fn whole_blocks_of(bytes: u64) -> u64 {
    bytes
        .checked_div(COPIED_IN_BLOCKS_OF)
        .unwrap_or(0)
        .saturating_mul(COPIED_IN_BLOCKS_OF)
}

struct Reader<'n, 'o> {
    native: &'n dyn ObjectBytes,
    charged_to: &'n Object<'o>,
    at: u64,
}

impl Reader<'_, '_> {
    fn declared_length(&mut self) -> Result<Option<u32>, InputError> {
        let label_and_source_path = self.skip_past_a_name()? && self.skip_past_a_name()?;
        if !label_and_source_path {
            return Ok(None);
        }
        self.at = self.at.saturating_add(UNREAD_FIELDS_BYTES);
        if !self.skip_past_a_name()? {
            return Ok(None);
        }
        Ok(self.next_bytes()?.map(u32::from_le_bytes))
    }

    fn skip_past_a_name(&mut self) -> Result<bool, InputError> {
        let length = self.native.length();
        let mut chunk = [0u8; NAME_SEARCH_BYTES];
        while self.at < length {
            let now = usize::try_from(length.saturating_sub(self.at))
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            let Some(into) = chunk.get_mut(..now) else {
                return Ok(false);
            };
            self.charged_to.charge_decoded(now)?;
            self.native.read_at(self.at, into)?;
            if let Some(end) = into.iter().position(|&byte| byte == 0) {
                self.at = self
                    .at
                    .saturating_add(u64::try_from(end).unwrap_or(u64::MAX))
                    .saturating_add(1);
                return Ok(true);
            }
            self.at = self.at.saturating_add(into.length());
        }
        Ok(false)
    }

    fn next_bytes<const COUNT: usize>(&mut self) -> Result<Option<[u8; COUNT]>, InputError> {
        let mut bytes = [0u8; COUNT];
        let end = self.at.saturating_add(bytes.length());
        if end > self.native.length() {
            return Ok(None);
        }
        self.native.read_at(self.at, &mut bytes)?;
        self.at = end;
        Ok(Some(bytes))
    }
}
