use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::rtf::stored_native::KeptNative;

const PACKAGE_TYPE_BYTES: u64 = 2;
const UNREAD_FIELDS_BYTES: u64 = 8;
const NAME_SEARCH_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagedFile {
    At { start: u64, declared_length: u64 },
    Absent,
    BeyondWhatIsKept,
}

pub fn packaged_file(
    native: &KeptNative<'_>,
    charged_to: &Object<'_>,
) -> Result<PackagedFile, InputError> {
    let mut reader = Reader {
        native,
        charged_to,
        at: PACKAGE_TYPE_BYTES,
    };
    Ok(match reader.declared_length()? {
        Some(declared_length) => PackagedFile::At {
            start: reader.at,
            declared_length: u64::from(declared_length),
        },
        None if native.all_written() => PackagedFile::Absent,
        None => PackagedFile::BeyondWhatIsKept,
    })
}

struct Reader<'n, 's, 'o> {
    native: &'n KeptNative<'s>,
    charged_to: &'n Object<'o>,
    at: u64,
}

impl Reader<'_, '_, '_> {
    fn declared_length(&mut self) -> Result<Option<u32>, InputError> {
        let label_and_source_path = self.skip_past_a_name()? && self.skip_past_a_name()?;
        if !label_and_source_path {
            return Ok(None);
        }
        self.at = self.at.saturating_add(UNREAD_FIELDS_BYTES);
        if !self.skip_past_a_name()? {
            return Ok(None);
        }
        self.length_field()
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

    fn length_field(&mut self) -> Result<Option<u32>, InputError> {
        let mut bytes = [0u8; 4];
        if self.at.saturating_add(bytes.length()) > self.native.length() {
            return Ok(None);
        }
        self.native.read_at(self.at, &mut bytes)?;
        self.at = self.at.saturating_add(bytes.length());
        Ok(Some(u32::from_le_bytes(bytes)))
    }
}
