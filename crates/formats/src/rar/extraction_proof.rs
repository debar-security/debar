use debar_image::FoundBy;

use crate::context::{ContentBeingScanned, ModuleContext};
use crate::module::ModuleError;
use crate::rar::content_check::ListedCheck;
use crate::rar::headers::FileHeader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractionProof {
    Holds,
    FailsItsCheck,
    HasNoCheck,
}

pub fn proof_is_wanted(found_by: FoundBy, context: &ModuleContext) -> bool {
    found_by == FoundBy::DebarAlone || context.content_being_scanned() == ContentBeingScanned::Extra
}

pub fn proof_of(
    file: &FileHeader,
    produced: u64,
    its_check_holds: impl FnOnce() -> Result<bool, ModuleError>,
) -> Result<ExtractionProof, ModuleError> {
    Ok(match (file.listed_check, file.data.declared_size) {
        (Some(ListedCheck::Crc32(_)), Some(declared)) => {
            if declared == produced && its_check_holds()? {
                ExtractionProof::Holds
            } else {
                ExtractionProof::FailsItsCheck
            }
        }
        (Some(_) | None, _) => ExtractionProof::HasNoCheck,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rar::headers::{Content, Encryption, EntryData, EntryKind};

    fn listing(crc: Option<u32>, declared_size: Option<u64>) -> FileHeader {
        FileHeader {
            name: b"file".to_vec(),
            data: EntryData {
                at: 0,
                packed_size: 4,
                declared_size,
                content: Content::Stored,
            },
            encryption: Encryption::Plain,
            entry: EntryKind::File,
            split_before: false,
            split_after: false,
            listed_check: crc.map(ListedCheck::Crc32),
            comment_in_its_header: None,
        }
    }

    fn proof(file: &FileHeader, produced: u64, crc: u32) -> ExtractionProof {
        proof_of(file, produced, || {
            Ok(file.listed_check == Some(ListedCheck::Crc32(crc)))
        })
        .unwrap()
    }

    #[test]
    fn a_file_is_proved_only_when_its_size_and_crc_equal_those_listed() {
        let listed = listing(Some(7), Some(4));
        assert_eq!(proof(&listed, 4, 7), ExtractionProof::Holds);
        assert_eq!(proof(&listed, 4, 8), ExtractionProof::FailsItsCheck);
        assert_eq!(proof(&listed, 3, 7), ExtractionProof::FailsItsCheck);
        assert_eq!(
            proof(&listing(None, Some(4)), 4, 7),
            ExtractionProof::HasNoCheck
        );
        assert_eq!(
            proof(&listing(Some(7), None), 4, 7),
            ExtractionProof::HasNoCheck
        );
    }
}
