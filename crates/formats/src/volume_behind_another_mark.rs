use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const GUID_PARTITION_TABLE_MARK: [u8; 8] = *b"EFI PART";
const SECOND_SECTOR_BY_SECTOR_SIZE: [u64; 2] = [512, 4096];
const BTRFS_MARK: [u8; 8] = *b"_BHRfS_M";
const BTRFS_MARK_AT: u64 = 65_600;

pub fn holds_a_guid_partition_table(object: &Object<'_>) -> Result<bool, InputError> {
    for second_sector in SECOND_SECTOR_BY_SECTOR_SIZE {
        if holds_at(object, second_sector, GUID_PARTITION_TABLE_MARK)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn holds_a_btrfs_volume(object: &Object<'_>) -> Result<bool, InputError> {
    holds_at(object, BTRFS_MARK_AT, BTRFS_MARK)
}

fn holds_at(object: &Object<'_>, at: u64, mark: [u8; 8]) -> Result<bool, InputError> {
    let mut read = [0u8; 8];
    if object.length() < at.saturating_add(8) {
        return Ok(false);
    }
    object.read_at(at, &mut read)?;
    Ok(read == mark)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    fn object_marked(at: usize, mark: &[u8]) -> Object<'static> {
        let mut bytes = vec![0u8; at];
        bytes.extend_from_slice(mark);
        Object::held(bytes, WorkMeter::unlimited())
    }

    #[test]
    fn a_guid_partition_table_is_marked_in_the_second_sector_of_512_or_4096_bytes() {
        for (at, held) in [(512, true), (4096, true), (0, false), (1024, false)] {
            let object = object_marked(at, b"EFI PART");
            assert_eq!(holds_a_guid_partition_table(&object).unwrap(), held, "{at}");
        }
        assert!(!holds_a_guid_partition_table(&object_marked(512, b"EFI PAR")).unwrap());
    }

    #[test]
    fn a_btrfs_volume_is_marked_65600_bytes_in() {
        assert!(holds_a_btrfs_volume(&object_marked(65_600, b"_BHRfS_M")).unwrap());
        assert!(!holds_a_btrfs_volume(&object_marked(65_600, b"_BHRfS_")).unwrap());
        assert!(!holds_a_btrfs_volume(&object_marked(65_599, b"_BHRfS_M")).unwrap());
    }
}
