use crate::rar::rar5_headers::{
    CRC_PRESENT, ENCRYPTION, ENCRYPTION_RECORD, END, FILE, HAS_DATA, HAS_EXTRA, MAIN,
    REDIRECTION_RECORD, SERVICE, SERVICE_DATA_RECORD, TIME_PRESENT, VERSION_RECORD,
    VOLUME_NUMBER_PRESENT,
};

const LONGEST_NUMBER: usize = 10;
const NUMBER_PAYLOAD_BITS: u32 = 7;
const NUMBER_CONTINUES: u8 = 0x80;

const CRC32_BYTES: u64 = 4;
const MODIFIED_TIME_BYTES: u64 = 4;

const KDF_COUNT_BYTES: u64 = 1;
const SALT_BYTES: u64 = 16;
const INITIALISATION_VECTOR_BYTES: u64 = 16;
const PASSWORD_CHECK_BYTES: u64 = 12;
const PASSWORD_CHECK_PRESENT: u64 = 0x01;

const SHORTEST_RECORD_READ: usize = 2;
const KNOWN_ENCRYPTION_VERSION: u64 = 0;

const LOCATOR_RECORD: u64 = 1;
const QUICK_OPEN_OFFSET_PRESENT: u64 = 0x01;
const RECOVERY_RECORD_OFFSET_PRESENT: u64 = 0x02;

const METADATA_RECORD: u64 = 2;
const ARCHIVE_NAME_PRESENT: u64 = 0x01;
const ARCHIVE_TIME_PRESENT: u64 = 0x02;
const ARCHIVE_TIME_UNIX: u64 = 0x04;
const ARCHIVE_TIME_NANOSECONDS: u64 = 0x08;

const HASH_RECORD: u64 = 2;
const BLAKE2SP: u64 = 0;
const BLAKE2SP_BYTES: u64 = 32;

const TIME_RECORD: u64 = 3;
const UNIX_TIME: u64 = 0x01;
const MODIFIED_TIME_PRESENT: u64 = 0x02;
const CREATION_TIME_PRESENT: u64 = 0x04;
const ACCESS_TIME_PRESENT: u64 = 0x08;
const NANOSECONDS_PRESENT: u64 = 0x10;
const UNIX_TIME_BYTES: u64 = 4;
const WINDOWS_TIME_BYTES: u64 = 8;
const NANOSECONDS_BYTES: u64 = 4;

const OWNER_RECORD: u64 = 6;
const SERVICE_DATA_SIZE_WRITTEN_SHORT_BY: u64 = 1;
const USER_NAME_PRESENT: u64 = 0x01;
const GROUP_NAME_PRESENT: u64 = 0x02;
const USER_ID_PRESENT: u64 = 0x04;
const GROUP_ID_PRESENT: u64 = 0x08;

pub fn holds_every_declared_field(header: &[u8]) -> bool {
    every_declared_field(header).is_some()
}

fn every_declared_field(header: &[u8]) -> Option<()> {
    let mut read = Fields { bytes: header };
    let kind = read.number()?;
    let flags = read.number()?;
    let extra_size = if flags & HAS_EXTRA == 0 {
        0
    } else {
        read.number()?
    };
    if flags & HAS_DATA != 0 {
        if kind == END {
            return None;
        }
        read.number()?;
    }
    let fields_length = read
        .bytes
        .len()
        .checked_sub(usize::try_from(extra_size).ok()?)?;
    let mut fields = read.taken(u64::try_from(fields_length).ok())?;
    fields_of_the_kind(kind, &mut fields)?;
    let mut extra_area = read;
    records_of_the_kind(kind, &mut extra_area)
}

fn fields_of_the_kind(kind: u64, fields: &mut Fields<'_>) -> Option<()> {
    match kind {
        MAIN => {
            let archive_flags = fields.number()?;
            fields.number_if(archive_flags & VOLUME_NUMBER_PRESENT != 0)
        }
        FILE | SERVICE => {
            let file_flags = fields.number()?;
            let _unpacked_size = fields.number()?;
            let _attributes = fields.number()?;
            fields.skipped_if(file_flags & TIME_PRESENT != 0, MODIFIED_TIME_BYTES)?;
            fields.skipped_if(file_flags & CRC_PRESENT != 0, CRC32_BYTES)?;
            let _compression = fields.number()?;
            let _host = fields.number()?;
            let name_length = fields.number()?;
            fields.skipped(name_length)
        }
        ENCRYPTION => {
            let _version = fields.number()?;
            let encryption_flags = fields.number()?;
            fields.skipped(KDF_COUNT_BYTES)?;
            fields.skipped(SALT_BYTES)?;
            fields.skipped_if(
                encryption_flags & PASSWORD_CHECK_PRESENT != 0,
                PASSWORD_CHECK_BYTES,
            )
        }
        END => fields.number().map(|_end_flags| ()),
        _ => Some(()),
    }
}

fn records_of_the_kind(kind: u64, extra: &mut Fields<'_>) -> Option<()> {
    if !matches!(kind, MAIN | FILE | SERVICE) {
        return Some(());
    }
    while extra.bytes.len() >= SHORTEST_RECORD_READ {
        let size = extra.number()?;
        if size == 0 {
            return None;
        }
        let mut record = extra.taken(Some(size))?;
        let record_type = record.number()?;
        if kind == MAIN {
            main_record(record_type, &mut record)?;
        } else {
            file_record(record_type, &mut record)?;
        }
        if kind == SERVICE && record_type == SERVICE_DATA_RECORD && extra.bytes.len() == 1 {
            extra.skipped(SERVICE_DATA_SIZE_WRITTEN_SHORT_BY)?;
        }
    }
    Some(())
}

fn main_record(record_type: u64, record: &mut Fields<'_>) -> Option<()> {
    match record_type {
        LOCATOR_RECORD => {
            let locator_flags = record.number()?;
            record.number_if(locator_flags & QUICK_OPEN_OFFSET_PRESENT != 0)?;
            record.number_if(locator_flags & RECOVERY_RECORD_OFFSET_PRESENT != 0)
        }
        METADATA_RECORD => {
            let metadata_flags = record.number()?;
            if metadata_flags & ARCHIVE_NAME_PRESENT != 0 {
                let name_length = record.number()?;
                record.skipped(name_length)?;
            }
            let time_bytes = if metadata_flags & ARCHIVE_TIME_UNIX != 0
                && metadata_flags & ARCHIVE_TIME_NANOSECONDS == 0
            {
                UNIX_TIME_BYTES
            } else {
                WINDOWS_TIME_BYTES
            };
            record.skipped_if(metadata_flags & ARCHIVE_TIME_PRESENT != 0, time_bytes)
        }
        _ => Some(()),
    }
}

fn file_record(record_type: u64, record: &mut Fields<'_>) -> Option<()> {
    match record_type {
        ENCRYPTION_RECORD => {
            if record.number()? != KNOWN_ENCRYPTION_VERSION {
                return None;
            }
            let encryption_flags = record.number()?;
            record.skipped(KDF_COUNT_BYTES)?;
            record.skipped(SALT_BYTES)?;
            record.skipped(INITIALISATION_VECTOR_BYTES)?;
            record.skipped_if(
                encryption_flags & PASSWORD_CHECK_PRESENT != 0,
                PASSWORD_CHECK_BYTES,
            )
        }
        HASH_RECORD => {
            let hash_type = record.number()?;
            record.skipped_if(hash_type == BLAKE2SP, BLAKE2SP_BYTES)
        }
        TIME_RECORD => time_record(record),
        VERSION_RECORD => {
            let _flags = record.number()?;
            record.number().map(|_version| ())
        }
        REDIRECTION_RECORD => {
            let _redirection_type = record.number()?;
            let _flags = record.number()?;
            let name_length = record.number()?;
            record.skipped(name_length)
        }
        OWNER_RECORD => owner_record(record),
        _ => Some(()),
    }
}

fn time_record(record: &mut Fields<'_>) -> Option<()> {
    let time_flags = record.number()?;
    let unix = time_flags & UNIX_TIME != 0;
    let time_bytes = if unix {
        UNIX_TIME_BYTES
    } else {
        WINDOWS_TIME_BYTES
    };
    let times_present = [
        MODIFIED_TIME_PRESENT,
        CREATION_TIME_PRESENT,
        ACCESS_TIME_PRESENT,
    ]
    .map(|present| time_flags & present != 0);
    for present in times_present {
        record.skipped_if(present, time_bytes)?;
    }
    if unix && time_flags & NANOSECONDS_PRESENT != 0 {
        for present in times_present {
            record.skipped_if(present, NANOSECONDS_BYTES)?;
        }
    }
    Some(())
}

fn owner_record(record: &mut Fields<'_>) -> Option<()> {
    let owner_flags = record.number()?;
    for name_present in [USER_NAME_PRESENT, GROUP_NAME_PRESENT] {
        if owner_flags & name_present != 0 {
            let name_length = record.number()?;
            record.skipped(name_length)?;
        }
    }
    record.number_if(owner_flags & USER_ID_PRESENT != 0)?;
    record.number_if(owner_flags & GROUP_ID_PRESENT != 0)
}

struct Fields<'h> {
    bytes: &'h [u8],
}

impl Fields<'_> {
    fn number(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for (index, byte) in self.bytes.iter().take(LONGEST_NUMBER).enumerate() {
            let shift = u32::try_from(index)
                .ok()?
                .checked_mul(NUMBER_PAYLOAD_BITS)?;
            let payload = u64::from(byte & !NUMBER_CONTINUES);
            let placed = payload.checked_shl(shift)?;
            if placed.checked_shr(shift)? != payload {
                return None;
            }
            value |= placed;
            if byte & NUMBER_CONTINUES == 0 {
                self.bytes = self.bytes.get(index.checked_add(1)?..)?;
                return Some(value);
            }
        }
        None
    }

    fn number_if(&mut self, present: bool) -> Option<()> {
        if present {
            self.number()?;
        }
        Some(())
    }

    fn skipped(&mut self, length: u64) -> Option<()> {
        self.taken(Some(length)).map(|_| ())
    }

    fn skipped_if(&mut self, present: bool, length: u64) -> Option<()> {
        if present {
            self.skipped(length)?;
        }
        Some(())
    }

    fn taken(&mut self, length: Option<u64>) -> Option<Self> {
        let length = usize::try_from(length?).ok()?;
        let taken = self.bytes.get(..length)?;
        self.bytes = self.bytes.get(length..)?;
        Some(Self { bytes: taken })
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use crate::object::Object;
    use crate::rar::headers::{Block, FieldsHeld, Read};
    use crate::rar::rar5_headers::block_at;

    fn vint(mut value: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let low = u8::try_from(value & 0x7f).unwrap();
            value >>= 7;
            if value == 0 {
                bytes.push(low);
                return bytes;
            }
            bytes.push(low | 0x80);
        }
    }

    fn fields_held(header: &[u8]) -> Option<FieldsHeld> {
        let mut sized = vint(header.len());
        sized.extend_from_slice(header);
        let mut crc = flate2::Crc::new();
        crc.update(&sized);
        let mut block = crc.sum().to_le_bytes().to_vec();
        block.extend(sized);
        match block_at(&Object::held(block, WorkMeter::unlimited()), 0).unwrap() {
            Read::Block(Block { fields, .. }) => Some(fields),
            Read::EndOfFile | Read::Refused(_) => None,
        }
    }

    struct Header {
        kind: u8,
        fields: Vec<u8>,
        extra: Vec<u8>,
    }

    impl Header {
        fn bytes(&self, extra_size_added: usize) -> Vec<u8> {
            let mut header = vec![self.kind];
            if self.extra.is_empty() && extra_size_added == 0 {
                header.push(0);
            } else {
                header.push(1);
                header.extend(vint(self.extra.len().saturating_add(extra_size_added)));
            }
            header.extend_from_slice(&self.fields);
            header.extend_from_slice(&self.extra);
            header
        }
    }

    fn record(record_type: u8, fields: &[u8]) -> Vec<u8> {
        let mut record = vint(fields.len().saturating_add(1));
        record.push(record_type);
        record.extend_from_slice(fields);
        record
    }

    fn every_kind() -> Vec<Header> {
        let name = b"name.txt";
        let mut file_fields = vec![0x06, 4, 0x20];
        file_fields.extend([1, 2, 3, 4]);
        file_fields.extend([5, 6, 7, 8]);
        file_fields.extend([0, 0, u8::try_from(name.len()).unwrap()]);
        file_fields.extend_from_slice(name);
        let mut encryption = vec![0, 1, 15];
        encryption.extend([0x11; 16]);
        encryption.extend([0x22; 16]);
        encryption.extend([0x33; 12]);
        let mut hash = vec![0];
        hash.extend([0x44; 32]);
        let mut time = vec![0x1f];
        time.extend([0x55; 3 * 4 + 3 * 4]);
        let mut file_records = record(1, &encryption);
        file_records.extend(record(2, &hash));
        file_records.extend(record(3, &time));
        file_records.extend(record(4, &[0, 3]));
        file_records.extend(record(5, &[1, 0, 4, b'l', b'i', b'n', b'k']));
        file_records.extend(record(6, &[0x0f, 1, b'u', 1, b'g', 7, 8]));
        file_records.extend(record(9, &[0x66, 0x66]));
        let mut headers_encrypted = vec![0, 1, 15];
        headers_encrypted.extend([0x77; 16]);
        headers_encrypted.extend([0x88; 12]);
        let mut main_records = record(1, &[0x03, 0x81, 0x01, 0x02]);
        main_records.extend(record(4, &[]));
        vec![
            Header {
                kind: 1,
                fields: vec![0x02, 3],
                extra: main_records,
            },
            Header {
                kind: 2,
                fields: file_fields.clone(),
                extra: file_records.clone(),
            },
            Header {
                kind: 3,
                fields: file_fields,
                extra: file_records,
            },
            Header {
                kind: 4,
                fields: headers_encrypted,
                extra: Vec::new(),
            },
            Header {
                kind: 5,
                fields: vec![0],
                extra: Vec::new(),
            },
        ]
    }

    #[test]
    fn a_header_holding_every_field_its_kind_declares_holds_them_all() {
        for header in every_kind() {
            assert_eq!(
                fields_held(&header.bytes(0)),
                Some(FieldsHeld::All),
                "kind {}",
                header.kind
            );
        }
    }

    #[test]
    fn no_header_cut_short_anywhere_holds_every_field() {
        for header in every_kind() {
            let whole = header.bytes(0);
            for cut in 1..whole.len() {
                assert_ne!(
                    fields_held(&whole[..cut]),
                    Some(FieldsHeld::All),
                    "kind {} cut to {cut}",
                    header.kind
                );
            }
        }
    }

    #[test]
    fn no_header_whose_extra_area_overlaps_its_fields_holds_every_field() {
        for header in every_kind() {
            let past_the_general_fields = header.fields.len() + 1;
            for overlap in 1..=past_the_general_fields {
                assert_ne!(
                    fields_held(&header.bytes(overlap)),
                    Some(FieldsHeld::All),
                    "kind {} overlapping by {overlap}",
                    header.kind
                );
            }
        }
    }

    #[test]
    fn an_end_header_without_its_flags_or_overlapping_them_does_not_hold_every_field() {
        assert_ne!(fields_held(&[5, 0]), Some(FieldsHeld::All));
        assert_ne!(fields_held(&[5, 1, 2]), Some(FieldsHeld::All));
        assert_eq!(fields_held(&[5, 0, 0]), Some(FieldsHeld::All));
    }

    #[test]
    fn a_record_unknown_to_its_header_kind_is_skipped() {
        assert_eq!(fields_held(&[1, 1, 2, 0, 1, 4]), Some(FieldsHeld::All));
        assert_eq!(fields_held(&[1, 1, 2, 0, 1, 9]), Some(FieldsHeld::All));
        assert_ne!(fields_held(&[1, 1, 2, 0, 3, 4]), Some(FieldsHeld::All));
    }

    fn file_fields() -> Vec<u8> {
        let name = b"name.txt";
        let mut fields = vec![0, 4, 0x20, 0, 0, u8::try_from(name.len()).unwrap()];
        fields.extend_from_slice(name);
        fields
    }

    fn held_with(kind: u8, fields: Vec<u8>, extra: Vec<u8>) -> Option<FieldsHeld> {
        fields_held(
            &Header {
                kind,
                fields,
                extra,
            }
            .bytes(0),
        )
    }

    #[test]
    fn a_main_header_s_metadata_record_holds_its_name_and_time_or_does_not_prove() {
        let main = |metadata: &[u8]| held_with(1, vec![0], record(2, metadata));
        let mut whole = vec![0x03, 3, b'a', b'b', b'c'];
        whole.extend([9; 8]);
        let mut unix_time = vec![0x06];
        unix_time.extend([9; 4]);

        assert_eq!(main(&whole), Some(FieldsHeld::All));
        assert_eq!(main(&unix_time), Some(FieldsHeld::All));
        assert_ne!(main(&[0x01, 3, b'a', b'b']), Some(FieldsHeld::All));
        assert_ne!(main(&[0x02, 9, 9, 9, 9]), Some(FieldsHeld::All));
        assert_ne!(main(&[0x01]), Some(FieldsHeld::All));
    }

    #[test]
    fn a_service_data_record_written_one_byte_short_still_holds_every_field() {
        let mut written_short = vec![2, 7, 0xaa];
        written_short.push(0xbb);

        assert_eq!(
            held_with(3, file_fields(), written_short),
            Some(FieldsHeld::All)
        );
    }

    #[test]
    fn one_byte_after_the_last_record_is_not_read_but_two_are() {
        let mut one_after = record(1, &[0]);
        one_after.push(0x05);
        let mut two_after = record(1, &[0]);
        two_after.extend([0x05, 0x01]);

        assert_eq!(held_with(1, vec![0], one_after), Some(FieldsHeld::All));
        assert_ne!(held_with(1, vec![0], two_after), Some(FieldsHeld::All));
    }

    #[test]
    fn the_extra_area_of_a_kind_whose_records_are_never_read_need_hold_no_records() {
        let not_records = vec![0x7f, 0x7f, 0x7f];
        let mut headers_encrypted = vec![0, 0, 15];
        headers_encrypted.extend([0x77; 16]);

        assert_eq!(
            held_with(5, vec![0], not_records.clone()),
            Some(FieldsHeld::All)
        );
        assert_eq!(
            held_with(4, headers_encrypted, not_records.clone()),
            Some(FieldsHeld::All)
        );
        assert_eq!(held_with(9, Vec::new(), not_records), Some(FieldsHeld::All));
    }

    #[test]
    fn an_encryption_record_of_a_later_version_does_not_prove() {
        let mut later = vec![1, 1, 15];
        later.extend([0x11; 16 + 16 + 12]);

        assert_ne!(
            held_with(2, file_fields(), record(1, &later)),
            Some(FieldsHeld::All)
        );
    }

    #[test]
    fn a_number_holding_bits_past_64_or_running_past_10_bytes_does_not_prove() {
        let size_of = |number: &[u8]| {
            let mut header = vec![1, 1];
            header.extend_from_slice(number);
            header.push(0);
            fields_held(&header)
        };
        let mut bit_63_alone = vec![0x80; 9];
        bit_63_alone.push(0x01);
        let mut past_bit_63 = vec![0x80; 9];
        past_bit_63.push(0x02);
        let mut eleven_bytes = vec![0x80; 10];
        eleven_bytes.push(0x00);

        assert_ne!(size_of(&bit_63_alone), Some(FieldsHeld::All));
        assert_ne!(size_of(&past_bit_63), Some(FieldsHeld::All));
        assert_ne!(size_of(&eleven_bytes), Some(FieldsHeld::All));
        assert_eq!(size_of(&[0x80, 0x00]), Some(FieldsHeld::All));
    }

    #[test]
    fn a_number_is_read_whole_up_to_bit_63_and_refused_past_it() {
        let mut bit_63 = vec![0x80; 9];
        bit_63.push(0x01);
        let mut past_bit_63 = vec![0x80; 9];
        past_bit_63.push(0x02);
        let mut most = vec![0xff; 9];
        most.push(0x01);

        assert_eq!(super::Fields { bytes: &bit_63 }.number(), Some(1 << 63));
        assert_eq!(super::Fields { bytes: &most }.number(), Some(u64::MAX));
        assert_eq!(
            super::Fields {
                bytes: &past_bit_63
            }
            .number(),
            None
        );
    }
}
