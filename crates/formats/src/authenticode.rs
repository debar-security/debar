mod algorithms;
mod certificates;
mod encoded_elements;
mod signed_data;
mod validity_times;

use debar_matching::{EmbeddedCertificate, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::authenticode::certificates::{CertificateOutcome, certificate};
use crate::authenticode::encoded_elements::{Cursor, Encoded, Span, Unread};
use crate::authenticode::signed_data::certificate_list;
use crate::executable_layout::{CertificateTableEntry, certificate_table_entry};
use crate::little_endian::{Fields, read_within};

const TABLE_HEADER_BYTES: u64 = 8;
const SIGNATURE_REVISION: u16 = 0x0200;
const SIGNED_DATA_TYPE: u16 = 2;

pub struct CertificateList {
    left: Cursor,
}

pub enum ListedCertificate {
    Read(EmbeddedCertificate),
    EveryOneRead,
    ListUnreadable { at: u64 },
}

impl CertificateList {
    pub fn of(object: &dyn ObjectBytes, work: &WorkMeter) -> Result<Option<Self>, InputError> {
        let Some(signature) = signature_in_the_table(object)? else {
            return Ok(None);
        };
        match certificate_list(&Encoded::new(object, work), signature) {
            Ok(left) => Ok(Some(Self { left })),
            Err(Unread::Structure) => Ok(None),
            Err(Unread::Input(error)) => Err(error),
        }
    }

    pub fn next(
        &mut self,
        object: &dyn ObjectBytes,
        work: &WorkMeter,
    ) -> Result<ListedCertificate, InputError> {
        let encoded = Encoded::new(object, work);
        while !self.left.is_empty() {
            let at = self.left.at;
            match certificate(&encoded, &mut self.left) {
                Ok(CertificateOutcome::Read(read)) => return Ok(ListedCertificate::Read(read)),
                Ok(CertificateOutcome::Skipped) => {}
                Err(Unread::Structure) => return Ok(ListedCertificate::ListUnreadable { at }),
                Err(Unread::Input(error)) => return Err(error),
            }
        }
        Ok(ListedCertificate::EveryOneRead)
    }
}

fn signature_in_the_table(object: &dyn ObjectBytes) -> Result<Option<Span>, InputError> {
    let Some(entry) = certificate_table_entry(object)? else {
        return Ok(None);
    };
    if !table_ends_the_file_after_the_headers(&entry, object.length()) {
        return Ok(None);
    }
    let offset = u64::from(entry.offset);
    let Some(header) = read_within(object, offset, TABLE_HEADER_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&header);
    if fields.u16_at(4) != SIGNATURE_REVISION || fields.u16_at(6) != SIGNED_DATA_TYPE {
        return Ok(None);
    }
    Ok(Some(Span {
        at: offset.saturating_add(TABLE_HEADER_BYTES),
        length: u64::from(entry.size).saturating_sub(TABLE_HEADER_BYTES),
    }))
}

fn table_ends_the_file_after_the_headers(entry: &CertificateTableEntry, length: u64) -> bool {
    u64::from(entry.size) >= TABLE_HEADER_BYTES
        && entry.entry_end <= u64::from(entry.aligned_header_bytes)
        && entry.offset != 0
        && u64::from(entry.offset.wrapping_add(entry.size)) == length
        && entry.entry_end <= u64::from(entry.offset)
}
