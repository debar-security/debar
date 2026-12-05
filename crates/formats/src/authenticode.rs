mod algorithms;
mod certificates;
mod encoded_elements;
mod signed_data;
mod validity_times;

use debar_matching::{EmbeddedCertificate, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::authenticode::encoded_elements::{Encoded, Span, Unread};
use crate::authenticode::signed_data::embedded_certificates_in_order;
use crate::executable_layout::{CertificateTableEntry, certificate_table_entry};
use crate::little_endian::{Fields, read_within};

const TABLE_HEADER_BYTES: u64 = 8;
const SIGNATURE_REVISION: u16 = 0x0200;
const SIGNED_DATA_TYPE: u16 = 2;

pub fn embedded_certificates_last_first(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Vec<EmbeddedCertificate>, InputError> {
    let Some(signature) = signature_in_the_table(object)? else {
        return Ok(Vec::new());
    };
    match embedded_certificates_in_order(&Encoded::new(object, work), signature) {
        Ok(mut certificates) => {
            certificates.reverse();
            Ok(certificates)
        }
        Err(Unread::Structure) => Ok(Vec::new()),
        Err(Unread::Input(error)) => Err(error),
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
