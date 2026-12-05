use debar_matching::EmbeddedCertificate;

use crate::authenticode::algorithms::digest_algorithm;
use crate::authenticode::certificates::{CertificateOutcome, certificate};
use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, Span, Unread};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OBJECT_ID: u8 = 0x06;
const FIRST_CONTEXT_FIELD: u8 = 0xa0;
const SIGNED_DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const INDIRECT_DATA: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const VERSION_ONE: [u8; 1] = [1];

pub fn embedded_certificates_in_order(
    encoded: &Encoded<'_>,
    signature: Span,
) -> Reading<Vec<EmbeddedCertificate>> {
    let mut signed_data = signed_data_fields(encoded, signature)?;
    encoded.expect_exactly(&mut signed_data, INTEGER, &VERSION_ONE)?;
    let digest_algorithms = encoded.expect(&mut signed_data, SET)?;
    let mut digest_algorithms = Cursor::over(digest_algorithms.contents);
    digest_algorithm(encoded, &mut digest_algorithms)?;
    if !digest_algorithms.is_empty() {
        return Err(Unread::Structure);
    }
    authenticode_content(encoded, &mut signed_data)?;
    let list = encoded.expect(&mut signed_data, FIRST_CONTEXT_FIELD)?;
    let mut list = Cursor::over(list.contents);
    let mut certificates = Vec::new();
    while !list.is_empty() {
        if let CertificateOutcome::Read(read) = certificate(encoded, &mut list)? {
            certificates.push(read);
        }
    }
    Ok(certificates)
}

fn signed_data_fields(encoded: &Encoded<'_>, signature: Span) -> Reading<Cursor> {
    encoded.bytes(signature.at, 1)?;
    let mut table = Cursor::over(signature);
    let content_info = encoded.expect(&mut table, SEQUENCE)?;
    let mut content_info = Cursor::over(content_info.contents);
    encoded.expect_exactly(&mut content_info, OBJECT_ID, &SIGNED_DATA)?;
    let content = encoded.expect(&mut content_info, FIRST_CONTEXT_FIELD)?;
    if !content_info.is_empty() {
        return Err(Unread::Structure);
    }
    let mut content = Cursor::over(content.contents);
    let signed_data = encoded.expect(&mut content, SEQUENCE)?;
    if !content.is_empty() {
        return Err(Unread::Structure);
    }
    Ok(Cursor::over(signed_data.contents))
}

fn authenticode_content(encoded: &Encoded<'_>, signed_data: &mut Cursor) -> Reading<()> {
    let content_info = encoded.expect(signed_data, SEQUENCE)?;
    let mut content_info = Cursor::over(content_info.contents);
    encoded.expect_exactly(&mut content_info, OBJECT_ID, &INDIRECT_DATA)?;
    let content = encoded.expect(&mut content_info, FIRST_CONTEXT_FIELD)?;
    if !content_info.is_empty() {
        return Err(Unread::Structure);
    }
    let mut content = Cursor::over(content.contents);
    encoded.expect(&mut content, SEQUENCE)?;
    if content.is_empty() {
        Ok(())
    } else {
        Err(Unread::Structure)
    }
}
