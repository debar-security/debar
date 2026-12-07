use crate::authenticode::algorithms::{DigestAlgorithm, digest_algorithm, known_digest_algorithm};
use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, Span, Unread};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OBJECT_ID: u8 = 0x06;
const FIRST_CONTEXT_FIELD: u8 = 0xa0;
const SIGNED_DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
pub const INDIRECT_DATA: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const VERSION_ONE: [u8; 1] = [1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedData {
    pub known_digest_algorithm: Option<DigestAlgorithm>,
    pub indirect_data: Span,
    pub certificates: Span,
    pub after_certificates: Cursor,
    pub after_the_signature: Span,
}

pub fn signed_data(encoded: &Encoded<'_>, signature: Span) -> Reading<SignedData> {
    let (mut signed_data, after_the_signature) = signed_data_fields(encoded, signature)?;
    encoded.expect_exactly(&mut signed_data, INTEGER, &VERSION_ONE)?;
    let digest_algorithms = encoded.expect(&mut signed_data, SET)?;
    let mut digest_algorithms = Cursor::over(digest_algorithms.contents);
    let known_digest_algorithm = match known_digest_algorithm(encoded, &mut { digest_algorithms }) {
        Ok(algorithm) => Some(algorithm),
        Err(Unread::Structure) => None,
        Err(Unread::Input(error)) => return Err(Unread::Input(error)),
    };
    digest_algorithm(encoded, &mut digest_algorithms)?;
    if !digest_algorithms.is_empty() {
        return Err(Unread::Structure);
    }
    let indirect_data = authenticode_content(encoded, &mut signed_data)?;
    let certificates = encoded.expect(&mut signed_data, FIRST_CONTEXT_FIELD)?;
    Ok(SignedData {
        known_digest_algorithm,
        indirect_data,
        certificates: certificates.contents,
        after_certificates: signed_data,
        after_the_signature,
    })
}

fn signed_data_fields(encoded: &Encoded<'_>, signature: Span) -> Reading<(Cursor, Span)> {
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
    Ok((
        Cursor::over(signed_data.contents),
        Span {
            at: table.at,
            length: table.left,
        },
    ))
}

fn authenticode_content(encoded: &Encoded<'_>, signed_data: &mut Cursor) -> Reading<Span> {
    let content_info = encoded.expect(signed_data, SEQUENCE)?;
    let mut content_info = Cursor::over(content_info.contents);
    encoded.expect_exactly(&mut content_info, OBJECT_ID, &INDIRECT_DATA)?;
    let content = encoded.expect(&mut content_info, FIRST_CONTEXT_FIELD)?;
    if !content_info.is_empty() {
        return Err(Unread::Structure);
    }
    let mut content = Cursor::over(content.contents);
    let indirect_data = encoded.expect(&mut content, SEQUENCE)?;
    if content.is_empty() {
        Ok(indirect_data.contents)
    } else {
        Err(Unread::Structure)
    }
}
