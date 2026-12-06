use debar_matching::EmbeddedCertificate;

use crate::authenticode::algorithms::{
    RSA_ENCRYPTION, SignatureAlgorithm, expect_algorithm, signature_algorithm,
};
use crate::authenticode::encoded_elements::{Cursor, Element, Encoded, Reading, Span, Unread};
use crate::authenticode::validity_times::validity_time;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_ID: u8 = 0x06;
const BOOLEAN: u8 = 0x01;
const VERSION_FIELD: u8 = 0xa0;
const LAST_OPTIONAL_FIELD: u8 = 0xa3;
const EXTENSIONS_FIELD: u8 = 0xa3;
const VERSION_THREE: [u8; 1] = [2];
const SHORTEST_MODULUS: u64 = 1024 / 8;
const LONGEST_MODULUS: u64 = 4096 / 8 + 1;
const LONGEST_SIGNATURE: u64 = 513;
const EXTENSION_OBJECT_ID_LENGTH: u64 = 3;
const KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x0f];
const EXTENDED_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x25];
const BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];
const SHORTEST_KEY_USAGE: u64 = 4;
const LONGEST_KEY_USAGE: u64 = 5;
const MOST_UNUSED_BITS: u8 = 7;

pub enum CertificateOutcome {
    Read(EmbeddedCertificate),
    Skipped,
}

pub fn certificate(encoded: &Encoded<'_>, list: &mut Cursor) -> Reading<CertificateOutcome> {
    let whole = encoded.expect(list, SEQUENCE)?;
    match certificate_within(encoded, whole) {
        Ok(read) => Ok(CertificateOutcome::Read(read)),
        Err(Unread::Structure) => Ok(CertificateOutcome::Skipped),
        Err(Unread::Input(error)) => Err(Unread::Input(error)),
    }
}

fn certificate_within(encoded: &Encoded<'_>, whole: Element) -> Reading<EmbeddedCertificate> {
    let mut certificate = Cursor::over(whole.contents);
    let to_be_signed = encoded.expect(&mut certificate, SEQUENCE)?;
    let mut fields = Cursor::over(to_be_signed.contents);
    let first = encoded.next(&mut fields)?;
    let (version, serial) = match first.tag {
        VERSION_FIELD => {
            let mut version = Cursor::over(first.contents);
            encoded.expect_exactly(&mut version, INTEGER, &VERSION_THREE)?;
            if !version.is_empty() {
                return Err(Unread::Structure);
            }
            (Version::Three, encoded.expect(&mut fields, INTEGER)?)
        }
        INTEGER => (Version::One, first),
        _ => return Err(Unread::Structure),
    };
    let serial = encoded.sha1_of(serial.contents)?;
    let inner_algorithm = signature_algorithm(encoded, &mut fields)?;
    encoded.expect(&mut fields, SEQUENCE)?;
    validity(encoded, &mut fields)?;
    let subject_name = encoded.expect(&mut fields, SEQUENCE)?;
    let subject = encoded.sha1_of(subject_name.contents)?;
    let modulus = rsa_modulus(encoded, &mut fields)?;
    if version == Version::One && !fields.is_empty() {
        return Err(Unread::Structure);
    }
    optional_fields(encoded, &mut fields)?;
    let outer_algorithm = signature_algorithm(encoded, &mut certificate)?;
    if inner_algorithm != outer_algorithm || !inner_algorithm.can_digest() {
        return Err(Unread::Structure);
    }
    let signature = encoded.expect(&mut certificate, BIT_STRING)?;
    if signature.contents.length > LONGEST_SIGNATURE || !certificate.is_empty() {
        return Err(Unread::Structure);
    }
    Ok(EmbeddedCertificate {
        subject,
        serial,
        modulus,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    One,
    Three,
}

fn validity(encoded: &Encoded<'_>, fields: &mut Cursor) -> Reading<()> {
    let validity = encoded.expect(fields, SEQUENCE)?;
    let mut times = Cursor::over(validity.contents);
    let not_before = validity_time(encoded, &mut times)?;
    let not_after = validity_time(encoded, &mut times)?;
    if not_before >= not_after || !times.is_empty() {
        return Err(Unread::Structure);
    }
    Ok(())
}

fn rsa_modulus(encoded: &Encoded<'_>, fields: &mut Cursor) -> Reading<Vec<u8>> {
    let key_information = encoded.expect(fields, SEQUENCE)?;
    let mut key_information = Cursor::over(key_information.contents);
    expect_algorithm(encoded, &mut key_information, &RSA_ENCRYPTION)?;
    let key_bits = encoded.expect(&mut key_information, BIT_STRING)?;
    if !key_information.is_empty() {
        return Err(Unread::Structure);
    }
    let unused_bits = encoded.bytes(key_bits.contents.at, 1)?;
    if unused_bits != [0] {
        return Err(Unread::Structure);
    }
    let mut key_bits = Cursor {
        at: key_bits.contents.at.saturating_add(1),
        left: key_bits.contents.length.saturating_sub(1),
    };
    let key = encoded.expect(&mut key_bits, SEQUENCE)?;
    if !key_bits.is_empty() {
        return Err(Unread::Structure);
    }
    let mut key = Cursor::over(key.contents);
    let modulus = encoded.expect(&mut key, INTEGER)?;
    if !(SHORTEST_MODULUS..=LONGEST_MODULUS).contains(&modulus.contents.length) {
        return Err(Unread::Structure);
    }
    let modulus_bytes = encoded.bytes(modulus.contents.at, modulus.contents.length)?;
    let exponent = encoded.expect(&mut key, INTEGER)?;
    if !key.is_empty()
        || exponent.contents.length < 1
        || exponent.contents.length > modulus.contents.length
    {
        return Err(Unread::Structure);
    }
    encoded.bytes(exponent.contents.at, exponent.contents.length)?;
    Ok(modulus_bytes)
}

fn optional_fields(encoded: &Encoded<'_>, fields: &mut Cursor) -> Reading<()> {
    let mut last_tag = VERSION_FIELD;
    while !fields.is_empty() {
        let field = encoded.next(fields)?;
        if field.tag <= last_tag || field.tag > LAST_OPTIONAL_FIELD {
            return Err(Unread::Structure);
        }
        last_tag = field.tag;
        if field.tag == EXTENSIONS_FIELD {
            let mut holder = Cursor::over(field.contents);
            let extensions = encoded.expect(&mut holder, SEQUENCE)?;
            if !holder.is_empty() {
                return if fields.is_empty() {
                    Ok(())
                } else {
                    Err(Unread::Structure)
                };
            }
            each_extension(encoded, extensions.contents)?;
        }
    }
    Ok(())
}

fn each_extension(encoded: &Encoded<'_>, extensions: Span) -> Reading<()> {
    let mut extensions = Cursor::over(extensions);
    while !extensions.is_empty() {
        let extension = encoded.expect(&mut extensions, SEQUENCE)?;
        let mut extension = Cursor::over(extension.contents);
        let identifier = encoded.expect(&mut extension, OBJECT_ID)?;
        let mut value = encoded.next(&mut extension)?;
        if value.tag == BOOLEAN {
            if value.contents.length != 1 {
                return Err(Unread::Structure);
            }
            value = encoded.next(&mut extension)?;
        }
        if value.tag != OCTET_STRING || !extension.is_empty() {
            return Err(Unread::Structure);
        }
        if identifier.contents.length != EXTENSION_OBJECT_ID_LENGTH {
            continue;
        }
        let identifier = encoded.bytes(identifier.contents.at, EXTENSION_OBJECT_ID_LENGTH)?;
        if identifier == KEY_USAGE {
            key_usage(encoded, value.contents)?;
        } else if identifier == EXTENDED_KEY_USAGE {
            extended_key_usage(encoded, value.contents)?;
        } else if identifier == BASIC_CONSTRAINTS {
            basic_constraints(encoded, value.contents)?;
        }
    }
    Ok(())
}

fn key_usage(encoded: &Encoded<'_>, value: Span) -> Reading<()> {
    if !(SHORTEST_KEY_USAGE..=LONGEST_KEY_USAGE).contains(&value.length) {
        return Err(Unread::Structure);
    }
    let usage = encoded.bytes(value.at, value.length)?;
    let well_formed = usage.first() == Some(&BIT_STRING)
        && usage.get(1).map(|length| u64::from(*length)) == Some(value.length.saturating_sub(2))
        && usage
            .get(2)
            .is_some_and(|unused| *unused <= MOST_UNUSED_BITS);
    if well_formed {
        Ok(())
    } else {
        Err(Unread::Structure)
    }
}

fn extended_key_usage(encoded: &Encoded<'_>, value: Span) -> Reading<()> {
    let mut value = Cursor::over(value);
    let purposes = encoded.expect(&mut value, SEQUENCE)?;
    if !value.is_empty() {
        return Err(Unread::Structure);
    }
    let mut purposes = Cursor::over(purposes.contents);
    while !purposes.is_empty() {
        encoded.expect(&mut purposes, OBJECT_ID)?;
    }
    Ok(())
}

fn basic_constraints(encoded: &Encoded<'_>, value: Span) -> Reading<()> {
    let mut value = Cursor::over(value);
    let constraints = encoded.expect(&mut value, SEQUENCE)?;
    if constraints.contents.length == 0 {
        return Ok(());
    }
    let mut constraints = Cursor::over(constraints.contents);
    let first = encoded.next(&mut constraints)?;
    match first.tag {
        BOOLEAN if first.contents.length == 1 => {
            encoded.bytes(first.contents.at, 1)?;
            Ok(())
        }
        INTEGER => Ok(()),
        _ => Err(Unread::Structure),
    }
}

impl SignatureAlgorithm {
    const fn can_digest(self) -> bool {
        !matches!(self, Self::Md2WithRsa | Self::BareRsa)
    }
}
