use std::fmt;

use md5::Md5;
use sha2::Digest as _;

use crate::certificate_dates::{CertificateDatesRule, ExpiredCertificates, OutOfDateCertificate};
use crate::detached_signature_file::DetachedSignatureFile;
use crate::signatures::{
    DetachedSignatureInvalid, DetachedVerification, detached_signature_holds,
    header_signature_holds,
};

pub const HEADER_LENGTH: usize = 512;
pub const FUNCTIONALITY_LEVEL: i64 = 234;

const HEADER_MAGIC: &[u8] = b"ClamAV-VDB";
const HEADER_FIELD_COUNT: usize = 9;
const MD5_HEX_LENGTH: usize = 32;
const SHORTEST_HEADER_SIGNATURE: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerHeader {
    pub version: u32,
    pub signature_count: u32,
    pub functionality_level: u32,
    pub build_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    TooShort,
    NotAContainer,
    Field { field: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureForm {
    Detached,
    Header,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureRefused {
    Header(HeaderError),
    PayloadDigestMismatch,
    HeaderSignatureMissing,
    HeaderSignatureDoesNotVerify,
    DetachedSignatureInvalid(DetachedSignatureInvalid),
    CertificateOutOfDate(Box<OutOfDateCertificate>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub header: ContainerHeader,
    pub form: SignatureForm,
    pub allowed_out_of_date: Option<OutOfDateCertificate>,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(formatter, "shorter than a container header"),
            Self::NotAContainer => write!(
                formatter,
                "the header does not start with {:?}",
                "ClamAV-VDB"
            ),
            Self::Field { field } => write!(formatter, "the header's {field} is not a number"),
        }
    }
}

impl fmt::Display for SignatureRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(reason) => write!(formatter, "{reason}"),
            Self::PayloadDigestMismatch => write!(
                formatter,
                "the payload does not match the MD5 in the header"
            ),
            Self::HeaderSignatureMissing => {
                write!(formatter, "the header carries no digital signature")
            }
            Self::HeaderSignatureDoesNotVerify => write!(
                formatter,
                "the header's digital signature does not verify against the payload"
            ),
            Self::DetachedSignatureInvalid(reason) => {
                write!(formatter, "the detached signature is invalid: {reason:?}")
            }
            Self::CertificateOutOfDate(certificate) => certificate.write_refusal(formatter),
        }
    }
}

pub fn read_header(contents: &[u8]) -> Result<ContainerHeader, HeaderError> {
    let header_bytes = contents.get(..HEADER_LENGTH).ok_or(HeaderError::TooShort)?;
    header_and_signature_fields(header_bytes).map(|(header, _)| header)
}

pub(crate) fn level_of_signatures() -> u32 {
    u32::try_from(FUNCTIONALITY_LEVEL).unwrap_or(u32::MAX)
}

pub fn verify_signature(
    contents: &[u8],
    detached_signature: Option<DetachedSignatureFile<'_>>,
    dates: CertificateDatesRule,
) -> Result<VerifiedSignature, SignatureRefused> {
    let (header_bytes, payload) = contents
        .split_at_checked(HEADER_LENGTH)
        .ok_or(SignatureRefused::Header(HeaderError::TooShort))?;
    let (header, fields) =
        header_and_signature_fields(header_bytes).map_err(SignatureRefused::Header)?;
    let detached = detached_signature.map_or(DetachedVerification::CannotVerify, |detached| {
        detached_signature_holds(contents, detached, level_of_signatures(), dates.moment)
    });
    let (form, allowed_out_of_date) = match detached {
        DetachedVerification::Verified => (SignatureForm::Detached, None),
        DetachedVerification::VerifiedByAnOutOfDateCertificate(certificate) => {
            match dates.expired {
                ExpiredCertificates::Refuse => {
                    return Err(SignatureRefused::CertificateOutOfDate(Box::new(
                        certificate,
                    )));
                }
                ExpiredCertificates::Allow => (SignatureForm::Detached, Some(certificate)),
            }
        }
        DetachedVerification::Invalid(reason) => {
            return Err(SignatureRefused::DetachedSignatureInvalid(reason));
        }
        DetachedVerification::CannotVerify => {
            verify_header_signature(payload, &fields)?;
            (SignatureForm::Header, None)
        }
    };
    Ok(VerifiedSignature {
        header,
        form,
        allowed_out_of_date,
    })
}

fn verify_header_signature(
    payload: &[u8],
    fields: &SignatureFields<'_>,
) -> Result<(), SignatureRefused> {
    let actual_md5: [u8; 16] = Md5::digest(payload).into();
    if fields.md5.len() == MD5_HEX_LENGTH && fields.md5 != lowercase_hex(&actual_md5).as_bytes() {
        return Err(SignatureRefused::PayloadDigestMismatch);
    }
    if fields.signature.len() < SHORTEST_HEADER_SIGNATURE {
        return Err(SignatureRefused::HeaderSignatureMissing);
    }
    if !header_signature_holds(fields.signature, &actual_md5) {
        return Err(SignatureRefused::HeaderSignatureDoesNotVerify);
    }
    Ok(())
}

struct SignatureFields<'a> {
    md5: &'a [u8],
    signature: &'a [u8],
}

fn header_and_signature_fields(
    bytes: &[u8],
) -> Result<(ContainerHeader, SignatureFields<'_>), HeaderError> {
    let text_end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\0'))
        .map_or(0, |last| last.saturating_add(1));
    let text = bytes.get(..text_end).ok_or(HeaderError::TooShort)?;
    let fields: Vec<&[u8]> = text.split(|byte| *byte == b':').collect();
    if fields.first() != Some(&HEADER_MAGIC) {
        return Err(HeaderError::NotAContainer);
    }
    if fields.len() < HEADER_FIELD_COUNT {
        return Err(HeaderError::Field {
            field: "field count",
        });
    }
    let number = |index: usize, field: &'static str| {
        fields
            .get(index)
            .and_then(|text| std::str::from_utf8(text).ok())
            .and_then(|text| text.trim_end().parse::<u64>().ok())
            .ok_or(HeaderError::Field { field })
    };
    let small = |index: usize, field: &'static str| {
        u32::try_from(number(index, field)?).map_err(|_| HeaderError::Field { field })
    };
    let header = ContainerHeader {
        version: small(2, "version")?,
        signature_count: small(3, "signature count")?,
        functionality_level: small(4, "functionality level")?,
        build_seconds: number(8, "build time")?,
    };
    let field = |index: usize| fields.get(index).copied().unwrap_or_default();
    Ok((
        header,
        SignatureFields {
            md5: field(5),
            signature: field(6),
        },
    ))
}

fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
        text
    })
}
