use std::fmt;
use std::io::Read;

use debar_clamav_update_rules::{
    CertificateDatesRule, DetachedSignatureFile, DetachedSignatureInvalid, HEADER_LENGTH,
    HeaderError, OutOfDateCertificate, SignatureForm, SignatureRefused, TAR_BLOCK, TarBlock,
    TarHeaderError, VerifiedSignature, index_signature_holds, read_header, tar_block,
    verify_signature,
};
use debar_image::Provenance;
use flate2::bufread::GzDecoder;
use sha2::{Digest as _, Sha256};

pub use debar_clamav_update_rules::ContainerHeader;

use crate::ignore_list::hex_value;
use crate::line_text::{lines, without_line_ending};
use crate::numbers::{leading_integer, whole_number};

const GZIP_STREAM_START: &[u8] = &[0x1f, 0x8b];
const LARGEST_PAYLOAD: u64 = 4 * 1024 * 1024 * 1024;
const INDEX_SUFFIX: &str = ".info";
const INDEX_SIGNATURE_PREFIX: &[u8] = b"DSIG:";
const SHA256_HEX_LENGTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    HeaderSigned,
    IndexSigned,
    Unsigned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    HeaderTooShort,
    NotAContainer,
    HeaderField { field: &'static str },
    PayloadDigestMismatch,
    HeaderSignatureMissing,
    HeaderSignatureDoesNotVerify,
    DetachedSignatureInvalid(DetachedSignatureInvalid),
    CertificateOutOfDate(Box<OutOfDateCertificate>),
    IndexSignatureDoesNotVerify,
    PayloadNotGzip(String),
    PayloadTooLarge,
    TarHeaderTruncated,
    TarSizeNotOctal { member: String },
    TarMemberTruncated { member: String },
    TarMemberNotAFile { member: String },
    TarMemberInADirectory { member: String },
    IndexMissing,
    IndexHeaderDisagrees,
    IndexLineMalformed { line: usize },
    IndexUnsigned,
    MemberNotInIndex { member: String },
    MemberDisagreesWithIndex { member: String },
}

impl fmt::Display for ContainerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooShort => write!(formatter, "shorter than a container header"),
            Self::NotAContainer => write!(
                formatter,
                "the header does not start with {:?}",
                "ClamAV-VDB"
            ),
            Self::HeaderField { field } => {
                write!(formatter, "the header's {field} is not a number")
            }
            Self::PayloadDigestMismatch => {
                write!(
                    formatter,
                    "the payload does not match the MD5 in the header"
                )
            }
            Self::PayloadNotGzip(reason) => write!(formatter, "the payload is not gzip: {reason}"),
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
            Self::CertificateOutOfDate(certificate) => write!(
                formatter,
                "{}",
                SignatureRefused::CertificateOutOfDate(certificate.clone())
            ),
            Self::IndexSignatureDoesNotVerify => {
                write!(
                    formatter,
                    "the .info member's digital signature does not verify"
                )
            }
            Self::PayloadTooLarge => write!(formatter, "the payload unpacks to more than 4 GiB"),
            Self::TarHeaderTruncated => write!(formatter, "a tar header is cut short"),
            Self::TarSizeNotOctal { member } => {
                write!(formatter, "the tar size of {member} is not octal")
            }
            Self::TarMemberTruncated { member } => write!(formatter, "{member} is cut short"),
            Self::TarMemberNotAFile { member } => {
                write!(formatter, "{member} is not a regular file")
            }
            Self::TarMemberInADirectory { member } => {
                write!(formatter, "{member} names a directory")
            }
            Self::IndexMissing => write!(formatter, "no .info member"),
            Self::IndexHeaderDisagrees => {
                write!(
                    formatter,
                    "the .info header disagrees with the container header"
                )
            }
            Self::IndexLineMalformed { line } => {
                write!(formatter, ".info line {line} is malformed")
            }
            Self::IndexUnsigned => write!(formatter, "the .info member has no DSIG line"),
            Self::MemberNotInIndex { member } => {
                write!(formatter, "{member} is not listed in .info")
            }
            Self::MemberDisagreesWithIndex { member } => write!(
                formatter,
                "{member} does not match the size and SHA-256 listed in .info"
            ),
        }
    }
}

pub struct Member {
    pub name: String,
    pub contents: Vec<u8>,
}

pub struct Container {
    pub header: ContainerHeader,
    pub provenance: Provenance,
    pub allowed_out_of_date: Option<OutOfDateCertificate>,
    pub members: Vec<Member>,
    pub index: Index,
}

impl Container {
    pub fn authenticated_build_seconds(&self) -> Option<i64> {
        match self.provenance {
            Provenance::DetachedSignatureVerified => i64::try_from(self.header.build_seconds).ok(),
            Provenance::HeaderSignatureVerified | Provenance::IndexSignatureVerified => {
                self.index.build_seconds
            }
            Provenance::UnsignedContainer => None,
        }
    }
}

pub struct Index {
    listed: Vec<(String, u64, [u8; 32])>,
    build_seconds: Option<i64>,
}

impl Index {
    pub fn check(&self, member: &Member) -> Result<(), ContainerError> {
        let (_, size, digest) = self
            .listed
            .iter()
            .find(|(name, _, _)| *name == member.name)
            .ok_or_else(|| ContainerError::MemberNotInIndex {
                member: member.name.clone(),
            })?;
        let actual_size = u64::try_from(member.contents.len()).ok();
        let actual_digest: [u8; 32] = Sha256::digest(&member.contents).into();
        if actual_size == Some(*size) && actual_digest == *digest {
            Ok(())
        } else {
            Err(ContainerError::MemberDisagreesWithIndex {
                member: member.name.clone(),
            })
        }
    }
}

pub fn header_version(contents: &[u8]) -> Result<u32, ContainerError> {
    Ok(read_header(contents)?.version)
}

pub fn open(
    contents: &[u8],
    kind: ContainerKind,
    detached_signature: Option<DetachedSignatureFile<'_>>,
    dates: CertificateDatesRule,
) -> Result<Container, ContainerError> {
    let payload = contents
        .get(HEADER_LENGTH..)
        .ok_or(ContainerError::HeaderTooShort)?;
    let (header, provenance, allowed_out_of_date) = match kind {
        ContainerKind::HeaderSigned => {
            let VerifiedSignature {
                header,
                form,
                allowed_out_of_date,
            } = verify_signature(contents, detached_signature, dates)?;
            let provenance = match form {
                SignatureForm::Detached => Provenance::DetachedSignatureVerified,
                SignatureForm::Header => Provenance::HeaderSignatureVerified,
            };
            (header, provenance, allowed_out_of_date)
        }
        ContainerKind::IndexSigned => (
            read_header(contents)?,
            Provenance::IndexSignatureVerified,
            None,
        ),
        ContainerKind::Unsigned => (read_header(contents)?, Provenance::UnsignedContainer, None),
    };
    let tar = if payload.starts_with(GZIP_STREAM_START) {
        gunzip_every_stream(payload, LARGEST_PAYLOAD)?
    } else {
        payload.to_vec()
    };
    let members = tar_members(&tar)?;
    let index_member = members
        .iter()
        .find(|member| member.name.ends_with(INDEX_SUFFIX))
        .ok_or(ContainerError::IndexMissing)?;
    let index = read_index(
        &index_member.contents,
        &header,
        kind != ContainerKind::Unsigned,
    )?;
    Ok(Container {
        header,
        provenance,
        allowed_out_of_date,
        members,
        index,
    })
}

impl From<HeaderError> for ContainerError {
    fn from(reason: HeaderError) -> Self {
        match reason {
            HeaderError::TooShort => Self::HeaderTooShort,
            HeaderError::NotAContainer => Self::NotAContainer,
            HeaderError::Field { field } => Self::HeaderField { field },
        }
    }
}

impl From<SignatureRefused> for ContainerError {
    fn from(reason: SignatureRefused) -> Self {
        match reason {
            SignatureRefused::Header(reason) => reason.into(),
            SignatureRefused::PayloadDigestMismatch => Self::PayloadDigestMismatch,
            SignatureRefused::HeaderSignatureMissing => Self::HeaderSignatureMissing,
            SignatureRefused::HeaderSignatureDoesNotVerify => Self::HeaderSignatureDoesNotVerify,
            SignatureRefused::DetachedSignatureInvalid(reason) => {
                Self::DetachedSignatureInvalid(reason)
            }
            SignatureRefused::CertificateOutOfDate(certificate) => {
                Self::CertificateOutOfDate(certificate)
            }
        }
    }
}

fn gunzip_every_stream(payload: &[u8], largest: u64) -> Result<Vec<u8>, ContainerError> {
    let mut tar = Vec::new();
    let mut packed = payload;
    while packed.starts_with(GZIP_STREAM_START) {
        let unpacked = u64::try_from(tar.len()).unwrap_or(u64::MAX);
        let mut stream = GzDecoder::new(packed);
        stream
            .by_ref()
            .take(largest.saturating_sub(unpacked).saturating_add(1))
            .read_to_end(&mut tar)
            .map_err(|error| ContainerError::PayloadNotGzip(error.to_string()))?;
        if u64::try_from(tar.len()).map_or(true, |length| length > largest) {
            return Err(ContainerError::PayloadTooLarge);
        }
        packed = stream.into_inner();
    }
    Ok(tar)
}

fn tar_members(tar: &[u8]) -> Result<Vec<Member>, ContainerError> {
    let mut members = Vec::new();
    let mut rest = tar;
    while !rest.is_empty() {
        let (block, after) = rest
            .split_at_checked(TAR_BLOCK)
            .ok_or(ContainerError::TarHeaderTruncated)?;
        let member = match tar_block(block)? {
            TarBlock::End => break,
            TarBlock::Member(member) => member,
        };
        let name = member.name;
        if name.contains('/') {
            return Err(ContainerError::TarMemberInADirectory { member: name });
        }
        if !member.is_a_regular_file {
            return Err(ContainerError::TarMemberNotAFile { member: name });
        }
        let padded = member
            .size
            .checked_next_multiple_of(TAR_BLOCK)
            .ok_or_else(|| ContainerError::TarMemberTruncated {
                member: name.clone(),
            })?;
        let contents = after
            .get(..member.size)
            .ok_or_else(|| ContainerError::TarMemberTruncated {
                member: name.clone(),
            })?
            .to_vec();
        rest = after.get(padded..).unwrap_or_default();
        members.push(Member { name, contents });
    }
    Ok(members)
}

impl From<TarHeaderError> for ContainerError {
    fn from(reason: TarHeaderError) -> Self {
        match reason {
            TarHeaderError::Truncated => Self::TarHeaderTruncated,
            TarHeaderError::SizeNotOctal { member } => Self::TarSizeNotOctal { member },
        }
    }
}

fn read_index(
    contents: &[u8],
    header: &ContainerHeader,
    signed: bool,
) -> Result<Index, ContainerError> {
    let raw_lines: Vec<&[u8]> = contents.split(|byte| *byte == b'\n').collect();
    let mut lines = lines(contents).map(without_line_ending).enumerate();
    let (_, header_line) = lines.next().ok_or(ContainerError::IndexMissing)?;
    let fields: Vec<&[u8]> = header_line.split(|byte| *byte == b':').collect();
    let field = |index: usize| fields.get(index).map(|text| leading_integer(text));
    let agrees = field(2) == Some(i64::from(header.version))
        && field(3) == Some(i64::from(header.signature_count))
        && field(4) == Some(i64::from(header.functionality_level))
        && field(8).is_none_or(|seconds| i64::try_from(header.build_seconds).ok() == Some(seconds));
    if !agrees {
        return Err(ContainerError::IndexHeaderDisagrees);
    }
    let build_seconds = field(8);
    let mut listed = Vec::new();
    for (index, line) in lines {
        let line_number = index.saturating_add(1);
        if signed && line.starts_with(INDEX_SIGNATURE_PREFIX) {
            let signed_lines = raw_lines.get(..index).unwrap_or_default();
            let signature = line.get(INDEX_SIGNATURE_PREFIX.len()..).unwrap_or_default();
            if !index_signature_holds(signed_lines, signature) {
                return Err(ContainerError::IndexSignatureDoesNotVerify);
            }
            return Ok(Index {
                listed,
                build_seconds,
            });
        }
        let malformed = ContainerError::IndexLineMalformed { line: line_number };
        let parts: Vec<&[u8]> = line.split(|byte| *byte == b':').collect();
        let [name, size, digest] = parts.as_slice() else {
            return Err(malformed);
        };
        if digest.len() != SHA256_HEX_LENGTH {
            return Err(malformed);
        }
        let size = whole_number(size).map(u64::from).ok_or(malformed.clone())?;
        let digest: [u8; 32] = digest
            .chunks(2)
            .map(|pair| match pair {
                [high, low] => hex_value(*high)?
                    .checked_mul(16)?
                    .checked_add(hex_value(*low)?),
                _ => None,
            })
            .collect::<Option<Vec<u8>>>()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(malformed)?;
        listed.push((String::from_utf8_lossy(name).into_owned(), size, digest));
    }
    if signed {
        Err(ContainerError::IndexUnsigned)
    } else {
        Ok(Index {
            listed,
            build_seconds,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::{ContainerError, gunzip_every_stream};

    fn stream_of(contents: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn the_streams_of_a_payload_are_unpacked_within_one_bound_together() {
        let half = stream_of(&[b'a'; 1000]);
        let both = [half.clone(), half.clone()].concat();
        assert_eq!(gunzip_every_stream(&both, 2000).unwrap(), [b'a'; 2000]);
        assert_eq!(
            gunzip_every_stream(&both, 1999),
            Err(ContainerError::PayloadTooLarge)
        );
        assert_eq!(gunzip_every_stream(&half, 1000).unwrap(), [b'a'; 1000]);
        assert_eq!(
            gunzip_every_stream(&half.repeat(2000), 1000),
            Err(ContainerError::PayloadTooLarge)
        );
        assert_eq!(
            gunzip_every_stream(&stream_of(b"").repeat(20_000), 1000).unwrap(),
            b""
        );
    }

    #[test]
    fn what_follows_the_streams_of_a_payload_is_left_and_a_damaged_stream_is_refused() {
        let first = stream_of(b"first");
        let second = stream_of(b"second");
        for behind in [&b"\0\0\0"[..], b"text", b"\x1f"] {
            let payload = [&first, &second, behind].concat();
            assert_eq!(
                gunzip_every_stream(&payload, 100).unwrap(),
                b"firstsecond",
                "{}",
                behind.escape_ascii()
            );
        }
        let cut = second.get(..second.len() / 2).unwrap();
        for damaged in [cut, b"\x1f\x8b", b"\x1f\x8b\x07\0\0\0\0\0\0\0"] {
            assert!(matches!(
                gunzip_every_stream(&[&first, damaged].concat(), 100),
                Err(ContainerError::PayloadNotGzip(_))
            ));
        }
    }
}
