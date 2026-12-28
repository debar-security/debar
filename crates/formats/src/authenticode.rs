mod algorithms;
mod certificates;
mod digests;
mod encoded_elements;
mod purposes;
mod rsa;
mod signed_data;
mod signer_info;
mod trust_memory;
mod trust_store;
mod validity_times;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::authenticode::algorithms::known_digest_algorithm;
pub use crate::authenticode::certificates::ReadCertificate;
use crate::authenticode::certificates::{CertificateOutcome, certificate};
pub use crate::authenticode::encoded_elements::RoomToHold;
use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, Span, Unread};
use crate::authenticode::signed_data::{SignedData, signed_data};
use crate::authenticode::signer_info::{
    SignerJudgement, a_signer_could_be_in_date, signer_verifies,
};
pub use crate::authenticode::trust_memory::TrustMemory;
pub use crate::authenticode::trust_store::{HELD_CERTIFICATE_BYTES, HeldCertificate, TrustStore};
use crate::context::SignatureTrust;
use crate::executable_layout::{CertificateTableEntry, certificate_table_entry};
use crate::little_endian::{Fields, read_within};

const TABLE_HEADER_BYTES: u64 = 8;
const SIGNATURE_REVISION: u16 = 0x0200;
const SIGNED_DATA_TYPE: u16 = 2;
const CHECKSUM_BYTES: u64 = 4;
const DATA_DIRECTORY_BYTES: u64 = 8;
const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const OBJECT_ID: u8 = 0x06;
const LONGEST_ALIGNMENT_AFTER_THE_SIGNATURE: u64 = 7;
const TABLE_ALIGNMENT: u64 = 8;
const PE_IMAGE_DATA: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateList {
    left: Cursor,
    signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateTable {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signature {
    signed: SignedData,
    digested_regions: [Span; 3],
    declared_length: u64,
    table: CertificateTable,
}

struct SignatureInTheTable {
    table: CertificateTable,
    signature: Span,
    digested_regions: [Span; 3],
    declared_length: u64,
}

pub enum ListedCertificate {
    Read {
        certificate: ReadCertificate,
        at: u64,
    },
    EveryOneRead,
    ListUnreadable {
        at: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    Trusted,
    NotTrusted,
}

impl CertificateList {
    pub fn of(object: &dyn ObjectBytes, work: &WorkMeter) -> Result<Option<Self>, InputError> {
        let Some(in_the_table) = signature_in_the_table(object)? else {
            return Ok(None);
        };
        match signed_data(&Encoded::new(object, work), in_the_table.signature) {
            Ok(signed) => Ok(Some(Self {
                left: Cursor::over(signed.certificates),
                signature: Signature {
                    signed,
                    digested_regions: in_the_table.digested_regions,
                    declared_length: in_the_table.declared_length,
                    table: in_the_table.table,
                },
            })),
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
                Ok(CertificateOutcome::Read(certificate)) => {
                    return Ok(ListedCertificate::Read { certificate, at });
                }
                Ok(CertificateOutcome::Skipped) => {}
                Err(Unread::Structure) => return Ok(ListedCertificate::ListUnreadable { at }),
                Err(Unread::Input(error)) => return Err(error),
            }
        }
        Ok(ListedCertificate::EveryOneRead)
    }

    pub const fn lists_a_known_digest(&self) -> bool {
        self.signature.signed.known_digest_algorithm.is_some()
    }

    pub const fn certificate_table(&self) -> CertificateTable {
        self.signature.table
    }

    pub fn judge(
        &self,
        object: &dyn ObjectBytes,
        work: &WorkMeter,
        held: &[HeldCertificate],
        trust: &SignatureTrust,
        room: &dyn RoomToHold,
    ) -> Result<Judgement, InputError> {
        let encoded = Encoded::holding_within(object, work, room);
        match self.signature.judged(&encoded, held, trust) {
            Ok(judgement) => Ok(judgement),
            Err(Unread::Structure) => Ok(Judgement::NotTrusted),
            Err(Unread::Input(error)) => Err(error),
        }
    }
}

impl Signature {
    fn judged(
        &self,
        encoded: &Encoded<'_>,
        held: &[HeldCertificate],
        trust: &SignatureTrust,
    ) -> Reading<Judgement> {
        if !self.table_holds_only_the_signature(encoded)?
            || !a_signer_could_be_in_date(encoded, &self.signed, held, trust.moment)?
        {
            return Ok(Judgement::NotTrusted);
        }
        let store = TrustStore::built(
            &trust.rules,
            held,
            encoded,
            self.signed.certificates,
            &trust.memory,
        )?;
        let held_content = encoded.held(self.signed.indirect_data)?;
        let content = encoded.reading_only(&held_content);
        if signer_verifies(encoded, &content, &self.signed, &store, trust.moment)?
            == SignerJudgement::NotVerified
        {
            return Ok(Judgement::NotTrusted);
        }
        self.file_digest_matches(&content, encoded)
    }

    fn declared_length_agrees(&self) -> bool {
        let declared = self.declared_length;
        let aligned = declared.checked_next_multiple_of(TABLE_ALIGNMENT);
        let signature_within = self
            .table
            .offset
            .checked_add(declared)
            .is_some_and(|declared_end| self.signed.after_the_signature.at <= declared_end);
        signature_within && (declared == self.table.length || aligned == Some(self.table.length))
    }

    fn table_holds_only_the_signature(&self, encoded: &Encoded<'_>) -> Reading<bool> {
        let after = self.signed.after_the_signature;
        if !self.declared_length_agrees() || after.length > LONGEST_ALIGNMENT_AFTER_THE_SIGNATURE {
            return Ok(false);
        }
        let alignment = encoded.bytes(after.at, after.length)?;
        Ok(alignment.iter().all(|byte| *byte == 0))
    }

    fn file_digest_matches(&self, content: &Encoded<'_>, file: &Encoded<'_>) -> Reading<Judgement> {
        let mut fields = Cursor::over(self.signed.indirect_data);
        let image_data = content.expect(&mut fields, SEQUENCE)?;
        let mut image_data = Cursor::over(image_data.contents);
        content.expect_exactly(&mut image_data, OBJECT_ID, &PE_IMAGE_DATA)?;
        let digest_info = content.expect(&mut fields, SEQUENCE)?;
        if !fields.is_empty() {
            return Err(Unread::Structure);
        }
        let mut digest_info = Cursor::over(digest_info.contents);
        let algorithm = known_digest_algorithm(content, &mut digest_info)?;
        let written = content.expect(&mut digest_info, OCTET_STRING)?;
        if !digest_info.is_empty()
            || usize::try_from(written.contents.length).ok() != Some(algorithm.length())
        {
            return Ok(Judgement::NotTrusted);
        }
        let written = content.bytes(written.contents.at, written.contents.length)?;
        let computed = file.digest_of(algorithm, &[], &self.digested_regions)?;
        Ok(if computed.as_slice() == written.as_slice() {
            Judgement::Trusted
        } else {
            Judgement::NotTrusted
        })
    }
}

fn signature_in_the_table(
    object: &dyn ObjectBytes,
) -> Result<Option<SignatureInTheTable>, InputError> {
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
    Ok(Some(SignatureInTheTable {
        table: CertificateTable {
            offset,
            length: u64::from(entry.size),
        },
        signature: Span {
            at: offset.saturating_add(TABLE_HEADER_BYTES),
            length: u64::from(entry.size).saturating_sub(TABLE_HEADER_BYTES),
        },
        digested_regions: digested_regions(&entry),
        declared_length: u64::from(fields.u32_at(0)),
    }))
}

fn digested_regions(entry: &CertificateTableEntry) -> [Span; 3] {
    let between = |at: u64, end: u64| Span {
        at,
        length: end.saturating_sub(at),
    };
    [
        between(0, entry.checksum_at),
        between(
            entry.checksum_at.saturating_add(CHECKSUM_BYTES),
            entry.entry_end.saturating_sub(DATA_DIRECTORY_BYTES),
        ),
        between(entry.entry_end, u64::from(entry.offset)),
    ]
}

fn table_ends_the_file_after_the_headers(entry: &CertificateTableEntry, length: u64) -> bool {
    u64::from(entry.size) >= TABLE_HEADER_BYTES
        && entry.entry_end <= u64::from(entry.aligned_header_bytes)
        && entry.offset != 0
        && entry
            .offset
            .checked_add(entry.size)
            .is_some_and(|end| u64::from(end) == length)
        && entry.entry_end <= u64::from(entry.offset)
}
