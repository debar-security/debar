use debar_certificates::{
    Cursor, Encoded, HeldCertificates, ListedCertificate, Reading, RoomToHold, SignedContent,
    SignedData, SignerJudgement, Span, TrustStore, Unread, a_signer_could_be_in_date,
    known_digest_algorithm, next_certificate, signed_data, signer_verifies,
};
use debar_matching::{DigestNeed, DigestsInProgress, ObjectDigests, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::SignatureTrust;
use crate::executable_layout::{CertificateTableEntry, certificate_table_entry};
use crate::little_endian::{Fields, read_within};

const DIGESTED_IN_PIECES_OF: usize = 4096;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    Trusted,
    NotTrusted,
    MoreThanTheSignatureInTheTable,
}

impl CertificateList {
    pub fn of(object: &dyn ObjectBytes, work: &WorkMeter) -> Result<Option<Self>, InputError> {
        let Some(in_the_table) = signature_in_the_table(object)? else {
            return Ok(None);
        };
        match signed_data(
            &Encoded::new(object, work),
            in_the_table.signature,
            SignedContent::IndirectData,
        ) {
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
        next_certificate(&Encoded::new(object, work), &mut self.left)
    }

    pub const fn lists_a_known_digest(&self) -> bool {
        self.signature.signed.known_digest_algorithm.is_some()
    }

    pub fn digests_outside_the_table(
        &self,
        object: &dyn ObjectBytes,
        need: DigestNeed,
        work: &WorkMeter,
    ) -> Result<ObjectDigests, InputError> {
        digests_of_regions(object, &self.signature.digested_regions, need, work)
    }

    pub const fn certificate_table(&self) -> CertificateTable {
        self.signature.table
    }

    pub fn judge(
        &self,
        object: &dyn ObjectBytes,
        work: &WorkMeter,
        held: &HeldCertificates,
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
        held: &HeldCertificates,
        trust: &SignatureTrust,
    ) -> Reading<Judgement> {
        if !self.table_holds_only_the_signature(encoded)? {
            return Ok(Judgement::MoreThanTheSignatureInTheTable);
        }
        if !a_signer_could_be_in_date(encoded, &self.signed, held.all(), trust.moment)? {
            return Ok(Judgement::NotTrusted);
        }
        let store = TrustStore::built(
            &trust.rules,
            held.all(),
            encoded,
            self.signed.certificates,
            &trust.memory,
        )?;
        let held_content = encoded.held(self.signed.content)?;
        let content = encoded.reading_only(&held_content);
        if signer_verifies(encoded, &content, &self.signed, &store, trust.moment)?
            != SignerJudgement::Verified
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
        let mut fields = Cursor::over(self.signed.content);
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

pub fn digests_of_an_unsigned_program(
    object: &dyn ObjectBytes,
    need: DigestNeed,
    work: &WorkMeter,
) -> Result<Option<ObjectDigests>, InputError> {
    let Some(entry) = certificate_table_entry(object)? else {
        return Ok(None);
    };
    if entry.offset != 0 || entry.entry_end > u64::from(entry.aligned_header_bytes) {
        return Ok(None);
    }
    let regions = digested_regions(&entry, object.length());
    digests_of_regions(object, &regions, need, work).map(Some)
}

fn digests_of_regions(
    object: &dyn ObjectBytes,
    regions: &[Span],
    need: DigestNeed,
    work: &WorkMeter,
) -> Result<ObjectDigests, InputError> {
    let mut digests = DigestsInProgress::new(need, work.clone());
    let mut chunk = [0u8; DIGESTED_IN_PIECES_OF];
    for region in regions {
        let mut at = region.at;
        while at < region.end() {
            let left = region.end().saturating_sub(at);
            let length = usize::try_from(left).map_or(chunk.len(), |left| left.min(chunk.len()));
            let piece = chunk.get_mut(..length).unwrap_or_default();
            object.read_at(at, piece)?;
            digests.update(piece)?;
            at = at.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
        }
    }
    Ok(digests.finish())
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
        digested_regions: digested_regions(&entry, offset),
        declared_length: u64::from(fields.u32_at(0)),
    }))
}

fn digested_regions(entry: &CertificateTableEntry, end: u64) -> [Span; 3] {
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
        between(entry.entry_end, end),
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
