use sha2::{Digest as _, Sha256};

use crate::authenticode_signing::{
    SECOND_CONTEXT, Signing, TestKey, basic_constraints, indirect_data_contents, tbs_signature,
};
use crate::windows_executable::{WindowsExecutable, WindowsSection};

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OBJECT_ID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const FIRST_CONTEXT: u8 = 0xa0;
pub const THIRD_CONTEXT: u8 = 0xa3;

pub const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
pub const INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
pub const PE_IMAGE_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
pub const MD2_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x02];
pub const MD5_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
pub const SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
pub const SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
pub const UNKNOWN_SIGNATURE_ALGORITHM: &[u8] = &[0x2a, 0x03, 0x04, 0x05];
pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

const NEW_HEADER_AT: usize = 0x80;
const SECURITY_DIRECTORY_AT: usize = NEW_HEADER_AT + 4 + 20 + 96 + 4 * 8;
const CERTIFICATE_REVISION: u16 = 0x0200;
const SIGNED_DATA_TYPE: u16 = 2;
const TABLE_ALIGNMENT: usize = 8;
const CHECKSUM_AT: usize = NEW_HEADER_AT + 4 + 20 + 64;
const AFTER_CHECKSUM: usize = CHECKSUM_AT + 4;
const AFTER_SECURITY_DIRECTORY: usize = SECURITY_DIRECTORY_AT + 8;

#[must_use]
pub fn element(tag: u8, contents: &[u8]) -> Vec<u8> {
    let length = contents.len();
    let mut bytes = vec![tag];
    if length < 0x80 {
        bytes.push(u8::try_from(length).unwrap_or(0));
    } else {
        let significant: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        bytes.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
        bytes.extend_from_slice(&significant);
    }
    bytes.extend_from_slice(contents);
    bytes
}

#[must_use]
pub fn element_with_four_length_bytes(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag, 0x84];
    bytes.extend_from_slice(&u32::try_from(contents.len()).unwrap_or(0).to_be_bytes());
    bytes.extend_from_slice(contents);
    bytes
}

#[must_use]
pub fn joined(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

#[must_use]
pub fn algorithm(oid: &[u8]) -> Vec<u8> {
    element(
        SEQUENCE,
        &joined(&[element(OBJECT_ID, oid), element(NULL, &[])]),
    )
}

#[must_use]
pub fn name(common_name: &str) -> Vec<u8> {
    element(SEQUENCE, &name_contents(common_name))
}

#[must_use]
pub fn name_contents(common_name: &str) -> Vec<u8> {
    element(
        SET,
        &element(
            SEQUENCE,
            &joined(&[
                element(OBJECT_ID, COMMON_NAME),
                element(UTF8_STRING, common_name.as_bytes()),
            ]),
        ),
    )
}

#[derive(Debug, Clone)]
pub struct Certificate {
    pub version: Option<u8>,
    pub serial: Vec<u8>,
    pub subject: String,
    pub issuer: String,
    pub not_before: (u8, &'static str),
    pub not_after: (u8, &'static str),
    pub key_algorithm: &'static [u8],
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
    pub inner_algorithm: &'static [u8],
    pub outer_algorithm: &'static [u8],
    pub extensions: Option<Vec<Vec<u8>>>,
    pub signed_with: Option<TestKey>,
    pub length_of_a_signature_by_no_key: usize,
}

impl Certificate {
    #[must_use]
    pub fn named(subject: &str, modulus_seed: u8) -> Self {
        let mut modulus = vec![0u8];
        modulus.extend((0..128u8).map(|index| index.wrapping_mul(7).wrapping_add(modulus_seed)));
        if let Some(first) = modulus.get_mut(1) {
            *first |= 0x80;
        }
        Self {
            version: Some(2),
            serial: vec![0x01, modulus_seed, 0x42],
            subject: subject.to_owned(),
            issuer: "Debar Test Root".to_owned(),
            not_before: (UTC_TIME, "200101000000Z"),
            not_after: (UTC_TIME, "300101000000Z"),
            key_algorithm: RSA_ENCRYPTION,
            modulus,
            exponent: vec![0x01, 0x00, 0x01],
            inner_algorithm: SHA256_WITH_RSA,
            outer_algorithm: SHA256_WITH_RSA,
            extensions: None,
            signed_with: None,
            length_of_a_signature_by_no_key: 128,
        }
    }

    #[must_use]
    pub fn modulus_hex(&self) -> String {
        crate::lowercase_hex(&self.modulus)
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        if let Some(version) = self.version {
            fields.push(element(FIRST_CONTEXT, &element(INTEGER, &[version])));
        }
        fields.push(element(INTEGER, &self.serial));
        fields.push(algorithm(self.inner_algorithm));
        fields.push(name(&self.issuer));
        fields.push(element(
            SEQUENCE,
            &joined(&[
                element(self.not_before.0, self.not_before.1.as_bytes()),
                element(self.not_after.0, self.not_after.1.as_bytes()),
            ]),
        ));
        fields.push(name(&self.subject));
        let key = element(
            SEQUENCE,
            &joined(&[
                element(INTEGER, &self.modulus),
                element(INTEGER, &self.exponent),
            ]),
        );
        let mut key_bits = vec![0u8];
        key_bits.extend_from_slice(&key);
        fields.push(element(
            SEQUENCE,
            &joined(&[
                algorithm(self.key_algorithm),
                element(BIT_STRING, &key_bits),
            ]),
        ));
        if self.version == Some(2) {
            let extensions = self
                .extensions
                .clone()
                .unwrap_or_else(|| vec![basic_constraints(true)]);
            if !extensions.is_empty() {
                fields.push(element(
                    THIRD_CONTEXT,
                    &element(SEQUENCE, &extensions.concat()),
                ));
            }
        }
        let to_be_signed = element(SEQUENCE, &fields.concat());
        let mut signature = vec![0u8];
        match self.signed_with {
            Some(key) => signature.extend(tbs_signature(key, self.outer_algorithm, &to_be_signed)),
            None => signature.extend(std::iter::repeat_n(
                0x5a,
                self.length_of_a_signature_by_no_key,
            )),
        }
        element(
            SEQUENCE,
            &joined(&[
                to_be_signed,
                algorithm(self.outer_algorithm),
                element(BIT_STRING, &signature),
            ]),
        )
    }
}

fn encoded_once_each(certificates: &[&Certificate]) -> Vec<Vec<u8>> {
    let mut encoded: Vec<(&Certificate, Vec<u8>)> = Vec::new();
    certificates
        .iter()
        .map(|certificate| {
            if let Some((_, bytes)) = encoded
                .iter()
                .find(|(seen, _)| std::ptr::eq(*seen, *certificate))
            {
                return bytes.clone();
            }
            let bytes = certificate.bytes();
            encoded.push((certificate, bytes.clone()));
            bytes
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct SignedData {
    pub version: u8,
    pub digest_algorithms: Vec<Vec<u8>>,
    pub content_type: &'static [u8],
    pub certificates_tag: u8,
    pub certificates: Vec<Vec<u8>>,
    pub file_digest: [u8; 32],
    pub indirect_data: Option<Vec<u8>>,
    pub signer_info: Option<Vec<u8>>,
    pub revocation_lists: Option<Vec<u8>>,
}

impl SignedData {
    #[must_use]
    pub fn embedding(certificates: &[&Certificate]) -> Self {
        Self {
            version: 1,
            digest_algorithms: vec![algorithm(SHA256)],
            content_type: INDIRECT_DATA,
            certificates_tag: FIRST_CONTEXT,
            certificates: encoded_once_each(certificates),
            file_digest: [0; 32],
            indirect_data: None,
            signer_info: None,
            revocation_lists: None,
        }
    }

    #[must_use]
    pub fn indirect_data_embedded(&self) -> Vec<u8> {
        self.indirect_data
            .clone()
            .unwrap_or_else(|| indirect_data_contents(&self.file_digest))
    }

    #[must_use]
    pub fn content_info(&self) -> Vec<u8> {
        let indirect_data = element(SEQUENCE, &self.indirect_data_embedded());
        let signer = self.signer_info.clone().unwrap_or_else(|| {
            element(
                SEQUENCE,
                &joined(&[element(INTEGER, &[1]), element(SEQUENCE, &[])]),
            )
        });
        let signed_data = element(
            SEQUENCE,
            &joined(&[
                element(INTEGER, &[self.version]),
                element(SET, &self.digest_algorithms.concat()),
                element(
                    SEQUENCE,
                    &joined(&[
                        element(OBJECT_ID, self.content_type),
                        element(FIRST_CONTEXT, &indirect_data),
                    ]),
                ),
                element(self.certificates_tag, &self.certificates.concat()),
                self.revocation_lists
                    .as_ref()
                    .map_or_else(Vec::new, |lists| element(SECOND_CONTEXT, lists)),
                element(SET, &signer),
            ]),
        );
        element(
            SEQUENCE,
            &joined(&[
                element(OBJECT_ID, SIGNED_DATA),
                element(FIRST_CONTEXT, &signed_data),
            ]),
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CertificateTableHeader {
    pub revision: u16,
    pub kind: u16,
}

impl Default for CertificateTableHeader {
    fn default() -> Self {
        Self {
            revision: CERTIFICATE_REVISION,
            kind: SIGNED_DATA_TYPE,
        }
    }
}

#[must_use]
pub fn unsigned_executable() -> Vec<u8> {
    WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![WindowsSection {
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_pointer: 0x400,
            raw_size: 0x200,
        }],
        length: 0x600,
    }
    .bytes()
}

#[must_use]
pub fn certificate_table(header: CertificateTableHeader, signature: &[u8]) -> Vec<u8> {
    let length = signature
        .len()
        .saturating_add(8)
        .next_multiple_of(TABLE_ALIGNMENT);
    let mut table = Vec::with_capacity(length);
    table.extend_from_slice(&u32::try_from(length).unwrap_or(0).to_le_bytes());
    table.extend_from_slice(&header.revision.to_le_bytes());
    table.extend_from_slice(&header.kind.to_le_bytes());
    table.extend_from_slice(signature);
    table.resize(length, 0);
    table
}

#[must_use]
pub fn with_certificate_table(mut executable: Vec<u8>, table: &[u8]) -> Vec<u8> {
    let offset = u32::try_from(executable.len()).unwrap_or(0);
    let size = u32::try_from(table.len()).unwrap_or(0);
    set_security_directory(&mut executable, offset, size);
    executable.extend_from_slice(table);
    executable
}

pub fn set_security_directory(executable: &mut [u8], offset: u32, size: u32) {
    for (at, value) in [(0, offset), (4, size)] {
        let at = SECURITY_DIRECTORY_AT.saturating_add(at);
        if let Some(place) = executable.get_mut(at..at.saturating_add(4)) {
            place.copy_from_slice(&value.to_le_bytes());
        }
    }
}

#[must_use]
pub fn signed_executable(signed_data: &SignedData) -> Vec<u8> {
    with_certificate_table(
        unsigned_executable(),
        &certificate_table(
            CertificateTableHeader::default(),
            &signed_data.content_info(),
        ),
    )
}

#[must_use]
pub fn authenticode_sha256(executable: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for range in [
        0..CHECKSUM_AT,
        AFTER_CHECKSUM..SECURITY_DIRECTORY_AT,
        AFTER_SECURITY_DIRECTORY..executable.len(),
    ] {
        digest.update(executable.get(range).unwrap_or_default());
    }
    digest.finalize().into()
}

#[must_use]
pub fn signed_executable_whose_digest_matches(signed_data: &SignedData) -> Vec<u8> {
    let executable = unsigned_executable();
    let mut matching = signed_data.clone();
    matching.file_digest = authenticode_sha256(&executable);
    with_certificate_table(
        executable,
        &certificate_table(CertificateTableHeader::default(), &matching.content_info()),
    )
}

#[must_use]
pub fn executable_signed_by(
    mut signed_data: SignedData,
    signing: &Signing<'_>,
    executable: Vec<u8>,
) -> Vec<u8> {
    signed_data.file_digest = authenticode_sha256(&executable);
    signed_data.signer_info = Some(signing.signer_info(&signed_data.indirect_data_embedded()));
    with_certificate_table(
        executable,
        &certificate_table(
            CertificateTableHeader::default(),
            &signed_data.content_info(),
        ),
    )
}
