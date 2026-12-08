use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};

use crate::signed_executable::{
    Certificate, FIRST_CONTEXT, INTEGER, OBJECT_ID, OCTET_STRING, PE_IMAGE_DATA, RSA_ENCRYPTION,
    SEQUENCE, SET, SHA1_WITH_RSA, SHA256, SHA512_WITH_RSA, algorithm, element, joined, name,
};

pub const SECOND_CONTEXT: u8 = 0xa1;
pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const SHA512_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];
pub const BOOLEAN: u8 = 0x01;
pub const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
pub const SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
pub const COUNTERSIGNATURE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06];
pub const PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
pub const TIMESTAMP_TOKEN_ATTRIBUTE: &[u8] =
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
pub const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub const CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
pub const TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
pub const KEY_CERTIFICATE_SIGNING: u8 = 0x04;
pub const DIGITAL_SIGNATURE: u8 = 0x80;
const INDIRECT_DATA_CONTENT_TYPE: &[u8] =
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const SHA256_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA1_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestKey {
    pub modulus: &'static str,
    pub private_exponent: &'static str,
}

pub const ROOT_KEY: TestKey = TestKey {
    modulus: concat!(
        "cabbcbf94cec32328d56ced836b9b1ac6920a71992a346d0b1329b784482d472",
        "c1a4def829f8dd79034677d8b83b5aadf0e86a009e560d3d383c0032dcf4ab31",
        "bd32d3ea13d64511a23919d2be7a49cf170729f1efcacfd95da45df17887e8da",
        "7eb3c65d7bcc25c99a2be95e68bbc8216423a3e89ab0acc86c915285775363ff",
    ),
    private_exponent: concat!(
        "2b7b2bbc446b4438e36782e58c97372c2b3ffd96d6847e63b41d8e8ab4e6fa79",
        "c25e8213e7aca0939bc8395c19e761037d6fdb8c56694e5d9afa0370e542f494",
        "4c95174d7da9f0d1875b10e84ef4cdaec8edcac9625b3d48c37d6a091801411f",
        "3ac9b5bae0e3a8f8c1a6b1efee55eb1ab82bee038aa95a80d3aaa988edf4d241",
    ),
};

pub const INTERMEDIATE_KEY: TestKey = TestKey {
    modulus: concat!(
        "b8a36f799f6b0085ce85be07a5cf1d359fb80b142280bde23c28612a806848eb",
        "d85bfdb0cdea5a4bfda8f4d75826b2d5da11c141ee8a7dd3b173fe733c55da4a",
        "ca453b031cc35efe58e231c563d4283f56788be679bf014292145cbbaf2a9739",
        "763b76cc233472f2b385aa170af3e2b50a996b09f510843ebfa9eba17f6241af",
    ),
    private_exponent: concat!(
        "947615b45d92d420c32696dddf5ce1c7b45d6fcb08d32bdb3533e2ad2202b85f",
        "aae08ce4152e52dcb7619b3d6c0bf1d03240047cd72954735b44415cb72ef10d",
        "c38d0587b100bd570568b2b2b6e950a5b74846bb320fa3eba1ec00823667264f",
        "6cc97c137f38f0d847c9325c870cda00cdea695723554e80429a0342d6a2f241",
    ),
};

pub const LEAF_KEY: TestKey = TestKey {
    modulus: concat!(
        "bee6d47c68b2aa3258d6532dba65dab8e6151126dc9f956875a511af12d31c69",
        "ec6947e6da1057f048c5ac4158babf3bbc59c571b54a6ad44c468aa314c43589",
        "fa048c5f9ca9deb9246564328d566b21e209c6d39a0baa47a4a45c447f690517",
        "688d4507c0c4c49b4c94e642b50dda2710a57940ca783a167c1b5a0e2c4e7cab",
    ),
    private_exponent: concat!(
        "8d99e2db353df188cee48b664bf0e940654a1322e45b6b13c4cfe04220907f6f",
        "027145683330144aa3701cc98beb599611abf50cd7109015514eb1df2db42c91",
        "17b73af67e1771bdf4ac51e98f112d421b4bdf2097ab46d4c2cd4e1ff5c140ea",
        "5fb14f5a81789c9a945b989dc69e73eb251b914a1174e657cb0833efb6600e81",
    ),
};

pub const STAMPING_KEY: TestKey = TestKey {
    modulus: concat!(
        "dd60b950ffe92f76946f7e885fa8ffa45136cd80e5e5588d02c4bdd562924723",
        "743af10a28210883be10d8077c3d10b2d6caf0e50604f8c8661530e59b2cb05a",
        "f02a4c6241df2ac08ed6d737b5054a7a0f637a07e2e058b7757793a9511100e7",
        "1ae485f473aee52722ab63d94d279ed48425503dd7b0d50d1e70b09bc27fac57",
    ),
    private_exponent: concat!(
        "9f7a4a861b9574e7cbcef62c701d62ec90c5160e418f92d722a370ce0410b4c6",
        "c9b89c6460bc4b51fcde4d8236f216d17f02fbbf4132dbb6223429e17e841716",
        "547b4f5849299d5a39046226d8c0cb9bab20cef24643ab635274f5b4e11e3b6e",
        "16881da37aca71f1df716848e7d71996ce6689cf2daa2f95cb97f5053ba10fa1",
    ),
};
impl TestKey {
    #[must_use]
    pub fn modulus_integer(&self) -> Vec<u8> {
        let mut integer = vec![0u8];
        integer.extend(from_hex(self.modulus));
        integer
    }

    #[must_use]
    pub fn signs(&self, digest_info: &[u8]) -> Vec<u8> {
        let modulus = from_hex(self.modulus);
        let padding = modulus
            .len()
            .saturating_sub(digest_info.len())
            .saturating_sub(3);
        let mut block = vec![0x00, 0x01];
        block.extend(std::iter::repeat_n(0xff, padding));
        block.push(0x00);
        block.extend_from_slice(digest_info);
        let signed = BigUint::from_bytes_be(&block).modpow(
            &BigUint::from_bytes_be(&from_hex(self.private_exponent)),
            &BigUint::from_bytes_be(&modulus),
        );
        let mut signature = signed.to_bytes_be();
        while signature.len() < modulus.len() {
            signature.insert(0, 0);
        }
        signature
    }

    #[must_use]
    pub fn signs_sha256_of(&self, message: &[u8]) -> Vec<u8> {
        let mut digest_info = SHA256_DIGEST_INFO_PREFIX.to_vec();
        digest_info.extend(Sha256::digest(message));
        self.signs(&digest_info)
    }

    #[must_use]
    pub fn signs_sha512_of(&self, message: &[u8]) -> Vec<u8> {
        let mut digest_info = SHA512_DIGEST_INFO_PREFIX.to_vec();
        digest_info.extend(Sha512::digest(message));
        self.signs(&digest_info)
    }

    #[must_use]
    pub fn signs_sha1_of(&self, message: &[u8]) -> Vec<u8> {
        let mut digest_info = SHA1_DIGEST_INFO_PREFIX.to_vec();
        digest_info.extend(Sha1::digest(message));
        self.signs(&digest_info)
    }
}

fn from_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let byte = std::str::from_utf8(pair)
                .ok()
                .filter(|pair| pair.len() == 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok());
            assert!(
                byte.is_some(),
                "a test key holds {pair:?}, which is not a pair of hex digits"
            );
            byte.unwrap_or_default()
        })
        .collect()
}

#[must_use]
pub fn extension(identifier: &[u8], value: &[u8]) -> Vec<u8> {
    element(
        SEQUENCE,
        &joined(&[element(OBJECT_ID, identifier), element(OCTET_STRING, value)]),
    )
}

#[must_use]
pub fn basic_constraints(authority: bool) -> Vec<u8> {
    extension(
        BASIC_CONSTRAINTS,
        &element(
            SEQUENCE,
            &element(BOOLEAN, &[if authority { 0xff } else { 0x00 }]),
        ),
    )
}

#[must_use]
pub fn key_usage(bits: u8) -> Vec<u8> {
    extension(KEY_USAGE, &element(0x03, &[0x00, bits]))
}

#[must_use]
pub fn extended_key_usage(purposes: &[&[u8]]) -> Vec<u8> {
    let listed: Vec<Vec<u8>> = purposes
        .iter()
        .map(|purpose| element(OBJECT_ID, purpose))
        .collect();
    extension(EXTENDED_KEY_USAGE, &element(SEQUENCE, &listed.concat()))
}

#[must_use]
pub fn signed_certificate(
    subject: &str,
    issuer: &str,
    key: TestKey,
    issuer_key: TestKey,
    extensions: Vec<Vec<u8>>,
) -> Certificate {
    let mut certificate = Certificate::named(subject, 0);
    issuer.clone_into(&mut certificate.issuer);
    certificate.serial = positive_minimal_integer(
        Sha256::digest(subject.as_bytes())
            .get(..8)
            .unwrap_or_default(),
    );
    certificate.modulus = key.modulus_integer();
    certificate.extensions = Some(extensions);
    certificate.signed_with = Some(issuer_key);
    certificate
}

fn positive_minimal_integer(magnitude: &[u8]) -> Vec<u8> {
    let significant = magnitude
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[0u8][..], |first| {
            magnitude.get(first..).unwrap_or_default()
        });
    if significant.first().is_some_and(|byte| *byte >= 0x80) {
        [&[0][..], significant].concat()
    } else {
        significant.to_vec()
    }
}

#[must_use]
pub fn tbs_signature(key: TestKey, outer_algorithm: &[u8], to_be_signed: &[u8]) -> Vec<u8> {
    if outer_algorithm == SHA1_WITH_RSA {
        key.signs_sha1_of(to_be_signed)
    } else if outer_algorithm == SHA512_WITH_RSA {
        key.signs_sha512_of(to_be_signed)
    } else {
        key.signs_sha256_of(to_be_signed)
    }
}

#[derive(Debug, Clone)]
pub struct Countersigning<'c> {
    pub stamper: &'c Certificate,
    pub key: TestKey,
    pub signed_at: (u8, &'static str),
    pub digest: SignerDigest,
    pub signature_algorithm: &'static [u8],
}

impl<'c> Countersigning<'c> {
    #[must_use]
    pub const fn by(stamper: &'c Certificate, key: TestKey, signed_at: (u8, &'static str)) -> Self {
        Self {
            stamper,
            key,
            signed_at,
            digest: SignerDigest::Sha256,
            signature_algorithm: RSA_ENCRYPTION,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerDigest {
    Sha256,
    Sha512 { written_as: &'static [u8] },
}

#[derive(Debug, Clone)]
pub struct Signing<'c> {
    pub signer: &'c Certificate,
    pub key: TestKey,
    pub digest: SignerDigest,
    pub countersigning: Option<Countersigning<'c>>,
    pub unauthenticated: Vec<Vec<u8>>,
}

impl<'c> Signing<'c> {
    #[must_use]
    pub fn by(signer: &'c Certificate, key: TestKey) -> Self {
        Self {
            signer,
            key,
            digest: SignerDigest::Sha256,
            countersigning: None,
            unauthenticated: Vec::new(),
        }
    }

    #[must_use]
    pub fn signer_info(&self, indirect_data_contents: &[u8]) -> Vec<u8> {
        let attributes = element(
            FIRST_CONTEXT,
            &joined(&[
                attribute(
                    CONTENT_TYPE,
                    &element(OBJECT_ID, INDIRECT_DATA_CONTENT_TYPE),
                ),
                attribute(
                    MESSAGE_DIGEST,
                    &element(OCTET_STRING, &self.digest_of(indirect_data_contents)),
                ),
            ]),
        );
        let encrypted_digest = match self.digest {
            SignerDigest::Sha256 => self.key.signs_sha256_of(&as_set_of(&attributes)),
            SignerDigest::Sha512 { .. } => self.key.signs_sha512_of(&as_set_of(&attributes)),
        };
        let digest_identifier = match self.digest {
            SignerDigest::Sha256 => SHA256,
            SignerDigest::Sha512 { written_as } => written_as,
        };
        let mut unauthenticated = self.unauthenticated.clone();
        if let Some(countersigning) = &self.countersigning {
            unauthenticated.push(attribute(
                COUNTERSIGNATURE,
                &countersigning.signer_info(&encrypted_digest),
            ));
        }
        let mut fields = vec![
            element(INTEGER, &[1]),
            issuer_and_serial_number(self.signer),
            algorithm(digest_identifier),
            attributes,
            algorithm(RSA_ENCRYPTION),
            element(OCTET_STRING, &encrypted_digest),
        ];
        if !unauthenticated.is_empty() {
            fields.push(element(SECOND_CONTEXT, &unauthenticated.concat()));
        }
        element(SEQUENCE, &fields.concat())
    }
}

impl Signing<'_> {
    fn digest_of(&self, message: &[u8]) -> Vec<u8> {
        match self.digest {
            SignerDigest::Sha256 => Sha256::digest(message).to_vec(),
            SignerDigest::Sha512 { .. } => Sha512::digest(message).to_vec(),
        }
    }
}

impl Countersigning<'_> {
    fn digest_of(&self, message: &[u8]) -> Vec<u8> {
        match self.digest {
            SignerDigest::Sha256 => Sha256::digest(message).to_vec(),
            SignerDigest::Sha512 { .. } => Sha512::digest(message).to_vec(),
        }
    }

    fn signer_info(&self, signed_digest: &[u8]) -> Vec<u8> {
        let attributes = element(
            FIRST_CONTEXT,
            &joined(&[
                attribute(CONTENT_TYPE, &element(OBJECT_ID, PKCS7_DATA)),
                attribute(
                    SIGNING_TIME,
                    &element(self.signed_at.0, self.signed_at.1.as_bytes()),
                ),
                attribute(
                    MESSAGE_DIGEST,
                    &element(OCTET_STRING, &self.digest_of(signed_digest)),
                ),
            ]),
        );
        let (digest_algorithm, encrypted_digest) = match self.digest {
            SignerDigest::Sha256 => (SHA256, self.key.signs_sha256_of(&as_set_of(&attributes))),
            SignerDigest::Sha512 { written_as } => (
                written_as,
                self.key.signs_sha512_of(&as_set_of(&attributes)),
            ),
        };
        element(
            SEQUENCE,
            &joined(&[
                element(INTEGER, &[1]),
                issuer_and_serial_number(self.stamper),
                algorithm(digest_algorithm),
                attributes,
                algorithm(self.signature_algorithm),
                element(OCTET_STRING, &encrypted_digest),
            ]),
        )
    }
}

#[must_use]
pub fn attribute(identifier: &[u8], value: &[u8]) -> Vec<u8> {
    element(
        SEQUENCE,
        &joined(&[element(OBJECT_ID, identifier), element(SET, value)]),
    )
}

fn as_set_of(attributes: &[u8]) -> Vec<u8> {
    let mut set = attributes.to_vec();
    if let Some(tag) = set.first_mut() {
        *tag = SET;
    }
    set
}

fn issuer_and_serial_number(certificate: &Certificate) -> Vec<u8> {
    element(
        SEQUENCE,
        &joined(&[
            name(&certificate.issuer),
            element(INTEGER, &certificate.serial),
        ]),
    )
}

#[must_use]
pub fn indirect_data_contents(file_digest: &[u8; 32]) -> Vec<u8> {
    indirect_data_with_digest_field(&element(OCTET_STRING, file_digest))
}

#[must_use]
pub fn indirect_data_with_digest_field(after_the_algorithm: &[u8]) -> Vec<u8> {
    joined(&[
        element(
            SEQUENCE,
            &joined(&[element(OBJECT_ID, PE_IMAGE_DATA), element(SEQUENCE, &[])]),
        ),
        element(
            SEQUENCE,
            &joined(&[algorithm(SHA256), after_the_algorithm.to_vec()]),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::{INTERMEDIATE_KEY, LEAF_KEY, ROOT_KEY, STAMPING_KEY, from_hex};
    use crate::lowercase_hex;

    #[test]
    #[should_panic(expected = "not a pair of hex digits")]
    fn a_test_key_holding_a_pair_that_is_not_hex_is_refused() {
        let _ = from_hex("0g");
    }

    #[test]
    fn every_test_key_decodes_to_the_bytes_its_text_names() {
        for key in [ROOT_KEY, INTERMEDIATE_KEY, LEAF_KEY, STAMPING_KEY] {
            assert_eq!(lowercase_hex(&from_hex(key.modulus)), key.modulus);
            assert_eq!(
                lowercase_hex(&from_hex(key.private_exponent)),
                key.private_exponent
            );
        }
    }
}
