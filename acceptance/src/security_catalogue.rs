use sha1::{Digest as _, Sha1};
use sha2::Sha256;

use crate::authenticode_signing::{SHA1, SHA512, Signing, attribute};
use crate::lowercase_hex;
use crate::signed_executable::{
    Certificate, INDIRECT_DATA, NULL, OBJECT_ID, OCTET_STRING, PE_IMAGE_DATA, SEQUENCE, SET,
    SHA256, SignedData, UTC_TIME, algorithm, authenticode_sha256, element, joined, name_contents,
};

const CERTIFICATE_TRUST_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x01];
const CATALOGUE_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x01];
const CATALOGUE_MEMBER: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x02];
const MEMBER_INFORMATION: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x02, 0x02];
pub const CABINET_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x19];
pub const INSTALLER_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x1e];

#[must_use]
pub fn catalogue_entry(describes: &[u8], digest_algorithm: &[u8], digest: &[u8]) -> Vec<u8> {
    let indirect_data = element(
        SEQUENCE,
        &joined(&[
            element(
                SEQUENCE,
                &joined(&[element(OBJECT_ID, describes), element(SEQUENCE, &[])]),
            ),
            element(
                SEQUENCE,
                &joined(&[algorithm(digest_algorithm), element(OCTET_STRING, digest)]),
            ),
        ]),
    );
    element(
        SEQUENCE,
        &joined(&[
            element(OCTET_STRING, digest),
            element(
                SET,
                &joined(&[
                    attribute(MEMBER_INFORMATION, &element(SEQUENCE, &[])),
                    attribute(INDIRECT_DATA, &indirect_data),
                ]),
            ),
        ]),
    )
}

#[must_use]
pub fn program_entry(executable_without_a_table: &[u8]) -> Vec<u8> {
    catalogue_entry(
        PE_IMAGE_DATA,
        SHA256,
        &authenticode_sha256(executable_without_a_table),
    )
}

#[must_use]
pub fn file_entry(file: &[u8]) -> Vec<u8> {
    catalogue_entry(CABINET_DATA, SHA1, &Sha1::digest(file))
}

#[must_use]
pub fn installer_entry(file: &[u8]) -> Vec<u8> {
    catalogue_entry(INSTALLER_DATA, SHA256, &Sha256::digest(file))
}

#[must_use]
pub fn entry_with_a_longer_digest(file: &[u8]) -> Vec<u8> {
    catalogue_entry(PE_IMAGE_DATA, SHA512, &sha2::Sha512::digest(file))
}

#[must_use]
pub fn security_catalogue(
    entries: &[Vec<u8>],
    certificates: &[&Certificate],
    signing: &Signing<'_>,
) -> Vec<u8> {
    let list = joined(&[
        element(SEQUENCE, &element(OBJECT_ID, CATALOGUE_LIST)),
        element(OCTET_STRING, &[0x5a; 16]),
        element(UTC_TIME, b"260601000000Z"),
        element(
            SEQUENCE,
            &joined(&[element(OBJECT_ID, CATALOGUE_MEMBER), element(NULL, &[])]),
        ),
        element(SEQUENCE, &entries.concat()),
    ]);
    let signing = Signing {
        content_type: CERTIFICATE_TRUST_LIST,
        ..signing.clone()
    };
    let mut signed = SignedData::embedding(certificates);
    signed.content_type = CERTIFICATE_TRUST_LIST;
    signed.signer_info = Some(signing.signer_info(&list));
    signed.indirect_data = Some(list);
    signed.content_info()
}

#[must_use]
pub fn certificate_rule_line(name: &str, trusted: bool, certificate: &Certificate) -> String {
    format!(
        "{name};{};{};{};{};010001;1;1;1;;\n",
        u8::from(trusted),
        lowercase_hex(&Sha1::digest(name_contents(&certificate.subject))),
        lowercase_hex(&Sha1::digest(&certificate.serial)),
        certificate.modulus_hex()
    )
}
