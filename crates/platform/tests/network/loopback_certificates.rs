use base64ct::{Base64, Encoding as _};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const GENERALIZED_TIME: u8 = 0x18;
const BOOLEAN: u8 = 0x01;
const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const SUBJECT_ALTERNATIVE_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const SERVER_AUTHENTICATION: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub struct LoopbackCertificates {
    pub authority_pem: String,
    pub server_certificate: Vec<u8>,
    pub server_key: Vec<u8>,
}

const IP_ADDRESS_NAME: u8 = 0x87;
const DNS_NAME: u8 = 0x82;
const LOOPBACK_ADDRESS: [u8; 4] = [127, 0, 0, 1];

pub fn loopback_certificates(
    authority_name: &str,
    host_names: &[&str],
    names_the_loopback_address: bool,
) -> LoopbackCertificates {
    let random = SystemRandom::new();
    let authority_key = key_pair(&random);
    let server_key = key_pair(&random);
    let authority = certificate(
        authority_name,
        authority_name,
        &authority_key.1,
        &authority_key.0,
        &[extension(
            BASIC_CONSTRAINTS,
            true,
            &tagged(SEQUENCE, &tagged(BOOLEAN, &[0xff])),
        )],
        &random,
    );
    let mut subject_alternative_names: Vec<u8> = host_names
        .iter()
        .flat_map(|name| tagged(DNS_NAME, name.as_bytes()))
        .collect();
    if names_the_loopback_address {
        subject_alternative_names.extend(tagged(IP_ADDRESS_NAME, &LOOPBACK_ADDRESS));
    }
    let server = certificate(
        authority_name,
        "loopback mirror",
        &server_key.1,
        &authority_key.0,
        &[
            extension(
                SUBJECT_ALTERNATIVE_NAME,
                false,
                &tagged(SEQUENCE, &subject_alternative_names),
            ),
            extension(
                EXTENDED_KEY_USAGE,
                false,
                &tagged(SEQUENCE, &tagged(OBJECT_IDENTIFIER, SERVER_AUTHENTICATION)),
            ),
        ],
        &random,
    );
    LoopbackCertificates {
        authority_pem: pem(&authority),
        server_certificate: server,
        server_key: server_key.2,
    }
}

fn key_pair(random: &SystemRandom) -> (EcdsaKeyPair, Vec<u8>, Vec<u8>) {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, random).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), random).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    (pair, public, pkcs8.as_ref().to_vec())
}

fn certificate(
    issuer: &str,
    subject: &str,
    subject_public_key: &[u8],
    issuer_key: &EcdsaKeyPair,
    extensions: &[Vec<u8>],
    random: &SystemRandom,
) -> Vec<u8> {
    let algorithm = tagged(SEQUENCE, &tagged(OBJECT_IDENTIFIER, ECDSA_WITH_SHA256));
    let public_key_info = tagged(
        SEQUENCE,
        &[
            tagged(
                SEQUENCE,
                &[
                    tagged(OBJECT_IDENTIFIER, EC_PUBLIC_KEY),
                    tagged(OBJECT_IDENTIFIER, PRIME256V1),
                ]
                .concat(),
            ),
            tagged(BIT_STRING, &[&[0][..], subject_public_key].concat()),
        ]
        .concat(),
    );
    let validity = tagged(
        SEQUENCE,
        &[
            tagged(GENERALIZED_TIME, b"20000101000000Z"),
            tagged(GENERALIZED_TIME, b"20991231235959Z"),
        ]
        .concat(),
    );
    let to_be_signed = tagged(
        SEQUENCE,
        &[
            tagged(0xa0, &tagged(INTEGER, &[2])),
            tagged(INTEGER, &[0x01, 0x23, 0x45]),
            algorithm.clone(),
            name(issuer),
            validity,
            name(subject),
            public_key_info,
            tagged(0xa3, &tagged(SEQUENCE, &extensions.concat())),
        ]
        .concat(),
    );
    let signature = issuer_key.sign(random, &to_be_signed).unwrap();
    tagged(
        SEQUENCE,
        &[
            to_be_signed,
            algorithm,
            tagged(BIT_STRING, &[&[0][..], signature.as_ref()].concat()),
        ]
        .concat(),
    )
}

fn name(common_name: &str) -> Vec<u8> {
    tagged(
        SEQUENCE,
        &tagged(
            SET,
            &tagged(
                SEQUENCE,
                &[
                    tagged(OBJECT_IDENTIFIER, COMMON_NAME),
                    tagged(UTF8_STRING, common_name.as_bytes()),
                ]
                .concat(),
            ),
        ),
    )
}

fn extension(identifier: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = tagged(OBJECT_IDENTIFIER, identifier);
    if critical {
        fields.extend(tagged(BOOLEAN, &[0xff]));
    }
    fields.extend(tagged(OCTET_STRING, value));
    tagged(SEQUENCE, &fields)
}

fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        encoded.push(u8::try_from(length).unwrap());
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        encoded.push(0x80 | u8::try_from(bytes.len()).unwrap());
        encoded.extend(bytes);
    }
    encoded.extend_from_slice(contents);
    encoded
}

fn pem(certificate: &[u8]) -> String {
    let text = Base64::encode_string(certificate);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}
