#![forbid(unsafe_code)]

mod algorithms;
mod certificates;
mod digests;
mod encoded_elements;
mod held_certificates;
mod purposes;
mod rsa;
mod security_catalogues;
mod signed_data;
mod signer_info;
mod trust_memory;
mod trust_store;
mod validity_times;

pub use algorithms::{DigestAlgorithm, known_digest_algorithm};
pub use certificates::{ListedCertificate, ReadCertificate, next_certificate};
pub use debar_matching::{BlockingRules, CertificateUses, TrustingRule, TrustingRules, WorkMeter};
pub use encoded_elements::{
    Cursor, Element, Encoded, HeldStructure, Reading, RoomToHold, Span, Unread,
};
pub use held_certificates::{HeldCertificates, Holding};
pub use security_catalogues::{
    CatalogueDigests, CatalogueRefused, CatalogueRules, MemberNotRead, UnreadMember,
    digests_listed_in, list_a_trusted_signer_signed,
};
pub use signed_data::{SignedContent, SignedData, signed_data};
pub use signer_info::{SignerJudgement, a_signer_could_be_in_date, signer_verifies};
pub use trust_memory::TrustMemory;
pub use trust_store::{HELD_CERTIFICATE_BYTES, TrustStore};
