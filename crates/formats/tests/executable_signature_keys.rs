#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, ModuleContext, ModuleOutput, Object, PartBytes, ProducedBytesHeld, Production,
    Room, SignatureTrust, StoreError, StoreFault, TrustJudged, TrustJudgement, TrustMemory,
    WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{CertificateUses, DigestNeed, TrustingRule, TrustingRules, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

const SIGNED_BY_THE_LEAF: &[u8] =
    include_bytes!("../../../fuzz/seeds/executable_signatures/trusted_through_a_rule");
const SIGNED_BY_ANOTHER_KEY: &[u8] = include_bytes!(
    "../../../fuzz/seeds/executable_signatures/signed_by_a_key_its_certificate_does_not_hold"
);
const SEED_SETTINGS: usize = 2;
const ROOM_TO_HOLD_CERTIFICATES: u64 = 1024 * 1024;
const JUDGED_AT: SecondsSinceTheEpoch = SecondsSinceTheEpoch(1_780_272_000);
const TRUSTED_ROOT_SUBJECT: [u8; 20] = [
    0xe0, 0x47, 0xc2, 0xa6, 0xa6, 0xb6, 0xc8, 0xb4, 0x50, 0xdf, 0x79, 0xca, 0xb9, 0xa7, 0xed, 0x44,
    0x8d, 0xa2, 0x96, 0x1d,
];
const TRUSTED_ROOT_MODULUS: &str = concat!(
    "cabbcbf94cec32328d56ced836b9b1ac6920a71992a346d0b1329b784482d472",
    "c1a4def829f8dd79034677d8b83b5aadf0e86a009e560d3d383c0032dcf4ab31",
    "bd32d3ea13d64511a23919d2be7a49cf170729f1efcacfd95da45df17887e8da",
    "7eb3c65d7bcc25c99a2be95e68bbc8216423a3e89ab0acc86c915285775363ff",
);
const LEAF_MODULUS: &str = concat!(
    "00bee6d47c68b2aa3258d6532dba65dab8e6151126dc9f956875a511af12d31c69",
    "ec6947e6da1057f048c5ac4158babf3bbc59c571b54a6ad44c468aa314c43589",
    "fa048c5f9ca9deb9246564328d566b21e209c6d39a0baa47a4a45c447f690517",
    "688d4507c0c4c49b4c94e642b50dda2710a57940ca783a167c1b5a0e2c4e7cab",
);
const ANOTHER_MODULUS: &str = concat!(
    "00dd60b950ffe92f76946f7e885fa8ffa45136cd80e5e5588d02c4bdd562924723",
    "743af10a28210883be10d8077c3d10b2d6caf0e50604f8c8661530e59b2cb05a",
    "f02a4c6241df2ac08ed6d737b5054a7a0f637a07e2e058b7757793a9511100e7",
    "1ae485f473aee52722ab63d94d279ed48425503dd7b0d50d1e70b09bc27fac57",
);

fn bytes_of(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct LeafKeyReadAs {
    executable: Vec<u8>,
    leaf_modulus_at: u64,
    after_listing: Vec<u8>,
    listed: Rc<Cell<bool>>,
    substitutions: Rc<Cell<u32>>,
}

impl ObjectBytes for LeafKeyReadAs {
    fn length(&self) -> u64 {
        self.executable.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.executable.as_slice().read_at(offset, into)?;
        if !self.listed.get() {
            return Ok(());
        }
        let modulus_end = self.leaf_modulus_at + u64::try_from(self.after_listing.len()).unwrap();
        let read_end = offset + u64::try_from(into.len()).unwrap();
        let (from, to) = (offset.max(self.leaf_modulus_at), read_end.min(modulus_end));
        if from < to {
            let in_the_modulus = usize::try_from(from - self.leaf_modulus_at).unwrap()
                ..usize::try_from(to - self.leaf_modulus_at).unwrap();
            let in_the_read =
                usize::try_from(from - offset).unwrap()..usize::try_from(to - offset).unwrap();
            into[in_the_read].copy_from_slice(&self.after_listing[in_the_modulus]);
            self.substitutions.set(self.substitutions.get() + 1);
        }
        Ok(())
    }
}

fn the_trusting_root() -> TrustingRules {
    TrustingRules::listed_newest_first(vec![TrustingRule {
        subject: TRUSTED_ROOT_SUBJECT,
        serial: None,
        modulus: bytes_of(TRUSTED_ROOT_MODULUS),
        exponent: 65537,
        uses: CertificateUses {
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
        },
        not_before: SecondsSinceTheEpoch(0),
    }])
}

fn context() -> ModuleContext<'static> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: ROOM_TO_HOLD_CERTIFICATES,
            largest_decoder_history: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
    .with_signature_trust(Some(SignatureTrust {
        catalogued_programs: DigestNeed::default(),
        rules: Rc::new(the_trusting_root()),
        moment: Some(JUDGED_AT),
        work: WorkMeter::unlimited(),
        memory: TrustMemory::bounded_by(None),
    }))
}

struct JudgedWithTheLeafKeyReadAfterListing {
    trusted: bool,
    leaf_key_reads_substituted: u32,
}

fn judged_with_the_leaf_key_read_after_listing_as(
    seed: &[u8],
    modulus: &str,
) -> JudgedWithTheLeafKeyReadAfterListing {
    let executable = seed[SEED_SETTINGS..].to_vec();
    let leaf_modulus = bytes_of(LEAF_MODULUS);
    let leaf_modulus_at = executable
        .windows(leaf_modulus.len())
        .position(|window| window == leaf_modulus)
        .unwrap();
    let listed = Rc::new(Cell::new(false));
    let substitutions = Rc::new(Cell::new(0));
    let object = Object::kept(
        Rc::new(LeafKeyReadAs {
            executable,
            leaf_modulus_at: u64::try_from(leaf_modulus_at).unwrap(),
            after_listing: bytes_of(modulus),
            listed: Rc::clone(&listed),
            substitutions: Rc::clone(&substitutions),
        }),
        WorkMeter::unlimited(),
    );
    let mut context = context();
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut trusted = false;
    while let Some(output) = certificates.next(&mut context).unwrap() {
        if let ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } = output {
            listed.set(true);
            trusted = judged_trusted(trust_judgement, &mut context);
        }
    }
    JudgedWithTheLeafKeyReadAfterListing {
        trusted,
        leaf_key_reads_substituted: substitutions.get(),
    }
}

#[test]
fn a_signature_verifies_only_under_the_key_its_certificate_was_trusted_for() {
    let same_key_throughout =
        judged_with_the_leaf_key_read_after_listing_as(SIGNED_BY_THE_LEAF, LEAF_MODULUS);
    assert!(
        same_key_throughout.trusted,
        "the leaf-signed executable is trusted when its key reads the same throughout"
    );
    let signed_by_another_key =
        judged_with_the_leaf_key_read_after_listing_as(SIGNED_BY_ANOTHER_KEY, LEAF_MODULUS);
    assert!(
        !signed_by_another_key.trusted,
        "a signature by another key is not trusted"
    );
    let leaf_key_swapped_for_the_signing_key =
        judged_with_the_leaf_key_read_after_listing_as(SIGNED_BY_ANOTHER_KEY, ANOTHER_MODULUS);
    assert!(
        leaf_key_swapped_for_the_signing_key.leaf_key_reads_substituted > 0,
        "the leaf's key was read as the signing key after the leaf was listed, so this case judges what it names"
    );
    assert!(
        !leaf_key_swapped_for_the_signing_key.trusted,
        "a signature by another key is not trusted when the leaf's key reads as that key after the leaf was listed"
    );
}

struct ReadOneWayWhileListedThenAnother {
    while_listed: Vec<u8>,
    once_listed: Vec<u8>,
    listed: Rc<Cell<bool>>,
}

impl ObjectBytes for ReadOneWayWhileListedThenAnother {
    fn length(&self) -> u64 {
        self.once_listed.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if self.listed.get() {
            self.once_listed.as_slice().read_at(offset, into)
        } else {
            self.while_listed.as_slice().read_at(offset, into)
        }
    }
}

fn trusted_when_listed_with_the_leaf_key_read_as(modulus: &str) -> bool {
    let once_listed = SIGNED_BY_THE_LEAF[SEED_SETTINGS..].to_vec();
    let leaf_modulus = bytes_of(LEAF_MODULUS);
    let leaf_modulus_at = once_listed
        .windows(leaf_modulus.len())
        .position(|window| window == leaf_modulus)
        .unwrap();
    let mut while_listed = once_listed.clone();
    while_listed[leaf_modulus_at..leaf_modulus_at + leaf_modulus.len()]
        .copy_from_slice(&bytes_of(modulus));
    let listed = Rc::new(Cell::new(false));
    let object = Object::kept(
        Rc::new(ReadOneWayWhileListedThenAnother {
            while_listed,
            once_listed,
            listed: Rc::clone(&listed),
        }),
        WorkMeter::unlimited(),
    );
    let mut context = context();
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut trusted = false;
    while let Some(output) = certificates.next(&mut context).unwrap() {
        if let ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } = output {
            listed.set(true);
            trusted = judged_trusted(trust_judgement, &mut context);
        }
    }
    trusted
}

#[test]
fn trust_is_judged_only_on_the_certificates_listed_for_blocking() {
    assert!(
        trusted_when_listed_with_the_leaf_key_read_as(LEAF_MODULUS),
        "the executable is trusted when its certificates read the same for blocking and for trust"
    );
    assert!(
        !trusted_when_listed_with_the_leaf_key_read_as(ANOTHER_MODULUS),
        "an executable whose certificates read differently for trust than they were listed for blocking is not trusted"
    );
}

const PE_HEADER_POINTER_AT: usize = 0x3c;
const OPTIONAL_HEADER_FROM_THE_PE_HEADER: usize = 24;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const DATA_DIRECTORIES_IN_PE32: usize = 96;
const DATA_DIRECTORIES_IN_PE32_PLUS: usize = 112;
const SECURITY_DIRECTORY_FROM_THE_DATA_DIRECTORIES: usize = 4 * 8;
const REVISION_FROM_THE_TABLE: usize = 4;
const A_REVISION_NOT_READ: [u8; 2] = 0x0100u16.to_le_bytes();

fn certificate_table_at(executable: &[u8]) -> usize {
    let little_endian_u32 =
        |at: usize| u32::from_le_bytes(executable[at..at + 4].try_into().unwrap());
    let pe_header = usize::try_from(little_endian_u32(PE_HEADER_POINTER_AT)).unwrap();
    let optional_header = pe_header + OPTIONAL_HEADER_FROM_THE_PE_HEADER;
    let magic = u16::from_le_bytes(
        executable[optional_header..optional_header + 2]
            .try_into()
            .unwrap(),
    );
    let data_directories = if magic == PE32_PLUS_MAGIC {
        DATA_DIRECTORIES_IN_PE32_PLUS
    } else {
        DATA_DIRECTORIES_IN_PE32
    };
    let security_directory =
        optional_header + data_directories + SECURITY_DIRECTORY_FROM_THE_DATA_DIRECTORIES;
    usize::try_from(little_endian_u32(security_directory)).unwrap()
}

#[test]
fn a_certificate_table_that_reads_differently_once_listed_is_not_trusted() {
    let while_listed = SIGNED_BY_THE_LEAF[SEED_SETTINGS..].to_vec();
    let revision_at = certificate_table_at(&while_listed) + REVISION_FROM_THE_TABLE;
    let mut once_listed = while_listed.clone();
    once_listed[revision_at..revision_at + 2].copy_from_slice(&A_REVISION_NOT_READ);
    let listed = Rc::new(Cell::new(false));
    let object = Object::kept(
        Rc::new(ReadOneWayWhileListedThenAnother {
            while_listed,
            once_listed,
            listed: Rc::clone(&listed),
        }),
        WorkMeter::unlimited(),
    );
    let mut context = context();
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut trusted = false;
    while let Some(output) = certificates.next(&mut context).unwrap() {
        if let ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } = output {
            listed.set(true);
            trusted = judged_trusted(trust_judgement, &mut context);
        }
    }
    assert!(
        trusted_when_listed_with_the_leaf_key_read_as(LEAF_MODULUS),
        "the same executable is trusted when it reads the same throughout"
    );
    assert!(
        !trusted,
        "an executable whose certificate table reads differently once listed is not trusted"
    );
}

struct EveryByteReadInvertedOnceJudged {
    executable: Vec<u8>,
    judged: Rc<Cell<bool>>,
}

impl ObjectBytes for EveryByteReadInvertedOnceJudged {
    fn length(&self) -> u64 {
        self.executable.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.executable.as_slice().read_at(offset, into)?;
        if self.judged.get() {
            for byte in into.iter_mut() {
                *byte = !*byte;
            }
        }
        Ok(())
    }
}

#[test]
fn the_certificate_table_handed_on_is_the_one_trust_judged() {
    let executable = SIGNED_BY_THE_LEAF[SEED_SETTINGS..].to_vec();
    let judged = Rc::new(Cell::new(false));
    let object = Object::kept(
        Rc::new(EveryByteReadInvertedOnceJudged {
            executable: executable.clone(),
            judged: Rc::clone(&judged),
        }),
        WorkMeter::unlimited(),
    );
    let mut context = context();
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut table = None;
    while let Some(output) = certificates.next(&mut context).unwrap() {
        if let ModuleOutput::EveryEmbeddedCertificateRead {
            trust_judgement: Some(judgement),
        } = output
            && let Ok(TrustJudged::Trusted { certificate_table }) = judgement.judged(&mut context)
        {
            judged.set(true);
            table = Some(certificate_table.bytes);
        }
    }
    let Some(PartBytes::Kept(table)) = table else {
        panic!("the trusted executable hands on the certificate table trust held");
    };
    let mut read_after_judgement = vec![0u8; usize::try_from(table.length()).unwrap()];
    table.read_at(0, &mut read_after_judgement).unwrap();
    assert!(
        !read_after_judgement.is_empty()
            && executable
                .windows(read_after_judgement.len())
                .any(|window| window == read_after_judgement.as_slice()),
        "the table read after judgement is the one judged, whatever the file reads as since"
    );
}

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn judged_trusted<'o>(
    trust_judgement: Option<Box<dyn TrustJudgement<'o> + 'o>>,
    context: &mut ModuleContext,
) -> bool {
    trust_judgement.is_some_and(|judgement| {
        matches!(judgement.judged(context), Ok(TrustJudged::Trusted { .. }))
    })
}
