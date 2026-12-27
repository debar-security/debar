#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_formats::{
    ByteStore, ChargedRoom, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    ProducedBytesHeld, Production, Reached, Room, SignatureTrust, StoreError, StoreFault,
    TrustJudged, TrustMemory, WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{CertificateUses, DigestNeed, TrustingRule, TrustingRules, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use debar_platform::spill::{SpillReadError, SpillSetupError};

const SIGNED_WITH_TRUST: &[u8] =
    include_bytes!("../../../fuzz/seeds/executable_signatures/trusted_through_a_rule");
const SEED_SETTINGS: usize = 2;
const ROOM_TO_PRODUCE: u64 = 1024 * 1024;
const JUDGED_AT: SecondsSinceTheEpoch = SecondsSinceTheEpoch(1_780_272_000);
const TRUSTED_ROOT_SUBJECT: [u8; 20] = [
    0xe0, 0x47, 0xc2, 0xa6, 0xa6, 0xb6, 0xc8, 0xb4, 0x50, 0xdf, 0x79, 0xca, 0xb9, 0xa7, 0xed, 0x44,
    0x8d, 0xa2, 0x96, 0x1d,
];
const TRUSTED_ROOT_MODULUS: [u8; 128] = [
    0xca, 0xbb, 0xcb, 0xf9, 0x4c, 0xec, 0x32, 0x32, 0x8d, 0x56, 0xce, 0xd8, 0x36, 0xb9, 0xb1, 0xac,
    0x69, 0x20, 0xa7, 0x19, 0x92, 0xa3, 0x46, 0xd0, 0xb1, 0x32, 0x9b, 0x78, 0x44, 0x82, 0xd4, 0x72,
    0xc1, 0xa4, 0xde, 0xf8, 0x29, 0xf8, 0xdd, 0x79, 0x03, 0x46, 0x77, 0xd8, 0xb8, 0x3b, 0x5a, 0xad,
    0xf0, 0xe8, 0x6a, 0x00, 0x9e, 0x56, 0x0d, 0x3d, 0x38, 0x3c, 0x00, 0x32, 0xdc, 0xf4, 0xab, 0x31,
    0xbd, 0x32, 0xd3, 0xea, 0x13, 0xd6, 0x45, 0x11, 0xa2, 0x39, 0x19, 0xd2, 0xbe, 0x7a, 0x49, 0xcf,
    0x17, 0x07, 0x29, 0xf1, 0xef, 0xca, 0xcf, 0xd9, 0x5d, 0xa4, 0x5d, 0xf1, 0x78, 0x87, 0xe8, 0xda,
    0x7e, 0xb3, 0xc6, 0x5d, 0x7b, 0xcc, 0x25, 0xc9, 0x9a, 0x2b, 0xe9, 0x5e, 0x68, 0xbb, 0xc8, 0x21,
    0x64, 0x23, 0xa3, 0xe8, 0x9a, 0xb0, 0xac, 0xc8, 0x6c, 0x91, 0x52, 0x85, 0x77, 0x53, 0x63, 0xff,
];

#[derive(Clone, Copy, Debug)]
enum TheCopy {
    KeptWhole,
    NotKeptForTheSpill,
    NeverBegunForTheSpill,
    RefusedByTheSpillSpace,
    NotKeptPastTheKeptBound,
    UnreadableOnceKept,
    NotKeptAfterItsFirstPiece,
}

fn spill_not_set_up() -> StoreFault {
    StoreFault::SpillNotSetUp(SpillSetupError::MakeDirectory {
        path: "/nonexistent".into(),
        reason: std::io::Error::from(std::io::ErrorKind::NotFound),
    })
}

struct StoreHoldingEveryByte {
    held: RefCell<Vec<ChargedRoom>>,
    gives_back: bool,
    asked_to_give_back: Cell<u64>,
    keeps: TheCopy,
    begun: Cell<u32>,
    finished: Rc<Cell<u32>>,
}

impl StoreHoldingEveryByte {
    fn filling(produced_bytes_held: &ProducedBytesHeld, gives_back: bool) -> Self {
        Self {
            held: RefCell::new(vec![ChargedRoom::charged_to(
                produced_bytes_held,
                ROOM_TO_PRODUCE,
            )]),
            gives_back,
            asked_to_give_back: Cell::new(0),
            keeps: TheCopy::KeptWhole,
            begun: Cell::new(0),
            finished: Rc::new(Cell::new(0)),
        }
    }
}

impl ByteStore for StoreHoldingEveryByte {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        self.begun.set(self.begun.get().saturating_add(1));
        if matches!(self.keeps, TheCopy::NeverBegunForTheSpill) {
            return Err(StoreError::Fault(spill_not_set_up()));
        }
        Ok(Box::new(HeldTable {
            bytes: Vec::new(),
            keeps: self.keeps,
            not_kept: match self.keeps {
                TheCopy::NotKeptForTheSpill => Some(spill_not_set_up()),
                TheCopy::NotKeptPastTheKeptBound => {
                    Some(StoreFault::BoundExceeded { kept_bound: 0 })
                }
                TheCopy::KeptWhole
                | TheCopy::NeverBegunForTheSpill
                | TheCopy::RefusedByTheSpillSpace
                | TheCopy::UnreadableOnceKept
                | TheCopy::NotKeptAfterItsFirstPiece => None,
            },
            finished: Rc::clone(&self.finished),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        ROOM_TO_PRODUCE
    }

    fn give_back_memory(&self, bytes: u64) {
        self.asked_to_give_back
            .set(self.asked_to_give_back.get().saturating_add(bytes));
        if self.gives_back {
            self.held.borrow_mut().clear();
        }
    }
}

struct HeldTable {
    bytes: Vec<u8>,
    keeps: TheCopy,
    not_kept: Option<StoreFault>,
    finished: Rc<Cell<u32>>,
}

impl Production for HeldTable {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if matches!(self.keeps, TheCopy::RefusedByTheSpillSpace) {
            return Err(StoreError::Refused(Limit::SpillSpace));
        }
        self.bytes.extend_from_slice(bytes);
        if matches!(self.keeps, TheCopy::NotKeptAfterItsFirstPiece) {
            self.not_kept.get_or_insert_with(spill_not_set_up);
        }
        Ok(())
    }

    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.not_kept.as_ref().map_or(Ok(()), Err)
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        self.finished.set(self.finished.get().saturating_add(1));
        Rc::new(*self)
    }
}

impl ObjectBytes for HeldTable {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if matches!(self.keeps, TheCopy::UnreadableOnceKept) {
            return Err(InputError::SpillUnreadable(SpillReadError::Unreadable {
                reason: std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
            }));
        }
        self.bytes.as_slice().read_at(offset, into)
    }
}

fn the_trusting_root() -> TrustingRules {
    TrustingRules::listed_newest_first(vec![TrustingRule {
        subject: TRUSTED_ROOT_SUBJECT,
        serial: None,
        modulus: TRUSTED_ROOT_MODULUS.to_vec(),
        exponent: 65537,
        uses: CertificateUses {
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
        },
        not_before: SecondsSinceTheEpoch(0),
    }])
}

struct Judged {
    listed: usize,
    every_one_read: bool,
    trusted: bool,
    limit_named: bool,
    declined_for: Vec<Limit>,
    failed: Option<ModuleError>,
    copies_begun: u32,
    copies_finished: u32,
}

const MEMORY_FOR_THE_JUDGEMENT: u64 = 1024 * 1024;
const TOO_LITTLE_FOR_THE_JUDGEMENT: u64 = 64;

fn judged_beside_a_full_store(most_trust_memory: u64) -> Judged {
    judged_beside(most_trust_memory, TheCopy::KeptWhole)
}

fn judged_beside(most_trust_memory: u64, keeps: TheCopy) -> Judged {
    judged_from(
        SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec(),
        most_trust_memory,
        keeps,
    )
}

fn judged_from(executable: Vec<u8>, most_trust_memory: u64, keeps: TheCopy) -> Judged {
    judged_reading(
        Object::held(executable, WorkMeter::unlimited()),
        most_trust_memory,
        keeps,
    )
}

fn judged_reading(object: Object<'_>, most_trust_memory: u64, keeps: TheCopy) -> Judged {
    let produced_bytes_held = ProducedBytesHeld::default();
    let mut store = StoreHoldingEveryByte::filling(&produced_bytes_held, false);
    store.keeps = keeps;
    let mut context = ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: ROOM_TO_PRODUCE,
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
        &produced_bytes_held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&store)
    .with_signature_trust(Some(SignatureTrust {
        catalogued_programs: DigestNeed::default(),
        rules: Rc::new(the_trusting_root()),
        moment: Some(JUDGED_AT),
        work: WorkMeter::unlimited(),
        memory: TrustMemory::bounded_by(Some(most_trust_memory)),
    }));
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut judged = Judged {
        listed: 0,
        every_one_read: false,
        trusted: false,
        limit_named: false,
        declined_for: Vec::new(),
        failed: None,
        copies_begun: 0,
        copies_finished: 0,
    };
    loop {
        let output = match certificates.next(&mut context) {
            Ok(Some(output)) => output,
            Ok(None) => break,
            Err(error) => {
                judged.failed = Some(error);
                break;
            }
        };
        match output {
            ModuleOutput::EmbeddedCertificate(_) => judged.listed = judged.listed.saturating_add(1),
            ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement } => {
                judged.every_one_read = true;
                match trust_judgement.map(|judgement| judgement.judged(&mut context)) {
                    Some(Ok(TrustJudged::Trusted { .. })) => judged.trusted = true,
                    Some(Ok(TrustJudged::NotTrusted | TrustJudged::TrustedIfCatalogued { .. }))
                    | None => {}
                    Some(Err(fault)) => judged.failed = Some(fault.into()),
                }
            }
            _ => {}
        }
    }
    judged.declined_for = context
        .into_refusals()
        .into_iter()
        .filter_map(|reached| match reached {
            Reached::DecliningTrust(limit) => Some(limit),
            Reached::Alerting(_)
            | Reached::Silently(_)
            | Reached::InTheLinesAt { .. }
            | Reached::CuttingShort(_)
            | Reached::BeyondTheReference(_)
            | Reached::ByTheReferenceAlone(_) => None,
        })
        .collect();
    judged.limit_named = judged.declined_for.contains(&Limit::SignatureTrustMemory);
    judged.copies_begun = store.begun.get();
    judged.copies_finished = store.finished.get();
    judged
}

#[test]
fn trust_is_judged_in_its_own_memory_however_full_the_store_of_produced_bytes_is() {
    let judged = judged_beside_a_full_store(MEMORY_FOR_THE_JUDGEMENT);
    assert!(
        judged.trusted,
        "trust is granted beside a store that holds every byte it may"
    );
    assert!(!judged.limit_named, "no limit is named");
}

#[test]
fn a_judgement_past_its_memory_leaves_the_executable_untrusted_listed_and_names_the_limit() {
    let judged = judged_beside_a_full_store(TOO_LITTLE_FOR_THE_JUDGEMENT);
    assert!(!judged.trusted, "trust was granted without its memory");
    assert!(judged.limit_named, "the trust memory limit is named");
    assert!(
        judged.listed >= 2 && judged.every_one_read,
        "every certificate is still listed for blocking: {}",
        judged.listed
    );
}

#[test]
fn a_table_copy_the_spill_could_not_keep_trusts_nothing_and_names_the_spill_space() {
    for keeps in [
        TheCopy::NotKeptForTheSpill,
        TheCopy::NeverBegunForTheSpill,
        TheCopy::RefusedByTheSpillSpace,
        TheCopy::UnreadableOnceKept,
    ] {
        let judged = judged_beside(MEMORY_FOR_THE_JUDGEMENT, keeps);
        assert!(
            !judged.trusted,
            "{keeps:?}: trust was granted on a copy not kept"
        );
        let finished_once_kept = u32::from(matches!(keeps, TheCopy::UnreadableOnceKept));
        assert_eq!(
            judged.copies_finished, finished_once_kept,
            "{keeps:?}: only a copy kept whole is finished"
        );
        assert_eq!(
            judged.declined_for,
            vec![Limit::SpillSpace],
            "{keeps:?}: trust is declined naming the spill space, not the trust memory"
        );
        assert!(judged.failed.is_none(), "{keeps:?}: {:?}", judged.failed);
        assert!(
            judged.listed >= 2 && judged.every_one_read,
            "{keeps:?}: every certificate is still listed for blocking: {}",
            judged.listed
        );
    }
}

#[test]
fn a_table_copy_past_the_stores_kept_bound_fails_with_the_store_fault() {
    let judged = judged_beside(MEMORY_FOR_THE_JUDGEMENT, TheCopy::NotKeptPastTheKeptBound);

    assert!(!judged.trusted);
    assert_eq!(judged.copies_finished, 0);
    assert_eq!(judged.declined_for, Vec::<Limit>::new());
    assert!(
        matches!(
            judged.failed,
            Some(ModuleError::Store(StoreError::Fault(
                StoreFault::BoundExceeded { .. }
            )))
        ),
        "{:?}",
        judged.failed
    );
}

#[test]
fn a_table_copy_kept_whole_is_finished_once() {
    let judged = judged_beside(MEMORY_FOR_THE_JUDGEMENT, TheCopy::KeptWhole);
    assert!(judged.trusted);
    assert_eq!(judged.copies_finished, 1);
    assert_eq!(judged.declined_for, Vec::<Limit>::new());
}

const FIRST_LISTED_DIGEST_LAST_BYTE: usize = 1578 + 8;

#[test]
fn a_signature_listing_an_unknown_digest_starts_no_trust_work_and_still_lists_every_certificate() {
    let mut executable = SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec();
    executable[FIRST_LISTED_DIGEST_LAST_BYTE - SEED_SETTINGS] = 0x7f;

    let judged = judged_from(executable, MEMORY_FOR_THE_JUDGEMENT, TheCopy::KeptWhole);

    assert!(!judged.trusted);
    assert_eq!(judged.copies_begun, 0, "no copy of the table was begun");
    assert!(
        judged.listed >= 2 && judged.every_one_read,
        "every certificate is still listed for blocking: {}",
        judged.listed
    );
}

const TABLE_DIRECTORY_AT: usize = 0x80 + 24 + 96 + 4 * 8;
const TABLE_DIRECTORY_SIZE_AT: usize = TABLE_DIRECTORY_AT + 4;
const TABLE_DIRECTORY_SIZE_END: usize = TABLE_DIRECTORY_SIZE_AT + 4;
const TABLE_PADDED_BY: usize = 4096;
const TABLE_COPIED_IN_PIECES_OF: u64 = 4096;

fn with_its_certificate_table_padded(mut executable: Vec<u8>) -> (Vec<u8>, u64) {
    let field = |executable: &[u8], at: usize| {
        u32::from_le_bytes(
            executable[at..at.checked_add(4).unwrap()]
                .try_into()
                .unwrap(),
        )
    };
    let table_at = field(&executable, TABLE_DIRECTORY_AT);
    let size = field(&executable, TABLE_DIRECTORY_SIZE_AT);
    let padded = size.checked_add(u32::try_from(TABLE_PADDED_BY).unwrap());
    executable[TABLE_DIRECTORY_SIZE_AT..TABLE_DIRECTORY_SIZE_END]
        .copy_from_slice(&padded.unwrap().to_le_bytes());
    let table_end = executable.len();
    executable.resize(table_end.checked_add(TABLE_PADDED_BY).unwrap(), 0);
    let past_the_first_piece = u64::from(table_at).checked_add(TABLE_COPIED_IN_PIECES_OF);
    (executable, past_the_first_piece.unwrap())
}

struct UnreadablePast {
    bytes: Vec<u8>,
    unreadable_from: u64,
}

impl ObjectBytes for UnreadablePast {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let end = offset.checked_add(u64::try_from(into.len()).unwrap());
        if end.is_none_or(|end| end > self.unreadable_from) {
            return Err(InputError::Unreadable {
                offset,
                reason: std::io::Error::other("past the readable bytes"),
            });
        }
        self.bytes.as_slice().read_at(offset, into)
    }
}

fn judged_unreadable_past_its_first_table_piece(keeps: TheCopy) -> Judged {
    let (executable, unreadable_from) =
        with_its_certificate_table_padded(SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec());
    judged_reading(
        Object::kept(
            Rc::new(UnreadablePast {
                bytes: executable,
                unreadable_from,
            }),
            WorkMeter::unlimited(),
        ),
        MEMORY_FOR_THE_JUDGEMENT,
        keeps,
    )
}

#[test]
fn a_spill_fault_in_the_table_copy_declines_trust_for_the_spill_space_before_another_read() {
    let judged = judged_unreadable_past_its_first_table_piece(TheCopy::NotKeptAfterItsFirstPiece);

    assert!(!judged.trusted);
    assert_eq!(judged.copies_finished, 0);
    assert!(judged.failed.is_none(), "{:?}", judged.failed);
    assert_eq!(judged.declined_for, vec![Limit::SpillSpace]);
}

#[test]
fn a_table_copy_that_cannot_be_read_fails_as_the_judgement_of_trust_not_as_the_listing() {
    let judged = judged_unreadable_past_its_first_table_piece(TheCopy::KeptWhole);

    assert!(!judged.trusted);
    assert!(judged.every_one_read);
    assert_eq!(judged.declined_for, Vec::<Limit>::new());
    assert!(judged.failed.is_none(), "{:?}", judged.failed);
}
