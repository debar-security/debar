#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable
)]

use std::cell::Cell;
use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, FormatModule, ModuleContext, ModuleOutput, Object,
    ProducedBytesHeld, Production, Room, SignatureTrust, StoreError, WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{CertificateUses, TrustingRule, TrustingRules, WorkMeter};

const SIGNED_WITH_TRUST: &[u8] =
    include_bytes!("../../../fuzz/seeds/executable_signatures/trusted_through_a_rule");
const SEED_SETTINGS: usize = 2;
const LESS_ROOM_THAN_THE_HELD_CERTIFICATES_TAKE: u64 = 100;
const ROOM_THE_STORE_COULD_GIVE_BACK: u64 = 1024 * 1024 * 1024;
const JUDGED_AT: SecondsSinceTheEpoch = SecondsSinceTheEpoch(1_780_272_000);

#[derive(Default)]
struct SpillThatFails {
    asked_to_give_back: Cell<u64>,
}

impl ByteStore for SpillThatFails {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        unreachable!("listing certificates produces no bytes")
    }

    fn memory_it_can_give_back(&self) -> u64 {
        ROOM_THE_STORE_COULD_GIVE_BACK
    }

    fn give_back_memory(&self, bytes: u64) {
        self.asked_to_give_back
            .set(self.asked_to_give_back.get().saturating_add(bytes));
    }
}

fn any_trusting_rule() -> TrustingRules {
    TrustingRules::listed_newest_first(vec![TrustingRule {
        subject: [0; 20],
        serial: None,
        modulus: vec![1; 128],
        exponent: 65537,
        uses: CertificateUses {
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
        },
        not_before: SecondsSinceTheEpoch(0),
    }])
}

#[test]
fn room_for_trust_is_taken_only_from_free_room_and_never_by_spilling() {
    let store = SpillThatFails::default();
    let produced_bytes_held = ProducedBytesHeld::default();
    let mut context = ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: LESS_ROOM_THAN_THE_HELD_CERTIFICATES_TAKE,
            largest_decoder_history: 0,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            found_inside_another: false,
            facts_wanted: false,
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        &produced_bytes_held,
    )
    .keeping_produced_bytes_in(&store)
    .with_signature_trust(Some(SignatureTrust {
        rules: Rc::new(any_trusting_rule()),
        moment: Some(JUDGED_AT),
    }));
    let object = Object::held(
        SIGNED_WITH_TRUST[SEED_SETTINGS..].to_vec(),
        WorkMeter::unlimited(),
    );
    let mut certificates = WINDOWS_EXECUTABLE_SIGNATURES
        .open(object, &mut context)
        .unwrap();
    let mut listed = 0;
    let mut every_one_read = false;
    while let Some(output) = certificates.next(&mut context).unwrap() {
        match output {
            ModuleOutput::EmbeddedCertificate(_) => listed += 1,
            ModuleOutput::EveryEmbeddedCertificateRead => every_one_read = true,
            ModuleOutput::ObjectTrusted { .. } => panic!("trust was granted without its room"),
            _ => {}
        }
    }

    assert_eq!(
        store.asked_to_give_back.get(),
        0,
        "no room for trust is made by giving back what the store holds"
    );
    assert!(
        listed >= 2 && every_one_read,
        "every certificate is still listed for blocking: {listed}"
    );
}
