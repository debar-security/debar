use std::cell::Cell;

use debar_image::{EngineFeature, ObjectKind};
use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::authenticode::{
    CertificateList, HELD_CERTIFICATE_BYTES, HeldCertificate, Judgement, ListedCertificate,
    ReadCertificate, RoomToHold, TrustStore,
};
use crate::context::{ModuleContext, SignatureTrust};
use crate::held_bytes::ChargedRoom;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;

pub struct WindowsExecutableSignatures;

pub static WINDOWS_EXECUTABLE_SIGNATURES: WindowsExecutableSignatures = WindowsExecutableSignatures;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];
const FEWEST_HELD_AT_ONCE: usize = 4;

impl FormatModule for WindowsExecutableSignatures {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn engine_feature_needed(&self) -> Option<EngineFeature> {
        Some(EngineFeature::ExecutableCertificates)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let Some(list) = CertificateList::of(&object, &object.work())? else {
            return Ok(Box::new(EmbeddedCertificates {
                object,
                step: Step::Done,
            }));
        };
        let trust = context
            .signature_trust()
            .filter(|trust| !trust.rules.is_empty())
            .cloned();
        Ok(Box::new(EmbeddedCertificates {
            object,
            step: Step::ListingForBlocking {
                list,
                listed_again_for_trust: list,
                trust,
            },
        }))
    }
}

struct EmbeddedCertificates<'o> {
    object: Object<'o>,
    step: Step,
}

enum Step {
    ListingForBlocking {
        list: CertificateList,
        listed_again_for_trust: CertificateList,
        trust: Option<SignatureTrust>,
    },
    JudgingTrust {
        list: CertificateList,
        trust: SignatureTrust,
    },
    Done,
}

struct HeldCertificates {
    trust: SignatureTrust,
    held: Vec<HeldCertificate>,
    rooms: Vec<ChargedRoom>,
}

impl<'o> PartSource<'o> for EmbeddedCertificates<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match std::mem::replace(&mut self.step, Step::Done) {
            Step::ListingForBlocking {
                mut list,
                listed_again_for_trust,
                trust,
            } => match list.next(&self.object, &self.object.work())? {
                ListedCertificate::Read { certificate, .. } => {
                    self.step = Step::ListingForBlocking {
                        list,
                        listed_again_for_trust,
                        trust,
                    };
                    Ok(Some(ModuleOutput::EmbeddedCertificate(
                        certificate.as_embedded(),
                    )))
                }
                ListedCertificate::EveryOneRead => {
                    if let Some(trust) = trust {
                        self.step = Step::JudgingTrust {
                            list: listed_again_for_trust,
                            trust,
                        };
                    }
                    Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead))
                }
                ListedCertificate::ListUnreadable { at } => Err(ModuleError::Damaged { at }),
            },
            Step::JudgingTrust { list, trust } => {
                self.judged_within_its_share(list, trust, context)
            }
            Step::Done => Ok(None),
        }
    }
}

impl<'o> EmbeddedCertificates<'o> {
    fn judged_within_its_share(
        &self,
        list: CertificateList,
        trust: SignatureTrust,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let scan_work = self.object.work();
        let share =
            scan_work.share_keeping(WorkMeter::units_to_read_and_match(self.object.length()));
        let object = self.object.charged_to(share.clone());
        let judged = Self::judged(&object, list, trust, context);
        scan_work.charge_what_was_spent_by(&share);
        match judged {
            Err(ModuleError::Input(InputError::WorkSpent)) if share.ran_out() => Ok(None),
            outcome => outcome,
        }
    }

    fn judged(
        object: &Object<'o>,
        mut list: CertificateList,
        trust: SignatureTrust,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let mut held = HeldCertificates {
            trust,
            held: Vec::new(),
            rooms: Vec::new(),
        };
        loop {
            match list.next(object, &object.work())? {
                ListedCertificate::Read { certificate, at } => {
                    let Some(holding) = held.holding(&certificate, at, object, context)? else {
                        return Ok(None);
                    };
                    held = holding;
                }
                ListedCertificate::EveryOneRead => break,
                ListedCertificate::ListUnreadable { at } => {
                    return Err(ModuleError::Damaged { at });
                }
            }
        }
        let bookkeeping = TrustStore::bookkeeping_bytes(held.trust.rules.len(), held.held.len());
        let Some(_bookkeeping_room) = context.charge_from_free_room(bookkeeping) else {
            context.reached_silently(Limit::MostProducedBytesHeld);
            return Ok(None);
        };
        let room = FreeRoomOnly {
            context,
            refused: Cell::new(false),
        };
        let judgement = list.judge(
            object,
            &object.work(),
            &held.held,
            &held.trust.rules,
            held.trust.moment,
            &room,
        )?;
        if room.refused.get() {
            context.reached_silently(Limit::MostProducedBytesHeld);
        }
        Ok(match judgement {
            Judgement::Trusted => {
                let table = list.certificate_table();
                Some(ModuleOutput::ObjectTrusted {
                    certificate_table: Part {
                        bytes: PartBytes::Window {
                            offset: table.offset,
                            length: table.length,
                        },
                        role: PartRole::Child { kind: None },
                    },
                })
            }
            Judgement::NotTrusted => None,
        })
    }
}

struct FreeRoomOnly<'c, 's> {
    context: &'c ModuleContext<'s>,
    refused: Cell<bool>,
}

impl RoomToHold for FreeRoomOnly<'_, '_> {
    fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        let room = self.context.charge_from_free_room(bytes);
        if room.is_none() {
            self.refused.set(true);
        }
        room
    }
}

impl HeldCertificates {
    fn holding(
        mut self,
        certificate: &ReadCertificate,
        at: u64,
        object: &Object<'_>,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let compared = self
            .held
            .len()
            .saturating_add(self.trust.rules.len())
            .saturating_mul(HELD_CERTIFICATE_BYTES);
        object.work().charge_bytes_within_the_budget(
            ByteWork::Read,
            u64::try_from(compared).unwrap_or(u64::MAX),
        )?;
        let candidate = HeldCertificate::of(certificate, at, &self.trust.rules, &object.work())?;
        if self.held.iter().any(|earlier| candidate.repeats(earlier)) {
            return Ok(Some(self));
        }
        if self.held.len() == self.held.capacity() {
            let more = self.held.capacity().max(FEWEST_HELD_AT_ONCE);
            let bytes =
                u64::try_from(more.saturating_mul(HELD_CERTIFICATE_BYTES)).unwrap_or(u64::MAX);
            let Some(room) = context.charge_from_free_room(bytes) else {
                context.reached_silently(Limit::MostProducedBytesHeld);
                return Ok(None);
            };
            self.rooms.push(room);
            self.held.reserve_exact(more);
        }
        self.held.push(candidate);
        Ok(Some(self))
    }
}
