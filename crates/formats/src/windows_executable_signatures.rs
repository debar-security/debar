use debar_image::{EngineFeature, ObjectKind};
use debar_matching::ByteWork;

use crate::authenticode::{
    CertificateList, HELD_CERTIFICATE_BYTES, HeldCertificate, Judgement, ListedCertificate,
    ReadCertificate, TrustStore,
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
        let held = context
            .signature_trust()
            .filter(|trust| !trust.rules.is_empty())
            .map(|trust| HeldCertificates {
                trust: trust.clone(),
                held: Vec::new(),
                rooms: Vec::new(),
            });
        Ok(Box::new(EmbeddedCertificates {
            object,
            step: Step::Listing { list, held },
        }))
    }
}

struct EmbeddedCertificates<'o> {
    object: Object<'o>,
    step: Step,
}

enum Step {
    Listing {
        list: CertificateList,
        held: Option<HeldCertificates>,
    },
    Judging {
        list: CertificateList,
        held: HeldCertificates,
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
            Step::Listing { mut list, mut held } => {
                match list.next(&self.object, &self.object.work())? {
                    ListedCertificate::Read { certificate, at } => {
                        if let Some(holding) = held.take() {
                            held = holding.holding(&certificate, at, &self.object, context)?;
                        }
                        self.step = Step::Listing { list, held };
                        Ok(Some(ModuleOutput::EmbeddedCertificate(
                            certificate.as_embedded(),
                        )))
                    }
                    ListedCertificate::EveryOneRead => {
                        if let Some(held) = held {
                            self.step = Step::Judging { list, held };
                        }
                        Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead))
                    }
                    ListedCertificate::ListUnreadable { at } => Err(ModuleError::Damaged { at }),
                }
            }
            Step::Judging { list, held } => {
                let bookkeeping =
                    TrustStore::bookkeeping_bytes(held.trust.rules.len(), held.held.len());
                let Some(_bookkeeping_room) = context.charge_from_free_room(bookkeeping) else {
                    context.reached_silently(Limit::MostProducedBytesHeld);
                    return Ok(None);
                };
                let judgement = list.judge(
                    &self.object,
                    &self.object.work(),
                    &held.held,
                    &held.trust.rules,
                    held.trust.moment,
                )?;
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
            Step::Done => Ok(None),
        }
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
