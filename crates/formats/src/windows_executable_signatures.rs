use std::cell::Cell;
use std::rc::Rc;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_matching::{ByteWork, EmbeddedCertificate, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use sha2::{Digest as _, Sha256};

use crate::accounts::AccountsForItself;
use crate::authenticode::{
    CertificateList, CertificateTable, HELD_CERTIFICATE_BYTES, HeldCertificate, Judgement,
    ListedCertificate, ReadCertificate, RoomToHold, TrustStore,
};
use crate::byte_store::{StoreError, StoreFault};
use crate::context::{ModuleContext, SignatureTrust};
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
    Stage, TrustJudged, TrustJudgement, nothing_left_unopened,
};
use crate::object::Object;

pub struct WindowsExecutableSignatures;

pub static WINDOWS_EXECUTABLE_SIGNATURES: WindowsExecutableSignatures = WindowsExecutableSignatures;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];
const FEWEST_HELD_AT_ONCE: usize = 4;
const TABLE_COPIED_IN_PIECES_OF: usize = 4096;

impl FormatModule for WindowsExecutableSignatures {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "Windows executable signatures",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let Some(list) = CertificateList::of(&object, &object.work())? else {
            return Ok(Box::new(EmbeddedCertificates {
                object,
                listing: None,
            }));
        };
        let trust = context
            .signature_trust()
            .filter(|trust| !trust.rules.is_empty())
            .cloned();
        Ok(Box::new(EmbeddedCertificates {
            object,
            listing: Some(ListingForBlocking {
                list,
                listed_again_for_trust: list,
                trust: trust.map(|trust| (trust, Box::new(Sha256::new()))),
            }),
        }))
    }
}

struct EmbeddedCertificates<'o> {
    object: Object<'o>,
    listing: Option<ListingForBlocking>,
}

struct ListingForBlocking {
    list: CertificateList,
    listed_again_for_trust: CertificateList,
    trust: Option<(SignatureTrust, Box<Sha256>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CertificatesListed([u8; 32]);

fn listed_into(listing: &mut Sha256, certificate: &EmbeddedCertificate, work: &WorkMeter) {
    let modulus_length = u64::try_from(certificate.modulus.len()).unwrap_or(u64::MAX);
    listing.update(certificate.subject);
    listing.update(certificate.serial);
    listing.update(modulus_length.to_le_bytes());
    listing.update(&certificate.modulus);
    let digested = modulus_length.saturating_add(
        u64::try_from(
            certificate
                .subject
                .len()
                .saturating_add(certificate.serial.len()),
        )
        .unwrap_or(u64::MAX)
        .saturating_add(8),
    );
    work.charge_bytes(ByteWork::Digested, digested);
}

struct HeldCertificates {
    trust: SignatureTrust,
    held: Vec<HeldCertificate>,
    rooms: Vec<ChargedRoom>,
}

impl<'o> PartSource<'o> for EmbeddedCertificates<'o> {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(ListingForBlocking {
            mut list,
            listed_again_for_trust,
            trust,
        }) = self.listing.take()
        else {
            return Ok(None);
        };
        match list.next(&self.object, &self.object.work())? {
            ListedCertificate::Read { certificate, .. } => {
                let embedded = certificate.as_embedded();
                let trust = trust.map(|(trust, mut listing)| {
                    listed_into(&mut listing, &embedded, &trust.work);
                    (trust, listing)
                });
                self.listing = Some(ListingForBlocking {
                    list,
                    listed_again_for_trust,
                    trust,
                });
                Ok(Some(ModuleOutput::EmbeddedCertificate(embedded)))
            }
            ListedCertificate::EveryOneRead => {
                let trust_judgement = trust.map(|(trust, listing)| {
                    let judgement: Box<dyn TrustJudgement<'o> + 'o> =
                        Box::new(SignatureTrustJudgement {
                            object: self.object.clone(),
                            list: listed_again_for_trust,
                            trust,
                            listed_for_blocking: CertificatesListed((*listing).finalize().into()),
                        });
                    judgement
                });
                Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead {
                    trust_judgement,
                }))
            }
            ListedCertificate::ListUnreadable { at } => {
                Ok(Some(ModuleOutput::EmbeddedCertificatesUnreadable { at }))
            }
        }
    }
}

struct SignatureTrustJudgement<'o> {
    object: Object<'o>,
    list: CertificateList,
    trust: SignatureTrust,
    listed_for_blocking: CertificatesListed,
}

impl<'o> TrustJudgement<'o> for SignatureTrustJudgement<'o> {
    fn judged(self: Box<Self>, context: &mut ModuleContext) -> Result<TrustJudged<'o>, StoreFault> {
        let trust_work = self.trust.work.clone();
        let judged = self.judged_on_the_trust_meter(context);
        let certificate_table = match judged {
            Ok(_) | Err(ModuleError::Input(InputError::WorkSpent)) if trust_work.ran_out() => None,
            Ok(certificate_table) => certificate_table,
            Err(ModuleError::Input(InputError::SpillUnreadable(_))) => {
                context.trust_declined_for(Limit::SpillSpace);
                None
            }
            Err(ModuleError::Input(_) | ModuleError::Damaged { .. }) => None,
            Err(ModuleError::Store(error)) => trust_declined_by_the_store(&error, context)?,
        };
        Ok(match certificate_table {
            Some(held_table) => TrustJudged::Trusted {
                certificate_table: Part {
                    bytes: PartBytes::Kept(held_table),
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::TheReference,
                    },
                },
            },
            None => TrustJudged::NotTrusted,
        })
    }
}

impl SignatureTrustJudgement<'_> {
    fn judged_on_the_trust_meter(
        self,
        context: &mut ModuleContext,
    ) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
        if !self.list.lists_a_known_digest() {
            return Ok(None);
        }
        let trust_work = self.trust.work.clone();
        let charged_to_trust = self.object.read_again_on(trust_work.clone());
        let table = self.list.certificate_table();
        let Some(held_table) = table_held_once(&charged_to_trust, table, context)? else {
            return Ok(None);
        };
        let read_through_the_held_table = Object::kept(
            Rc::new(TableHeldOnce {
                outside_the_table: self.object.read_again_on(WorkMeter::unlimited()),
                table,
                held: Rc::clone(&held_table),
            }),
            trust_work.clone(),
        );
        let listed_from_the_held_table =
            CertificateList::of(&read_through_the_held_table, &trust_work)?;
        if listed_from_the_held_table != Some(self.list) {
            return Ok(None);
        }
        let trusted = judged(
            &read_through_the_held_table,
            self.list,
            self.trust,
            self.listed_for_blocking,
            context,
        )?;
        Ok(trusted.then_some(held_table))
    }
}

fn judged(
    object: &Object<'_>,
    mut list: CertificateList,
    trust: SignatureTrust,
    listed_for_blocking: CertificatesListed,
    context: &mut ModuleContext,
) -> Result<bool, ModuleError> {
    let mut held = HeldCertificates {
        trust,
        held: Vec::new(),
        rooms: Vec::new(),
    };
    let mut listing = Sha256::new();
    loop {
        match list.next(object, &object.work())? {
            ListedCertificate::Read { certificate, at } => {
                listed_into(&mut listing, &certificate.as_embedded(), &object.work());
                let Some(holding) = held.holding(&certificate, at, object, context)? else {
                    return Ok(false);
                };
                held = holding;
            }
            ListedCertificate::EveryOneRead => {
                if CertificatesListed(listing.finalize().into()) != listed_for_blocking {
                    return Ok(false);
                }
                break;
            }
            ListedCertificate::ListUnreadable { .. } => return Ok(false),
        }
    }
    let bookkeeping = TrustStore::bookkeeping_bytes(held.trust.rules.len(), held.held.len());
    let Some(_bookkeeping_room) = held.trust.memory.room_for(bookkeeping) else {
        context.trust_declined_for(Limit::SignatureTrustMemory);
        return Ok(false);
    };
    let room = RoomTrustHolds {
        memory: &held.trust.memory,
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
        context.trust_declined_for(Limit::SignatureTrustMemory);
    }
    Ok(judgement == Judgement::Trusted)
}

struct RoomTrustHolds<'m> {
    memory: &'m BoundedMemory,
    refused: Cell<bool>,
}

impl RoomToHold for RoomTrustHolds<'_> {
    fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        let room = self.memory.room_for(bytes);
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
        let Some(candidate) =
            HeldCertificate::of(certificate, object, at, &self.trust.rules, &object.work())?
        else {
            return Ok(None);
        };
        if self.held.iter().any(|earlier| candidate.repeats(earlier)) {
            return Ok(Some(self));
        }
        if self.held.len() == self.held.capacity() {
            let more = self.held.capacity().max(FEWEST_HELD_AT_ONCE);
            let bytes =
                u64::try_from(more.saturating_mul(HELD_CERTIFICATE_BYTES)).unwrap_or(u64::MAX);
            let Some(room) = self.trust.memory.room_for(bytes) else {
                context.trust_declined_for(Limit::SignatureTrustMemory);
                return Ok(None);
            };
            self.rooms.push(room);
            self.held.reserve_exact(more);
        }
        self.held.push(candidate);
        Ok(Some(self))
    }
}

fn table_held_once(
    object: &Object<'_>,
    table: CertificateTable,
    context: &mut ModuleContext,
) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
    let mut production = match context.produce_out_of_memory() {
        Ok(production) => production,
        Err(error) => return Ok(trust_declined_by_the_store(&error, context)?),
    };
    let mut piece = [0u8; TABLE_COPIED_IN_PIECES_OF];
    let mut copied = 0u64;
    while copied < table.length {
        let left = table.length.saturating_sub(copied);
        let length = usize::try_from(left).map_or(piece.len(), |left| left.min(piece.len()));
        let into = piece.get_mut(..length).unwrap_or_default();
        object.read_at(table.offset.saturating_add(copied), into)?;
        if let Err(error) = production.write(into) {
            return Ok(trust_declined_by_the_store(&error, context)?);
        }
        if let Err(fault) = production.kept_whole() {
            return Ok(trust_declined_by_a_store_fault(fault, context)?);
        }
        copied = copied.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
    }
    Ok(Some(production.finished()))
}

fn trust_declined_by_the_store<T>(
    error: &StoreError,
    context: &mut ModuleContext,
) -> Result<Option<T>, StoreFault> {
    match error {
        StoreError::Refused(limit) => {
            context.trust_declined_for(*limit);
            Ok(None)
        }
        StoreError::Fault(fault) => trust_declined_by_a_store_fault(fault, context),
    }
}

fn trust_declined_by_a_store_fault<T>(
    fault: &StoreFault,
    context: &mut ModuleContext,
) -> Result<Option<T>, StoreFault> {
    match fault {
        StoreFault::SpillNotSetUp(_)
        | StoreFault::SpillNotWritten(_)
        | StoreFault::SpillUnreadable(_) => {
            context.trust_declined_for(Limit::SpillSpace);
            Ok(None)
        }
        StoreFault::BoundExceeded { kept_bound } => Err(StoreFault::BoundExceeded {
            kept_bound: *kept_bound,
        }),
        StoreFault::ProducedWhileProducing => Err(StoreFault::ProducedWhileProducing),
        StoreFault::BufferNotHeld => Err(StoreFault::BufferNotHeld),
        StoreFault::KeptTextReadOutOfPlace => Err(StoreFault::KeptTextReadOutOfPlace),
    }
}

struct TableHeldOnce<'o> {
    outside_the_table: Object<'o>,
    table: CertificateTable,
    held: Rc<dyn ObjectBytes>,
}

impl ObjectBytes for TableHeldOnce<'_> {
    fn length(&self) -> u64 {
        self.outside_the_table.length()
    }

    fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
        self.outside_the_table.pieces_read_uncharged(offset, length)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let table_end = self.table.offset.saturating_add(self.table.length);
        let mut done = 0usize;
        while let Some(rest) = into.get_mut(done..).filter(|rest| !rest.is_empty()) {
            let at = offset.saturating_add(u64::try_from(done).unwrap_or(u64::MAX));
            let (source_end, read) = if at < self.table.offset {
                (self.table.offset, Read::OutsideTheTable)
            } else if at < table_end {
                (table_end, Read::FromTheHeldTable)
            } else {
                (u64::MAX, Read::OutsideTheTable)
            };
            let fits = usize::try_from(source_end.saturating_sub(at)).unwrap_or(usize::MAX);
            let length = rest.len().min(fits);
            let piece = rest.get_mut(..length).unwrap_or_default();
            match read {
                Read::OutsideTheTable => self.outside_the_table.read_at(at, piece)?,
                Read::FromTheHeldTable => self
                    .held
                    .read_at(at.saturating_sub(self.table.offset), piece)?,
            }
            done = done.saturating_add(length);
        }
        Ok(())
    }
}

enum Read {
    OutsideTheTable,
    FromTheHeldTable,
}
