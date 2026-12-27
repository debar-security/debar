use debar_matching::{CertificateWork, SetupWork, TrustingRules, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use debar_platform::memory_bounds::ChargedRoom;

use crate::certificates::ReadCertificate;
use crate::trust_memory::TrustMemory;
use crate::trust_store::{HELD_CERTIFICATE_BYTES, HeldCertificate};

const FEWEST_HELD_AT_ONCE: usize = 4;

#[derive(Default)]
pub struct HeldCertificates {
    held: Vec<HeldCertificate>,
    rooms: Vec<ChargedRoom>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    Held,
    NotHeldAsRead,
    NoRoom,
}

impl HeldCertificates {
    #[must_use]
    pub fn all(&self) -> &[HeldCertificate] {
        &self.held
    }

    pub fn hold(
        &mut self,
        certificate: &ReadCertificate,
        (read_from, at): (&dyn ObjectBytes, u64),
        rules: &TrustingRules,
        work: &WorkMeter,
        memory: &TrustMemory,
    ) -> Result<Holding, InputError> {
        let pairs = self.held.len().saturating_add(rules.len());
        work.charge_setup_within_the_budget(SetupWork::Certificate(CertificateWork::Compared {
            pairs,
        }))?;
        let Some(candidate) = HeldCertificate::of(certificate, read_from, at, rules, work)? else {
            return Ok(Holding::NotHeldAsRead);
        };
        if self.held.iter().any(|earlier| candidate.repeats(earlier)) {
            return Ok(Holding::Held);
        }
        if self.held.len() == self.held.capacity() {
            let more = self.held.capacity().max(FEWEST_HELD_AT_ONCE);
            let bytes =
                u64::try_from(more.saturating_mul(HELD_CERTIFICATE_BYTES)).unwrap_or(u64::MAX);
            let Some(room) = memory.room_for(bytes) else {
                return Ok(Holding::NoRoom);
            };
            self.rooms.push(room);
            self.held.reserve_exact(more);
        }
        self.held.push(candidate);
        Ok(Holding::Held)
    }
}
