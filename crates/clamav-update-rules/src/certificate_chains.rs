use std::collections::BTreeMap;

use der::Encode as _;
use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;

use crate::certificate_limits::{CertificateLimit, PlaceInTheChain, StatedLimits};
use crate::signatures::certificate_signed_by;

const DEEPEST_CHAIN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateAgainstItsLimit {
    pub holder: String,
    pub limit: CertificateLimit,
}

pub(crate) struct CarriedCertificate<'c> {
    pub(crate) certificate: &'c Certificate,
    limits: Result<StatedLimits, CertificateLimit>,
}

impl<'c> CarriedCertificate<'c> {
    fn read_from(certificate: &'c Certificate) -> Self {
        Self {
            certificate,
            limits: StatedLimits::read_from(certificate),
        }
    }

    pub(crate) fn allowed(&self, place: PlaceInTheChain) -> Result<(), CertificateLimit> {
        self.limits
            .as_ref()
            .map_err(|limit| *limit)
            .and_then(|limits| limits.allow(place))
    }

    fn is_issued_in_its_own_name(&self) -> bool {
        self.certificate.tbs_certificate.subject == self.certificate.tbs_certificate.issuer
    }

    fn has_the_fingerprint(&self, fingerprint: &[u8; 32]) -> bool {
        self.certificate
            .to_der()
            .is_ok_and(|encoded| Sha256::digest(&encoded).as_slice() == fingerprint)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Link<'s, 'c> {
    pub(crate) carried: &'s CarriedCertificate<'c>,
    position: usize,
    place: PlaceInTheChain,
}

impl Link<'_, '_> {
    pub(crate) fn against_its_limit(&self) -> Option<CertificateAgainstItsLimit> {
        let limit = self.carried.allowed(self.place).err()?;
        Some(CertificateAgainstItsLimit {
            holder: self.carried.certificate.tbs_certificate.subject.to_string(),
            limit,
        })
    }

    fn authorities_below_the_next(&self) -> u64 {
        match self.place {
            PlaceInTheChain::Signer => 0,
            PlaceInTheChain::Authority { authorities_below } => authorities_below
                .saturating_add(u64::from(!self.carried.is_issued_in_its_own_name())),
        }
    }
}

pub(crate) struct CarriedCertificates<'c> {
    carried: Vec<CarriedCertificate<'c>>,
    issued: BTreeMap<(usize, usize), bool>,
}

impl<'c> CarriedCertificates<'c> {
    pub(crate) fn read_from(certificates: impl Iterator<Item = &'c Certificate>) -> Self {
        Self {
            carried: certificates.map(CarriedCertificate::read_from).collect(),
            issued: BTreeMap::new(),
        }
    }

    pub(crate) fn find(
        &self,
        sought: impl Fn(&Certificate) -> bool,
    ) -> Option<(usize, &'c Certificate)> {
        self.carried
            .iter()
            .map(|carried| carried.certificate)
            .enumerate()
            .find(|(_, certificate)| sought(certificate))
    }

    pub(crate) fn chain_to_the_trusted_root(
        &mut self,
        signer: usize,
        trusted_root: &[u8; 32],
        may_stand: &dyn Fn(&CarriedCertificate<'_>, PlaceInTheChain) -> bool,
    ) -> Option<Vec<Link<'_, 'c>>> {
        let Self { carried, issued } = self;
        let mut fewest_authorities_below = BTreeMap::from([(signer, 0)]);
        let signer = Link {
            carried: carried.get(signer)?,
            position: signer,
            place: PlaceInTheChain::Signer,
        };
        let mut chains = Vec::new();
        if may_stand(signer.carried, signer.place) {
            chains.push(vec![signer]);
        }
        for _ in 0..DEEPEST_CHAIN {
            let mut longer = Vec::new();
            for chain in chains {
                let last = *chain.last()?;
                if last.carried.has_the_fingerprint(trusted_root) {
                    return Some(chain);
                }
                let authorities_below = last.authorities_below_the_next();
                let place = PlaceInTheChain::Authority { authorities_below };
                for (position, candidate) in carried.iter().enumerate() {
                    let reached_as_well = fewest_authorities_below
                        .get(&position)
                        .is_some_and(|fewest| *fewest <= authorities_below);
                    if reached_as_well || !may_stand(candidate, place) {
                        continue;
                    }
                    let issued_the_last =
                        issued.entry((position, last.position)).or_insert_with(|| {
                            candidate.certificate.tbs_certificate.subject
                                == last.carried.certificate.tbs_certificate.issuer
                                && certificate_signed_by(
                                    last.carried.certificate,
                                    candidate.certificate,
                                )
                        });
                    if *issued_the_last {
                        fewest_authorities_below.insert(position, authorities_below);
                        let mut chain = chain.clone();
                        chain.push(Link {
                            carried: candidate,
                            position,
                            place,
                        });
                        longer.push(chain);
                    }
                }
            }
            chains = longer;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::cell::Cell;

    use der::Decode as _;

    use super::*;
    use crate::signatures_by_a_chain::{
        AUTHORITY_KEY, FROM_2020_TO_2049, Issued, SIGNER_KEY, an_authority,
    };

    #[test]
    fn each_of_many_authorities_of_one_name_and_key_is_searched_from_only_once() {
        let issued = |holder, key, serial| {
            let der = Issued {
                holder,
                key,
                serial,
                issuer: "authority",
                issuer_key: &AUTHORITY_KEY,
                extensions: vec![an_authority()],
                validity: FROM_2020_TO_2049,
            }
            .certificate();
            Certificate::from_der(&der).unwrap()
        };
        let mut certificates = vec![issued("signer", &SIGNER_KEY, 1)];
        certificates.extend((2..10).map(|serial| issued("authority", &AUTHORITY_KEY, serial)));
        let mut carried = CarriedCertificates::read_from(certificates.iter());
        let considered = Cell::new(0_usize);

        let chain = carried.chain_to_the_trusted_root(0, &[0; 32], &|_, _| {
            considered.set(considered.get().saturating_add(1));
            assert!(considered.get() <= certificates.len());
            true
        });

        assert!(chain.is_none());
        assert_eq!(considered.get(), certificates.len());
    }
}
