use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const LONGEST_NAME: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopLevelDomain<'n> {
    pub name: &'n str,
    pub ends_an_address: bool,
    pub belongs_to_a_country: bool,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct DomainEntry {
    name: [u8; LONGEST_NAME],
    ends_an_address: u8,
    belongs_to_a_country: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainNameTooLong;

pub(crate) fn build(domains: &[TopLevelDomain<'_>]) -> Result<Vec<u8>, DomainNameTooLong> {
    let mut entries = domains
        .iter()
        .map(|domain| {
            Ok(DomainEntry {
                name: padded(domain.name.as_bytes()).ok_or(DomainNameTooLong)?,
                ends_an_address: u8::from(domain.ends_an_address),
                belongs_to_a_country: u8::from(domain.belongs_to_a_country),
            })
        })
        .collect::<Result<Vec<DomainEntry>, DomainNameTooLong>>()?;
    entries.sort_by_key(|entry| entry.name);
    Ok(entries.as_bytes().to_vec())
}

fn padded(name: &[u8]) -> Option<[u8; LONGEST_NAME]> {
    let mut padded = [0u8; LONGEST_NAME];
    padded.get_mut(..name.len())?.copy_from_slice(name);
    Some(padded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopLevelDomainsMalformed;

#[derive(Clone, Copy)]
pub struct TopLevelDomains<'m> {
    entries: &'m [DomainEntry],
}

impl<'m> TopLevelDomains<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, TopLevelDomainsMalformed> {
        <[DomainEntry]>::ref_from_bytes(bytes)
            .map(|entries| Self { entries })
            .map_err(|_| TopLevelDomainsMalformed)
    }

    #[must_use]
    pub fn end_an_address(&self, name: &[u8]) -> bool {
        self.entry(name)
            .is_some_and(|entry| entry.ends_an_address != 0)
    }

    #[must_use]
    pub fn belong_to_a_country(&self, name: &[u8]) -> bool {
        self.entry(name)
            .is_some_and(|entry| entry.belongs_to_a_country != 0)
    }

    fn entry(&self, name: &[u8]) -> Option<&'m DomainEntry> {
        let wanted = padded(name)?;
        let at = self
            .entries
            .binary_search_by_key(&wanted, |entry| entry.name)
            .ok()?;
        self.entries.get(at)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_domain_is_found_by_its_whole_name_with_what_was_recorded_of_it() {
        let domain = |name, ends_an_address, belongs_to_a_country| TopLevelDomain {
            name,
            ends_an_address,
            belongs_to_a_country,
        };
        let bytes = build(&[
            domain("uk", true, true),
            domain("com", true, false),
            domain("eh", false, true),
        ])
        .unwrap();
        let domains = TopLevelDomains::read(&bytes).unwrap();

        for (name, ends, country) in [
            ("com", true, false),
            ("uk", true, true),
            ("eh", false, true),
            ("co", false, false),
            ("comm", false, false),
            ("", false, false),
        ] {
            assert_eq!(domains.end_an_address(name.as_bytes()), ends, "{name}");
            assert_eq!(
                domains.belong_to_a_country(name.as_bytes()),
                country,
                "{name}"
            );
        }
        assert!(!domains.end_an_address(&[b'a'; LONGEST_NAME + 1]));
        assert!(build(&[domain(&"a".repeat(LONGEST_NAME + 1), true, false)]).is_err());
        assert!(TopLevelDomains::read(bytes.get(1..).unwrap()).is_err());
    }
}
